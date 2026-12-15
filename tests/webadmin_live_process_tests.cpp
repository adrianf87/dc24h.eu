#include "adc_process_test_hub.hpp"
#include "api_support.hpp"
#include "beta_test_support.hpp"
#include "process_test_command.hpp"

#include <curl/curl.h>
#include <fcntl.h>
#include <regex>

namespace {
using namespace beta_test;

constexpr auto private_chat = "WebChatSecret";
constexpr auto private_search = "WebSearchSecret";
constexpr auto private_transfer = "WebTransferSecret";

std::string redacted(std::string text, std::string_view token) {
    for (auto off = text.find(token); off != text.npos; off = text.find(token, off + 10)) {
        text.replace(off, token.size(), "[redacted]");
    }
    return text;
}

bool vite_health(const std::string& base) {
    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> curl(curl_easy_init(), curl_easy_cleanup);
    require(curl != nullptr, "Could not initialize the loopback HTTP client");
    const auto url = base + "/admin-api/v1/health";
    std::string body;
    const auto write = +[](char* data, std::size_t size, std::size_t count, void* context) -> std::size_t {
        auto& payload = *static_cast<std::string*>(context);
        const auto length = size * count;
        if (length > 16384 - payload.size()) {
            return 0;
        }
        try {
            payload.append(data, length);
            return length;
        } catch (const std::exception&) {
            return 0;
        }
    };
    curl_easy_setopt(curl.get(), CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl.get(), CURLOPT_NOPROXY, "*");
    curl_easy_setopt(curl.get(), CURLOPT_TIMEOUT_MS, 1000L);
    curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, write);
    curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &body);
    long status = 0;
    return curl_easy_perform(curl.get()) == CURLE_OK &&
           curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &status) == CURLE_OK && status == 200 &&
           Json::parse(body, nullptr, false) == Json{{"status", "ok"}};
}

void search(AdcPeer& source, AdcPeer& target, std::string_view suffix = {}) {
    const auto token = " TOWebSearchSecretToken" + std::string(suffix);
    const auto query = "DSCH " + source.sid + ' ' + target.sid + " ANWebSearchSecret" + token;
    source.send(query);
    expect_line(target, query);
    const auto result = "DRES " + target.sid + ' ' + source.sid + " FN/WebSearchSecret SI0 TR" +
                        std::string(39, 'A') + token;
    target.send(result);
    expect_line(source, result);
}

void transfer(AdcPeer& source, AdcPeer& target) {
    const auto offer = "ECTM " + source.sid + ' ' + target.sid + " ADC/1.0 01515 WebTransferSecretToken";
    source.send(offer);
    expect_line(source, offer);
    expect_line(target, offer);
    const auto reverse = "DRCM " + target.sid + ' ' + source.sid + " ADCS/1.0 WebTransferSecretToken";
    target.send(reverse);
    expect_line(source, reverse);
}

void seed_traffic(AdcPeer& source, AdcPeer& target) {
    for (const std::string kind : {"BMSG", "DMSG", "EMSG"}) {
        const auto frame = kind + ' ' + source.sid + (kind == "BMSG" ? "" : ' ' + target.sid) + " WebChatSecretBody";
        source.send(frame);
        if (kind != "DMSG") {
            expect_line(source, frame);
        }
        expect_line(target, frame);
    }
    source.send("DMSG " + source.sid + " ZZZZ WebChatSecretMissing");
    expect_prefix(source, "ISTA 140 ");
    std::string oversized = "BMSG " + source.sid + ' ';
    for (int i = 0; i < 8; ++i) {
        oversized += private_chat;
    }
    source.send(oversized);
    expect_prefix(source, "ISTA 100 ");
    const auto update = "BINF " + source.sid + " SUTCP4";
    source.send(update);
    expect_line(source, update);
    expect_line(target, update);
    transfer(source, target);
    const auto failure = "DSTA " + target.sid + ' ' + source.sid +
        " 142 WebTransferSecretFailure PRADC/1.0 TOWebTransferSecretToken";
    target.send(failure);
    expect_line(source, failure);
    search(source, target);
    source.send("BMSG " + source.sid + R"( +kick\sWebChatSecretUser1\sPrivateKickReason)");
    expect_prefix(source, R"(ISTA 125 Kick\sdenied)");
}

void run(const std::string& binary, const fs::path& webadmin, const std::string& node) {
    const TestDirectory directory("dc24h-web-live");
    const auto ini = directory.path / "hub.ini";
    write_private_file(ini, "[network]\nlisten=127.0.0.1:0\n[chat]\nmax_text_bytes=64\n"
        "[database]\nenabled=off\ntimeout=8\nread_timeout=2\nwrite_timeout=9\n"
        "[transfers]\nallowed_protocols=ADC/1.0,ADCS/1.0,Future\"\\Protocol/1.0\nrequest_rate=9\n");
    const auto credentials = enable_api(ini, directory.path);
    const auto credential_file = directory.path / "admin.token";
    const auto hub_log = directory.path / "hub.log";
    Child hub({binary, "--config", ini.string()}, hub_log);
    const auto port = wait_hub_listener(hub, hub_log, "Network listening on 127.0.0.1:");
    wait_for([&] {
        require(!hub.poll(), "Hub exited before its API was ready");
        if (!fs::exists(credentials.endpoint)) {
            return false;
        }
        const auto response = request_api(credentials.endpoint, "GET", "/api/v1/health", credentials.token);
        return response.status == 200 && Json::parse(response.body) == Json{{"status", "ok"}};
    }, 10s, "Hub health API did not become ready");

    AdcPeer source(connect_ipv4_loopback(port));
    source.login("WebChatSecretUser0", 1);
    AdcPeer target(connect_ipv4_loopback(port));
    target.login("WebChatSecretUser1", 2);
    expect_prefix(source, "BINF " + target.sid + ' ');
    seed_traffic(source, target);

    const CommandStreams vite_streams;
    Child vite({node, "tests/test-vite.mjs"}, vite_streams.in.get(), vite_streams.out.get(), vite_streams.err.get(),
        {"DC24H_API_SOCKET=" + credentials.endpoint.string(), "DC24H_API_TOKEN_FILE=" + credential_file.string()}, false, webadmin);
    std::string base;
    const std::regex ready(R"(WebAdmin test server ready (http://127\.0\.0\.1:[0-9]+))");
    wait_for([&] {
        if (vite.poll()) {
            throw std::runtime_error("Vite exited before it became ready\n" + redacted(vite_streams.errors(), credentials.token));
        }
        const auto output = vite_streams.output();
        std::smatch match;
        if (std::regex_search(output, match, ready)) {
            base = match[1].str();
            return vite_health(base);
        }
        return false;
    }, 30s, "Vite adapter health API did not become ready");

    const CommandStreams browser_streams(credential_file);
    Child browser({node, "tests/live-panel.mjs", base + '/', credential_file.string()}, browser_streams.in.get(),
        browser_streams.out.get(), browser_streams.err.get(), {}, true, webadmin);
    try {
        wait_for([&] {
            if (browser.poll()) {
                throw std::runtime_error("Browser stopped before establishing its search baseline\n" +
                                         redacted(browser_streams.errors(), credentials.token));
            }
            return browser_streams.output().find("SEARCH_MONITOR_READY\n") != std::string::npos;
        }, 45s, "Browser baseline timed out");
        for (const auto* suffix : {"0", "1"}) {
            search(source, target, suffix);
            transfer(source, target);
        }
        const auto result = browser_streams.wait(browser, 40s);
        expect_private_values_absent(result.out + result.err, {credentials.token, private_chat, private_search, private_transfer});
        require(result.status == 0, result.err);
        std::cout << result.out;
    } catch (...) {
        if (!browser.poll()) {
            ::kill(-browser.pid(), SIGKILL);
        }
        throw;
    }

    hub.stop("native hub");
    vite.stop("Vite");
    require(!fs::exists(credentials.endpoint), "Native API socket survived shutdown");
    expect_private_values_absent(read_file(hub_log) + vite_streams.output() + vite_streams.errors(),
                                 {credentials.token, private_search, private_chat, private_transfer});
}
} // namespace

int main(int argc, char** argv) {
    return beta_test::test_main([&] {
        require(argc == 4, "Expected the hub, WebAdmin directory and node executable");
        run(fs::absolute(argv[1]).string(), fs::absolute(argv[2]), fs::absolute(argv[3]).string());
    });
}
