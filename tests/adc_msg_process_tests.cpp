#include "adc_process_test_peer.hpp"

#include <curl/curl.h>
#include <nlohmann/json.hpp>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <signal.h>

#include <algorithm>
#include <iostream>
#include <regex>
#include <thread>
#include <utility>

namespace {
using namespace process_test;
using Clock = std::chrono::steady_clock;

class Hub {
public:
    Hub(const std::string& binary, const std::string& openssl, std::string config_suffix = {},
        bool enable_api = false) {
        const auto ini = directory_.path / "hub.ini";
        const auto cert = directory_.path / "certificate.pem";
        create_loopback_certificate(openssl, cert, directory_.path / "private.pem", directory_.path / "openssl.log");
        tls_ = trust_loopback_certificate(cert);
        SSL_CTX_set_options(tls_.get(), SSL_OP_IGNORE_UNEXPECTED_EOF);

        if (enable_api) {
            const auto token = directory_.path / "admin.token";
            api_token_ = random_token();
            write_private_file(token, api_token_ + '\n');
            config_suffix += "\n[api]\nenabled=on\nsocket=" + api_.string() + "\ntoken_file=" + token.string() + '\n';
        }
        write_private_file(ini, "[network]\nlisten=127.0.0.1:0\nadcs_listen=127.0.0.1:0\n"
                                "[tls]\ncertificate=certificate.pem\nprivate_key=private.pem\n" + config_suffix);
        const Fd input(::open("/dev/null", O_RDONLY | O_CLOEXEC));
        const Fd output(::open(output_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        const Fd log(::open(log_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        child_ = std::make_unique<Child>(
            std::vector<std::string>{binary, "--config", ini.string(), "--log-connections", "on"},
            input.get(), output.get(), log.get());

        static const std::regex adc(R"(Network listening on 127\.0\.0\.1:([0-9]+)\n)");
        static const std::regex adcs(R"(ADCS listening on 127\.0\.0\.1:([0-9]+)\n)");
        const auto deadline = Clock::now() + 5s;
        do {
            const auto logs = read_file(log_);
            require(!child_->poll(), "MSG fixture hub exited during startup\n" + logs);
            std::smatch plain, secure;
            if (std::regex_search(logs, plain, adc) && std::regex_search(logs, secure, adcs) &&
                (!enable_api || logs.find("Local API listening") != logs.npos)) {
                adc_port_ = parse_port(plain);
                adcs_port_ = parse_port(secure);
                return;
            }
            std::this_thread::sleep_for(10ms);
        } while (Clock::now() < deadline);
        throw std::runtime_error("MSG fixture listeners did not start\n" + read_file(log_));
    }

    AdcPeer peer(bool encrypted) const {
        return AdcPeer(connect_socket(encrypted ? adcs_port_ : adc_port_), encrypted ? &tls_ : nullptr);
    }

    nlohmann::json status() const {
        require(!api_token_.empty(), "Fixture API is disabled");
        const std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> curl(curl_easy_init(), curl_easy_cleanup);
        require(curl != nullptr, "Cannot initialize fixture API client");
        const auto set = [&](CURLoption option, auto value) {
            require(curl_easy_setopt(curl.get(), option, value) == CURLE_OK, "Cannot configure fixture API client");
        };
        std::string body;
        const auto collect = [](char* bytes, std::size_t size, std::size_t count, void* output) -> std::size_t {
            auto& response = *static_cast<std::string*>(output);
            const auto length = size * count;
            if (length > 1024 * 1024 - response.size()) {
                return 0;
            }
            try {
                response.append(bytes, length);
                return length;
            } catch (...) {
                return 0;
            }
        };
        set(CURLOPT_UNIX_SOCKET_PATH, api_.c_str());
        set(CURLOPT_URL, "http://local/api/v1/status");
        set(CURLOPT_PROXY, "");
        set(CURLOPT_HTTPAUTH, static_cast<long>(CURLAUTH_BEARER));
        set(CURLOPT_XOAUTH2_BEARER, api_token_.c_str());
        set(CURLOPT_TIMEOUT_MS, 3000L);
        set(CURLOPT_NOSIGNAL, 1L);
        set(CURLOPT_WRITEFUNCTION, +collect);
        set(CURLOPT_WRITEDATA, &body);
        require(curl_easy_perform(curl.get()) == CURLE_OK, "Cannot read fixture API status");
        long code = 0;
        require(curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &code) == CURLE_OK,
                "Missing fixture API response code");
        require(code == 200, "Unexpected fixture API response code " + std::to_string(code));
        const auto snapshot = nlohmann::json::parse(body, nullptr, false);
        require(snapshot.is_object(), "Invalid JSON status snapshot");
        return snapshot;
    }

    std::string stop() {
        const auto started = Clock::now();
        child_->signal(SIGTERM, "MSG fixture hub");
        const auto status = child_->wait(2s, "MSG fixture hub shutdown");
        const auto logs = read_file(log_);
        require(status == 0, "MSG fixture hub shutdown failed\n" + logs);
        require(Clock::now() - started < 2s, "MSG fixture hub shutdown exceeded two seconds");
        require(read_file(output_).empty(), "MSG fixture hub wrote to stdout");
        constexpr std::string_view stopped = "Core stopped";
        const auto position = logs.find(stopped);
        require(position != logs.npos && logs.find(stopped, position + stopped.size()) == logs.npos,
                "Expected one core shutdown");
        require(logs.find("Network stopped; all TCP sockets closed") != logs.npos, "Missing network shutdown");
        return logs;
    }

private:
    static std::uint16_t parse_port(const std::smatch& match) {
        const auto port = std::stoul(match[1].str());
        require(port > 0 && port <= 65535, "Invalid loopback listener port");
        return static_cast<std::uint16_t>(port);
    }

    static Fd connect_socket(std::uint16_t port) {
        Fd socket(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
        require(socket.get() >= 0, "Cannot open loopback fixture socket");
        const timeval timeout{3, 0};
        require(::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
                ::setsockopt(socket.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0,
                "Cannot set fixture socket timeouts");
        const int no_delay = 1;
        require(::setsockopt(socket.get(), IPPROTO_TCP, TCP_NODELAY, &no_delay, sizeof(no_delay)) == 0,
                "Cannot disable Nagle's algorithm for fragmented writes");
        sockaddr_in endpoint{};
        endpoint.sin_family = AF_INET;
        endpoint.sin_port = htons(port);
        endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        require(::connect(socket.get(), reinterpret_cast<const sockaddr*>(&endpoint), sizeof(endpoint)) == 0,
                "Cannot connect to fixture socket");
        return socket;
    }

    const TestDirectory directory_{"dc24h-msg"};
    const fs::path api_ = directory_.path / "admin.sock";
    const fs::path output_ = directory_.path / "hub.out";
    const fs::path log_ = directory_.path / "hub.log";
    TlsContext tls_{nullptr, SSL_CTX_free};
    std::unique_ptr<Child> child_;
    std::string api_token_;
    std::uint16_t adc_port_ = 0;
    std::uint16_t adcs_port_ = 0;
};

void expect_line(AdcPeer& peer, std::string_view expected,
                 std::source_location where = std::source_location::current()) {
    const auto actual = peer.line();
    require(actual == expected, "Expected ADC reply [" + std::string(expected) + "], received [" + actual + "]", where);
}

void expect_prefix(AdcPeer& peer, std::string_view expected,
                   std::source_location where = std::source_location::current()) {
    const auto actual = peer.line();
    require(actual.starts_with(expected),
            "Expected ADC prefix [" + std::string(expected) + "], received [" + actual + "]", where);
}

void valid_frames_and_syntax_recovery(const std::string& binary, const std::string& openssl) {
    Hub hub(binary, openssl);
    for (const bool encrypted : {false, true}) {
        auto peer = hub.peer(encrypted);
        peer.login(encrypted ? "CodecUser1" : "CodecUser0", encrypted ? 2 : 1);
        constexpr auto text = R"( PrivateŻółw\s😀\nline\\path)";
        const auto broadcast = "BMSG " + peer.sid;
        const auto echo = broadcast + text;
        // Split the UTF-8 bytes and ADC escapes across individual writes.
        peer.write_fragmented(echo + '\n', 1);
        expect_line(peer, echo);

        auto exact = broadcast + " LimitPrivate\\s\u0301\\n\u0301";
        constexpr std::size_t max_body_bytes = 16'384;
        const std::string_view flags = " ME1";
        while (exact.size() + flags.size() + 2 <= max_body_bytes) { exact += "\\s"; }
        exact.append(max_body_bytes - exact.size() - flags.size(), 'x');
        const auto oversized = exact + 'x' + std::string(flags);
        exact += flags;
        peer.write_fragmented(exact + '\n', 1024);
        expect_line(peer, exact);

        struct Frame {
            std::string prefix;
            std::string flags;
            std::string_view status;
        };
        const std::array frames{
            Frame{"HMSG", " ME0", "ISTA 125 "},
            Frame{"DMSG " + peer.sid + " ZZZZ", " PM" + peer.sid, "ISTA 140 "},
            Frame{"EMSG " + peer.sid + " ZZZZ", " PMDDDD ME1", "ISTA 125 "},
            Frame{"FMSG " + peer.sid + " +BASE-TCP4", " XXfuture XXagain", "ISTA 125 "},
        };
        for (const auto& frame : frames) {
            peer.write_fragmented(frame.prefix + text + frame.flags + '\n', 1);
            const auto reply = peer.line();
            require(reply.starts_with(frame.status) && reply.find(" FC" + frame.prefix.substr(0, 4)) != reply.npos,
                    "Unexpected status for " + frame.prefix + ": " + reply);
        }

        const auto recovered = broadcast + " ValidAfterSyntax";
        for (const auto& malformed : {broadcast, broadcast + " Bad\\q", broadcast + " hi bad",
                                      broadcast + " NonNfc\\se\u0301", oversized}) {
            peer.send(malformed);
            peer.send(recovered);
            expect_line(peer, recovered);
        }
    }
    const auto logs = hub.stop();
    require(logs.find("Private") == logs.npos && logs.find("ValidAfterSyntax") == logs.npos,
            "Hub logs exposed message text");
}

void invalid_flags_source_and_readiness(const std::string& binary, const std::string& openssl) {
    Hub hub(binary, openssl);
    auto watcher = hub.peer(false);
    watcher.login("Watcher", 99);
    const auto login_bad = [&](bool encrypted) {
        auto peer = hub.peer(encrypted);
        peer.login("Bad", 1);
        expect_prefix(watcher, "BINF " + peer.sid + ' ');
        return peer;
    };
    for (const bool encrypted : {false, true}) {
        for (const auto* flags : {" PM", " PMabc0", " ME", " ME2", " ME0 ME1", " PMBBBB PMCCCC"}) {
            auto peer = login_bad(encrypted);
            peer.send("BMSG " + peer.sid + " PrivateBad" + flags);
            expect_prefix(peer, "ISTA 240 ");
            expect_prefix(peer, "IQUI " + peer.sid + ' ');
            require(peer.drain_until_closed().empty(), "Unexpected data after invalid MSG flags");
            expect_line(watcher, "IQUI " + peer.sid);
        }
        auto spoof = login_bad(encrypted);
        spoof.send("BMSG " + watcher.sid + " SpoofPrivate ME1");
        expect_prefix(spoof, "ISTA 240 ");
        expect_prefix(spoof, "IQUI " + spoof.sid + ' ');
        require(spoof.drain_until_closed().empty(), "Unexpected data after spoofed MSG sender");
        expect_line(watcher, "IQUI " + spoof.sid);

        auto early = hub.peer(encrypted);
        early.handshake();
        early.send("BMSG " + early.sid + " PrematurePrivate");
        expect_prefix(early, "ISTA 244 ");
        expect_prefix(early, "IQUI " + early.sid + ' ');
        require(early.drain_until_closed().empty(), "Unexpected data after premature MSG");
    }
    // The INF acknowledgement fences the observer stream after the rejected messages.
    const auto fence = "BINF " + watcher.sid + " DEAlive";
    watcher.send(fence);
    expect_line(watcher, fence);
    const auto logs = hub.stop();
    require(logs.find("Private") == logs.npos, "Hub logs exposed rejected message text");
}

void check_welcome_privacy(std::string_view text) {
    require(text.find("SystemSpoofSecret") == text.npos && text.find("Welcome SystemUser to") == text.npos,
            "Hub exposed welcome or rejected message text");
}

void welcome_order_and_reconnect(const std::string& binary, const std::string& openssl) {
    Hub hub(binary, openssl, {}, true);
    auto watcher = hub.peer(false);
    watcher.login("SystemObserver", 1);
    constexpr std::string_view expected = R"(IMSG Welcome\sSystemUser\sto\sdc24h.eu)";
    for (const bool encrypted : {false, true}) {
        auto peer = hub.peer(encrypted);
        peer.handshake(true);
        peer.send(peer.identity("SystemUser", adc_identity(2)));
        const auto roster = peer.read_roster();
        for (std::size_t i = 1; i < roster.size(); ++i) {
            require(roster[i].starts_with("BINF "), "Welcome interrupted the roster");
        }
        require(peer.read_welcome("SystemUser").front() == expected, "Invalid system welcome");
        expect_prefix(watcher, "BINF " + peer.sid + ' ');
        const auto fence = "BMSG " + peer.sid + " SystemFence";
        peer.send(fence);
        expect_line(peer, fence);
        expect_line(watcher, fence);

        peer.send("IMSG SystemSpoofSecret PM" + peer.sid + " ME1");
        const auto terminal = peer.drain_until_closed();
        require(terminal.starts_with("ISTA 240 "), "Hub accepted a client-origin IMSG");
        check_welcome_privacy(terminal);
        expect_line(watcher, "IQUI " + peer.sid);

        std::string replacement_sid;
        {
            auto replacement = hub.peer(encrypted);
            const auto frames = replacement.login("SystemUser", 2);
            require(frames[frames.size() - 5] == expected && std::count(frames.begin(), frames.end(), expected) == 1,
                    "Expected one welcome after reconnecting");
            require(peer.sid != replacement.sid, "Reconnect reused the old SID");
            replacement_sid = replacement.sid;
            expect_prefix(watcher, "BINF " + replacement_sid + ' ');
        }
        expect_line(watcher, "IQUI " + replacement_sid);
    }
    check_welcome_privacy(hub.status().dump());
    check_welcome_privacy(hub.stop());
}

void welcome_hub_name_and_share(const std::string& binary, const std::string& openssl) {
    constexpr std::string_view hub_name = "Europe Północ";
    Hub hub(binary, openssl, "[hub]\nname=" + std::string(hub_name) + '\n');
    auto first = hub.peer(false);
    auto frames = first.login("FirstShare", 1, {.hub_name = hub_name, .share = 512});
    require(frames.front().find(R"( NIEurope\sPółnoc )") != std::string::npos, "Hub INF lacks the configured name");
    require(frames[frames.size() - 2] == R"(IMSG Users:\s1)" && frames.back() == R"(IMSG Share:\s512\sB)",
            "Unexpected summary for the first peer");

    std::this_thread::sleep_for(1100ms);
    std::string second_sid;
    {
        auto second = hub.peer(true);
        frames = second.login("SecondShare", 2, {.fragmented = true, .hub_name = hub_name, .share = 1536});
        require(frames[frames.size() - 3] != R"(IMSG Uptime:\s0\sseconds)", "Hub uptime did not advance");
        require(frames[frames.size() - 2] == R"(IMSG Users:\s2)" && frames.back() == R"(IMSG Share:\s2.00\sKiB)",
                "Unexpected summary after the second peer joined");
        second_sid = second.sid;
        expect_prefix(first, "BINF " + second_sid + ' ');
        const auto update = "BINF " + first.sid + " SS2048";
        first.send(update);
        expect_line(first, update);
        expect_line(second, update);
    }
    expect_line(first, "IQUI " + second_sid);

    auto third = hub.peer(false);
    frames = third.login("ThirdShare", 3, {.hub_name = hub_name, .share = 1024});
    require(frames[frames.size() - 2] == R"(IMSG Users:\s2)" && frames.back() == R"(IMSG Share:\s3.00\sKiB)",
            "Unexpected summary after share update and disconnect");
    third.send("DMSG " + third.sid + ' ' + third.bot_sid() + " !hubinfo");
    require(third.bot_reply().starts_with(R"(Hub:\sEurope\sPółnoc)"), "Unexpected hub bot reply");
    hub.stop();
}

void welcome_custom_and_disabled(const std::string& binary, const std::string& openssl) {
    const auto login_and_check = [&](std::string config, std::optional<std::string_view> expected) {
        Hub hub(binary, openssl, std::move(config));
        auto peer = hub.peer(true);
        const auto frames = peer.login("Configured", 4, {.welcome = expected});
        if (!expected) {
            require(frames.back().starts_with("BINF " + peer.sid + ' '), "Expected roster without a welcome");
        }
        const auto fence = "BMSG " + peer.sid + " WelcomeFence";
        peer.send(fence);
        expect_line(peer, fence);
        hub.stop();
    };
    login_and_check("[chat]\nwelcome_message=Custom welcome.\n", R"(IMSG Custom\swelcome.)");
    login_and_check("[chat]\nwelcome_enabled=off\nwelcome_message=\n", std::nullopt);
}
} // namespace

int main(int argc, char** argv) {
    try {
        const bool hub_messages = argc == 4 && std::string_view(argv[3]) == "--hub-messages";
        require(argc == 3 || hub_messages, "Expected the hub and OpenSSL executables, optionally with --hub-messages");
        ::signal(SIGPIPE, SIG_IGN);
        if (hub_messages) {
            welcome_order_and_reconnect(argv[1], argv[2]);
            welcome_hub_name_and_share(argv[1], argv[2]);
            welcome_custom_and_disabled(argv[1], argv[2]);
            return 0;
        }
        valid_frames_and_syntax_recovery(argv[1], argv[2]);
        invalid_flags_source_and_readiness(argv[1], argv[2]);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
