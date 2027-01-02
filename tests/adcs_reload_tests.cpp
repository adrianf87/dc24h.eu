#include "adc_process_test_hub.hpp"

#include <openssl/pem.h>

#include <iostream>

namespace {
using namespace process_test;
using Json = nlohmann::json;

using Certificate = std::unique_ptr<X509, decltype(&X509_free)>;

void expect_active_keyprint(const AdcHub& hub, const Certificate& expected) {
    const auto server = hub.status().at("server");
    const auto keyprint = server.at("adcs_keyprint").get<std::string>();
    require(keyprint.size() == 59 && keyprint.starts_with("SHA256/"), "Missing SHA256 keyprint");
    require(server.at("pinned_adcs_url") == "adcs://tls.test:1512/?kp=" + keyprint, "Pinned URL uses a stale keyprint");

    std::array<unsigned char, 32> digest{};
    unsigned size{};
    require(X509_digest(expected.get(), EVP_sha256(), digest.data(), &size) == 1 && size == digest.size(),
            "Could not read the served certificate digest");
    constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    unsigned pending = 0, bits = 0;
    std::size_t offset = 0;
    for (const char digit : std::string_view(keyprint).substr(7)) {
        const auto value = alphabet.find(digit);
        require(value != alphabet.npos, "Keyprint is not canonical Base32");
        pending = (pending << 5U) | static_cast<unsigned>(value);
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            require(offset < digest.size() && digest[offset++] == ((pending >> bits) & 255U),
                    "Keyprint differs from the active leaf certificate");
        }
    }
    require(offset == digest.size() && (pending & ((1U << bits) - 1U)) == 0, "Invalid keyprint padding");
}

Certificate read_certificate(const fs::path& path) {
    const std::unique_ptr<BIO, decltype(&BIO_free)> file(BIO_new_file(path.c_str(), "rb"), BIO_free);
    require(file != nullptr, "Cannot open generated certificate");
    Certificate cert(PEM_read_bio_X509(file.get(), nullptr, nullptr, nullptr), X509_free);
    require(cert != nullptr, "Cannot read generated certificate");
    return cert;
}

void expect_serving(const AdcHub& hub, const TlsContext& context, const Certificate& expected) {
    const auto socket = hub.connect_socket(true);
    const auto session = connect_loopback_tls(context, socket.get(), "tls.test");
    const Certificate served(SSL_get1_peer_certificate(session.get()), X509_free);
    require(served && X509_cmp(served.get(), expected.get()) == 0, "Incorrect TLS certificate served");
}

void test_reload(const std::string& binary, const std::string& openssl) {
    constexpr auto hostname = "tls.test";
    constexpr auto endpoint = "/api/v1/tls/reload";
    const TestDirectory directory("dc24h-adcs-reload");
    const TlsTestCredentials certificates(openssl, directory.path);
    const auto trusted = certificates.authority("trusted", "Trusted reload CA");
    const auto foreign = certificates.authority("foreign", "Foreign reload CA");
    const auto original = certificates.server("old", trusted, hostname);
    const auto replacement = certificates.server("new", trusted, hostname);
    const auto wrong = certificates.server("wrong", trusted, "foreign.test");
    const auto expired = certificates.server("expired", trusted, hostname, false, process_test::CertificateValidity::expired);
    const auto untrusted = certificates.server("untrusted", foreign, hostname);
    const auto bogus = directory.path / "bogus.pem";
    write_private_file(bogus, "damaged certificate\n");

    // Certificate probes can overlap while earlier TLS transports finish closing.
    AdcHub hub(binary, openssl, "dc24h-reload-hub",
               {.api = true, .network_settings = "idle_timeout=95\n",
                .extra_sections = "[database]\nenabled=off\n[authentication]\nenabled=off\n"
                    "[hublist.identity]\naddress=adcs://tls.test:1512/?kp=SHA256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n",
                .reload_tls = AdcHubOptions::ReloadTls{original, trusted.cert, hostname}});
    const auto pid = hub.pid();
    const auto status = hub.api_request("GET", endpoint, hub.secret);
    const Json expected{{"schema", 1}, {"hostname", hostname}, {"certificate_chain", hub.cert().string()},
                        {"private_key_path", hub.key().string()}};
    require(status.status == 200 && Json::parse(status.body) == expected, "Unexpected TLS reload metadata");

    const auto context = trust_loopback_certificate(trusted.cert);
    const auto old_cert = read_certificate(original.cert);
    const auto new_cert = read_certificate(replacement.cert);
    expect_serving(hub, context, old_cert);
    expect_active_keyprint(hub, old_cert);
    {
        const auto secure = hub.connect(true);
        secure->login("BeforeTLS", 1);
        const auto plain = hub.connect();
        plain->login("BeforeADC", 2);
        expect_prefix(*secure, "BINF " + plain->sid + ' ');

        hub.select_credentials(replacement);
        require(hub.api_request("POST", endpoint, std::string(64, 'c')).status == 401, "Reload accepted invalid token");
        expect_serving(hub, context, old_cert);
        const auto reload = hub.api_request("POST", endpoint, hub.secret);
        require(reload.status == 200 && Json::parse(reload.body) == Json{{"status", "reloaded"}}, "Reload failed");
        expect_serving(hub, context, new_cert);
        expect_active_keyprint(hub, new_cert);

        for (const auto& invalid : {TlsCredentials{bogus, original.key}, TlsCredentials{replacement.cert, original.key},
                                    wrong, expired, untrusted}) {
            hub.select_credentials(invalid);
            require(hub.api_request("POST", endpoint, hub.secret).status == 503,
                    "Reload accepted invalid credentials: " + invalid.cert.parent_path().filename().string());
            expect_serving(hub, context, new_cert);
            expect_active_keyprint(hub, new_cert);
        }

        const auto secure_chat = "BMSG " + secure->sid + " Reload-kept-session";
        secure->send(secure_chat);
        expect_line(*secure, secure_chat);
        expect_line(*plain, secure_chat);
        const auto plain_chat = "BMSG " + plain->sid + " Reload-kept-session";
        plain->send(plain_chat);
        expect_line(*plain, plain_chat);
        expect_line(*secure, plain_chat);
        require(hub.running() && hub.pid() == pid, "Reload replaced the hub process");
    }
    expect_private_values_absent(hub.stop(), {"PRIVATE KEY"});
}
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 3, "Expected hub and OpenSSL executables");
        ::signal(SIGPIPE, SIG_IGN);
        test_reload(argv[1], argv[2]);
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
