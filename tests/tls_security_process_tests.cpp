#include "adc_process_test_hub.hpp"
#include "process_test_command.hpp"
#include "tls_support.hpp"

#include <cerrno>
#include <ctime>
#include <iostream>

#include <sys/socket.h>

namespace {
using namespace process_test;

const std::array<int, 2> versions{TLS1_2_VERSION, TLS1_3_VERSION};

CapturedCommand check(const char* hub, const TlsCredentials& credentials, bool start = false, bool polish = false) {
    auto command = Arguments{hub, "--adcs-listen", "127.0.0.1:0", "--tls-cert", credentials.cert.string(),
                             "--tls-key", credentials.key.string()};
    if (!start) {
        command.push_back("--check-config");
    }
    if (polish) {
        command.insert(command.end(), {"--language", "pl"});
    }
    return capture(std::move(command));
}

void negotiate(const AdcHub& hub, const TlsContext& context, int version) {
    const auto socket = hub.connect_socket(true);
    const auto tls = connect_loopback_tls(context, socket.get());
    require(SSL_version(tls.get()) == version && !SSL_session_reused(tls.get()), "Unexpected TLS negotiation");
    constexpr std::string_view wire = "HSUP ADBASE\n";
    require(SSL_write(tls.get(), wire.data(), static_cast<int>(wire.size())) == static_cast<int>(wire.size()),
            "Cannot write through verified TLS session");
}

void chain(const char* binary, const char* openssl) {
    const TestDirectory directory("dc24h-ca-chain");
    const TlsTestCredentials certs(openssl, directory.path);
    const auto verification_time = std::time(nullptr) - 60;
    const auto trusted = certs.authority("trusted", "Disposable Stage I CA");
    const auto stale = certs.authority("untrusted", "Disposable Stage I CA");
    const auto leaf = certs.issue("leaf", trusted, "localhost",
        "basicConstraints=critical,CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n");
    AdcHub hub(binary, openssl, "dc24h-ca-chain-hub", {.plain = false,
        .reload_tls = AdcHubOptions::ReloadTls{leaf, trusted.cert, "localhost"}});
    for (const auto version : versions) {
        const auto trust = versioned_tls_context(trusted.cert, version);
        X509_VERIFY_PARAM_set_time(SSL_CTX_get0_param(trust.get()), verification_time);
        negotiate(hub, trust, version);
        for (const auto* hostname : {"untrusted.invalid", "127.0.0.1"}) {
            expect_certificate_refused(trust, hub.connect_socket(true), hostname);
        }
        expect_certificate_refused(versioned_tls_context(stale.cert, version), hub.connect_socket(true), "localhost");
    }
    expect_private_values_absent(hub.stop(), {read_file(trusted.key), read_file(leaf.key), "BEGIN CERTIFICATE REQUEST"});
}

void reject_plaintext(const AdcHub& hub) {
    const auto peer = hub.connect_socket(true);
    constexpr std::string_view frame = "HSUP ADBASE\n";
    const auto sent = ::send(peer.get(), frame.data(), frame.size(), MSG_NOSIGNAL);
    require(sent == static_cast<ssize_t>(frame.size()) ||
            (sent < 0 && (errno == ECONNRESET || errno == EPIPE)), "Cannot send plaintext fixture probe");
    std::array<char, 8> buffer{};
    std::size_t length = 0;
    while (length < buffer.size()) {
        const auto size = ::recv(peer.get(), buffer.data() + length, buffer.size() - length, 0);
        if (size == 0 || (size < 0 && errno == ECONNRESET)) {
            break;
        }
        if (size < 0 && errno == EINTR) {
            continue;
        }
        require(size > 0, "Plaintext ADCS connection did not close promptly");
        length += static_cast<std::size_t>(size);
    }
    expect_fatal_tls_alert_or_eof({buffer.data(), length});
}

void cutover(const char* binary, const char* openssl) {
    const TestDirectory directory("dc24h-tls-cutover");
    const auto previous_trust = directory.path / "previous.pem";
    {
        AdcHub old(binary, openssl, "dc24h-tls-old", {.plain = false});
        const auto peer = old.connect(true);
        peer->send("HSUP ADBASE");
        write_private_file(previous_trust, read_file(old.cert()));
        old.stop();
    }
    AdcHub replacement(binary, openssl, "dc24h-tls-new", {.plain = false});
    require(SSL_CTX_get_min_proto_version(trust_loopback_certificate(replacement.cert()).get()) >= TLS1_2_VERSION,
            "The fixture client allows legacy TLS");
    for (const auto version : versions) {
        expect_certificate_refused(versioned_tls_context(previous_trust, version),
                                   replacement.connect_socket(true), "localhost");
        const auto trust = versioned_tls_context(replacement.cert(), version);
        expect_certificate_refused(trust, replacement.connect_socket(true), "wrong.example");
        negotiate(replacement, trust, version);
    }
    reject_plaintext(replacement);
    contains(replacement.stop(), "ADCS stopped; handshakes=");
}

void expect_leaf(const AdcHub& hub, const fs::path& trust) {
    const auto socket = hub.connect_socket(true);
    const auto tls = connect_loopback_tls(trust_loopback_certificate(trust), socket.get());
    require(X509_cmp(SSL_get0_peer_certificate(tls.get()), read_test_certificate(trust).get()) == 0,
            "Unexpected ADCS leaf");
}

void restart_rotation(const char* binary, const char* openssl) {
    const TestDirectory directory("dc24h-rotation");
    const TlsCredentials original{directory.path / "old.pem", directory.path / "old.key"};
    const TlsCredentials replacement{directory.path / "new.pem", directory.path / "new.key"};
    for (const auto& pair : {original, replacement}) {
        create_loopback_certificate(openssl, pair.cert, pair.key, directory.path / "openssl.log");
    }

    AdcHub hub(binary, openssl, "dc24h-rotation", {.plain = false,
        .reload_tls = AdcHubOptions::ReloadTls{original, original.cert, "localhost"}});
    expect_leaf(hub, original.cert);
    hub.select_credentials(replacement);
    expect_leaf(hub, original.cert);
    hub.stop();

    const CommandStreams output;
    Child restarted({binary, "--config", hub.config_path().string()},
                    output.in.get(), output.out.get(), output.err.get());
    const auto port = wait_hub_listener(restarted, output.error_path(), "ADCS listening on 127.0.0.1:");
    expect_certificate_refused(trust_loopback_certificate(original.cert), connect_ipv4_loopback(port), "localhost");
    const auto trust = trust_loopback_certificate(replacement.cert);
    {
        const auto socket = connect_ipv4_loopback(port);
        const auto session = connect_loopback_tls(trust, socket.get());
        require(X509_cmp(SSL_get0_peer_certificate(session.get()), read_test_certificate(replacement.cert).get()) == 0,
                "Restart did not load the replacement certificate from the original configuration");
    }
    expect_certificate_refused(trust, connect_ipv4_loopback(port), "wrong.example");
    restarted.stop("restarted TLS hub");

    const auto mismatch = check(binary, {replacement.cert, original.key});
    require(mismatch.status != 0, "Configuration accepted a mismatched TLS key");
    excludes(mismatch.err, "BEGIN PRIVATE KEY");
}

void invalid_leaf_roles(const char* binary, const char* openssl) {
    const TestDirectory directory("dc24h-tls-invalid-leaves");
    const TlsTestCredentials certs(openssl, directory.path);
    const auto issuer = certs.authority("issuer", "Disposable TLS Policy CA");
    const auto expired = certs.server("expired", issuer, "localhost", false, process_test::CertificateValidity::expired);
    const auto checked = check(binary, expired, false, true);
    checked.expect(2);
    contains(checked.err, "Certyfikat TLS nie jest ważny w chwili uruchomienia");
    expect_private_values_absent(checked.err, {"BEGIN CERTIFICATE", "PRIVATE"});
    const auto started = check(binary, expired, true);
    started.expect(1);
    contains(started.err, "TLS certificate is not valid at startup");
    excludes(started.err, "listening on");

    const auto encipher_only = certs.issue("encipher", issuer, "localhost",
        "basicConstraints=critical,CA:FALSE\nkeyUsage=keyEncipherment\nextendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost\n");
    const auto signing_ca = certs.issue("signing-ca", issuer, "localhost",
        "basicConstraints=critical,CA:TRUE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost\n");
    for (const auto& invalid : {signing_ca, encipher_only}) {
        const auto result = check(binary, invalid);
        require(result.status != 0, "Configuration accepted an invalid TLS leaf");
        expect_private_values_absent(result.err, {"listening on", "BEGIN PRIVATE KEY", "BEGIN CERTIFICATE"});
    }
}

void private_key_permissions(const char* binary, const char* openssl) {
    const TestDirectory directory("dc24h-tls-key-mode");
    const TlsCredentials credentials{directory.path / "hub.pem", directory.path / "hub.key"};
    create_loopback_certificate(openssl, credentials.cert, credentials.key, directory.path / "openssl.log");
    const auto link = directory.path / "managed.key";
    fs::create_symlink(credentials.key, link);
    const auto group_readable = fs::perms::owner_read | fs::perms::owner_write | fs::perms::group_read;
    for (const auto extra : {fs::perms::group_write, fs::perms::others_read}) {
        fs::permissions(credentials.key, group_readable | extra);
        const auto result = check(binary, {credentials.cert, link});
        result.expect(2);
        contains(result.err, "Cannot load TLS private key");
        excludes(result.err, "BEGIN PRIVATE KEY");
    }
    fs::permissions(credentials.key, group_readable);
    check(binary, {credentials.cert, link}).expect(0);
}

void aead_without_resumption(const char* binary, const char* openssl) {
    AdcHub hub(binary, openssl, "dc24h-tls-aead", {.plain = false});
    check(binary, {hub.cert(), hub.key()}).expect(0);
    {
        const TlsContext legacy(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
        require(legacy && SSL_CTX_set_min_proto_version(legacy.get(), TLS1_2_VERSION) == 1 &&
                SSL_CTX_set_max_proto_version(legacy.get(), TLS1_2_VERSION) == 1 &&
                SSL_CTX_set_cipher_list(legacy.get(), "AES128-SHA:@SECLEVEL=0") == 1,
                "Cannot configure legacy cipher probe");
        const auto socket = hub.connect_socket(true);
        const auto tls = prepare_test_tls(legacy, socket, "localhost");
        const int result = SSL_connect(tls.get());
        require(result != 1 && SSL_get_error(tls.get(), result) == SSL_ERROR_SSL,
                "ADCS accepted the legacy non-AEAD cipher");
    }
    const auto context = versioned_tls_context(hub.cert(), TLS1_2_VERSION);
    const auto session = [&] {
        const auto socket = hub.connect_socket(true);
        const auto tls = connect_loopback_tls(context, socket.get());
        require(SSL_version(tls.get()) == TLS1_2_VERSION, "Expected TLS 1.2");
        const std::string_view cipher = SSL_get_cipher_name(tls.get());
        contains(cipher, "AES");
        contains(cipher, "GCM");
        constexpr std::string_view frame = "HSUP ADBASE\n";
        require(SSL_write(tls.get(), frame.data(), static_cast<int>(frame.size())) == static_cast<int>(frame.size()),
                "Cannot send ADC frame via TLS 1.2");
        return std::unique_ptr<SSL_SESSION, decltype(&SSL_SESSION_free)>(SSL_get1_session(tls.get()), SSL_SESSION_free);
    }();
    {
        const auto socket = hub.connect_socket(true);
        const auto tls = prepare_test_tls(context, socket, "localhost");
        require(session && SSL_set_session(tls.get(), session.get()) == 1 && SSL_connect(tls.get()) == 1 &&
                SSL_version(tls.get()) == TLS1_2_VERSION && !SSL_session_reused(tls.get()), "TLS 1.2 resumed a session");
    }
    {
        const auto socket = hub.connect_socket(true);
        const auto modern = versioned_tls_context(hub.cert(), TLS1_3_VERSION);
        const auto tls = connect_loopback_tls(modern, socket.get());
        constexpr std::string_view frame = "HSUP ADBASE ADTIGR\n";
        require(SSL_version(tls.get()) == TLS1_3_VERSION &&
                SSL_write(tls.get(), frame.data(), static_cast<int>(frame.size())) == static_cast<int>(frame.size()),
                "Cannot send ADC negotiation via TLS 1.3");
        std::array<char, 512> reply{};
        const int received = SSL_read(tls.get(), reply.data(), static_cast<int>(reply.size()));
        require(received > 0 && std::string_view(reply.data(), static_cast<std::size_t>(received)).starts_with("ISUP ") &&
                !SSL_SESSION_has_ticket(SSL_get_session(tls.get())), "TLS 1.3 failed negotiation or delivered a ticket");
    }
    contains(hub.stop(), "ADCS stopped; handshakes=3 incomplete=");
}
} // namespace

int main(int argc, char** argv) try {
    require(argc == 3, "Expected hub and OpenSSL executables");
    ::signal(SIGPIPE, SIG_IGN);
    chain(argv[1], argv[2]);
    cutover(argv[1], argv[2]);
    restart_rotation(argv[1], argv[2]);
    invalid_leaf_roles(argv[1], argv[2]);
    private_key_permissions(argv[1], argv[2]);
    aead_without_resumption(argv[1], argv[2]);
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
