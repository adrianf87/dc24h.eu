#pragma once

#include "tls_test_credentials.hpp"

#include <openssl/err.h>
#include <openssl/pem.h>

#include <arpa/inet.h>
#include <array>

namespace process_test {

using TestCertificate = std::unique_ptr<X509, decltype(&X509_free)>;

inline TestCertificate read_test_certificate(const fs::path& path) {
    const std::unique_ptr<BIO, decltype(&BIO_free)> file(BIO_new_file(path.c_str(), "rb"), BIO_free);
    require(file != nullptr, "Cannot open fixture certificate");
    TestCertificate certificate(PEM_read_bio_X509(file.get(), nullptr, nullptr, nullptr), X509_free);
    require(certificate != nullptr, "Cannot parse fixture certificate");
    return certificate;
}

inline std::array<unsigned char, 32> certificate_sha256(X509* certificate) {
    std::array<unsigned char, 32> digest{};
    unsigned size = 0;
    require(certificate && X509_digest(certificate, EVP_sha256(), digest.data(), &size) == 1 &&
            size == digest.size(), "Cannot fingerprint fixture certificate");
    return digest;
}

inline TlsContext versioned_tls_context(const fs::path& trust, int version) {
    auto context = trust_loopback_certificate(trust);
    require(SSL_CTX_set_min_proto_version(context.get(), version) == 1 &&
            SSL_CTX_set_max_proto_version(context.get(), version) == 1, "Cannot pin fixture TLS version");
    return context;
}

inline TlsSession prepare_test_tls(const TlsContext& context, const Fd& socket, const char* hostname) {
    ERR_clear_error();
    TlsSession session(SSL_new(context.get()), SSL_free);
    require(session && SSL_set_fd(session.get(), socket.get()) == 1, "Cannot configure fixture TLS socket");
    std::array<unsigned char, 16> address{};
    if (::inet_pton(AF_INET, hostname, address.data()) == 1 ||
        ::inet_pton(AF_INET6, hostname, address.data()) == 1) {
        require(X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(session.get()), hostname) == 1,
                "Cannot configure fixture TLS IP");
    } else {
        require(SSL_set_tlsext_host_name(session.get(), hostname) == 1 && SSL_set1_host(session.get(), hostname) == 1,
                "Cannot configure fixture TLS hostname");
    }
    return session;
}

inline void expect_certificate_refused(const TlsContext& context, const Fd& socket, const char* hostname) {
    const auto session = prepare_test_tls(context, socket, hostname);
    const int result = SSL_connect(session.get());
    require(result != 1 && SSL_get_error(session.get(), result) == SSL_ERROR_SSL &&
            SSL_get_verify_result(session.get()) != X509_V_OK, "Expected TLS certificate verification failure");
}

inline void expect_fatal_tls_alert_or_eof(std::string_view wire) {
    if (wire.empty()) {
        return;
    }
    require(wire.size() == 7 && wire.substr(0, 2) == "\x15\x03" &&
            static_cast<unsigned char>(wire[2]) <= 4 && wire[3] == '\0' &&
            wire[4] == '\x02' && wire[5] == '\x02' && wire[6] != '\0',
            "ADCS did not close or return exactly one fatal TLS alert");
}

} // namespace process_test
