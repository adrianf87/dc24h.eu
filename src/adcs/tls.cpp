#include "dc24h/adcs/tls.hpp"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#ifdef _WIN32
#include "dc24h/platform/windows.hpp"
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <cerrno>
#include <climits>
#include <cstdint>
#include <ctime>
#include <memory>
#include <stdexcept>
#include <string_view>

namespace dc24h::adcs {
namespace {
[[nodiscard]] IoResult classify(SSL* ssl, int result) noexcept {
    const int system_error = errno;
    const int error = SSL_get_error(ssl, result);
    const auto reason = ERR_peek_last_error();
    switch (error) {
    case SSL_ERROR_WANT_READ: return {IoStatus::want_read, 0, error, reason};
    case SSL_ERROR_WANT_WRITE: return {IoStatus::want_write, 0, error, reason};
    case SSL_ERROR_ZERO_RETURN: return {IoStatus::closed, 0, error, reason};
    case SSL_ERROR_SSL: {
        const auto kind = ERR_GET_LIB(reason) == ERR_LIB_SSL &&
            ERR_GET_REASON(reason) == SSL_R_UNEXPECTED_EOF_WHILE_READING ? IoError::unexpected_eof : IoError::protocol;
        return {IoStatus::error, 0, error, reason, kind};
    }
    case SSL_ERROR_SYSCALL:
        return {IoStatus::error, 0, error, reason, IoError::transport, system_error};
    default: return {IoStatus::error, 0, error, reason, IoError::internal};
    }
}

void check_running(std::stop_token shutdown) {
    if (shutdown.stop_requested()) { throw std::runtime_error("TLS initialization stopped"); }
}

void require_current(const X509* certificate, std::time_t now) {
    const ASN1_TIME* before = X509_get0_notBefore(certificate);
    const ASN1_TIME* after = X509_get0_notAfter(certificate);
    // -1 means the ASN.1 time is at or before now. 1 means it is later. 0 is an error.
    if (before == nullptr || after == nullptr || X509_cmp_time(before, &now) != -1 ||
        X509_cmp_time(after, &now) != 1) {
        throw std::runtime_error("TLS certificate is not valid at startup");
    }
}

void require_leaf(X509* leaf, std::time_t now) {
    if (leaf == nullptr) { throw std::runtime_error("TLS certificate is not valid at startup"); }
    require_current(leaf, now);
    // A CA certificate must not be installed as the hub's end-entity leaf,
    // even if its key and serverAuth usage would otherwise pass these checks.
    // Also reject an invalid critical basic-constraints extension.
    const auto flags = X509_get_extension_flags(leaf);
    if ((flags & (EXFLAG_INVALID | EXFLAG_CA)) != 0) {
        throw std::runtime_error("TLS certificate is not a valid server leaf");
    }
    switch (X509_get_signature_nid(leaf)) {
    case NID_sha256WithRSAEncryption:
    case NID_sha384WithRSAEncryption:
    case NID_sha512WithRSAEncryption:
    case NID_ecdsa_with_SHA256:
    case NID_ecdsa_with_SHA384:
    case NID_ecdsa_with_SHA512:
    case NID_ED25519:
    case NID_ED448:
        break;
    default:
        throw std::runtime_error("TLS certificate signature is too weak");
    }
    EVP_PKEY* key = X509_get0_pubkey(leaf);
    if (key == nullptr) { throw std::runtime_error("TLS certificate public key is too weak"); }
    bool strong = false;
    switch (EVP_PKEY_get_base_id(key)) {
    case EVP_PKEY_RSA:
        strong = EVP_PKEY_get_bits(key) >= 2048;
        break;
    case EVP_PKEY_EC: {
        char name[64];
        std::size_t length = 0;
        if (EVP_PKEY_get_group_name(key, name, sizeof name, &length) == 1 && length < sizeof name) {
            const std::string_view group(name, length);
            strong = group == "prime256v1" || group == "secp384r1" || group == "secp521r1";
        }
        break;
    }
    case EVP_PKEY_ED25519:
    case EVP_PKEY_ED448:
        strong = true;
        break;
    default:
        break;
    }
    if (!strong) { throw std::runtime_error("TLS certificate public key is too weak"); }
    constexpr std::uint32_t absent = 0xffffffffu;
    const std::uint32_t usage = X509_get_key_usage(leaf);
    // The only allowed TLS 1.2 suites use ECDHE authentication, which needs a
    // digital signature; keyEncipherment/keyAgreement alone are insufficient.
    if (usage != absent && (usage & static_cast<std::uint32_t>(KU_DIGITAL_SIGNATURE)) == 0) {
        throw std::runtime_error("TLS certificate key usage does not allow a hub listener");
    }
    const std::uint32_t extended = X509_get_extended_key_usage(leaf);
    if (extended != absent && (extended & static_cast<std::uint32_t>(XKU_SSL_SERVER)) == 0) {
        throw std::runtime_error("TLS certificate is not authorized for server authentication");
    }
}

void require_trust(SSL_CTX* context, std::string_view hostname) {
    auto* leaf = SSL_CTX_get0_certificate(context);
    constexpr unsigned int flags = X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | X509_CHECK_FLAG_NO_WILDCARDS;
    if (hostname.size() > 253 || hostname.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789.-") !=
        std::string_view::npos || X509_check_host(leaf, hostname.data(), hostname.size(), flags, nullptr) != 1) {
        throw std::runtime_error("TLS certificate does not have the required DNS SAN");
    }
    auto* store = SSL_CTX_get_cert_store(context);
    STACK_OF(X509)* chain = nullptr;
    const std::unique_ptr<X509_STORE_CTX, decltype(&X509_STORE_CTX_free)> verification(
        X509_STORE_CTX_new(), X509_STORE_CTX_free);
    if (!verification || X509_STORE_set_default_paths(store) != 1 ||
        SSL_CTX_get0_chain_certs(context, &chain) != 1 ||
        X509_STORE_CTX_init(verification.get(), store, leaf, chain) != 1 ||
        X509_STORE_CTX_set_purpose(verification.get(), X509_PURPOSE_SSL_SERVER) != 1) {
        throw std::runtime_error("Cannot initialize TLS chain verification");
    }
    X509_VERIFY_PARAM_set_auth_level(X509_STORE_CTX_get0_param(verification.get()), 2);
    if (X509_verify_cert(verification.get()) != 1) {
        throw std::runtime_error("TLS certificate chain is not trusted");
    }
}

void load_pem(const std::string& name, std::stop_token shutdown, const char* error, bool private_key, auto load) {
    check_running(shutdown);
#ifdef _WIN32
    auto pem = windows::read_file(name, 1024 * 1024, private_key);
#else
    // Managed certificates may be symlinks. Read only the opened regular
    // file, even if renewal replaces the path while loading the context.
    const int fd = ::open(name.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOCTTY);
    if (fd < 0) { throw std::runtime_error(error); }
    struct Close { int fd; ~Close() { ::close(fd); } } close{fd};
    struct stat status{};
    constexpr off_t max_pem_bytes = 1024 * 1024;
    if (::fstat(fd, &status) != 0 || !S_ISREG(status.st_mode) || status.st_size <= 0 ||
        status.st_size > max_pem_bytes ||
        (private_key && (status.st_mode & (S_IWGRP | S_IRWXO)) != 0)) {
        throw std::runtime_error(error);
    }
    std::string pem(static_cast<std::size_t>(status.st_size), '\0');
#endif
    struct Wipe {
        std::string& data;
        ~Wipe() { OPENSSL_cleanse(data.data(), data.size()); }
    } wipe{pem};
#ifndef _WIN32
    std::size_t offset = 0;
    while (offset < pem.size()) {
        check_running(shutdown);
        const auto count = ::read(fd, pem.data() + offset, pem.size() - offset);
        if (count < 0 && errno == EINTR) { continue; }
        if (count <= 0) { throw std::runtime_error(error); }
        offset += static_cast<std::size_t>(count);
    }
    struct stat after{};
    if (::fstat(fd, &after) != 0 || after.st_mode != status.st_mode || after.st_size != status.st_size ||
        after.st_mtim.tv_sec != status.st_mtim.tv_sec || after.st_mtim.tv_nsec != status.st_mtim.tv_nsec) {
        throw std::runtime_error(error);
    }
#endif
    check_running(shutdown);
    const std::unique_ptr<BIO, decltype(&BIO_free)> bio(
        BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), BIO_free);
    if (!bio) { throw std::runtime_error(error); }
    load(bio.get(), error);
    check_running(shutdown);
}
} // namespace

std::string_view error_name(IoError error) noexcept {
    switch (error) {
    case IoError::protocol: return "protocol";
    case IoError::transport: return "transport";
    case IoError::unexpected_eof: return "unexpected_eof";
    case IoError::internal: return "internal";
    default: return {};
    }
}

Context::Context(const std::string& certificate_chain, const std::string& private_key,
                 std::string_view trusted_hostname, std::stop_token shutdown) {
    if (certificate_chain.empty() || private_key.empty() ||
        certificate_chain.find('\0') != std::string::npos ||
        private_key.find('\0') != std::string::npos) {
        throw std::invalid_argument("ADCS needs both --tls-cert and --tls-key");
    }
    ERR_clear_error();
    context_ = SSL_CTX_new(TLS_server_method());
    if (context_ == nullptr) { throw std::runtime_error("Cannot initialize TLS context"); }
    try {
        if (SSL_CTX_set_min_proto_version(context_, TLS1_2_VERSION) != 1 ||
            SSL_CTX_set_max_proto_version(context_, TLS1_3_VERSION) != 1) {
            throw std::runtime_error("Cannot set TLS version range");
        }
        SSL_CTX_set_options(context_, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION |
                                          SSL_OP_NO_TICKET | SSL_OP_CIPHER_SERVER_PREFERENCE);
        // Never let unattended startup prompt on a terminal for a PEM password.
        SSL_CTX_set_default_passwd_cb(context_, [](char*, int, int, void*) { return 0; });
        SSL_CTX_set_session_cache_mode(context_, SSL_SESS_CACHE_OFF);
        if (SSL_CTX_set_num_tickets(context_, 0) != 1 ||
            SSL_CTX_set_cipher_list(context_,
                "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
                "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
                "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305") != 1 ||
            SSL_CTX_set_ciphersuites(context_,
                "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256") != 1) {
            throw std::runtime_error("Cannot set TLS cipher policy");
        }
        const auto now = std::time(nullptr);
        if (now == std::time_t{-1}) { throw std::runtime_error("TLS certificate is not valid at startup"); }
        const auto no_password = SSL_CTX_get_default_passwd_cb(context_);
        load_pem(certificate_chain, shutdown, "Cannot load TLS certificate chain", false, [this, shutdown, no_password, now](BIO* bio, const char* error) {
            std::unique_ptr<X509, decltype(&X509_free)> cert(
                PEM_read_bio_X509_AUX(bio, nullptr, no_password, nullptr), X509_free);
            if (!cert) { throw std::runtime_error(error); }
            require_leaf(cert.get(), now);
            if (SSL_CTX_use_certificate(context_, cert.get()) != 1) { throw std::runtime_error(error); }
            for (;;) {
                check_running(shutdown);
                ERR_clear_error();
                cert.reset(PEM_read_bio_X509(bio, nullptr, no_password, nullptr));
                if (!cert) {
                    // This is the EOF convention of OpenSSL's chain-file loader.
                    const auto reason = ERR_peek_last_error();
                    if (ERR_GET_LIB(reason) == ERR_LIB_PEM && ERR_GET_REASON(reason) == PEM_R_NO_START_LINE) {
                        ERR_clear_error();
                        break;
                    }
                    throw std::runtime_error(error);
                }
                require_current(cert.get(), now);
                if (SSL_CTX_add1_chain_cert(context_, cert.get()) != 1) { throw std::runtime_error(error); }
            }
        });
        load_pem(private_key, shutdown, "Cannot load TLS private key", true, [this, no_password](BIO* bio, const char* error) {
            const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
                PEM_read_bio_PrivateKey(bio, nullptr, no_password, nullptr), EVP_PKEY_free);
            if (!key || SSL_CTX_use_PrivateKey(context_, key.get()) != 1) { throw std::runtime_error(error); }
        });
        if (SSL_CTX_check_private_key(context_) != 1) {
            throw std::runtime_error("TLS certificate and private key do not match");
        }
        if (!trusted_hostname.empty()) { require_trust(context_, trusted_hostname); }
        check_running(shutdown);
    } catch (...) {
        SSL_CTX_free(context_);
        context_ = nullptr;
        throw;
    }
}

Context::~Context() { SSL_CTX_free(context_); }

#ifdef _WIN32
Connection::Connection(const Context& context) {
    ssl_ = SSL_new(context.context_);
    auto* input = BIO_new(BIO_s_mem());
    auto* output = BIO_new(BIO_s_mem());
    if (!ssl_ || !input || !output) {
        BIO_free(input);
        BIO_free(output);
        SSL_free(ssl_);
        throw std::runtime_error("Cannot initialize TLS buffers");
    }
    SSL_set_bio(ssl_, input, output);
    SSL_set_accept_state(ssl_);
}

bool Connection::feed(std::string_view encrypted) noexcept {
    auto* input = SSL_get_rbio(ssl_);
    constexpr std::size_t maximum = 64 * 1024;
    return encrypted.size() <= maximum && BIO_ctrl_pending(input) <= maximum - encrypted.size() &&
           BIO_write(input, encrypted.data(), static_cast<int>(encrypted.size())) == static_cast<int>(encrypted.size());
}

void Connection::end_input() noexcept {
    BIO_set_mem_eof_return(SSL_get_rbio(ssl_), 0);
}

std::string Connection::drain() {
    auto* output = SSL_get_wbio(ssl_);
    const auto size = BIO_ctrl_pending(output);
    if (size > 2 * 1024 * 1024) { throw std::runtime_error("TLS output limit exceeded"); }
    std::string result(size, 0);
    if (size && BIO_read(output, result.data(), static_cast<int>(size)) != static_cast<int>(size)) {
        throw std::runtime_error("Cannot read TLS output");
    }
    return result;
}
#else
Connection::Connection(const Context& context, int fd) {
    ERR_clear_error();
    ssl_ = SSL_new(context.context_);
    if (ssl_ == nullptr) { throw std::runtime_error("Cannot initialize TLS connection"); }
    if (SSL_set_fd(ssl_, fd) != 1) {
        SSL_free(ssl_);
        ssl_ = nullptr;
        throw std::runtime_error("Cannot attach TLS socket");
    }
    SSL_set_accept_state(ssl_);
}

#endif

Connection::~Connection() { SSL_free(ssl_); }

IoResult Connection::handshake() noexcept {
    ERR_clear_error();
    errno = 0;
    const int result = SSL_accept(ssl_);
    return result == 1 ? IoResult{IoStatus::complete} : classify(ssl_, result);
}

IoResult Connection::receive(char* buffer, std::size_t capacity) noexcept {
    if (capacity == 0 || capacity > static_cast<std::size_t>(INT_MAX)) {
        return {IoStatus::error, 0, 0, 0, IoError::internal};
    }
    std::size_t bytes = 0;
    ERR_clear_error();
    errno = 0;
    const int result = SSL_read_ex(ssl_, buffer, capacity, &bytes);
    return result == 1 ? IoResult{IoStatus::complete, bytes} : classify(ssl_, result);
}

std::string_view Connection::handshake_state() const noexcept { return SSL_state_string_long(ssl_); }
std::string_view Connection::negotiated_version() const noexcept {
    return SSL_is_init_finished(ssl_) ? SSL_get_version(ssl_) : "";
}
std::string_view Connection::negotiated_cipher() const noexcept {
    const auto* cipher = SSL_get_current_cipher(ssl_);
    return cipher ? SSL_CIPHER_get_name(cipher) : "";
}

std::uint64_t Connection::transport_received() const noexcept {
    const auto* bio = SSL_get_rbio(ssl_);
    return bio ? BIO_number_read(const_cast<BIO*>(bio)) : 0;
}
std::uint64_t Connection::transport_sent() const noexcept {
    const auto* bio = SSL_get_wbio(ssl_);
    return bio ? BIO_number_written(const_cast<BIO*>(bio)) : 0;
}
bool Connection::pending() const noexcept { return SSL_pending(ssl_) > 0; }

IoResult Connection::send(const char* buffer, std::size_t size) noexcept {
    if (size == 0 || size > static_cast<std::size_t>(INT_MAX)) { return {IoStatus::error, 0, 0, 0, IoError::internal}; }
    std::size_t bytes = 0;
    ERR_clear_error();
    errno = 0;
    const int result = SSL_write_ex(ssl_, buffer, size, &bytes);
    return result == 1 ? IoResult{IoStatus::complete, bytes} : classify(ssl_, result);
}

IoResult Connection::send_close_notify() noexcept {
    ERR_clear_error();
    errno = 0;
    const int result = SSL_shutdown(ssl_);
    if (result == 1) { return {IoStatus::closed}; }
    const auto io = classify(ssl_, result);
    // A zero return normally means our alert was sent and the peer's is pending.
    if (result == 0 && io.status != IoStatus::want_write) { return {IoStatus::complete}; }
    return io;
}

} // namespace dc24h::adcs
