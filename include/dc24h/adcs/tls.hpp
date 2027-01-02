#pragma once

#include "dc24h/adcs/keyprint.hpp"

#include <cstddef>
#include <cstdint>
#include <stop_token>
#include <string>
#include <string_view>

// OpenSSL handles never escape the ADCS transport module.
struct ssl_ctx_st;
struct ssl_st;

namespace dc24h::adcs {

enum class IoStatus { complete, want_read, want_write, closed, error };
enum class IoError { none, protocol, transport, unexpected_eof, internal, count };
struct IoResult {
    IoStatus status;
    std::size_t bytes{0};
    int ssl_error{};
    unsigned long openssl_error{};
    IoError kind{};
    int system_error{};
};
[[nodiscard]] std::string_view error_name(IoError error) noexcept;

class Context final {
public:
    // Managed listeners also require system trust and an exact DNS SAN.
    Context(const std::string& certificate_chain, const std::string& private_key,
            std::string_view trusted_hostname = {}, std::stop_token shutdown = {});
    ~Context();
    Context(const Context&) = delete;
    Context& operator=(const Context&) = delete;
    [[nodiscard]] const Keyprint& keyprint() const noexcept { return keyprint_; }

private:
    friend class Connection;
    ssl_ctx_st* context_{nullptr};
    Keyprint keyprint_{};
};

class Connection final {
public:
#ifdef _WIN32
    // IOCP transports encrypted bytes. No SOCKET is passed through an int.
    explicit Connection(const Context& context);
    [[nodiscard]] bool feed(std::string_view encrypted) noexcept;
    void end_input() noexcept;
    // Replace encrypted with a complete batch. On a BIO error, close this connection.
    [[nodiscard]] bool drain(std::string& encrypted);
#else
    // The fd must outlive this Connection. SSL_new retains the native context.
    Connection(const Context& context, int fd);
#endif
    ~Connection();
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;

    // Each call makes one nonblocking OpenSSL operation. The event loop must
    // resume it only when the requested readiness (READ/WRITE) is available.
    [[nodiscard]] IoResult handshake() noexcept;
    // Decrypted data can remain buffered after the socket stops being readable.
    [[nodiscard]] bool pending() const noexcept;
    [[nodiscard]] std::string_view handshake_state() const noexcept;
    [[nodiscard]] std::string_view negotiated_version() const noexcept;
    [[nodiscard]] std::string_view negotiated_cipher() const noexcept;
    [[nodiscard]] std::uint64_t transport_received() const noexcept;
    [[nodiscard]] std::uint64_t transport_sent() const noexcept;
    [[nodiscard]] IoResult receive(char* buffer, std::size_t capacity) noexcept;
    // On WANT_READ/WANT_WRITE retry the identical pointer and length; do not
    // interleave another SSL operation before that write completes or fails.
    [[nodiscard]] IoResult send(const char* buffer, std::size_t size) noexcept;
    // Finish closing the write side after application output has drained.
    // Complete means our alert was sent. Closed means both alerts were exchanged.
    // After Complete, receive() can drain through the peer's close_notify.
    [[nodiscard]] IoResult send_close_notify() noexcept;

private:
    ssl_st* ssl_{nullptr};
};

} // namespace dc24h::adcs
