#pragma once

#include "ncdc_terminal_client.hpp"

#include <sys/socket.h>

namespace process_test {

inline std::string ncdc_url(bool encrypted, unsigned port) {
    return std::string(encrypted ? "adcs" : "adc") + "://127.0.0.1:" + std::to_string(port) + '/';
}

inline void set_socket_timeout(const Fd& socket, std::chrono::seconds limit) {
    const timeval window{limit.count(), 0};
    require(::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO, &window, sizeof(window)) == 0 &&
            ::setsockopt(socket.get(), SOL_SOCKET, SO_SNDTIMEO, &window, sizeof(window)) == 0,
            "Cannot configure ncdc fixture socket timeout");
}

inline Fd listen_loopback() {
    auto socket = bind_ipv4_loopback();
    require(::listen(socket.get(), 4) == 0, "Cannot listen on ncdc fixture socket");
    return socket;
}

inline Fd accept_loopback(const Fd& listener, std::chrono::seconds limit = 3s) {
    pollfd input{listener.get(), POLLIN, 0};
    require(::poll(&input, 1, static_cast<int>(std::chrono::milliseconds(limit).count())) == 1 &&
            (input.revents & POLLIN) != 0, "Timed out accepting ncdc connection");
    Fd socket(::accept4(listener.get(), nullptr, nullptr, SOCK_CLOEXEC));
    require(socket.get() >= 0, "Cannot accept ncdc connection");
    set_socket_timeout(socket, limit);
    return socket;
}

inline TlsContext ncdc_tls_context(bool server, const fs::path& cert, const fs::path& key,
                                  const fs::path& trust = {}) {
    TlsContext context(SSL_CTX_new(server ? TLS_server_method() : TLS_client_method()), SSL_CTX_free);
    require(context && SSL_CTX_set_min_proto_version(context.get(), TLS1_2_VERSION) == 1 &&
            SSL_CTX_use_certificate_chain_file(context.get(), cert.c_str()) == 1 &&
            SSL_CTX_use_PrivateKey_file(context.get(), key.c_str(), SSL_FILETYPE_PEM) == 1 &&
            SSL_CTX_check_private_key(context.get()) == 1, "Cannot load ncdc fixture TLS identity");
    if (!trust.empty()) {
        require(SSL_CTX_load_verify_locations(context.get(), trust.c_str(), nullptr) == 1,
                "Cannot trust generated ncdc fixture certificate");
        SSL_CTX_set_verify(context.get(), SSL_VERIFY_PEER | (server ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0), nullptr);
    }
    return context;
}

class NcdcPeerStream {
public:
    NcdcPeerStream(Fd socket, const TlsContext* context = nullptr, bool server = false)
        : socket_(std::move(socket)) {
        if (context == nullptr) {
            return;
        }
        tls_.reset(SSL_new(context->get()));
        require(tls_ && SSL_set_fd(tls_.get(), socket_.get()) == 1, "Cannot configure ncdc peer TLS");
        if (!server) {
            require(SSL_set_tlsext_host_name(tls_.get(), "localhost") == 1, "Cannot set ncdc TLS server name");
        }
        require((server ? SSL_accept(tls_.get()) : SSL_connect(tls_.get())) == 1, "ncdc peer TLS handshake failed");
        require(SSL_version(tls_.get()) == TLS1_2_VERSION || SSL_version(tls_.get()) == TLS1_3_VERSION,
                "Unexpected ncdc peer TLS version");
        if (SSL_CTX_get_verify_mode(context->get()) != SSL_VERIFY_NONE) {
            require(SSL_get0_peer_certificate(tls_.get()) != nullptr && SSL_get_verify_result(tls_.get()) == X509_V_OK,
                    "ncdc peer certificate was not verified");
        }
    }

    void write(std::string_view bytes) {
        if (tls_) {
            std::size_t sent = 0;
            require(SSL_write_ex(tls_.get(), bytes.data(), bytes.size(), &sent) == 1 && sent == bytes.size(),
                    "Cannot write to ncdc peer over TLS");
        } else {
            send_all(socket_.get(), bytes);
        }
    }

    std::string line() {
        for (;;) {
            const auto end = pending_.find('\n');
            if (end != pending_.npos) {
                require(end < 16385, "ncdc peer frame exceeded its bound");
                auto frame = pending_.substr(0, end);
                pending_.erase(0, end + 1);
                return frame;
            }
            require(pending_.size() < 16385, "ncdc peer frame exceeded its bound");
            std::array<char, 4096> chunk{};
            const auto size = tls_ ? SSL_read(tls_.get(), chunk.data(), static_cast<int>(chunk.size())) :
                ::recv(socket_.get(), chunk.data(), chunk.size(), 0);
            require(size > 0, "ncdc closed or timed out before sending a complete peer frame");
            pending_.append(chunk.data(), static_cast<std::size_t>(size));
        }
    }

private:
    Fd socket_;
    TlsSession tls_{nullptr, SSL_free};
    std::string pending_;
};

} // namespace process_test
