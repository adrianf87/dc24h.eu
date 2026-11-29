#pragma once

#include "evidence.hpp"
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <arpa/inet.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <memory>
#include <set>
#include <thread>

namespace stage3::net {
constexpr const char* PUBLIC_HOST = "server-747585786.dc24h.eu";
constexpr const char* PUBLIC_IPV4 = "62.171.156.32";
constexpr int PUBLIC_PORT = 1512;
constexpr const char* LOOPBACK = "127.0.0.1";
constexpr std::array<int, 9> FORBIDDEN = {1511, 3000, 3306, 5173, 5432, 6379, 8000, 8080, 9090};

inline std::string suffix() {
    unsigned char bytes[5]{};
    if (RAND_bytes(bytes, sizeof(bytes)) != 1) throw std::runtime_error("Randomness unavailable");
    static constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    std::string result;
    int bits = 0, value = 0;
    for (unsigned char b : bytes) {
        value = (value << 8) | b; bits += 8;
        while (bits >= 5) { bits -= 5; result += alphabet[(value >> bits) & 31]; }
    }
    return result;
}

inline std::string base32(const unsigned char* data, size_t length) {
    static constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    std::string result;
    unsigned bits = 0, value = 0;
    for (size_t i = 0; i < length; ++i) {
        value = (value << 8) | data[i]; bits += 8;
        while (bits >= 5) { bits -= 5; result += alphabet[(value >> bits) & 31]; }
    }
    if (bits) result += alphabet[(value << (5 - bits)) & 31];
    return result;
}

struct Identity { std::string pid, cid; };
inline Identity identity() {
    std::array<unsigned char, 24> pid{}, tiger{};
    if (RAND_bytes(pid.data(), int(pid.size())) != 1) throw std::runtime_error("Randomness unavailable");
    void* library = dlopen("libgcrypt.so.20", RTLD_NOW | RTLD_LOCAL);
    if (!library) throw Blocked("Packaged libgcrypt is unavailable for ADC test identities");
    using Hash = void (*)(int, void*, const void*, size_t);
    auto hash = reinterpret_cast<Hash>(dlsym(library, "gcry_md_hash_buffer"));
    if (!hash) { dlclose(library); throw Blocked("Libgcrypt TIGER digest unavailable"); }
    hash(306, tiger.data(), pid.data(), pid.size());
    dlclose(library);
    return {base32(pid.data(), pid.size()), base32(tiger.data(), tiger.size())};
}

inline int connect_tcp(const std::string& address, int port, int timeout = 6) {
    struct addrinfo hint{};
    hint.ai_family = AF_INET; hint.ai_socktype = SOCK_STREAM;
    struct addrinfo* result = nullptr;
    int rc = getaddrinfo(address.c_str(), std::to_string(port).c_str(), &hint, &result);
    if (rc != 0 || !result) throw Blocked("DNS resolution for endpoint unavailable");
    int fd = -1;
    for (auto* item = result; item; item = item->ai_next) {
        fd = ::socket(item->ai_family, item->ai_socktype, item->ai_protocol);
        if (fd < 0) continue;
        int flags = fcntl(fd, F_GETFL, 0);
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        int response = ::connect(fd, item->ai_addr, item->ai_addrlen);
        if (response != 0 && errno == EINPROGRESS) {
            pollfd poller{fd, POLLOUT, 0};
            if (poll(&poller, 1, timeout * 1000) > 0 && (poller.revents & POLLOUT)) {
                int error = 0; socklen_t size = sizeof(error);
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size);
                response = error == 0 ? 0 : -1;
                errno = error;
            }
        }
        if (!response) {
            fcntl(fd, F_SETFL, flags);
            timeval duration{timeout, 0};
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &duration, sizeof(duration));
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &duration, sizeof(duration));
            break;
        }
        close(fd); fd = -1;
    }
    freeaddrinfo(result);
    if (fd < 0) throw Blocked("TCP endpoint did not accept a connection");
    return fd;
}

class TLS {
public:
    TLS(const std::string& address, int port, const std::string& hostname,
        const std::string& ca = {}, int protocol = 0) {
        ctx_ = SSL_CTX_new(TLS_client_method());
        if (!ctx_) throw std::runtime_error("OpenSSL context unavailable");
        SSL_CTX_set_verify(ctx_, SSL_VERIFY_PEER, nullptr);
        if (!ca.empty()) require(SSL_CTX_load_verify_locations(ctx_, ca.c_str(), nullptr) == 1,
                                 "Could not load test certificate trust anchor");
        else require(SSL_CTX_set_default_verify_paths(ctx_) == 1, "System trust store unavailable");
        SSL_CTX_set_min_proto_version(ctx_, protocol ? protocol : TLS1_2_VERSION);
        if (protocol) SSL_CTX_set_max_proto_version(ctx_, protocol);
        fd_ = connect_tcp(address, port);
        ssl_ = SSL_new(ctx_);
        if (!ssl_) throw std::runtime_error("OpenSSL session unavailable");
        SSL_set_fd(ssl_, fd_);
        SSL_set_tlsext_host_name(ssl_, hostname.c_str());
        SSL_set1_host(ssl_, hostname.c_str());
        if (SSL_connect(ssl_) != 1) {
            long code = SSL_get_verify_result(ssl_);
            if (code != X509_V_OK) throw Mismatch("TLS certificate verification rejected with code " + std::to_string(code));
            throw Mismatch("TLS handshake rejected");
        }
        if (SSL_get_verify_result(ssl_) != X509_V_OK) throw Mismatch("TLS certificate verification failed");
    }
    TLS(const TLS&) = delete;
    TLS& operator=(const TLS&) = delete;
    ~TLS() {
        if (ssl_) { SSL_shutdown(ssl_); SSL_free(ssl_); }
        if (fd_ >= 0) close(fd_);
        if (ctx_) SSL_CTX_free(ctx_);
    }
    SSL* raw() const { return ssl_; }
    int fd() const { return fd_; }
    std::string version() const { return SSL_get_version(ssl_); }
    void send(const std::string& text) {
        const char* next = text.data();
        size_t left = text.size();
        while (left) {
            int size = SSL_write(ssl_, next, int(std::min<size_t>(left, INT_MAX)));
            if (size <= 0) throw Mismatch("TLS client write failed");
            left -= size_t(size); next += size;
        }
    }
    std::string recv(size_t length = 4096) {
        std::string data(length, '\0');
        int received = SSL_read(ssl_, data.data(), int(data.size()));
        if (received <= 0) throw Mismatch("TLS client read ended");
        data.resize(size_t(received));
        return data;
    }
    bool closed() {
        timeval timeout{3, 0};
        setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        char byte = 0;
        int received = SSL_read(ssl_, &byte, 1);
        if (received > 0) return false;
        int error = SSL_get_error(ssl_, received);
        // A test hub may close TCP without a TLS close_notify; Python's
        // original SSLSocket fixture also treats that EOF as a close.
        return error == SSL_ERROR_ZERO_RETURN || (error == SSL_ERROR_SYSCALL && received == 0) ||
               (error == SSL_ERROR_SSL &&
                ERR_GET_REASON(ERR_peek_last_error()) == SSL_R_UNEXPECTED_EOF_WHILE_READING);
    }
private:
    SSL_CTX* ctx_ = nullptr;
    SSL* ssl_ = nullptr;
    int fd_ = -1;
};

inline std::map<std::string, std::string> inf_fields(const std::string& line) {
    std::map<std::string, std::string> fields;
    size_t cursor = line.find(' ');
    if (cursor == std::string::npos) return fields;
    cursor = line.find(' ', cursor + 1);
    while (cursor != std::string::npos) {
        size_t next = line.find(' ', ++cursor);
        std::string token = line.substr(cursor, next == std::string::npos ? next : next - cursor);
        if (token.size() >= 2) fields[token.substr(0, 2)] = token.substr(2);
        cursor = next;
    }
    return fields;
}

class Guest {
public:
    Guest(const std::string& address, int port, const std::string& host, const std::string& ca,
          std::string nick, Identity id = identity())
        : tls_(address, port, host, ca), nick_(std::move(nick)), id_(std::move(id)) {
        send("HSUP ADBASE ADTIGR\n");
        require(read_line() == "ISUP ADBASE ADTIGR", "Unexpected ADCS SUP negotiation");
        std::string assigned = read_line();
        require(assigned.size() == 9 && assigned.substr(0, 5) == "ISID ", "ADCS hub did not assign a valid SID");
        sid_ = assigned.substr(5);
        send("BINF " + sid_ + " NI" + nick_ + " ID" + id_.cid + " PD" + id_.pid + " I40.0.0.0 DEStageIIIProbe\n");
        for (int i = 0; i < 1024; ++i) {
            std::string line = read_line();
            if (line.rfind("IGPA ", 0) == 0 || line.rfind("ISTA 1", 0) == 0 ||
                line.rfind("ISTA 2", 0) == 0 || line.rfind("IQUI " + sid_, 0) == 0)
                throw Mismatch("Guest login was rejected or requested a password");
            if (line.rfind("BINF " + sid_ + " ", 0) == 0) {
                auto fields = inf_fields(line);
                require(fields["NI"] == nick_ && fields["ID"] == id_.cid && !fields.count("PD") &&
                        (!fields.count("CT") || fields["CT"] == "0" || fields["CT"] == "1"),
                        "Guest login identity or privilege did not match");
                return;
            }
            if (line.rfind("BINF ", 0) == 0) pending_.push_back(line);
        }
        throw Mismatch("Guest login did not reach NORMAL within its bounds");
    }
    void send(const std::string& line) { tls_.send(line); }
    void frame(const std::string& line) { send(line + "\n"); }
    std::string read_line() {
        while (buffer_.find('\n') == std::string::npos) {
            if (buffer_.size() > 65536) throw Mismatch("ADC message exceeded size bound");
            buffer_ += tls_.recv();
        }
        size_t end = buffer_.find('\n');
        std::string line = buffer_.substr(0, end);
        buffer_.erase(0, end + 1);
        return line;
    }
    std::string until(const std::function<bool(const std::string&)>& predicate, const std::string& label) {
        for (int i = 0; i < 1024; ++i) {
            std::string line;
            if (!pending_.empty()) { line = pending_.front(); pending_.erase(pending_.begin()); }
            else line = read_line();
            if (predicate(line)) return line;
            if (line.rfind("ISTA 1", 0) == 0 || line.rfind("ISTA 2", 0) == 0) {
                std::string code = line.size() >= 8 ? line.substr(5, 3) : "???";
                throw Mismatch("ADC rejected update with ISTA " + code);
            }
            if (line.rfind("IQUI " + sid_, 0) == 0) throw Mismatch("Own ADC session disconnected during " + label);
        }
        throw Mismatch("ADC frame deadline expired during " + label);
    }
    const std::string& sid() const { return sid_; }
    const std::string& nick() const { return nick_; }
    const Identity& id() const { return id_; }
    TLS& tls() { return tls_; }
private:
    TLS tls_;
    std::string nick_, sid_, buffer_;
    Identity id_;
    std::vector<std::string> pending_;
};

inline void see_identity(Guest& observer, const Guest& other) {
    observer.until([&](const std::string& frame) {
        if (frame.rfind("BINF " + other.sid() + " ", 0) != 0) return false;
        auto fields = inf_fields(frame);
        return fields["NI"] == other.nick() && fields["ID"] == other.id().cid && !fields.count("PD");
    }, "guest identity visibility");
}
inline void see_quit(Guest& observer, const std::string& sid) {
    observer.until([&](const std::string& frame) { return frame.rfind("IQUI " + sid, 0) == 0; }, "guest disconnect");
}
}
