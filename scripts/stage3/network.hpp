#pragma once

#include "stage3.hpp"

#include <optional>

namespace stage3 {

struct Endpoint {
    std::string address;
    unsigned port;
    std::string hostname;
};

struct Identity {
    std::string pid;
    std::string cid;
};

using Clock = std::chrono::steady_clock;
using Predicate = std::function<bool(const std::string&)>;

struct Deadline : std::runtime_error { using std::runtime_error::runtime_error; };
struct CertificateError : std::runtime_error {
    explicit CertificateError(long verify_code) : std::runtime_error("TLS certificate verification failed"), code(verify_code) {}
    long code;
};

bool wait_socket(int fd, short events, Clock::time_point deadline);
Fd connect_tcp(const Endpoint& endpoint, std::chrono::milliseconds timeout = 6s);
TlsContext client_context(const fs::path& ca = {}, int protocol = 0);
Identity new_identity();
std::string suffix();
std::vector<std::string> fields(std::string_view frame);
std::string inf_field(const std::string& frame, std::string_view name);
bool is_guest(const std::string& frame, const std::string& nick, const std::string& cid = {});
bool has_prefix(const std::string& frame, std::string_view command, std::string_view sid);
bool attributed(const std::string& frame, std::string_view command, const std::string& marker, const std::string& expected);

class Tls {
public:
    Tls(const TlsContext& context, const Endpoint& endpoint);

    std::string read(Clock::time_point deadline);
    void write(std::string_view bytes);
    void reset_on_close() const;
    SSL* session() const { return session_.get(); }

private:
    Fd socket_;
    TlsSession session_{nullptr, SSL_free};
};

class Guest {
public:
    Guest(const TlsContext& context, const Endpoint& endpoint, const std::string& nick,
          const Identity& identity = new_identity());

    std::string until(const Predicate& predicate, std::string_view label,
                      std::chrono::milliseconds timeout = 8s, const std::function<void()>& pump = {});
    void send(const std::string& frame);
    void see_exact(const std::string& frame, std::string_view label);
    std::string see_identity(const std::string& nick, const std::string& cid, const std::string& sid);
    void see_quit(const std::string& sid);
    void expect_closed();
    const std::string& sid() const { return sid_; }
    unsigned message_frames() const { return message_frames_; }
    Tls& tls() { return tls_; }

private:
    std::string line(Clock::time_point deadline, const std::function<void()>& pump = {});

    Tls tls_;
    std::string pending_;
    std::string sid_;
    unsigned message_frames_ = 0;
};

std::string certificate_der(SSL* session);
std::string keyprint(std::string_view der);
std::string keyprint_url(const TlsContext& context, const Endpoint& endpoint, const std::string& url_host);
void two_client_protocol(Suite& suite, const TlsContext& context, const Endpoint& endpoint);
void real_ncdc(Suite* suite, const TlsContext& context, const Endpoint& endpoint, const std::string& url_host);
void check_pin(const TlsContext& context, const Endpoint& endpoint, const std::string& url, bool accepted);

} // namespace stage3
