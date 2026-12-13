#pragma once

#include "tls_test_credentials.hpp"

#include <map>

namespace process_test {

inline constexpr auto apache_hostname = "dc24h.eu";
inline constexpr auto apache_loopback = "127.0.0.1";

void replace_text(std::string& text, std::string_view from, std::string_view to);
TlsCredentials make_preview_certificate(const fs::path& directory, const std::string& openssl);
Fd reserve_apache_port(bool ipv6 = false, unsigned port = 0);
unsigned socket_port(const Fd& socket);
Fd connect_apache(unsigned port, bool ipv6 = false);
TlsSession apache_tls_session(const TlsContext& context, const Fd& socket, const char* hostname = apache_hostname);

using HttpHeaders = std::map<std::string, std::string>;

struct HttpResponse {
    long status = 0;
    HttpHeaders headers;
    std::vector<std::string> cookies;
    std::string body;

    std::string_view header(std::string_view name) const;
};

struct HttpRequest {
    std::string_view method = "GET";
    std::string_view path = "/";
    HttpHeaders headers{};
    std::string_view body{};
};

HttpResponse apache_request(unsigned port, const HttpRequest& request = {}, const fs::path& ca = {},
                            bool ipv6 = false, const std::string& source = {}, long timeout_ms = 3000,
                            std::string_view hostname = apache_hostname);

struct ApacheOptions {
    std::string executable;
    fs::path modules;
    fs::path example;
    fs::path assets;
    std::optional<TlsCredentials> tls{};
    bool ipv6 = false;
    std::string inherited{};
    unsigned upstream_port = 0;
    unsigned first_http_port = 0;
    bool remote = false;
};

class ApacheFixture {
public:
    explicit ApacheFixture(const ApacheOptions& options);
    ~ApacheFixture();
    unsigned http_port() const { return http_; }
    unsigned https_port() const { return https_; }
    pid_t pid() const { return server_->pid(); }
    std::string logs() const;

private:
    void stop() noexcept;

    TestDirectory work_{"dc24h-apache"};
    std::unique_ptr<Child> server_;
    unsigned http_ = 0;
    unsigned https_ = 0;
};

} // namespace process_test
