#pragma once

#include "certificates.hpp"
#include "install_host.hpp"

namespace dc24h::installer {

struct WebSetupSettings {
    std::string scheme;
    std::string domain;
    std::string port;
    std::string bind;
    std::string certificate_mode;
    std::optional<EndpointCertificate> certificate;
    fs::path node;
    std::string jobs;
};

WebSetupSettings web_terminal_settings();
std::string setup_apache_config(const WebSetupSettings& web, const fs::path& socket, const std::string& port);
std::string reserve_setup_port(const WebSetupSettings& web, const std::string& requested);
void configure_apache();
EndpointCertificate certificate_from(const fs::path& directory, const std::string& domain, const std::string& mode);
EndpointCertificate check_web_certificate(const EndpointCertificate& certificate, const std::string& domain);

class SetupPortal {
public:
    SetupPortal(const fs::path& support, const fs::path& socket, const fs::path& assets, const std::string& token,
                const Json& options, const Json& context);
    ~SetupPortal();
    SetupPortal(const SetupPortal&) = delete;
    SetupPortal& operator=(const SetupPortal&) = delete;

    void start(const std::string& origin);
    Json wait_for_form();
    void update(std::string message);
    void finish(const Json& result);

private:
    void stop() noexcept;
    void send(const Json& value);
    std::optional<Json> receive(std::optional<std::chrono::steady_clock::time_point> deadline = std::nullopt);
    storage::FileDescriptor socket_;
    pid_t pid_ = -1;
    std::string pending_;
};

class SetupApacheSite {
public:
    SetupApacheSite(const WebSetupSettings& web, const fs::path& socket, const std::string& port);
    ~SetupApacheSite();
    SetupApacheSite(const SetupApacheSite&) = delete;
    SetupApacheSite& operator=(const SetupApacheSite&) = delete;

    std::string origin() const { return origin_; }
    void close();

private:
    std::string origin_;
    bool published_ = false;
};

} // namespace dc24h::installer
