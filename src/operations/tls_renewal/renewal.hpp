#pragma once

#include <chrono>
#include <filesystem>
#include <functional>
#include <map>
#include <nlohmann/json.hpp>
#include <optional>
#include <sys/types.h>

namespace dc24h::tls_renewal {

namespace fs = std::filesystem;
using Json = nlohmann::json;
using Arguments = std::vector<std::string>;
using Properties = std::map<std::string, std::string>;

inline constexpr auto approval = "OWNER_TLS_HTTP01_ACTIVATION_GO";
inline constexpr auto timer = "dc24h-tls-renewal.timer";
inline constexpr auto hub_service = "dc24h.eu.service";
inline constexpr auto apache_service = "apache2.service";
inline constexpr auto worker = "/opt/dc24h/bin/dc24h-tls-renewal";
inline constexpr auto hook_program = "/usr/local/libexec/dc24h-tls/certbot-deploy-hook";
inline constexpr auto bridge = "/opt/dc24h/bin/dc24h-stage4-webadmin-bridge";

class Refused : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

struct Configuration {
    std::string hostname, lineage, ipv4;
};

struct Certificate {
    std::string fullchain, private_key, fingerprint, hostname, issuer;
    std::int64_t not_before, not_after;

    std::string bundle() const { return "cert-" + fingerprint; }
    Json summary() const;
};

std::int64_t now();
Certificate validate_certificate(std::string chain, std::string key, std::string hostname, const fs::path& trust_file);

struct Host {
    virtual ~Host() = default;
    fs::path config_dir = "/etc/dc24h-tls";
    fs::path state_dir = "/var/lib/dc24h-tls";
    fs::path letsencrypt = "/etc/letsencrypt";
    fs::path certbot_work = "/var/lib/letsencrypt";
    fs::path certbot_logs = "/var/log/letsencrypt";
    fs::path trust_file = "/etc/ssl/certs/ca-certificates.crt";
    std::string acme_directory = "https://acme-v02.api.letsencrypt.org/directory";
    unsigned http_port = 80, adcs_port = 1512, web_port = 7178;
    fs::path apache_site = "/etc/apache2/sites-enabled/dc24h-stage4-webadmin.conf";
    fs::path certbot = "/usr/bin/certbot";
    fs::path hook = hook_program;

    fs::path served() const { return config_dir / "served"; }
    virtual std::pair<uid_t, gid_t> hub_identity() const;
    virtual std::string systemctl(Arguments args, bool capture = false,
                                  std::chrono::seconds timeout = std::chrono::seconds(3)) const;
    virtual Properties show(const std::string& unit, const Arguments& properties) const;
    virtual void check_network(const Configuration& config) const;
    virtual void check_hub(const Configuration& config) const;
    virtual void check_apache(const Configuration& config) const;
    virtual void configtest() const;
    virtual void reload(const std::string& service) const;
    virtual std::string application(const Configuration& config, const Certificate& certificate, std::string_view service) const;
    void renew(const Configuration& config, const std::string& nonce) const;
};

class Renewal {
public:
    explicit Renewal(const Host& host);

    Configuration configuration() const;
    Certificate current(const Configuration& config) const;
    std::pair<std::string, std::optional<std::int64_t>> schedule() const;
    Json status(Json error = nullptr) const;
    Json control(std::string_view operation, std::int64_t actor) const;
    void set_schedule(std::string_view operation) const;
    void bootstrap() const;
    void deploy_hook(std::string_view nonce, std::string_view lineage) const;
    void recover() const;
    void run() const;

private:
    Json state() const;
    void audit(std::string_view action, std::string_view outcome, Json actor = nullptr, Json error = nullptr) const;
    Certificate bundle(const std::string& name, const Configuration& config) const;
    void stage(const Certificate& certificate) const;
    void select(const std::string& name) const;
    std::pair<Configuration, Certificate> check(Json& state) const;
    std::string observe(const Configuration& config, const Certificate& certificate, std::string_view service) const;
    void restore(Json& state, const Configuration& config) const;
    void apply(Json& state, const Configuration& config, const Certificate& previous, const Certificate& candidate) const;

    const Host& host_;
    const fs::path state_path_;
};

bool allowed_peer(int socket, uid_t user);
void serve(int socket, const Renewal& renewal, const std::function<bool(int)>& authorize);

} // namespace dc24h::tls_renewal
