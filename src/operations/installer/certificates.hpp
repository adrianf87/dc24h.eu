#pragma once

#include <filesystem>
#include <string>
#include <stdexcept>
#include <string_view>

#include <nlohmann/json.hpp>
#include <sys/types.h>

namespace dc24h::installer {

inline constexpr auto certbot_live = "/etc/letsencrypt/live";
inline constexpr auto certbot_archive = "/etc/letsencrypt/archive";

struct CertificateError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

struct EndpointCertificate {
    std::filesystem::path chain;
    std::filesystem::path key;
    bool public_trust;
};

void verify_certificate(const EndpointCertificate& certificate, std::string_view domain, bool exact_name);
std::string certificate_pin(const std::filesystem::path& chain);

class CertificateStore {
public:
    explicit CertificateStore(std::filesystem::path store, uid_t owner = 0,
        std::filesystem::path live = certbot_live, std::filesystem::path archive = certbot_archive,
        std::filesystem::path ca_file = "/etc/ssl/certs/ca-certificates.crt");

    [[nodiscard]] std::filesystem::path lineage_path(std::string_view directory) const;
    [[nodiscard]] nlohmann::json domains() const;
    void save_domains(const nlohmann::json& domains) const;
    [[nodiscard]] nlohmann::json selection(std::string_view target, const nlohmann::json& domain) const;
    [[nodiscard]] nlohmann::json status() const;
    void select(std::string_view target, const nlohmann::json& domain, std::string_view mode,
                std::string_view source = {}) const;
    [[nodiscard]] nlohmann::json select_configured(std::string_view target, std::string_view mode,
                                                   std::string_view source) const;
    void import_files(std::string_view target, std::string_view domain, const std::filesystem::path& chain,
                      const std::filesystem::path& key, std::string_view mode) const;

private:
    void publish(std::string_view target, std::string_view domain, std::string_view mode, std::string_view source) const;

    std::filesystem::path store_;
    uid_t owner_;
    std::filesystem::path live_;
    std::filesystem::path archive_;
    std::filesystem::path ca_file_;
};

void serve_certificates(const CertificateStore& store, uid_t uid, gid_t gid);

} // namespace dc24h::installer
