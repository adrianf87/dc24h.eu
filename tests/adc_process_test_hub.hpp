#pragma once

#include "adc_process_test_peer.hpp"
#include "ipv6_loopback_support.hpp"
#include "tls_test_credentials.hpp"

#include <nlohmann/json.hpp>
#include <initializer_list>

#include <signal.h>

namespace process_test {


void expect_line(AdcPeer& peer, std::string_view expected,
                 std::source_location where = std::source_location::current());
void expect_prefix(AdcPeer& peer, std::string_view expected,
                   std::source_location where = std::source_location::current());
void expect_private_values_absent(std::string_view text, std::initializer_list<std::string_view> values,
                                  std::source_location where = std::source_location::current());
void expect_transfer_statistics(const nlohmann::json& snapshot, const nlohmann::json& nonzero,
                                std::source_location where = std::source_location::current());

struct AdcHubOptions {
    struct ReloadTls {
        TlsCredentials initial;
        fs::path trust;
        std::string hostname;
    };

    bool ipv6 = false;
    bool plain = true;
    bool adcs = true;
    unsigned tls_port = 0;
    bool api = false;
    bool log_connections = false;
    std::optional<bool> log_chat{};
    bool strict_tls_eof = false;
    std::string network_settings{};
    std::string extra_sections{};
    std::optional<std::string> motd{};
    std::string_view subject_alt_names = loopback_subject_alt_names;
    std::optional<ReloadTls> reload_tls{};
};

struct AdcApiResponse {
    unsigned status;
    std::string body;
};

class AdcHub {
public:
    AdcHub(const std::string& binary, const std::string& openssl, std::string_view prefix,
           AdcHubOptions options = {});

    Fd connect_socket(bool encrypted, std::chrono::seconds timeout = 3s, const char* ipv4_source = nullptr) const;
    std::unique_ptr<AdcPeer> connect(bool encrypted = false, const char* ipv4_source = nullptr) const;
    AdcApiResponse api_request(std::string_view method, std::string_view path, std::string_view token) const;
    nlohmann::json status() const;
    nlohmann::json status_after_restart(const std::string& binary) const;
    std::string stop(int signal_number = SIGTERM);
    std::string log() const { return read_file(log_); }
    void select_credentials(const TlsCredentials& credentials) const;
    pid_t pid() const { return child_->pid(); }
    bool running() const { return !child_->poll(); }

    unsigned plain_port() const { return plain_port_; }
    unsigned tls_port() const { return tls_port_; }
    const fs::path& config_path() const { return ini_; }
    const fs::path& cert() const { return cert_; }
    const fs::path& key() const { return key_; }
    const std::string secret;

private:
    const TestDirectory directory_;
    const fs::path ini_ = directory_.path / "hub.ini";
    const fs::path cert_ = directory_.path / "certificate.pem";
    const fs::path key_ = directory_.path / "private.pem";
    const fs::path api_ = directory_.path / "admin.sock";
    const fs::path output_ = directory_.path / "hub.out";
    const fs::path log_ = directory_.path / "hub.log";
    const bool ipv6_;
    const std::string hostname_;
    TlsContext tls_;
    std::unique_ptr<Child> child_;
    unsigned plain_port_ = 0;
    unsigned tls_port_ = 0;
};

} // namespace process_test
