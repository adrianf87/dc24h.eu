#pragma once

#include "process_test_support.hpp"

namespace process_test {

struct TlsCredentials {
    fs::path cert;
    fs::path key;
};

enum class CertificateValidity { current, expired, future };

class TlsTestCredentials {
public:
    TlsTestCredentials(std::string openssl, fs::path directory);

    TlsCredentials authority(std::string_view name, std::string_view common_name) const;
    TlsCredentials issue(std::string_view name, const TlsCredentials& issuer,
                         std::string_view common_name, std::string_view extensions,
                         bool ecdsa = false, CertificateValidity validity = CertificateValidity::current) const;
    TlsCredentials server(std::string_view name, const TlsCredentials& issuer,
                          std::string_view hostname, bool ecdsa = false,
                          CertificateValidity validity = CertificateValidity::current) const;

private:
    void command(std::vector<std::string> arguments, const fs::path& directory) const;

    std::string openssl_;
    fs::path directory_;
};

} // namespace process_test
