#pragma once
#include "evidence.hpp"

namespace stage3::fixtures {
void protocol_bridge(Suite& suite, const std::string& mode, const std::string& ca,
                     const std::string& address, int port, const std::string& hostname,
                     const std::string& url_host = "", const std::string& single_id = "");
void two_clients(Suite& suite, const std::string& binary, const fs::path& work);
void tls_fixtures(Suite& suite, const std::string& binary, const fs::path& work);
void stability(Suite& suite, const std::string& binary, const fs::path& work);
}

namespace stage3::public_checks {
void public_tls(Suite& suite);
void exposure(Suite& suite);
void extended(Suite& suite);
void ncdc(Suite& suite);
void two_clients(Suite& suite);
}
