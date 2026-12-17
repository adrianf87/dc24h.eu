#pragma once

#include "renewal.hpp"
#include <openssl/types.h>

namespace dc24h::tls_renewal {

void root_directory(const fs::path& path);
std::string read_file(const fs::path& path, std::size_t limit, bool private_file = false,
                      std::optional<gid_t> group = std::nullopt);
Json load_json(const fs::path& path, Json fallback = nullptr);
void save_json(const fs::path& path, const Json& value);
std::string trim(std::string_view text);
std::string fingerprint(X509* certificate);
std::string leaf_fingerprint(const fs::path& path);
Certificate read_certificate(const Configuration& config, const fs::path& chain, const fs::path& key,
                             const fs::path& trust, bool private_key, std::optional<gid_t> group = std::nullopt);
Certificate read_lineage(const Host& host, const Configuration& config);

} // namespace dc24h::tls_renewal
