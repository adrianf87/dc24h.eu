#pragma once

#include "beta_test_support.hpp"

namespace beta_test {
inline constexpr std::array<std::pair<std::string_view, std::size_t>, 5> private_recovery_files{{
    {"mfa.json", 16384}, {"replay.jsonl", 1024 * 1024}, {"audit.jsonl", 8 * 1024 * 1024},
    {"passkeys.json", 1024 * 1024}, {"rate-limits.json", 65536}}};
inline constexpr std::array<std::string_view, 20> private_audit_events{
    "login_ok", "login_refused", "mfa_ok", "mfa_refused", "logout", "session_revoked", "route_refused", "api_unavailable",
    "passkey_enrolled", "passkey_enroll_refused", "passkey_login_ok", "passkey_login_refused", "passkey_device_renamed",
    "passkey_revoke_intent", "passkey_revoked", "passkey_enroll_intent", "passkey_recovery_intent", "passkey_recovered",
    "rate_limiter_unavailable", "rate_limited"};
inline constexpr std::string_view private_manifest = "manifest.json";
inline constexpr std::string_view recovery_pair_manifest = "recovery-pair.json";

// The callback runs immediately before each copy, and once after all writes with an empty filename.
using PrivateCopyCheckpoint = std::function<void(std::string_view)>;

void validate_private_store(std::string_view name, std::string_view content);
std::size_t validate_private_audit(std::string_view content);
Json verify_private_snapshot(const fs::path& source);
std::size_t snapshot_private_state(const fs::path& source, const fs::path& destination,
                                   const PrivateCopyCheckpoint& checkpoint = {});
std::size_t restore_private_state(const fs::path& source, const fs::path& destination,
                                  const PrivateCopyCheckpoint& checkpoint = {});
Json private_recovery_command(const std::vector<std::string>& arguments);

Json create_recovery_pair(const fs::path& dump, const fs::path& snapshot, const fs::path& directory,
                          std::string_view sha);
Json verify_recovery_pair(const fs::path& dump, const fs::path& snapshot, const fs::path& manifest,
                          std::optional<std::string_view> sha = {},
                          const std::function<void(int)>& scan_dump = {});
} // namespace beta_test
