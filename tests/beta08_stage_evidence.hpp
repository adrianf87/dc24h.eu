#pragma once

#include "beta_test_support.hpp"

#include <array>
#include <map>

namespace beta_test {
extern const std::map<std::string, std::vector<std::string>> beta08_patch_cases;
inline constexpr std::array browser_cases{
    "real virtual authenticator authenticates after fresh private-file restore and refuses replay",
    "a new password plus TOTP login invalidates the prior sibling view in EN and PL"
};
inline constexpr std::array restore_flags{
    "old_browser_cookie_refused", "fresh_password_totp_login_accepted", "fresh_private_summary_accepted",
    "replay_ledger_preserved", "revoked_passkey_catalog_restored", "revoked_passkey_login_options_refused",
    "restored_browser_password_passkey_accepted", "restored_browser_summary_accepted",
    "restored_browser_assertion_replay_refused", "restored_browser_revoke_invalidated_session",
    "revoked_passkey_persisted_after_restart", "real_browser_webauthn_exercised"
};
Json beta08_stage1(const fs::path& junit, const Json& previous, std::string_view sha, std::string_view image);
Json beta08_stage2(const Json& restore, const Json& auth, const fs::path& browser,
                   std::string_view sha, std::string_view image);
Json beta08_transport(std::string_view sha, std::string_view image, std::string_view adc, std::string_view https,
                      const Json& summary, std::string_view compiler, std::string_view node, std::string_view lock_digest);
Json beta08_candidate(const fs::path& checkout, std::string_view sha, const fs::path& reports, const fs::path& hardening);
void require_build_chain_audit(const Json& audit);
} // namespace beta_test
