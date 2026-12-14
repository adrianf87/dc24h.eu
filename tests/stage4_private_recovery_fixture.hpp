#pragma once

#include "stage4_private_recovery.hpp"

namespace beta_test {
inline void store_json(const fs::path& path, const Json& content) {
    write_private_file(path, content.dump() + '\n');
}

inline Json audit_fixture(std::string_view event = "login_ok") {
    const std::string zero(64, '0');
    constexpr auto at = "2026-11-23T01:02:03.000Z";
    return {{"schema", 1}, {"sequence", 1}, {"previous", zero}, {"event", event}, {"at", at},
            {"digest", sha256(Json::array({1, 1, zero, event, at}).dump())}};
}

inline fs::path private_recovery_fixture(const fs::path& root) {
    const auto source = root / "private";
    fs::create_directory(source);
    fs::permissions(source, fs::perms::owner_all);
    store_json(source / "mfa.json", {{"schema", 1}, {"accounts", {{"7", std::string(32, 'A')}}}});
    store_json(source / "passkeys.json", {{"schema", 1}, {"rpID", "localhost"}, {"users", Json::array()},
                                         {"credentials", Json::array()}});
    store_json(source / "rate-limits.json", {{"schema", 1}, {"buckets", Json::array()}});
    store_json(source / "audit.jsonl", audit_fixture());
    write_private_file(source / "replay.jsonl", "");
    return source;
}
} // namespace beta_test
