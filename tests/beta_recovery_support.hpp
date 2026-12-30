#pragma once

#include "beta_test_support.hpp"

namespace beta_test {
inline constexpr auto previous_sha = "5cd7b571fd974cbb7d59d8e4478185ff819e248a";
inline constexpr auto previous_version = "dc24h.eu beta-0.5.16";

class Session {
public:
    Session(std::vector<std::string> args, const std::vector<std::string>& env = {},
            const fs::path& cwd = {}, bool interactive = false);
    ~Session();
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;

    void send(std::string_view input);
    std::string receive(std::chrono::seconds timeout);
    Child& child() { return *child_; }

private:
    Fd input_;
    Fd output_;
    std::unique_ptr<Child> child_;
    pid_t group_ = -1;
};

MariaDbTools recovery_database_tools();
fs::path database_config(const MariaDb& database);
void migrate(const fs::path& binary, const fs::path& config);
void verify_database_status(const fs::path& binary, const fs::path& config, int version);
std::string program_version(const fs::path& binary);
std::string current_version();
void verify_checkout(const fs::path& historical);
void report_if_requested(std::string_view name, const Json& value);
std::string hex_bytes(std::string_view input);

using MigrationIdentities = std::map<int, std::pair<std::string, std::string>>;
inline constexpr int min_recovery_migration_version = 11;
inline constexpr int max_recovery_migration_version = 15;
MigrationIdentities migration_identities(const fs::path& migrations);
inline int latest_migration_version(const fs::path& migrations) {
    return migration_identities(migrations).rbegin()->first;
}
int sql_migration_rows(std::string_view dump, const MigrationIdentities& expected);
int sql_migration_rows(int dump_fd, const MigrationIdentities& expected);
void check_recovery_destinations(const std::array<fs::path, 3>& sources, const fs::path& sql_target,
                                 const fs::path& private_target);
std::string redacted_row_shape(std::string_view values);
void locked_offline_capture(bool database_ready, std::vector<std::string> client,
                            const std::function<void()>& capture, std::chrono::seconds timeout = 10s);
void record_offline_pair(const fs::path& manifest, const fs::path& dump, const fs::path& snapshot,
                         std::string_view sha, int version);
void initialize_recovery_ledger(const fs::path& ledger);
std::string sign_recovery_pair(const fs::path& manifest, const fs::path& key, const fs::path& authentication);

class RecoveryPair {
public:
    RecoveryPair(const fs::path& root, const MariaDb& database, const fs::path& gateway,
                 const fs::path& migrations, std::string sha, int version);
    RecoveryPair(const fs::path& manifest, const fs::path& dump, const fs::path& snapshot, std::string sha);
    Json preflight(const fs::path& migrations, const fs::path& sql_target, const fs::path& private_target,
                   const std::function<void()>& after_sql_check = {},
                   const std::function<void()>& during_sql_read = {}) const;
    void restore_private(const fs::path& destination) const;
    void restore(const MariaDb& database, const fs::path& destination) const;
    void verify(const fs::path& directory) const;
    void authenticate(const fs::path& trust);
    void accept(const fs::path& trust, bool consume,
                const std::function<void(bool appended)>& ledger_checkpoint = {}) const;
    Json accept_detached(const fs::path& authentication, const fs::path& key, std::string_view key_id,
                         const fs::path& ledger, bool consume,
                         const std::function<void(bool appended)>& ledger_checkpoint = {}) const;

private:
    void verify_pair() const;

    fs::path dump_;
    fs::path snapshot_;
    fs::path manifest_;
    fs::path authentication_;
    Json captured_;
    std::string source_sha_;
    int version_;
    std::string key_id_;
};

void make_gateway_fixture(const fs::path& directory);
void seed_rollback_account(const MariaDb& database, std::string_view name);
void verify_rollback(const MariaDb& database, const fs::path& restored, const RecoveryPair& pair,
                     const fs::path& binary, const fs::path& config, int version = 11);
void run_authenticated_process(const fs::path& root, const fs::path& binary, const fs::path& seeder,
                               const fs::path& admin, const fs::path& previous = {}, bool publish_reports = true);
std::chrono::milliseconds restored_login_budget(const Json& catalog, std::string_view token,
                                                std::string_view actor, std::int64_t now);
} // namespace beta_test
