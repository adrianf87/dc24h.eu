#include "beta_recovery_fixtures.hpp"

#include <set>

using namespace beta_test;

namespace {

struct AuthenticatedFixture : OfflineRecoveryFixture {
    AuthenticatedFixture(const fs::path& directory, const fs::path& migrations)
        : OfflineRecoveryFixture(directory, migrations) {
        write_private_file(key, hex_bytes(random_token()));
        initialize_recovery_ledger(ledger);
        key_id = sign_recovery_pair(manifest, key, detached);
    }

    Json reopen(bool consume = false) const {
        return load().accept_detached(detached, key, key_id, ledger, consume);
    }

    const fs::path key = root / "key";
    const fs::path ledger = root / "accepted";
    const fs::path detached = root / "recovery-auth.json";
    const fs::path sql = root / "new-sql";
    const fs::path state = root / "new-state";
    std::string key_id;
};

void restore_once(const fs::path& migrations) {
    const TestDirectory directory("beta09-stage3-restore");
    const AuthenticatedFixture fixture(directory.path, migrations);
    const auto pair = fixture.load();
    const auto preflight = pair.preflight(migrations, fixture.sql, fixture.state);
    require(preflight.at("verified_components") == 6 && preflight.at("sql_export_applied_migration_rows") == 11);
    require(fixture.reopen(true).at("anti_reuse_recorded") == true);
    require(!fs::exists(fixture.sql));
    pair.restore_private(fixture.state);
    const std::set<std::string> expected{"audit.jsonl", "mfa.json", "passkeys.json", "rate-limits.json", "replay.jsonl"};
    std::set<std::string> restored;
    for (const auto& entry : fs::directory_iterator(fixture.state)) {
        const auto name = entry.path().filename();
        restored.insert(name.string());
        require(read_file(entry.path()) == read_file(fixture.snapshot / name));
    }
    require(restored == expected);
    rejects([&] { fixture.reopen(); }, "already accepted");
    pair.verify(fixture.snapshot);
}

void torn_store_or_generation(const fs::path& migrations) {
    const TestDirectory directory("beta09-stage3-torn");
    const AuthenticatedFixture fixture(directory.path, migrations);
    for (const auto branch : {'b', 'c'}) {
        rejects([&] {
            RecoveryPair(fixture.manifest, fixture.dump, fixture.snapshot, std::string(40, branch))
                .preflight(migrations, fixture.sql, fixture.state);
        }, "different source commit");
    }
    fs::remove(fixture.snapshot / "replay.jsonl");
    rejects([&] { fixture.reopen(true); }, "Unsafe private source");
    require(read_file(fixture.ledger).empty() && !fs::exists(fixture.state) && !fs::exists(fixture.sql));
}

void refuse_replaced_sql(const fs::path& migrations) {
    const TestDirectory directory("beta09-stage3-replaced");
    const AuthenticatedFixture fixture(directory.path, migrations);
    const auto replacement = fixture.root / "replacement.sql";
    write_private_file(replacement, read_file(fixture.dump));
    bool swapped = false;
    rejects([&] {
        fixture.load().preflight(migrations, fixture.sql, fixture.state, {}, [&] {
            fs::rename(replacement, fixture.dump);
            swapped = true;
        });
    }, "Private source identity changed");
    require(swapped && read_file(fixture.ledger).empty() && !fs::exists(fixture.sql) && !fs::exists(fixture.state));
    require(fixture.reopen().at("verified_components") == 6);
}

} // namespace

int main(int argc, char** argv) {
    return test_main([&] {
        require(argc == 2, "Expected migration catalog");
        restore_once(argv[1]);
        torn_store_or_generation(argv[1]);
        refuse_replaced_sql(argv[1]);
    });
}
