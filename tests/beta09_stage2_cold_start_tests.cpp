#include "beta_recovery_fixtures.hpp"

#include <array>

using namespace beta_test;

int main(int argc, char** argv) {
    return test_main([&] {
        require(argc == 2, "Expected migration catalog");
        const TestDirectory directory("beta09-cold-start");
        const OfflineRecoveryFixture fixture(directory.path, argv[1]);
        const auto key = fixture.root / "key";
        const auto ledger = fixture.root / "accepted";
        const auto detached = fixture.root / "recovery-auth.json";
        write_private_file(key, std::string(32, 'K'));
        initialize_recovery_ledger(ledger);
        const auto key_id = sign_recovery_pair(fixture.manifest, key, detached);
        const auto reopen = [&] { return fixture.load().accept_detached(detached, key, key_id, ledger, false); };
        require(reopen().at("authenticated") == true);
        struct Edit {
            std::string name;
            std::string old_bytes;
            std::string new_bytes;
        };
        const std::array edits{Edit{"mfa.json", std::string(32, 'A'), std::string(32, 'B')},
            Edit{"replay.jsonl", "\"step\":1234", "\"step\":1231"}, Edit{"audit.jsonl", "passkey_revoked", "passkey_created"},
            Edit{"passkeys.json", "localhost", "localhosu"}, Edit{"rate-limits.json", "\"count\": 3", "\"count\": 1"}};
        for (const auto& [name, old_bytes, new_bytes] : edits) {
            const auto path = fixture.snapshot / name;
            const auto saved = read_file(path);
            const auto before = fs::last_write_time(path);
            auto altered = saved;
            const auto position = altered.find(old_bytes);
            require(position != altered.npos && old_bytes.size() == new_bytes.size(), "Invalid same-size rewrite for " + name);
            altered.replace(position, old_bytes.size(), new_bytes);
            require(altered != saved);
            write_private_file(path, altered);
            fs::last_write_time(path, before);
            require(fs::last_write_time(path) == before && fs::file_size(path) == saved.size());
            rejects(reopen);
            write_private_file(path, saved);
            fs::last_write_time(path, before);
            require(reopen().at("authenticated") == true);
        }
        require(read_file(ledger).empty(), "Cold verification consumed the recovery pair");
    });
}
