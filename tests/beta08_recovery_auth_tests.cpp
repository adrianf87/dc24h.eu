#include "beta_recovery_fixtures.hpp"

using namespace beta_test;

int main(int argc, char** argv) {
    return test_main([&] {
        require(argc == 3, "Expected migration catalog and native recovery verifier");
        const TestDirectory directory("beta08-recovery-auth");
        const OfflineRecoveryFixture fixture(directory.path, argv[1]);
        const auto trust = directory.path / "trust";
        const auto detached = directory.path / "auth";
        private_directory(trust);
        private_directory(detached);
        const auto ledger = trust / "accepted-pairs";
        const auto key = trust / "key";
        const auto other_key = trust / "other-key";
        const auto tag = detached / "recovery-auth.json";
        const auto secret = hex_bytes(random_token());
        write_private_file(key, secret);
        write_private_file(other_key, hex_bytes(random_token()));
        initialize_recovery_ledger(ledger);
        const auto key_id = sign_recovery_pair(fixture.manifest, key, tag);
        const auto pair = fixture.load();
        const auto verify = [&](bool consume = false) { return pair.accept_detached(tag, key, key_id, ledger, consume); };
        const auto sql_before = read_file(fixture.dump);
        const auto manifest_before = read_file(fixture.manifest);
        const auto result = verify();
        require(result["authenticated"] == true && result["verified_components"] == 6 &&
                result["anti_reuse_recorded"] == false && result["restore_performed"] == false &&
                read_file(ledger).empty());
        const std::string unknown_id(32, '0');
        rejects([&] { pair.accept_detached(tag, key, unknown_id, ledger, false); }, "Unknown-key");
        rejects([&] { pair.accept_detached(tag, other_key, key_id, ledger, false); }, "Unknown-key");
        const auto tag_before = read_file(tag);
        auto invalid_tag = Json::parse(tag_before);
        invalid_tag["schema"] = 2;
        write_private_file(tag, invalid_tag.dump());
        rejects([&] { verify(); }, "Invalid authenticated recovery format");
        write_private_file(tag, tag_before);
        write_private_file(fixture.dump, "tampered offline SQL");
        rejects([&] { verify(); }, "failed integrity checks");
        write_private_file(fixture.dump, sql_before);
        require(read_file(ledger).empty());
        write_private_file(ledger, "not-a-hex-fingerprint\n");
        rejects([&] { verify(); }, "Invalid recovery acceptance ledger");
        fs::remove(ledger);
        rejects([&] { verify(); }, "lock recovery acceptance ledger");
        initialize_recovery_ledger(ledger);
        rejects([&] { initialize_recovery_ledger(ledger); });

        const std::vector<std::string> arguments{"--mariadb-dump", fixture.dump.string(), "--private-snapshot",
            fixture.snapshot.string(), "--pair-directory", fixture.pair.string(), "--auth-directory", detached.string(),
            "--trusted-key", key.string(), "--commit-sha", recovery_sha, "--ledger", ledger.string(), "--ack-isolated"};
        const auto invoke = [&](const std::string& id) {
            std::vector<std::string> args{"/bin/sh", "-c", "exec \"$@\" 2>&1", "recovery", argv[2], "verify",
                                          "--expected-key-id", id};
            args.insert(args.end(), arguments.begin(), arguments.end());
            return command(std::move(args));
        };
        const auto refusal = invoke(unknown_id);
        require(refusal.status == 1 && refusal.output.find("refused") != std::string::npos &&
                refusal.output.find(directory.path.string()) == std::string::npos &&
                refusal.output.find(secret) == std::string::npos &&
                refusal.output.find(sha256(secret)) == std::string::npos);
        const auto accepted = invoke(key_id);
        require(accepted.status == 0 && Json::parse(accepted.output) == result, "CLI verification failed");
        require(verify(true)["anti_reuse_recorded"] == true);
        require(read_file(fixture.dump) == sql_before && read_file(fixture.manifest) == manifest_before &&
                !fs::exists(directory.path / "restore"));
        rejects([&] { verify(); }, "already accepted");
        rejects([&] { verify(true); }, "already accepted");
    });
}
