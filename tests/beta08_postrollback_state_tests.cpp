#include "beta_recovery_support.hpp"

using namespace beta_test;

int main(int argc, char** argv) {
    if (argc != 2) {
        return 1;
    }
    const fs::path webadmin = argv[1];
    const auto node = tool("node");
    if (node.empty() || !fs::is_directory(webadmin / "node_modules/tsx")) {
        std::cout << "Node.js and WebAdmin test dependencies are required\n";
        return 77;
    }
    return test_main([&] {
        const auto execute = [&](const fs::path& restored, bool expect_consumed = false) {
            std::vector<std::string> args{"/usr/bin/env", "CI=true", "GITHUB_ACTIONS=true",
                "RUNNER_ENVIRONMENT=github-hosted", "RUNNER_OS=Linux", node, "--import", "tsx",
                "tests/beta08-postrollback-state.ts", restored.string()};
            if (expect_consumed) {
                args.emplace_back("--expect-consumed");
            }
            return command(std::move(args), 15s, webadmin).status;
        };
        const TestDirectory temp("beta08-postrollback");
        const auto restored = temp.path / "restored";
        make_gateway_fixture(restored);
        // Reject unprovisioned guests before consuming any synthetic TOTP.
        const auto initial_replay = read_file(restored / "replay.jsonl");
        require(command({"/usr/bin/env", "-u", "GITHUB_ACTIONS", "-u", "RUNNER_ENVIRONMENT",
                         "-u", "RUNNER_OS", "CI=true", "DC24H_DEBIAN_STAGE4=1",
                         "SOURCE_SHA=0000000000000000000000000000000000000000", node, "--import", "tsx",
                         "tests/beta08-postrollback-state.ts", restored.string()}, 15s, webadmin).status != 0,
                "Unprovisioned Debian guest was accepted");
        require(read_file(restored / "replay.jsonl") == initial_replay,
                "Refused guest must not mutate replay state");
        require(execute(restored) == 0, "Restored TOTP, passkey, audit and rate limit state should reopen");
        const auto ledger = restored / "replay.jsonl";
        const auto replay = read_file(ledger);
        require(std::ranges::count(replay, '\n') == 2, "Expected one new TOTP ledger entry");
        require(execute(restored, true) == 0 && read_file(ledger) == replay,
                "TOTP replay must be refused after restarting Node");
        const auto unrevoked = temp.path / "unrevoked";
        make_gateway_fixture(unrevoked);
        const auto path = unrevoked / "passkeys.json";
        auto passkeys = Json::parse(read_file(path));
        passkeys["credentials"][0]["revokedAt"] = nullptr;
        write_private_file(path, passkeys.dump() + "\n");
        require(execute(unrevoked) != 0, "An active passkey cannot satisfy the revocation assertion");
    });
}
