#include "beta_recovery_support.hpp"

#include <algorithm>

using namespace beta_test;

int main(int argc, char** argv) {
    try {
        require(argc >= 2, "Recovery mode required");
        const std::string_view mode(argv[1]);
        std::map<std::string, std::string> options;
        bool isolated = false;
        bool stopped = false;
        for (int i = 2; i < argc; ++i) {
            const std::string_view option(argv[i]);
            if (option == "--ack-isolated") {
                isolated = true;
            } else if (option == "--ack-stopped") {
                stopped = true;
            } else {
                require(i + 1 < argc, "Missing recovery option value");
                require(options.emplace(option, argv[++i]).second, "Duplicate recovery option");
            }
        }
        require(isolated && (mode == "verify" || stopped), "Offline and stopped-writer acknowledgement required");
        Json report;
        if (mode == "init-ledger") {
            require(options.size() == 1, "Unexpected ledger options");
            initialize_recovery_ledger(options.at("--ledger"));
            report = {{"schema", 1}, {"anti_reuse_ledger_initialized", true}};
        } else {
            const fs::path pair_directory = options.at("--pair-directory");
            const fs::path auth_directory = options.at("--auth-directory");
            const auto manifest = pair_directory / "recovery-pair.json";
            const auto authentication = auth_directory / "recovery-auth.json";
            const fs::path key = options.at("--trusted-key");
            if (mode == "sign") {
                const auto source = fs::canonical(pair_directory);
                const auto destination = fs::canonical(auth_directory);
                require(options.size() == 3 && auth_directory.is_absolute() &&
                        std::ranges::mismatch(destination, source).in2 != source.end(),
                        "Separate detached authentication directory required");
                report = {{"schema", 1}, {"key_id", sign_recovery_pair(manifest, key, authentication)}};
            } else {
                require(options.size() == 8 && (mode == "verify" || mode == "accept"), "Unexpected recovery options");
                const RecoveryPair pair(manifest, options.at("--mariadb-dump"), options.at("--private-snapshot"),
                                        options.at("--commit-sha"));
                report = pair.accept_detached(authentication, key, options.at("--expected-key-id"),
                                              options.at("--ledger"), mode == "accept");
            }
        }
        std::cout << report.dump() << '\n';
        return 0;
    } catch (const std::exception&) {
        std::cerr << "Authenticated offline recovery refused. Inspect owner-only sources privately.\n";
        return 1;
    }
}
