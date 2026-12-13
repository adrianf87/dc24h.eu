#include "beta_recovery_support.hpp"

using namespace beta_test;

int main(int argc, char** argv) {
    try {
        std::map<std::string_view, std::string> options;
        bool isolated = false;
        for (int i = 1; i < argc; ++i) {
            const std::string_view option(argv[i]);
            if (option == "--ack-isolated") {
                require(!isolated, "Duplicate acknowledgement");
                isolated = true;
            } else {
                require(i + 1 < argc && options.emplace(option, argv[++i]).second, "Invalid recovery option");
            }
        }
        require(isolated && options.size() == 7, "Expected isolated native recovery fixture paths");
        const RecoveryPair pair(fs::path(options.at("--pair-directory")) / "recovery-pair.json",
                                options.at("--mariadb-dump"), options.at("--private-snapshot"), options.at("--commit-sha"));
        const auto report = pair.preflight(options.at("--migrations"), options.at("--fresh-sql-destination"),
                                           options.at("--fresh-private-destination"));
        std::cout << report.dump() << '\n';
        return 0;
    } catch (const std::exception&) {
        std::cerr << "Recovery preflight refused; verify isolated offline evidence privately.\n";
        return 1;
    }
}
