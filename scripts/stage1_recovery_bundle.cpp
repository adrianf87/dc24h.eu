#include "stage4_private_recovery.hpp"

#include <map>
#include <set>

int main(int argc, char** argv) {
    using namespace beta_test;
    constexpr auto usage = "Usage: stage1_recovery_bundle pair|verify --mariadb-dump FILE "
        "--private-snapshot DIR --pair-directory DIR --ack-isolated [--ack-stopped] [--commit-sha SHA]";
    if (argc == 2 && std::string_view(argv[1]) == "--help") {
        std::cout << usage << '\n';
        return 0;
    }
    const std::string_view mode = argc > 1 ? argv[1] : "";
    std::map<std::string_view, std::string_view> values;
    std::set<std::string_view> flags;
    for (int i = 2; i < argc; ++i) {
        const std::string_view option(argv[i]);
        if (option == "--ack-stopped" || option == "--ack-isolated") {
            if (flags.insert(option).second) {
                continue;
            }
        } else if (option == "--mariadb-dump" || option == "--private-snapshot" ||
                   option == "--pair-directory" || option == "--commit-sha") {
            if (i + 1 < argc && values.emplace(option, argv[++i]).second &&
                !values.at(option).empty() && !values.at(option).starts_with("--")) {
                continue;
            }
        }
        std::cerr << usage << '\n';
        return 2;
    }
    if ((mode != "pair" && mode != "verify") || !values.contains("--mariadb-dump") ||
        !values.contains("--private-snapshot") || !values.contains("--pair-directory") ||
        !flags.contains("--ack-isolated") ||
        (mode == "pair" && (!flags.contains("--ack-stopped") || !values.contains("--commit-sha")))) {
        std::cerr << usage << '\n';
        return 2;
    }
    return test_main([&] {
        const auto dump = fs::path(values.at("--mariadb-dump"));
        const auto snapshot = fs::path(values.at("--private-snapshot"));
        const auto directory = fs::path(values.at("--pair-directory"));
        const auto sha = values.contains("--commit-sha")
            ? std::optional(values.at("--commit-sha")) : std::nullopt;
        const auto result = mode == "pair" ? create_recovery_pair(dump, snapshot, directory, sha.value())
            : verify_recovery_pair(dump, snapshot, directory / recovery_pair_manifest, sha);
        std::cout << result.dump() << '\n';
    });
}
