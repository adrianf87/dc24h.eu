#include "public_stage2_preflight.hpp"

#include <algorithm>
#include <iostream>

namespace {
constexpr auto usage = "Usage: dc24h-public-stage2-preflight --source-dir DIR --expected-sha SHA\n";
}

int main(int argc, char** argv) {
    std::string source;
    std::string expected;
    for (int i = 1; i < argc; ++i) {
        const std::string_view argument(argv[i]);
        if (argument == "-h" || argument == "--help") {
            std::cout << usage << "Collect a read-only Debian 13 inventory. The report never authorizes activation.\n";
            return 0;
        }
        const auto equals = argument.find('=');
        const auto flag = argument.substr(0, equals);
        auto* value = flag == "--source-dir" ? &source : flag == "--expected-sha" ? &expected : nullptr;
        if (value == nullptr) {
            std::cerr << usage;
            return 2;
        }
        if (equals != argument.npos) {
            *value = argument.substr(equals + 1);
        } else if (i + 1 < argc && !std::string_view(argv[i + 1]).starts_with("--")) {
            *value = argv[++i];
        } else {
            std::cerr << usage;
            return 2;
        }
    }
    if (source.empty() || expected.size() != 40 || !std::ranges::all_of(expected, [](char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        })) {
        std::cerr << usage << "--expected-sha must be exactly 40 lowercase hex characters\n";
        return 2;
    }
    try {
        const auto report = dc24h::stage2::inventory(std::filesystem::weakly_canonical(source), expected);
        std::cout << report.dump(2) << '\n';
        return report.at("preflight") == "BLOCKED" ? 2 : 0;
    } catch (const std::exception&) {
        std::cerr << "Stage II inventory could not be collected\n";
        return 2;
    }
}
