#pragma once

#include <iostream>
#include <map>
#include <stdexcept>
#include <string_view>

namespace dc24h::twilight {

inline int evidence_main(int argc, char** argv, std::string_view source_option, const auto& run) {
    try {
        std::map<std::string_view, std::string_view> options;
        for (int i = 1; i + 1 < argc; i += 2) {
            const std::string_view option = argv[i];
            if ((option != source_option && option != "--sha" && option != "--os-image" && option != "--output") ||
                !options.emplace(option, argv[i + 1]).second) {
                throw std::invalid_argument("unexpected or repeated option");
            }
        }
        if (argc != 9 || options.size() != 4) {
            std::cerr << "Usage: " << argv[0] << ' ' << source_option
                      << " PATH --sha SHA --os-image IMAGE --output PATH\n";
            return 2;
        }
        run(options.at(source_option), options.at("--sha"), options.at("--os-image"), options.at("--output"));
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}

} // namespace dc24h::twilight
