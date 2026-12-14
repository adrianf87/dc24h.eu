#include "remote_pilot_check.hpp"

#include <iostream>

int main(int argc, char** argv) {
    constexpr auto usage = "Usage: dc24h-remote-pilot-check --ca-file FILE\n";
    if (argc == 2 && (std::string_view(argv[1]) == "--help" || std::string_view(argv[1]) == "-h")) {
        std::cout << usage << "Verify the SSH-forwarded read-only portal at localhost:8443 with a trusted CA file.\n";
        return 0;
    }
    std::string_view ca_file;
    constexpr std::string_view option = "--ca-file=";
    if (argc == 2 && std::string_view(argv[1]).starts_with(option)) {
        ca_file = std::string_view(argv[1]).substr(option.size());
    } else if (argc == 3 && std::string_view(argv[1]) == "--ca-file") {
        ca_file = argv[2];
    } else {
        std::cerr << usage;
        return 2;
    }
    const std::filesystem::path ca(ca_file);
    std::error_code error;
    if (!std::filesystem::is_regular_file(ca, error)) {
        std::cerr << "Pilot denied: trusted HTTPS certificate file missing\n";
        return 2;
    }
    try {
        const auto count = dc24h::remote_pilot::check_https(ca);
        std::cout << "Pilot preflight passed: " << count << " HTTPS/loopback/read-only boundary checks\n";
        return 0;
    } catch (const std::exception&) {
        std::cerr << "Pilot denied: HTTPS trust or read-only boundary check failed\n";
        return 1;
    }
}
