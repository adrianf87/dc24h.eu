#pragma once

#include <filesystem>
#include <source_location>
#include <stdexcept>
#include <string>
#include <string_view>

namespace webadmin_test {

inline constexpr char operator_password[] = "WebAdmin operator password!";
inline constexpr char created_password[] = "Created account password!";
inline constexpr char replacement_password[] = "Replacement account password!";
inline constexpr char final_password[] = "Final account password!";

inline void require(bool condition, std::string_view message = "Assertion failed",
                    std::source_location where = std::source_location::current()) {
    if (!condition) {
        throw std::runtime_error(std::string(where.file_name()) + ":" +
                                 std::to_string(where.line()) + ": " + std::string(message));
    }
}

struct Fixture {
    std::filesystem::path config;
    std::filesystem::path socket;
    std::string token;
    std::string actor;
    std::string target;
};

std::string read_file(const std::filesystem::path& path);
void exercise(const Fixture& fixture);

} // namespace webadmin_test
