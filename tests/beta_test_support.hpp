#pragma once

#include "process_test_support.hpp"

#include <nlohmann/json.hpp>

#include <functional>
#include <iostream>

namespace beta_test {
using namespace process_test;
using Json = nlohmann::json;

struct CommandResult {
    int status;
    std::string output;
};

std::string trim(std::string_view value);
std::string environment(const char* name);
std::string tool(std::string_view name);
CommandResult command(std::vector<std::string> args, std::chrono::seconds timeout = 45s,
                      const fs::path& cwd = {}, const fs::path& input = {},
                      const fs::path& output = {});
std::string checked(std::vector<std::string> args, std::chrono::seconds timeout = 45s,
                    const fs::path& cwd = {}, const fs::path& input = {},
                    const fs::path& output = {});
void save(const fs::path& path, const Json& value);
bool hex_string(std::string_view value, std::size_t length);
std::string sha256(std::string_view bytes);
std::string file_sha256(const fs::path& path);
std::string hmac_sha256(std::string_view key, std::string_view bytes);
bool ubuntu_image(std::string_view image);
std::string hosted_image(bool require_ci = false);
std::string disposable_fixture_image(bool require_ci = false);
void write_all(int fd, std::string_view data);
std::string read_line(int fd, std::chrono::seconds timeout);
const Json& member(const Json& value, std::string_view name);

template <typename Function>
void rejects(Function operation, std::string_view message = {},
             std::source_location where = std::source_location::current()) {
    try {
        operation();
    } catch (const std::exception& error) {
        require(std::string_view(error.what()).find(message) != std::string_view::npos, error.what(), where);
        return;
    }
    require(false, "Expected rejection", where);
}

inline int test_main(const std::function<void()>& test) {
    try {
        test();
        return 0;
    } catch (const Json::exception&) {
        std::cerr << "Malformed fixture data\n";
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
    }
    return 1;
}
} // namespace beta_test
