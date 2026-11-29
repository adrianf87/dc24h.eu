#pragma once

#include "third_party/json.hpp"
#include <chrono>
#include <filesystem>
#include <functional>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

namespace stage3 {
namespace fs = std::filesystem;
using Json = nlohmann::json;

struct Blocked : std::runtime_error { using std::runtime_error::runtime_error; };
struct Mismatch : std::runtime_error { using std::runtime_error::runtime_error; };
struct CheckFailure : std::runtime_error { using std::runtime_error::runtime_error; };

struct Process {
    int status;
    std::string output;
};

Process execute(const std::vector<std::string>& argv, int timeout_seconds = 30,
                const fs::path& cwd = {}, const std::string& input = {});
std::string now();
std::string digest(const fs::path& path);
std::string environment(const std::string& key, const std::string& fallback = {});
std::string checkout_sha();
std::string command_version(const std::vector<std::string>& cmd);
std::string read_file(const fs::path& path);
void write_file(const fs::path& path, const std::string& contents);
void require(bool condition, const std::string& error);
void write_manifest(const fs::path& folder, const std::vector<std::string>& files);
Json load_cases();
std::vector<std::string> groups(const std::string& kind);
std::string xml_escape(const std::string& input);

class Suite {
public:
    Suite(std::string group, fs::path output, std::string sha, std::string image,
          bool verify_checkout = true);
    void check(const std::string& id, const std::function<std::string()>& body);
    void record(const std::string& id, const std::string& status, const std::string& observed,
                const std::string& expected = {}, const std::string& start = {}, const std::string& end = {});
    void finish();
    bool passed() const;
    const Json& records() const { return rows_; }
    const Json& context() const { return context_; }
    Json& tools() { return tools_; }
    const std::string& source_sha() const { return sha_; }
    const std::string& image() const { return image_; }
    const fs::path& output() const { return output_; }

private:
    std::string group_, sha_, image_, started_;
    fs::path output_;
    Json rows_ = Json::array(), context_, tools_;
};

Json verify_bundle(const fs::path& path, const std::string& group, const std::string& image,
                   const std::string& sha, const std::string& run_id, const std::string& attempt);
}
