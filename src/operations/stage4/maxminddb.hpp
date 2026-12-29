#pragma once

#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <functional>
#include <map>
#include <mutex>
#include <nlohmann/json.hpp>
#include <span>
#include <stop_token>

namespace dc24h::stage4::maxmind {

inline constexpr std::size_t upload_bytes = 128U << 20;
inline constexpr std::size_t frame_header_bytes = 12;
inline constexpr auto upload_timeout = std::chrono::seconds(180);
using Read = std::function<std::size_t(std::span<char>)>;
using Check = std::function<void()>;
using Fields = std::map<std::string, std::string>;

struct DownloadReply {
    long status;
    std::string redirect;
    std::int64_t modified;
    std::size_t bytes;
};
using DownloadRequest = std::function<DownloadReply(const std::string& url, const std::string& credentials, bool head,
    int output, std::chrono::seconds timeout, std::size_t limit, const Check& check)>;

class Error : public std::runtime_error {
public:
    Error(unsigned response_status, const char* code) : std::runtime_error(code), status(response_status) {}
    unsigned status;
};

class Databases {
public:
    explicit Databases(std::filesystem::path root, DownloadRequest download = {})
        : root_(std::move(root)), download_(std::move(download)) {}

    nlohmann::json status();
    nlohmann::json metadata_status();
    nlohmann::json configure(const Fields& fields);
    nlohmann::json install(const Read& read, std::size_t length, const Check& authorize);
    void run(std::stop_token stop);
    void check_updates(std::stop_token stop = {});

private:
    using Prepare = std::function<std::pair<bool, bool>(const std::filesystem::path&, const std::filesystem::path&)>;
    nlohmann::json status(bool include_automatic);
    void create_root();
    nlohmann::json settings() const;
    bool publish(const Prepare& prepare, const Check& check_locked = {});
    void wake();

    const std::filesystem::path root_;
    const DownloadRequest download_;
    std::mutex catalog_, installer_;
    std::condition_variable_any changed_;
    std::string running_;
    std::size_t revision_ = 0;
};

} // namespace dc24h::stage4::maxmind
