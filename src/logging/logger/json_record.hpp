#pragma once

#include "internal.hpp"

namespace dc24h::logging::logger_detail {

std::string json_string(std::string_view value);

class JsonRecord {
public:
    JsonRecord(std::string_view category, std::string_view event, std::uint64_t run_id) {
        const auto now = std::chrono::system_clock::now();
        const auto whole_seconds = std::chrono::floor<std::chrono::seconds>(now);
        const auto seconds = std::chrono::system_clock::to_time_t(whole_seconds);
        std::tm utc{};
        char timestamp[32] = "unknown-time";
        if (utc_time(seconds, utc)) {
            const auto length = std::strftime(timestamp, sizeof(timestamp), "%Y-%m-%dT%H:%M:%S", &utc);
            const auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(now - whole_seconds).count();
            if (length != 0) {
                std::snprintf(timestamp + length, sizeof(timestamp) - length, ".%03dZ", static_cast<int>(milliseconds));
            }
        }
        line_ = "{\"timestamp\":" + json_string(timestamp);
        text("category", category);
        text("event", event);
#ifdef _WIN32
        number("pid", GetCurrentProcessId());
#else
        number("pid", ::getpid());
#endif
        number("run_id", run_id);
    }
    void text(std::string_view key, std::string_view value) { append_key(key); append(json_string(value)); }
    void number(std::string_view key, auto value) { append_key(key); append(std::to_string(value)); }
    void flag(std::string_view key, bool value) { append_key(key); append(value ? "true" : "false"); }
    std::string finish() && { append("}\n"); return std::move(line_); }

private:
    void append(std::string_view bytes) {
        if (bytes.size() > max_log_record_bytes - line_.size()) { throw std::length_error("Log record too large"); }
        line_ += bytes;
    }
    void append_key(std::string_view key) {
        append(",");
        append(json_string(key));
        append(":");
    }
    std::string line_;
};

} // namespace dc24h::logging::logger_detail
