#pragma once

#include "dc24h/logging/logger.hpp"
#include "dc24h/logging/stderr_sink.hpp"
#include "../log_writer.hpp"
#ifdef _WIN32
#include <windows.h>
#endif

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>

namespace dc24h::logging::logger_detail {

using Clock = std::chrono::steady_clock;

inline constexpr std::chrono::seconds drain_budget{1};
inline constexpr std::size_t max_message_bytes = 1024;
inline constexpr std::size_t max_pending_records = 256;
inline constexpr std::size_t reserved_warning_records = 16;
inline constexpr std::size_t reserved_error_records = 16;
inline constexpr std::chrono::seconds report_interval{1};
inline constexpr std::size_t max_json_pending = 2048;
inline constexpr std::size_t reserved_json_records = 256;

std::string sanitize(std::string_view text, bool clipped);
std::string log_line(const char* severity, std::string_view message, i18n::Language language);

inline bool utc_time(std::time_t time, std::tm& utc) noexcept {
#ifdef _WIN32
    return ::gmtime_s(&utc, &time) == 0;
#else
    return ::gmtime_r(&time, &utc) != nullptr;
#endif
}

} // namespace dc24h::logging::logger_detail
