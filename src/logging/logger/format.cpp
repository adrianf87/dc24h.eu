#include "internal.hpp"

#include <utf8proc.h>

namespace dc24h::logging::logger_detail {

std::string sanitize(std::string_view text, bool clipped) {
    std::string result;
    result.reserve(std::min(text.size(), max_message_bytes));
    std::size_t offset = 0;
    while (offset < text.size() && result.size() < max_message_bytes) {
        utf8proc_int32_t codepoint{};
        const auto consumed = utf8proc_iterate(
            reinterpret_cast<const utf8proc_uint8_t*>(text.data() + offset),
            static_cast<utf8proc_ssize_t>(std::min<std::size_t>(4, text.size() - offset)), &codepoint);
        if (consumed <= 0) { result += '?'; ++offset; continue; }
        const auto bytes = static_cast<std::size_t>(consumed);
        const auto category = utf8proc_category(codepoint);
        if (category == UTF8PROC_CATEGORY_CC || category == UTF8PROC_CATEGORY_CF ||
            category == UTF8PROC_CATEGORY_ZL || category == UTF8PROC_CATEGORY_ZP) {
            result += '?';
        } else {
            if (result.size() + bytes > max_message_bytes) { break; }
            result.append(text.data() + offset, bytes);
        }
        offset += bytes;
    }
    if (clipped || offset < text.size()) {
        constexpr std::string_view marker = "...[truncated]";
        while (result.size() + marker.size() > max_message_bytes) {
            auto cut = result.size() - 1;
            while (cut > 0 && (static_cast<unsigned char>(result[cut]) & 0xc0) == 0x80) { --cut; }
            result.resize(cut);
        }
        result += marker;
    }
    return result;
}

std::string log_line(const char* severity, std::string_view message, i18n::Language language) {
    const auto now = std::time(nullptr);
    std::tm utc{};
    char timestamp[32] = "unknown-time";
    if (::gmtime_r(&now, &utc) != nullptr) {
        std::strftime(timestamp, sizeof(timestamp), "%Y-%m-%dT%H:%M:%SZ", &utc);
    }
    std::string line(timestamp);
    line += " [";
    line += severity;
    line += "] ";
    const auto clipped = message.substr(0, std::min(message.size(), max_message_bytes + 4));
    line += sanitize(i18n::translate(clipped, language), clipped.size() < message.size());
    line += '\n';
    return line;
}

} // namespace dc24h::logging::logger_detail

namespace dc24h::logging {
using namespace logger_detail;

void report_diagnostic(std::string_view message, bool warning) noexcept {
    if (message.ends_with('\n')) { message.remove_suffix(1); }
    try {
        write_diagnostic_to_stderr(log_line(warning ? "WARN" : "ERROR", message, i18n::Language::us));
    } catch (...) {
        write_diagnostic_to_stderr(warning ? "[WARN] Logging diagnostic unavailable\n" : "[ERROR] Hub process failed\n");
    }
}

} // namespace dc24h::logging
