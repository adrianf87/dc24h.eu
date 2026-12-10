#include "dc24h/text/configuration_text.hpp"

#include <utf8proc.h>
#include <algorithm>

namespace dc24h::text {
bool valid_configuration_text(std::string_view value, ConfigurationText kind) noexcept {
    if (kind == ConfigurationText::file && value.starts_with("\xEF\xBB\xBF")) { value.remove_prefix(3); }
    while (!value.empty()) {
        utf8proc_int32_t codepoint{};
        const auto count = utf8proc_iterate(reinterpret_cast<const utf8proc_uint8_t*>(value.data()),
            static_cast<utf8proc_ssize_t>(std::min<std::size_t>(4, value.size())), &codepoint);
        if (count <= 0 || codepoint == 0xfeff || (codepoint >= 0x202a && codepoint <= 0x202e)) { return false; }
        const auto category = utf8proc_category(codepoint);
        if (category == UTF8PROC_CATEGORY_ZL || category == UTF8PROC_CATEGORY_ZP) { return false; }
        if (category == UTF8PROC_CATEGORY_CC) {
            const bool syntax = kind == ConfigurationText::file &&
                (codepoint == '\t' || codepoint == '\r' || codepoint == '\n');
            const bool allowed_space = (kind == ConfigurationText::technical && codepoint == '\t') ||
                (kind == ConfigurationText::message && codepoint == '\n');
            if (!syntax && !allowed_space) { return false; }
        }
        if ((kind == ConfigurationText::technical || kind == ConfigurationText::path) &&
            category == UTF8PROC_CATEGORY_CF && codepoint != 0x200c && codepoint != 0x200d) { return false; }
        value.remove_prefix(static_cast<std::size_t>(count));
    }
    return true;
}
} // namespace dc24h::text
