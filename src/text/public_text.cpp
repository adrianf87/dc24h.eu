#include "dc24h/text/public_text.hpp"
#include "dc24h/text/nfc.hpp"

#include <string>
#include <utf8proc.h>

namespace dc24h::text {
bool valid_public_text(std::string_view value, bool nickname) {
    if (value.size()>max_public_text_bytes) { return false; }
    if (value.empty()) { return true; }
    if (check_nfc(value) != NfcCheck::valid) { return false; }
    std::size_t offset=0;
    while (offset<value.size()) {
        utf8proc_int32_t codepoint=0;
        const auto count=utf8proc_iterate(reinterpret_cast<const utf8proc_uint8_t*>(value.data()+offset),
            static_cast<utf8proc_ssize_t>(value.size()-offset),&codepoint);
        if (count<=0 || codepoint<(nickname ? 33 : 32)) { return false; }
        const auto category=utf8proc_category(codepoint);
        if (category==UTF8PROC_CATEGORY_CC || category==UTF8PROC_CATEGORY_CF ||
            category==UTF8PROC_CATEGORY_ZL || category==UTF8PROC_CATEGORY_ZP) { return false; }
        offset+=static_cast<std::size_t>(count);
    }
    return true;
}
bool valid_hub_name(std::string_view value) {
    if (value.empty() || value.size() > max_hub_name_bytes || value.front() == ' ' || value.back() == ' ' ||
        !valid_public_text(value)) { return false; }
    for (std::size_t offset = 0; offset < value.size();) {
        utf8proc_int32_t codepoint{};
        offset += static_cast<std::size_t>(utf8proc_iterate(
            reinterpret_cast<const utf8proc_uint8_t*>(value.data() + offset),
            static_cast<utf8proc_ssize_t>(value.size() - offset), &codepoint));
        if (codepoint != ' ' && utf8proc_category(codepoint) == UTF8PROC_CATEGORY_ZS) { return false; }
    }
    // The ADC encoder checks the whole NI parameter, including its field name.
    return check_nfc(std::string("NI").append(value)) == NfcCheck::valid;
}
bool valid_chat_text(std::string_view value) {
    if (value.empty() || value.size()>max_chat_text_bytes) { return false; }
    for (const char byte : value) {
        const auto c = static_cast<unsigned char>(byte);
        if ((c<32 && c!='\n') || c==127) { return false; }
    }
    return check_nfc(value) == NfcCheck::valid;
}
} // namespace dc24h::text
