#include "dc24h/text/nfc.hpp"

#include <utf8proc.h>

#include <algorithm>
#include <array>
#include <new>
#include <span>
#include <vector>

namespace dc24h::text {
namespace {
using Codepoint = utf8proc_int32_t;
constexpr auto nfc_options = static_cast<utf8proc_option_t>(UTF8PROC_STABLE | UTF8PROC_COMPOSE);

bool take_codepoint(std::string_view& input, Codepoint& codepoint) noexcept {
    const auto byte = static_cast<unsigned char>(input.front());
    if (byte < 0x80) {
        codepoint = byte;
        input.remove_prefix(1);
        return true;
    }
    const auto length = utf8proc_iterate(reinterpret_cast<const utf8proc_uint8_t*>(input.data()),
        static_cast<utf8proc_ssize_t>(std::min<std::size_t>(input.size(), 4)), &codepoint);
    if (length <= 0) { return false; }
    input.remove_prefix(static_cast<std::size_t>(length));
    return true;
}

std::size_t combining_class(Codepoint codepoint) noexcept {
    return codepoint < 0x80 ? 0 : static_cast<std::size_t>(utf8proc_get_property(codepoint)->combining_class);
}

void order_combining_marks(std::span<Codepoint> points) {
    std::vector<Codepoint> scratch;
    const auto order_run = [&](std::span<Codepoint> run) {
        // Counting sort is stable for equal classes. Unicode combining class
        // values fit in a byte, so ordering costs linear work in the run size.
        std::array<std::size_t, 256> offsets{};
        scratch.assign(run.begin(), run.end());
        for (const auto point : scratch) { ++offsets[combining_class(point)]; }
        std::size_t offset = 0;
        for (auto& count : offsets) {
            const auto next = offset + count;
            count = offset;
            offset = next;
        }
        for (const auto point : scratch) { run[offsets[combining_class(point)]++] = point; }
    };

    std::size_t begin = 0;
    std::size_t previous = 0;
    bool ordered = true;
    for (std::size_t i = 0; i < points.size(); ++i) {
        const auto current = combining_class(points[i]);
        if (current == 0) {
            if (!ordered) { order_run(points.subspan(begin, i - begin)); }
            begin = i + 1;
            ordered = true;
        } else if (current < previous) {
            ordered = false;
        }
        previous = current;
    }
    if (!ordered) { order_run(points.subspan(begin)); }
}
} // namespace

NfcCheck check_nfc(std::string_view text) {
    if (std::ranges::all_of(text, [](unsigned char byte) { return byte < 0x80; })) { return NfcCheck::valid; }

    // utf8proc's single-scalar decomposition and UTF-32 composition preserve
    // its NFC semantics. Canonical ordering is done separately in linear time.
    std::vector<Codepoint> decomposed;
    decomposed.reserve(text.size());
    for (auto input = text; !input.empty();) {
        Codepoint codepoint{};
        if (!take_codepoint(input, codepoint)) { return NfcCheck::invalid_utf8; }
        if (codepoint < 0x80) {
            decomposed.push_back(codepoint);
            continue;
        }
        std::array<Codepoint, 4> mapping{};
        const auto count = utf8proc_decompose_char(codepoint, mapping.data(), mapping.size(), nfc_options, nullptr);
        if (count < 0) { return NfcCheck::invalid_utf8; }
        if (count <= static_cast<utf8proc_ssize_t>(mapping.size())) {
            decomposed.insert(decomposed.end(), mapping.begin(), mapping.begin() + count);
        } else {
            const auto start = decomposed.size();
            decomposed.resize(start + static_cast<std::size_t>(count));
            if (utf8proc_decompose_char(codepoint, decomposed.data() + start, count, nfc_options, nullptr) != count) {
                return NfcCheck::invalid_utf8;
            }
        }
    }
    order_combining_marks(decomposed);
    const auto length = utf8proc_normalize_utf32(decomposed.data(), static_cast<utf8proc_ssize_t>(decomposed.size()), nfc_options);
    if (length == UTF8PROC_ERROR_NOMEM) { throw std::bad_alloc(); }
    if (length < 0) { return NfcCheck::invalid_utf8; }
    for (utf8proc_ssize_t i = 0; i < length; ++i) {
        Codepoint original{};
        if (text.empty() || !take_codepoint(text, original) || original != decomposed[static_cast<std::size_t>(i)]) {
            return NfcCheck::not_normalized;
        }
    }
    return text.empty() ? NfcCheck::valid : NfcCheck::not_normalized;
}

} // namespace dc24h::text
