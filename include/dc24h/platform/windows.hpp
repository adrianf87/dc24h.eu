#pragma once

#include <windows.h>
#include <memory>
#include <string>
#include <string_view>

namespace dc24h::windows {
struct Close {
    void operator()(HANDLE value) const noexcept {
        if (value != INVALID_HANDLE_VALUE) { CloseHandle(value); }
    }
};
using Handle = std::unique_ptr<void, Close>;

[[nodiscard]] std::wstring wide(std::string_view utf8);
[[nodiscard]] std::string utf8(std::wstring_view text);
[[nodiscard]] std::string read_file(const std::string& path, DWORD limit, bool restricted = true, bool allow_empty = false);
[[nodiscard]] std::wstring user_sid(HANDLE token);
[[nodiscard]] std::wstring current_sid();
[[nodiscard]] std::wstring service_sid();
} // namespace dc24h::windows
