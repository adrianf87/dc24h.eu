#pragma once

#include <windows.h>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace dc24h::windows {
struct Close {
    void operator()(HANDLE value) const noexcept {
        if (value != INVALID_HANDLE_VALUE) { CloseHandle(value); }
    }
};
using Handle = std::unique_ptr<void, Close>;

struct LocalPath {
    std::vector<Handle> components;
    BY_HANDLE_FILE_INFORMATION information{};
    [[nodiscard]] HANDLE get() const noexcept { return components.back().get(); }
};

struct PipeTokenPrincipals {
    std::wstring authority;
    std::wstring gateway;
};

[[nodiscard]] std::wstring wide(std::string_view utf8);
[[nodiscard]] std::string utf8(std::wstring_view text);
void check_acl(HANDLE file, bool read_only_service = false);
void check_private_service_file_acl(HANDLE file);
[[nodiscard]] std::optional<LocalPath> open_local(const std::filesystem::path&, bool directory, bool restricted,
                                                  bool allow_missing = false);
[[nodiscard]] std::string read_file(const LocalPath& file, DWORD limit, bool allow_empty = false);
[[nodiscard]] std::string read_file(const std::string& path, DWORD limit, bool restricted = true, bool allow_empty = false);
[[nodiscard]] std::string read_pipe_token_file(const std::string& path, const PipeTokenPrincipals& principals);
[[nodiscard]] std::string read_gateway_runtime_file(const std::string& path);
[[nodiscard]] std::wstring user_sid(HANDLE token);
[[nodiscard]] std::wstring current_sid();
[[nodiscard]] std::wstring service_sid();
} // namespace dc24h::windows
