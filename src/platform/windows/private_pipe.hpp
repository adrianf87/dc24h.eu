#pragma once

#include "dc24h/platform/windows.hpp"

#include <stop_token>

namespace dc24h::windows::private_pipe {

inline constexpr DWORD digest_size = 32;
inline constexpr DWORD operation_timeout = 1000;
inline constexpr DWORD token_reload_interval = 1000;

[[noreturn]] void fail();
std::wstring virtual_service_sid(std::wstring_view text);
std::wstring lookup_service_sid(std::wstring_view name);

class Token final {
public:
    explicit Token(const std::string& path, const PipeTokenPrincipals* principals = nullptr);
    ~Token();
    Token(const Token&) = delete;
    Token& operator=(const Token&) = delete;

    std::string mac(std::string_view domain, std::string_view session, std::string_view body = {}) const;

private:
    std::string value_;
};

std::string nonce();

struct Erase {
    std::string& text;
    ~Erase();
};

class Channel final {
public:
    Channel(HANDLE handle, DWORD maximum, std::stop_token stop = {});
    void connect();
    std::string read(DWORD maximum, DWORD timeout = operation_timeout);
    void write(std::string_view data, DWORD timeout = operation_timeout);

private:
    DWORD wait(BOOL done, DWORD timeout, bool connecting = false);
    OVERLAPPED* begin();

    HANDLE pipe_;
    DWORD maximum_;
    std::stop_token stop_;
    Handle event_{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    OVERLAPPED operation_{};
};

Handle create(const wchar_t* endpoint, DWORD maximum, const PipeTokenPrincipals& principals);
Handle open(const wchar_t* endpoint);
bool trusted_client(HANDLE pipe, const PipeTokenPrincipals& principals, bool peer_only = false);

} // namespace dc24h::windows::private_pipe
