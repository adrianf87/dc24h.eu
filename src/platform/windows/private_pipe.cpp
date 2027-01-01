#include "private_pipe.hpp"
#include "dc24h/security/secret_file.hpp"

#include <sddl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <algorithm>
#include <exception>
#include <stdexcept>
#include <utility>

namespace dc24h::windows::private_pipe {

[[noreturn]] void fail() { throw std::runtime_error("Private API pipe unavailable"); }

std::wstring virtual_service_sid(std::wstring_view text) {
    if (!text.starts_with(L"S-1-5-80-") || text.size() > 64 ||
        text.find_first_not_of(L"S-0123456789") != text.npos) { fail(); }
    const std::wstring copy(text);
    PSID raw{};
    if (!ConvertStringSidToSidW(copy.c_str(), &raw)) { fail(); }
    const std::unique_ptr<void, decltype(&LocalFree)> sid(raw, LocalFree);
    if (*GetSidSubAuthorityCount(raw) != 6 || *GetSidSubAuthority(raw, 0) != 80) { fail(); }
    wchar_t* formatted{};
    if (!ConvertSidToStringSidW(raw, &formatted)) { fail(); }
    const std::unique_ptr<void, decltype(&LocalFree)> label(formatted, LocalFree);
    if (text != formatted) { fail(); }
    return copy;
}

std::wstring lookup_service_sid(std::wstring_view name) {
    if (!name.starts_with(L"NT SERVICE\\") || name.size() > 256 || name.find(L'\0') != name.npos) { fail(); }
    const std::wstring account(name);
    alignas(DWORD) BYTE sid[SECURITY_MAX_SID_SIZE]{};
    wchar_t domain[256]{};
    DWORD size = sizeof sid;
    DWORD domain_length = std::size(domain);
    SID_NAME_USE use{};
    if (!LookupAccountNameW(nullptr, account.c_str(), sid, &size, domain, &domain_length, &use)) { fail(); }
    wchar_t* text{};
    if (!ConvertSidToStringSidW(sid, &text)) { fail(); }
    const std::unique_ptr<void, decltype(&LocalFree)> guard(text, LocalFree);
    return virtual_service_sid(text);
}

Token::Token(const std::string& path, const PipeTokenPrincipals* principals)
    : value_(principals ? read_pipe_token_file(path, *principals) : security::read_private_secret(path)) {
    if (value_.size() != 64 || value_.find_first_not_of("0123456789abcdefABCDEF") != value_.npos) {
        OPENSSL_cleanse(value_.data(), value_.size());
        fail();
    }
}

Token::~Token() { OPENSSL_cleanse(value_.data(), value_.size()); }

std::string Token::mac(std::string_view domain, std::string_view session, std::string_view body) const {
    std::string data;
    data.reserve(domain.size() + session.size() + body.size());
    Erase erase{data};
    data.append(domain).append(session).append(body);
    std::string result(digest_size, 0);
    std::size_t written{};
    if (!EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA256", nullptr, value_.data(), value_.size(),
                   reinterpret_cast<const unsigned char*>(data.data()), data.size(),
                   reinterpret_cast<unsigned char*>(result.data()), result.size(), &written) ||
        written != result.size()) { fail(); }
    return result;
}

std::string nonce() {
    std::string result(digest_size, 0);
    if (RAND_bytes(reinterpret_cast<unsigned char*>(result.data()), digest_size) != 1) { fail(); }
    return result;
}

Erase::~Erase() { OPENSSL_cleanse(text.data(), text.size()); }

Channel::Channel(HANDLE handle, DWORD maximum, std::stop_token token)
    : pipe_(handle), maximum_(maximum), stop_(std::move(token)) {}

DWORD Channel::wait(BOOL done, DWORD timeout, bool connecting) {
    if (!done) {
        const auto code = GetLastError();
        if (connecting && code == ERROR_PIPE_CONNECTED) { return 0; }
        if (code != ERROR_IO_PENDING) { fail(); }
        const auto deadline = GetTickCount64() + timeout;
        for (;;) {
            const auto result = WaitForSingleObject(event_.get(), stop_.stop_possible() ? 50 : timeout);
            if (result == WAIT_OBJECT_0) { break; }
            if (stop_.stop_requested() || result != WAIT_TIMEOUT || (!connecting && GetTickCount64() >= deadline)) {
                CancelIoEx(pipe_, &operation_);
                DWORD ignored{};
                GetOverlappedResult(pipe_, &operation_, &ignored, TRUE);
                fail();
            }
        }
    }
    DWORD size{};
    if (!GetOverlappedResult(pipe_, &operation_, &size, FALSE)) { fail(); }
    return size;
}

OVERLAPPED* Channel::begin() {
    if (stop_.stop_requested() || !event_) { fail(); }
    operation_ = {};
    operation_.hEvent = event_.get();
    if (!ResetEvent(event_.get())) { fail(); }
    return &operation_;
}

void Channel::connect() { wait(ConnectNamedPipe(pipe_, begin()), operation_timeout, true); }

std::string Channel::read(DWORD maximum, DWORD timeout) {
    if (maximum > maximum_) { fail(); }
    std::string data(maximum, 0);
    try {
        const auto count = wait(ReadFile(pipe_, data.data(), maximum, nullptr, begin()), timeout);
        data.resize(count);
        return data;
    } catch (...) {
        OPENSSL_cleanse(data.data(), data.size());
        throw;
    }
}

void Channel::write(std::string_view data, DWORD timeout) {
    if (data.size() > maximum_ ||
        wait(WriteFile(pipe_, data.data(), static_cast<DWORD>(data.size()), nullptr, begin()), timeout) != data.size()) {
        fail();
    }
}

Handle create(const wchar_t* endpoint, DWORD maximum, const PipeTokenPrincipals& principals) {
    // The additional peer and local administrators can use the instance but
    // cannot create replacement instances through the data/attributes ACE.
    std::wstring acl = L"D:P(A;;GA;;;SY)(A;;0x120183;;;BA)(A;;GA;;;" + principals.authority + L")";
    if (!principals.gateway.empty()) { acl += L"(A;;0x120183;;;" + principals.gateway + L")"; }
    PSECURITY_DESCRIPTOR descriptor{};
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(acl.c_str(), SDDL_REVISION_1, &descriptor, nullptr)) { fail(); }
    const std::unique_ptr<void, decltype(&LocalFree)> guard(descriptor, LocalFree);
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
    Handle pipe(CreateNamedPipeW(endpoint, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1,
        maximum, maximum, operation_timeout, &attributes));
    if (pipe.get() == INVALID_HANDLE_VALUE) { fail(); }
    return pipe;
}

Handle open(const wchar_t* endpoint) {
    Handle pipe;
    const auto deadline = GetTickCount64() + operation_timeout;
    for (;;) {
        pipe.reset(CreateFileW(endpoint, FILE_READ_DATA | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE, 0,
                               nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr));
        if (pipe.get() != INVALID_HANDLE_VALUE) { break; }
        if (GetLastError() != ERROR_PIPE_BUSY || GetTickCount64() >= deadline) { fail(); }
        // A wakeup is not a reservation.
        if (!WaitNamedPipeW(endpoint, 100) && GetLastError() != ERROR_SEM_TIMEOUT) { fail(); }
    }
    DWORD mode = PIPE_READMODE_MESSAGE;
    if (!SetNamedPipeHandleState(pipe.get(), &mode, nullptr, nullptr)) { fail(); }
    return pipe;
}

bool trusted_client(HANDLE pipe, const PipeTokenPrincipals& principals, bool peer_only) {
    if (!ImpersonateNamedPipeClient(pipe)) { return false; }
    HANDLE raw{};
    const auto opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &raw);
    if (!RevertToSelf()) { std::terminate(); }
    Handle token(raw);
    if (!opened) { return false; }
    const auto sid = user_sid(raw);
    if (peer_only) { return sid == (principals.gateway.empty() ? principals.authority : principals.gateway); }
    if (sid == principals.authority || sid == principals.gateway || sid == L"S-1-5-18") { return true; }
    BYTE admins[SECURITY_MAX_SID_SIZE]{};
    DWORD size = sizeof admins;
    BOOL member{};
    return CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admins, &size) &&
           CheckTokenMembership(raw, admins, &member) && member;
}

} // namespace dc24h::windows::private_pipe
