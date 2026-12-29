#include "hub.hpp"
#include "dc24h/api/server.hpp"
#include "dc24h/platform/windows.hpp"
#include "dc24h/security/secret_file.hpp"

#include <sddl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <utility>

namespace dc24h::windows {
namespace {
constexpr wchar_t endpoint[] = LR"(\\.\pipe\dc24h-status-v1)";
constexpr DWORD digest_size = 32;
constexpr DWORD max_status_body = 16 * 1024;
constexpr DWORD max_users_body = 20 * 1024;
constexpr DWORD max_message = max_users_body + digest_size;
constexpr DWORD operation_timeout = 1000;
constexpr DWORD token_reload_interval = 1000;

[[noreturn]] void fail() { throw std::runtime_error("Private API pipe unavailable"); }

std::string_view selector(ApiOperation route) {
    switch (route) {
    case ApiOperation::status: return {};
    case ApiOperation::users: return "U";
    case ApiOperation::ready: return "R";
    case ApiOperation::reload_tls: return "T";
    }
    fail();
}

ApiOperation read_route(std::string_view field) {
    for (const auto route : {ApiOperation::status, ApiOperation::users, ApiOperation::ready, ApiOperation::reload_tls}) {
        if (selector(route) == field) { return route; }
    }
    fail();
}

std::size_t body_limit(ApiOperation route) {
    switch (route) {
    case ApiOperation::status: return max_status_body;
    case ApiOperation::users: return max_users_body;
    case ApiOperation::ready:
    case ApiOperation::reload_tls: return 64;
    }
    fail();
}

std::string request_domain(ApiOperation route) {
    return route == ApiOperation::status ? "status-request-v1" : "api-request-v2";
}

std::string response_domain(ApiOperation route) {
    return route == ApiOperation::status ? "status-response-v1" : "api-response-v2";
}

struct Token {
    std::string value;
    explicit Token(const std::string& path) : value(security::read_private_secret(path)) {
        if (value.size() != 64 || value.find_first_not_of("0123456789abcdefABCDEF") != value.npos) {
            OPENSSL_cleanse(value.data(), value.size());
            fail();
        }
    }
    ~Token() { OPENSSL_cleanse(value.data(), value.size()); }
    std::string mac(const std::string& data) const {
        std::string result(digest_size, 0);
        std::size_t written{};
        if (!EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA256", nullptr, value.data(), value.size(),
                       reinterpret_cast<const unsigned char*>(data.data()), data.size(),
                       reinterpret_cast<unsigned char*>(result.data()), result.size(), &written) ||
            written != result.size()) { fail(); }
        return result;
    }
};

std::string nonce() {
    std::string result(digest_size, 0);
    if (RAND_bytes(reinterpret_cast<unsigned char*>(result.data()), digest_size) != 1) { fail(); }
    return result;
}

class Channel {
    HANDLE pipe;
    std::stop_token stop;
    Handle event{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    OVERLAPPED operation{};
    DWORD wait(BOOL done, bool connecting = false) {
        if (!done) {
            const auto code = GetLastError();
            if (connecting && code == ERROR_PIPE_CONNECTED) { return 0; }
            if (code != ERROR_IO_PENDING) { fail(); }
            const auto deadline = GetTickCount64() + operation_timeout;
            for (;;) {
                const auto result = WaitForSingleObject(event.get(), stop.stop_possible() ? 50 : operation_timeout);
                if (result == WAIT_OBJECT_0) { break; }
                if (stop.stop_requested() || result != WAIT_TIMEOUT || (!connecting && GetTickCount64() >= deadline)) {
                    CancelIoEx(pipe, &operation);
                    DWORD ignored{};
                    GetOverlappedResult(pipe, &operation, &ignored, TRUE);
                    fail();
                }
            }
        }
        DWORD size{};
        if (!GetOverlappedResult(pipe, &operation, &size, FALSE)) { fail(); }
        return size;
    }
    OVERLAPPED* begin() {
        if (stop.stop_requested() || !event) { fail(); }
        operation = {};
        operation.hEvent = event.get();
        if (!ResetEvent(event.get())) { fail(); }
        return &operation;
    }
public:
    explicit Channel(HANDLE handle, std::stop_token token = {}) : pipe(handle), stop(std::move(token)) {}
    void connect() { wait(ConnectNamedPipe(pipe, begin()), true); }
    std::string read(DWORD maximum) {
        std::string data(maximum, 0);
        const auto count = wait(ReadFile(pipe, data.data(), maximum, nullptr, begin()));
        data.resize(count);
        return data;
    }
    void write(std::string_view data) {
        if (data.size() > max_message ||
            wait(WriteFile(pipe, data.data(), static_cast<DWORD>(data.size()), nullptr, begin())) != data.size()) { fail(); }
    }
};

Handle create_pipe(const std::wstring& caller) {
    // Limit use to this account, SYSTEM and local administrators. The ACL
    // limits additional administrators to data and attribute access.
    const std::wstring acl = L"D:P(A;;GA;;;SY)(A;;0x120183;;;BA)(A;;GA;;;" + caller + L")";
    PSECURITY_DESCRIPTOR descriptor{};
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(acl.c_str(), SDDL_REVISION_1, &descriptor, nullptr)) { fail(); }
    const std::unique_ptr<void, decltype(&LocalFree)> guard(descriptor, LocalFree);
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
    Handle pipe(CreateNamedPipeW(endpoint, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1,
        max_message, max_message, 1000, &attributes));
    if (pipe.get() == INVALID_HANDLE_VALUE) { fail(); }
    return pipe;
}

bool trusted_client(HANDLE pipe, const std::wstring& caller) {
    if (!ImpersonateNamedPipeClient(pipe)) { return false; }
    HANDLE raw{};
    const auto opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &raw);
    if (!RevertToSelf()) { std::terminate(); }
    Handle token(raw);
    if (!opened) { return false; }
    const auto sid = user_sid(raw);
    if (sid == caller || sid == L"S-1-5-18") { return true; }
    BYTE admins[SECURITY_MAX_SID_SIZE]{};
    DWORD size = sizeof admins;
    BOOL member{};
    return CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admins, &size) &&
           CheckTokenMembership(raw, admins, &member) && member;
}

std::string payload(Status& status, ApiOperation route) {
    switch (route) {
    case ApiOperation::status: {
        std::lock_guard lock(status.mutex);
        return status.json;
    }
    case ApiOperation::users: {
        users::PresenceDirectory directory;
        {
            std::lock_guard lock(status.mutex);
            directory = status.users;
        }
        auto body = api::users_json(directory);
        body.pop_back(); // The shared HTTP serializer terminates the JSON with LF.
        return body;
    }
    case ApiOperation::ready: {
        std::lock_guard lock(status.mutex);
        return status.ready ? R"({"status":"ready"})" : R"({"error":"not_ready"})";
    }
    case ApiOperation::reload_tls:
        try {
            if (status.reload_tls && status.reload_tls()) { return R"({"status":"reloaded"})"; }
        } catch (const std::exception&) {
            // Invalid replacement files keep the active TLS context.
        }
        return R"({"error":"tls_reload_refused"})";
    }
    fail();
}
} // namespace

std::jthread start_api(const std::string& path, Status& status) {
    if (path.empty()) { return {}; }
    const auto caller = current_sid();
    return std::jthread([&status, path, caller, pipe = create_pipe(caller), token = std::make_unique<Token>(path)](std::stop_token stop) mutable {
        auto next_token_check = GetTickCount64() + token_reload_interval;
        while (!stop.stop_requested()) {
            try {
                Channel channel(pipe.get(), stop);
                channel.connect();
                const auto challenge = nonce();
                channel.write(challenge);
                const auto request = channel.read(2 * digest_size + 1);
                if (request.size() < 2 * digest_size || !trusted_client(pipe.get(), caller)) { fail(); }
                const auto route = read_route(std::string_view(request).substr(2 * digest_size));
                const auto now = GetTickCount64();
                if (now >= next_token_check) {
                    next_token_check = now + token_reload_interval;
                    // Fail closed until a protected token file is available again.
                    token.reset();
                    token = std::make_unique<Token>(path);
                }
                if (!token) { fail(); }
                // Preserve the original status request and bind each new route to both MACs.
                auto session = challenge + request.substr(0, digest_size);
                session += selector(route);
                const auto proof = token->mac(request_domain(route) + session);
                if (CRYPTO_memcmp(proof.data(), request.data() + digest_size, digest_size) || stop.stop_requested()) { fail(); }
                const auto body = payload(status, route);
                if (body.empty() || body.size() > body_limit(route)) { fail(); }
                channel.write(token->mac(response_domain(route) + session + body) + body);
                (void)channel.read(2); // bounded acknowledgement before DisconnectNamedPipe
            } catch (const std::exception&) {
                // Refuse malformed requests without exposing details to the client.
            }
            DisconnectNamedPipe(pipe.get());
        }
    });
}

std::string call_api(const std::string& path, ApiOperation route) {
    const Token token(path);
    Handle pipe;
    const auto deadline = GetTickCount64() + 1000;
    for (;;) {
        pipe.reset(CreateFileW(endpoint, FILE_READ_DATA | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE, 0,
                               nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr));
        if (pipe.get() != INVALID_HANDLE_VALUE) { break; }
        if (GetLastError() != ERROR_PIPE_BUSY || GetTickCount64() >= deadline) { fail(); }
        // Health and status often arrive together. A wakeup is not a reservation.
        if (!WaitNamedPipeW(endpoint, 100) && GetLastError() != ERROR_SEM_TIMEOUT) { fail(); }
    }
    DWORD mode = PIPE_READMODE_MESSAGE;
    if (pipe.get() == INVALID_HANDLE_VALUE || !SetNamedPipeHandleState(pipe.get(), &mode, nullptr, nullptr)) { fail(); }
    Channel channel(pipe.get());
    const auto challenge = channel.read(digest_size);
    if (challenge.size() != digest_size) { fail(); }
    const auto client = nonce();
    auto session = challenge + client;
    session += selector(route);
    auto request = client + token.mac(request_domain(route) + session);
    request += selector(route);
    channel.write(request);
    const auto response = channel.read(static_cast<DWORD>(digest_size + body_limit(route)));
    if (response.size() <= digest_size) { fail(); }
    const auto body = response.substr(digest_size);
    const auto proof = token.mac(response_domain(route) + session + body);
    if (CRYPTO_memcmp(proof.data(), response.data(), digest_size)) { fail(); }
    channel.write("ok");
    return body;
}

std::string read_status(const std::string& path) {
    return call_api(path, ApiOperation::status);
}
} // namespace dc24h::windows
