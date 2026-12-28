#include "hub.hpp"
#include "dc24h/platform/windows.hpp"
#include "dc24h/security/secret_file.hpp"

#include <sddl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

namespace dc24h::windows {
namespace {
constexpr wchar_t endpoint[] = LR"(\\.\pipe\dc24h-status-v1)";
constexpr DWORD digest_size = 32;
constexpr DWORD max_message = 16384 + digest_size;

[[noreturn]] void fail() { throw std::runtime_error("Private status pipe unavailable"); }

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
    Handle event{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    OVERLAPPED operation{};
    DWORD wait(BOOL done, const std::stop_token* stop = nullptr) {
        if (!done) {
            const auto code = GetLastError();
            if (stop && code == ERROR_PIPE_CONNECTED) { return 0; }
            if (code != ERROR_IO_PENDING) { fail(); }
            do {
                const auto result = WaitForSingleObject(event.get(), stop ? 50 : 1000);
                if (result == WAIT_OBJECT_0) { break; }
                if (!stop || stop->stop_requested() || result != WAIT_TIMEOUT) {
                    CancelIoEx(pipe, &operation);
                    DWORD ignored{};
                    GetOverlappedResult(pipe, &operation, &ignored, TRUE);
                    fail();
                }
            } while (true);
        }
        DWORD size{};
        if (!GetOverlappedResult(pipe, &operation, &size, FALSE)) { fail(); }
        return size;
    }
    OVERLAPPED* begin() {
        operation = {};
        operation.hEvent = event.get();
        if (!ResetEvent(event.get())) { fail(); }
        return &operation;
    }
public:
    explicit Channel(HANDLE handle) : pipe(handle) {}
    void connect(const std::stop_token& stop) { wait(ConnectNamedPipe(pipe, begin()), &stop); }
    std::string read() {
        std::string data(max_message, 0);
        const auto count = wait(ReadFile(pipe, data.data(), max_message, nullptr, begin()));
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
} // namespace

std::jthread start_api(const std::string& path, Status& status) {
    if (path.empty()) { return {}; }
    const auto caller = current_sid();
    return std::jthread([&status, caller, pipe = create_pipe(caller), token = std::make_unique<Token>(path)](std::stop_token stop) {
        while (!stop.stop_requested()) {
            try {
                Channel channel(pipe.get());
                channel.connect(stop);
                const auto challenge = nonce();
                channel.write(challenge);
                const auto request = channel.read();
                if (request.size() != 2 * digest_size || !trusted_client(pipe.get(), caller)) { fail(); }
                const auto session = challenge + request.substr(0, digest_size);
                const auto proof = token->mac("status-request-v1" + session);
                if (CRYPTO_memcmp(proof.data(), request.data() + digest_size, digest_size)) { fail(); }
                std::string body;
                {
                    std::lock_guard lock(status.mutex);
                    body = status.json;
                }
                channel.write(token->mac("status-response-v1" + session + body) + body);
                (void)channel.read(); // bounded acknowledgement before DisconnectNamedPipe
            } catch (const std::exception&) {
                // Refuse malformed requests without exposing details to the client.
            }
            DisconnectNamedPipe(pipe.get());
        }
    });
}

std::string read_status(const std::string& path) {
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
    const auto challenge = channel.read();
    if (challenge.size() != digest_size) { fail(); }
    const auto client = nonce();
    const auto session = challenge + client;
    channel.write(client + token.mac("status-request-v1" + session));
    const auto response = channel.read();
    if (response.size() <= digest_size) { fail(); }
    const auto body = response.substr(digest_size);
    const auto proof = token.mac("status-response-v1" + session + body);
    if (CRYPTO_memcmp(proof.data(), response.data(), digest_size)) { fail(); }
    channel.write("ok");
    return body;
}
} // namespace dc24h::windows
