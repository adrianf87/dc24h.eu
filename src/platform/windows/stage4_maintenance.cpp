#include "stage4_maintenance.hpp"

#include "private_pipe.hpp"
#include "stage4_maintenance_audit.hpp"
#include "stage4_pipe.hpp"
#include "dc24h/api/http.hpp"
#include "../../operations/stage4/maxminddb.hpp"

#include <algorithm>
#include <array>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <mutex>
#include <openssl/crypto.h>

namespace dc24h::windows::maintenance {
namespace {
namespace fs = std::filesystem;
namespace maxmind = dc24h::stage4::maxmind;
using private_pipe::Channel;
using private_pipe::Token;
using private_pipe::digest_size;
using nlohmann::json;

constexpr std::array names = {"maxmind.status", "maxmind.install", "maxmind.configure",
    "certificates.status", "certificates.set", "renewal.status", "renewal.enable", "renewal.disable", "renewal.check", "renewal.run",
    "service.status", "service.start", "service.stop", "service.restart", "configuration.read", "configuration.validate",
    "configuration.write", "configuration.restore"};
constexpr wchar_t endpoint[] = LR"(\\.\pipe\dc24h-stage4-maintenance-v1)";
constexpr DWORD chunk_size = 64U << 10;
constexpr DWORD maximum = chunk_size + digest_size;
constexpr DWORD io_timeout = 8000;
constexpr DWORD upload_timeout = 150'000;
constexpr DWORD response_timeout = 190000;

DWORD upload_time_left(ULONGLONG deadline) {
    const auto now = GetTickCount64();
    if (now >= deadline) { throw Error(408, "upload_interrupted"); }
    return static_cast<DWORD>(deadline - now);
}

fs::path program_data() {
    const auto* path = _wgetenv(L"ProgramData");
    if (!path || !*path) { throw std::runtime_error("Missing Windows ProgramData"); }
    return path;
}

class MaintenanceLock final {
public:
    MaintenanceLock() {
        mutex_.reset(CreateMutexW(nullptr, FALSE, L"Global\\dc24h-install-v1"));
        if (!mutex_) { throw Error(503, "maxminddb_unavailable"); }
        const auto result = WaitForSingleObject(mutex_.get(), 0);
        if (result == WAIT_ABANDONED) {
            (void)ReleaseMutex(mutex_.get());
            throw Error(503, "maxminddb_unavailable");
        }
        if (result != WAIT_OBJECT_0) { throw Error(409, "maxminddb_busy"); }
    }
    ~MaintenanceLock() { (void)ReleaseMutex(mutex_.get()); }

private:
    Handle mutex_;
};

struct Header {
    json fields;
    std::string operation;
    std::string digest;
    std::size_t upload{};
};

Header parse(std::string_view wire) {
    if (wire.empty() || wire.size() > header_limit || wire.find_first_of("\r\n\0", 0, 3) != wire.npos) {
        throw Error(400, "bad_request");
    }
    auto fields = json::parse(wire, nullptr, false);
    if (!fields.is_object() || !fields.contains("operation") || !fields["operation"].is_string() ||
        !fields.contains("session_digest") || !fields["session_digest"].is_string() || fields.size() > 12) {
        throw Error(400, "bad_request");
    }
    auto operation = fields["operation"].get<std::string>();
    auto digest = fields["session_digest"].get<std::string>();
    if (!std::ranges::any_of(names, [&](std::string_view value) { return value == operation; }) || digest.size() != 64 ||
        digest.find_first_not_of("0123456789abcdef") != digest.npos) { throw Error(400, "bad_request"); }
    std::size_t upload{};
    if (operation == "maxmind.install") {
        if (fields.size() != 3 || !fields.contains("length") || !fields["length"].is_number_unsigned()) {
            throw Error(400, "invalid_archives");
        }
        upload = fields["length"].get<std::size_t>();
        if (upload > maxmind::upload_bytes) { throw Error(413, "upload_too_large"); }
        if (upload <= maxmind::frame_header_bytes) { throw Error(400, "invalid_archives"); }
    } else if (fields.contains("length")) { throw Error(400, "bad_request"); }
    fields.erase("session_digest");
    return Header{std::move(fields), std::move(operation), std::move(digest), upload};
}

bool read_only(std::string_view operation) noexcept {
    return operation.ends_with(".status") || operation == "configuration.read" || operation == "renewal.check";
}

void authorize(const fs::path& path, const PipeTokenPrincipals& principals, std::string_view digest, bool owner) {
    const auto operation = owner ? "maintenance.write" : "maintenance.status";
    const auto body = std::string("operation=") + operation + "&session_digest=" + std::string(digest);
    const auto wire = "POST /api/v1/stage4/admin HTTP/1.1\r\nHost: localhost\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " + std::to_string(body.size()) +
        "\r\nConnection: close\r\n\r\n" + body;
    std::string response;
    try { response = stage4_api_request(utf8(path.native()), principals, wire); }
    catch (const std::exception&) { throw Error(503, "not_ready_or_unavailable"); }
    if (response.starts_with("HTTP/1.1 401 ")) { throw Error(401, "unauthorized"); }
    if (response.starts_with("HTTP/1.1 403 ")) { throw Error(403, "forbidden"); }
    const auto begin = response.find("\r\n\r\n");
    if (!response.starts_with("HTTP/1.1 200 ") || begin == response.npos ||
        json::parse(response.substr(begin + 4), nullptr, false) != json{{"authorized", true}}) {
        throw Error(503, "not_ready_or_unavailable");
    }
}

bool matches(const std::string& proof, std::string_view actual) noexcept {
    return actual.size() == digest_size && CRYPTO_memcmp(proof.data(), actual.data(), digest_size) == 0;
}

void send(Channel& channel, const Token& token, std::string_view domain, std::string_view session, std::string_view bytes,
          DWORD timeout = private_pipe::operation_timeout) {
    auto message = token.mac(domain, session, bytes);
    private_pipe::Erase erase{message};
    message.append(bytes);
    channel.write(message, timeout);
}

std::string receive(Channel& channel, const Token& token, std::string_view domain, std::string_view session,
                    DWORD bound, DWORD timeout = io_timeout) {
    auto message = channel.read(bound + digest_size, timeout);
    private_pipe::Erase erase{message};
    if (message.size() < digest_size) { private_pipe::fail(); }
    const auto bytes = std::string_view(message).substr(digest_size);
    if (!matches(token.mac(domain, session, bytes), std::string_view(message).substr(0, digest_size))) { private_pipe::fail(); }
    return std::string(bytes);
}

json envelope(unsigned status, const char* error) { return {{"status", status}, {"body", {{"error", error}}}}; }
json success(json body) { return {{"status", 200}, {"body", std::move(body)}}; }

json audit_request(const fs::path& token, const PipeTokenPrincipals& principals, std::string fields, bool finishing) {
    private_pipe::Erase erase{fields};
    const auto unavailable = finishing ? "outcome_unknown" : "audit_unavailable";
    std::string response;
    try { response = stage4_maintenance_audit_request(utf8(token.native()), principals, fields); }
    catch (const std::exception&) { throw Error(503, unavailable); }
    if (response.starts_with("HTTP/1.1 401 ")) { throw Error(401, "unauthorized"); }
    if (response.starts_with("HTTP/1.1 403 ")) { throw Error(403, "forbidden"); }
    const auto start = response.find("\r\n\r\n");
    if (!response.starts_with("HTTP/1.1 200 ") || start == response.npos) { throw Error(503, unavailable); }
    auto answer = json::parse(response.substr(start + 4), nullptr, false);
    if (!answer.is_object()) { throw Error(503, unavailable); }
    return answer;
}

json audited_operation(Header header, std::string_view action, const fs::path& token,
                       const PipeTokenPrincipals& principals, std::stop_token stop) {
    private_pipe::Erase clear_digest{header.digest};
    const auto intent = audit_request(token, principals, "operation=begin&action=" + std::string(action) +
        "&session_digest=" + header.digest, false);
    const auto identifier = [&](const char* name) {
        const auto found = intent.find(name);
        if (found == intent.end() || !found->is_string()) { throw Error(503, "audit_unavailable"); }
        const auto value = found->get<std::string>();
        if (value.empty() || value.front() == '0' || value.size() > 19 ||
            value.find_first_not_of("0123456789") != value.npos) { throw Error(503, "audit_unavailable"); }
        return value;
    };
    const auto event = identifier("event"), actor = identifier("actor");
    auto result = host_operation(std::move(header.fields), stop);
    const auto status = result["status"].get<unsigned>();
    if (status == 200 || (status >= 400 && status < 500)) {
        const auto confirmed = audit_request(token, principals, "operation=finish&action=" + std::string(action) +
            "&event=" + event + "&actor=" + actor + "&outcome=" + (status == 200 ? "succeeded" : "failed"), true);
        if (confirmed != json{{"recorded", true}}) { throw Error(503, "outcome_unknown"); }
    }
    return result;
}

maxmind::Fields settings(const json& fields) {
    if (!fields.contains("action") || !fields["action"].is_string()) { throw Error(400, "invalid_maxminddb_settings"); }
    const auto action = fields["action"].get<std::string>();
    if ((action == "check" || action == "disable") && fields.size() == 2) { return {{"action", action}}; }
    if (action == "save" && fields.size() == 4 && fields.contains("account_id") && fields["account_id"].is_string() &&
        fields.contains("license_key") && fields["license_key"].is_string()) {
        return {{"action", action}, {"account_id", fields["account_id"].get<std::string>()},
            {"license_key", fields["license_key"].get<std::string>()}};
    }
    throw Error(400, "invalid_maxminddb_settings");
}

json operation(Channel& channel, const Token& token, std::string_view session, Header header,
               maxmind::Databases& databases, const std::function<void(bool)>& auth, std::stop_token stop) {
    const auto& route = header.operation;
    auth(!read_only(route));
    if (route == "maxmind.status") {
        if (header.fields.size() != 1) { throw Error(400, "bad_request"); }
        return success(databases.status());
    }
    if (route == "maxmind.configure") {
        const MaintenanceLock lock;
        auto values = settings(header.fields);
        if (const auto key = values.find("license_key"); key != values.end()) {
            private_pipe::Erase clear{key->second};
            private_pipe::Erase clear_header{header.fields["license_key"].get_ref<std::string&>()};
            return success(databases.configure(values));
        }
        return success(databases.configure(values));
    }
    if (route == "maxmind.install") {
        const MaintenanceLock lock;
        std::size_t sequence{}, position{}, transferred{};
        std::string bytes;
        private_pipe::Erase erase{bytes};
        ULONGLONG deadline{};
        const auto read = [&](std::span<char> buffer) {
            if (!deadline) {
                // Staging is ready to receive the body once the installer requests bytes.
                send(channel, token, "maint-continue-v1", session, "");
                deadline = GetTickCount64() + upload_timeout;
            }
            const auto time_left = upload_time_left(deadline);
            if (position == bytes.size()) {
                OPENSSL_cleanse(bytes.data(), bytes.size());
                bytes = receive(channel, token, "maint-chunk-v1-" + std::to_string(sequence++), session, chunk_size,
                                std::min(time_left, io_timeout));
                if (bytes.empty()) { throw Error(400, "invalid_archives"); }
                position = 0;
            }
            const auto count = std::min(buffer.size(), bytes.size() - position);
            std::copy_n(bytes.data() + position, count, buffer.data());
            position += count;
            transferred += count;
            if (transferred == header.upload) {
                if (position != bytes.size() || !receive(channel, token, "maint-upload-end-v1", session, 0,
                                                        std::min(upload_time_left(deadline), io_timeout)).empty()) {
                    throw Error(400, "invalid_archives");
                }
                (void)upload_time_left(deadline);
            }
            return count;
        };
        return success(databases.install(read, header.upload, [&] {
            if (stop.stop_requested()) { throw Error(503, "outcome_unknown"); }
            auth(true);
        }));
    }
    return host_operation(std::move(header.fields), stop);
}

void serve_request(HANDLE pipe, Channel& channel, const PipeTokenPrincipals& principals, const Token& token,
                   const PipeTokenPrincipals& account, const fs::path& account_token, maxmind::Databases& databases,
                   std::stop_token stop) {
    using namespace private_pipe;
    const auto challenge = nonce();
    channel.write(challenge);
    const auto greeting = channel.read(2 * digest_size);
    if (greeting.size() != 2 * digest_size || !trusted_client(pipe, principals)) { fail(); }
    const auto session = challenge + greeting.substr(0, digest_size);
    if (!matches(token.mac("maint-client-v1", session), std::string_view(greeting).substr(digest_size))) { fail(); }
    channel.write(token.mac("maint-server-v1", session));
    auto wire = receive(channel, token, "maint-request-v1", session, header_limit);
    Erase erase{wire};
    json result;
    try {
        auto header = parse(wire);
        const auto action = audit_action(header.operation);
        if (!action.empty()) {
            result = audited_operation(std::move(header), action, account_token.parent_path() / "maintenance-audit.token",
                {L"S-1-5-18", account.authority}, stop);
        } else {
            auto digest = header.digest;
            Erase clear_digest{digest};
            result = operation(channel, token, session, std::move(header), databases, [&](bool owner) {
                authorize(account_token, account, digest, owner);
            }, stop);
        }
    } catch (const Error& error) { result = envelope(error.status, error.what()); }
    catch (const maxmind::Error& error) { result = envelope(error.status, error.what()); }
    catch (const std::exception&) { result = envelope(503, "outcome_unknown"); }
    const auto bytes = result.dump();
    if (bytes.size() > chunk_size) { fail(); }
    send(channel, token, "maint-response-v1", session, bytes);
    (void)channel.read(2);
}

std::string handle_adc_owner(std::string_view wire, std::stop_token stop) {
    constexpr std::array allowed = {"certificates.status", "certificates.set", "renewal.status", "renewal.enable", "renewal.disable"};
    auto body = json::parse(wire, nullptr, false);
    if (!body.is_object() || !body.contains("operation") || !body["operation"].is_string()) {
        return api::response(400, R"({"error":"bad_request"})");
    }
    const auto& operation = body["operation"].get_ref<const std::string&>();
    if (!std::ranges::any_of(allowed, [&](std::string_view action) { return action == operation; })) {
        return api::response(400, R"({"error":"bad_request"})");
    }
    try {
        const auto result = host_operation(std::move(body), stop);
        return api::response(result["status"].get<unsigned>(), result["body"].dump());
    } catch (const std::exception&) {
        return api::response(503, R"({"error":"outcome_unknown"})");
    }
}
} // namespace

void serve(std::stop_token stop, void (*ready)()) {
    if (current_sid() != L"S-1-5-18") { throw std::runtime_error("Run maintenance through its system service"); }
    const auto gateway = private_pipe::lookup_service_sid(L"NT SERVICE\\dc24h-webadmin");
    const PipeTokenPrincipals principals{L"S-1-5-18", gateway};
    const PipeTokenPrincipals account{private_pipe::lookup_service_sid(L"NT SERVICE\\dc24h-stage4"), gateway};
    const auto shared = program_data() / "dc24h-stage4-shared";
    const auto account_token = shared / "account.token";
    const auto credential = utf8((shared / "maintenance.token").native());
    const auto pipe = private_pipe::create(endpoint, maximum, principals);
    maxmind::Databases databases(program_data() / "dc24h" / "maxminddb");
    const Token startup(credential, &principals);
    auto adc = start_stage4_adc_maintenance_api([stop](const api::Request& request) {
        return handle_adc_owner(request.body, stop);
    });
    std::jthread scheduled([&](std::stop_token canceled) {
        while (!canceled.stop_requested()) {
            try {
                const MaintenanceLock lock;
                databases.check_updates(canceled);
            } catch (const std::exception&) {}
            std::condition_variable_any wake;
            std::mutex mutex;
            std::unique_lock lock(mutex);
            wake.wait_for(lock, canceled, std::chrono::seconds(30), [] { return false; });
        }
    });
    ready();
    while (!stop.stop_requested()) {
        try {
            Channel channel(pipe.get(), maximum, stop);
            channel.connect();
            const Token token(credential, &principals);
            serve_request(pipe.get(), channel, principals, token, account, account_token, databases, stop);
        } catch (const std::exception&) {}
        DisconnectNamedPipe(pipe.get());
    }
}

std::string request(const std::string& token_path, std::string_view wire) {
    const auto header = parse(wire);
    const PipeTokenPrincipals principals{L"S-1-5-18", private_pipe::lookup_service_sid(L"NT SERVICE\\dc24h-webadmin")};
    const Token token(token_path, &principals);
    const auto pipe = private_pipe::open(endpoint);
    Channel channel(pipe.get(), maximum);
    const auto challenge = channel.read(digest_size);
    if (challenge.size() != digest_size) { private_pipe::fail(); }
    const auto client = private_pipe::nonce();
    const auto session = challenge + client;
    channel.write(client + token.mac("maint-client-v1", session));
    if (!matches(token.mac("maint-server-v1", session), channel.read(digest_size))) { private_pipe::fail(); }
    send(channel, token, "maint-request-v1", session, wire);
    if (header.upload) {
        auto message = channel.read(maximum, response_timeout);
        private_pipe::Erase erase{message};
        if (message.size() == digest_size && matches(token.mac("maint-continue-v1", session), message)) {
            std::array<char, chunk_size> bytes{};
            std::size_t sequence{};
            const auto deadline = GetTickCount64() + upload_timeout;
            for (auto remaining = header.upload; remaining;) {
                const auto received = std::fread(bytes.data(), 1, std::min(bytes.size(), remaining), stdin);
                if (!received) { private_pipe::fail(); }
                // Archive validation can pause reads while the installer finishes a frame.
                send(channel, token, "maint-chunk-v1-" + std::to_string(sequence++), session, {bytes.data(), received},
                     upload_time_left(deadline));
                remaining -= received;
            }
            if (std::fgetc(stdin) != EOF || std::ferror(stdin)) { private_pipe::fail(); }
            send(channel, token, "maint-upload-end-v1", session, "", upload_time_left(deadline));
        } else {
            if (message.size() < digest_size) { private_pipe::fail(); }
            const auto body = std::string_view(message).substr(digest_size);
            if (!matches(token.mac("maint-response-v1", session, body), std::string_view(message).substr(0, digest_size))) {
                private_pipe::fail();
            }
            channel.write("ok");
            return std::string(body);
        }
    }
    auto body = receive(channel, token, "maint-response-v1", session, chunk_size, response_timeout);
    channel.write("ok");
    return body;
}
} // namespace dc24h::windows::maintenance
