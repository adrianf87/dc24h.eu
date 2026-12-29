#include "dc24h/hublist/registration.hpp"
#include "dc24h/adc/hublist.hpp"
#include "dc24h/adc/serializer.hpp"
#include "dc24h/platform/inet.hpp"

#include <algorithm>
#include <chrono>
#include <curl/curl.h>
#ifndef _WIN32
#include <cerrno>
#include <poll.h>
#include <sys/socket.h>
#endif
#include <utility>

namespace dc24h::hublist {
namespace {
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

bool public_address(const curl_sockaddr& endpoint) noexcept {
    if (endpoint.family == AF_INET && endpoint.addrlen >= sizeof(sockaddr_in)) {
        const auto address = ntohl(reinterpret_cast<const sockaddr_in*>(&endpoint.addr)->sin_addr.s_addr);
        const auto high = address >> 24;
        const auto second = (address >> 16) & 255U;
        const auto prefix = address >> 8;
        return high != 0 && high != 10 && high != 127 && high < 224 &&
            !(high == 100 && second >= 64 && second <= 127) &&
            !(high == 169 && second == 254) && !(high == 172 && second >= 16 && second <= 31) &&
            !(high == 192 && second == 168) && !(high == 198 && (second == 18 || second == 19)) &&
            prefix != 0xc00000 && prefix != 0xc00002 && prefix != 0xc63364 && prefix != 0xcb0071;
    }
    if (endpoint.family == AF_INET6 && endpoint.addrlen >= sizeof(sockaddr_in6)) {
        const auto* bytes = reinterpret_cast<const sockaddr_in6*>(&endpoint.addr)->sin6_addr.s6_addr;
        return (bytes[0] & 0xe0U) == 0x20U && !(bytes[0] == 0x20 && bytes[1] == 0x02) &&
            !(bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x0d && bytes[3] == 0xb8);
    }
    return false;
}

curl_socket_t open_public_socket(void*, curlsocktype purpose, curl_sockaddr* endpoint) noexcept {
    if (purpose != CURLSOCKTYPE_IPCXN || !public_address(*endpoint)) { return CURL_SOCKET_BAD; }
#ifdef _WIN32
    return WSASocketW(endpoint->family, endpoint->socktype, endpoint->protocol, nullptr, 0,
        WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
#else
    return ::socket(endpoint->family, endpoint->socktype | SOCK_CLOEXEC, endpoint->protocol);
#endif
}

bool wait_socket(CURL* curl, short events, Clock::time_point deadline, std::stop_token stop) noexcept {
    curl_socket_t socket = CURL_SOCKET_BAD;
    if (curl_easy_getinfo(curl, CURLINFO_ACTIVESOCKET, &socket) != CURLE_OK || socket == CURL_SOCKET_BAD) {
        return false;
    }
    while (!stop.stop_requested()) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now());
        if (remaining <= 0ms) { return false; }
        const auto timeout = static_cast<int>(std::min(remaining, 100ms).count());
#ifdef _WIN32
        WSAPOLLFD poller{socket, events, 0};
        const auto result = WSAPoll(&poller, 1, timeout);
        if (result == SOCKET_ERROR && WSAGetLastError() != WSAEINTR) { return false; }
#else
        pollfd poller{socket, events, 0};
        const auto result = ::poll(&poller, 1, timeout);
        if (result < 0 && errno != EINTR) { return false; }
#endif
        if (result > 0) { return (poller.revents & events) != 0; }
    }
    return false;
}

bool send_wire(CURL* curl, std::string_view bytes, Clock::time_point deadline, std::stop_token stop) {
    while (!bytes.empty() && !stop.stop_requested() && Clock::now() < deadline) {
        std::size_t written{};
        const auto result = curl_easy_send(curl, bytes.data(), bytes.size(), &written);
        if (result == CURLE_OK && written) { bytes.remove_prefix(written); }
        else if (result != CURLE_AGAIN || !wait_socket(curl, POLLOUT, deadline, stop)) { return false; }
    }
    return bytes.empty();
}

bool accepts_ping(CURL* curl, Clock::time_point deadline, std::stop_token stop) {
    std::string line;
    char buffer[1024];
    while (line.size() < 4096 && !stop.stop_requested() && Clock::now() < deadline) {
        std::size_t count{};
        const auto result = curl_easy_recv(curl, buffer, sizeof(buffer), &count);
        if (result == CURLE_AGAIN && wait_socket(curl, POLLIN, deadline, stop)) { continue; }
        if (result != CURLE_OK || count == 0) { return false; }
        line.append(buffer, count);
        const auto end = line.find('\n');
        if (end == std::string::npos) { continue; }
        if (end >= 4096) { return false; }
        const auto parsed = adc::parse_line(std::string_view(line).substr(0, end));
        const auto* reply = std::get_if<adc::Message>(&parsed);
        if (!reply || reply->type != adc::MessageType::info || reply->kind != adc::Command::sup) { return false; }
        bool base = false;
        bool ping = false;
        for (const auto& parameter : reply->parameters) {
            if (parameter == "ADBASE" || parameter == "RMBASE") { base = parameter == "ADBASE"; }
            if (parameter == "ADPING" || parameter == "RMPING") { ping = parameter == "ADPING"; }
        }
        return base && ping;
    }
    return false;
}

std::string transport_url(const Url& target) {
    std::string result(target.secure() ? "https://" : "http://");
    result.append(target.authority);
    if (target.native()) {
        const bool has_port = target.authority.starts_with('[') ? !target.authority.ends_with(']') :
            target.authority.find(':') != std::string_view::npos;
        if (!has_port) { result += ":1511"; }
        result += '/';
    } else {
        result.append(target.path.empty() ? "/register" : target.path);
    }
    return result;
}

struct CurlRuntime {
    bool ready = curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK;
    ~CurlRuntime() { if (ready) { curl_global_cleanup(); } }
};

std::string_view announce(const std::string& address, const Settings& settings, const hub::Profile& profile,
    const Statistics& statistics, std::stop_token stop) {
    const auto target = parse_url(address);
    if (!target || stop.stop_requested()) { return "unavailable"; }
    static const CurlRuntime runtime;
    if (!runtime.ready) { return "unavailable"; }
    const std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> curl(curl_easy_init(), curl_easy_cleanup);
    if (!curl) { return "unavailable"; }
    const auto url = transport_url(*target);
    const auto wire = adc::serialize(adc::hublist_information(profile, settings, statistics,
        target->native() ? adc::MessageType::hub : adc::MessageType::info));
    const auto* bytes = std::get_if<std::string>(&wire);
    if (!bytes) { return "unavailable"; }
    curl_easy_setopt(curl.get(), CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl.get(), CURLOPT_PROXY, "");
    curl_easy_setopt(curl.get(), CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl.get(), CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl.get(), CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_1_1);
    curl_easy_setopt(curl.get(), CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl.get(), CURLOPT_SSL_VERIFYHOST, 2L);
#ifdef _WIN32
    if (curl_easy_setopt(curl.get(), CURLOPT_SSL_OPTIONS, static_cast<long>(CURLSSLOPT_NATIVE_CA)) != CURLE_OK) {
        return "unavailable";
    }
#endif
    curl_easy_setopt(curl.get(), CURLOPT_CONNECTTIMEOUT_MS, 3000L);
    curl_easy_setopt(curl.get(), CURLOPT_TIMEOUT_MS, 5000L);
    curl_easy_setopt(curl.get(), CURLOPT_OPENSOCKETFUNCTION, &open_public_socket);
    curl_easy_setopt(curl.get(), CURLOPT_NOPROGRESS, 0L);
    curl_easy_setopt(curl.get(), CURLOPT_XFERINFODATA, &stop);
    curl_easy_setopt(curl.get(), CURLOPT_XFERINFOFUNCTION,
        +[](void* context, curl_off_t, curl_off_t, curl_off_t, curl_off_t) -> int {
            return static_cast<std::stop_token*>(context)->stop_requested() ? 1 : 0;
        });
    if (target->native()) {
        curl_easy_setopt(curl.get(), CURLOPT_CONNECT_ONLY, 1L);
        curl_easy_setopt(curl.get(), CURLOPT_SSL_ENABLE_ALPN, 0L);
        if (curl_easy_perform(curl.get()) != CURLE_OK) { return "unavailable"; }
        const auto deadline = Clock::now() + 3s;
        if (!send_wire(curl.get(), "HSUP ADBASE ADTIGR ADPING\n", deadline, stop)) { return "unavailable"; }
        if (!accepts_ping(curl.get(), deadline, stop)) { return "protocol_error"; }
        return send_wire(curl.get(), *bytes, deadline, stop) ? "sent" : "unavailable";
    }
    const std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> headers(
        curl_slist_append(nullptr, "Content-Type: text/plain"), curl_slist_free_all);
    if (!headers) { return "unavailable"; }
    curl_easy_setopt(curl.get(), CURLOPT_HTTPHEADER, headers.get());
    curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDS, bytes->data());
    curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDSIZE, static_cast<long>(bytes->size()));
    std::size_t response_size{};
    curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &response_size);
    curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION,
        +[](char*, std::size_t size, std::size_t count, void* context) -> std::size_t {
            auto& total = *static_cast<std::size_t*>(context);
            const auto chunk = size * count;
            if (chunk > 4096U - total) { return 0; }
            total += chunk;
            return chunk;
        });
    if (curl_easy_perform(curl.get()) != CURLE_OK) { return "unavailable"; }
    long status{};
    if (curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &status) != CURLE_OK) { return "unavailable"; }
    return status >= 200 && status < 300 ? "accepted" : "rejected";
}
}

Registrar::Registrar(ReadSettings settings, ReadProfile profile, ReadStatistics statistics,
    std::function<bool()> ready, ReportAttempt report)
    : worker_([this, settings = std::move(settings), profile = std::move(profile),
                  statistics = std::move(statistics), ready = std::move(ready), report = std::move(report)](std::stop_token stop) {
        std::shared_ptr<const Settings> active;
        auto due = Clock::time_point::max();
        while (!stop.stop_requested()) {
            try {
                const auto current = settings();
                if (current != active) {
                    active = current;
                    due = Clock::time_point::max();
                    if (active && active->registers()) {
                        due = Clock::now() + std::chrono::seconds(
                            active->register_on_startup ? 0 : active->registration_interval);
                    }
                }
                if (Clock::now() >= due && ready()) {
                    const auto snapshot = statistics(active);
                    if (!snapshot) {
                        std::this_thread::sleep_for(250ms);
                        continue;
                    }
                    auto result = std::make_shared<RegistrationStatus>();
                    result->settings = active;
                    result->attempted_at = std::chrono::duration_cast<std::chrono::seconds>(
                        std::chrono::system_clock::now().time_since_epoch()).count();
                    const auto identity = profile();
                    for (const auto& target : active->targets()) {
                        if (stop.stop_requested() || settings() != active || !ready()) { break; }
                        const auto outcome = announce(target, *active, *identity, *snapshot, stop);
                        result->attempts.push_back({target, outcome});
                        if (report) { report(result->attempts.size(), outcome); }
                    }
                    std::shared_ptr<const RegistrationStatus> published = std::move(result);
                    std::atomic_store(&status_, std::move(published));
                    due = Clock::now() + std::chrono::seconds(active->registration_interval);
                }
            } catch (const std::exception&) {
                due = Clock::now() + std::chrono::seconds(active ? active->registration_interval : max_interval);
            }
            if (!stop.stop_requested()) { std::this_thread::sleep_for(250ms); }
        }
    }) {}

std::shared_ptr<const RegistrationStatus> Registrar::status() const noexcept {
    return std::atomic_load(&status_);
}
}
