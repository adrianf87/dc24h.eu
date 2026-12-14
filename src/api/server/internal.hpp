#pragma once

#include "dc24h/api/server.hpp"
#include "dc24h/api/http.hpp"
#include "dc24h/api/webadmin.hpp"
#include "dc24h/logging/logger.hpp"
#include "dc24h/security/secret_file.hpp"
#include "dc24h/version.hpp"
#include "../unix_listener.hpp"

#include <openssl/crypto.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <filesystem>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace dc24h::api::server_detail {

using logging::JsonCategory;

using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;
using storage::FileDescriptor;
inline constexpr auto header_timeout = 500ms;
inline constexpr auto poll_interval = 100ms;
inline constexpr auto token_check_interval = 1s;

struct Peer {
    FileDescriptor fd;
    int pid;
    std::array<char, max_request_bytes + 1> input;
    std::size_t received{};
    RequestParser parser;
    Request request;
    std::string output;
    std::size_t sent{};
    const Clock::time_point accepted{Clock::now()};
    const Clock::duration handler_time_at_accept;
    Clock::time_point output_ready{};
    bool authorized{};

    Peer(FileDescriptor socket, int process_id, Clock::duration handler_time)
        : fd(std::move(socket)), pid(process_id), handler_time_at_accept(handler_time) {}
    ~Peer() {
        erase_input();
        OPENSSL_cleanse(output.data(), output.size());
    }

    void erase_input() noexcept {
        OPENSSL_cleanse(input.data(), received);
        received = 0;
        request.erase_credentials();
    }
};

struct ApiCounters {
    std::uint64_t rate_pauses{}, resource_pauses{}, uid_rejected{}, capacity_rejected{};
    std::uint64_t pre_auth_evicted{}, pre_auth_timeouts{}, authentication_rejected{};
    std::uint64_t worker_failures{}, worker_restarts{}, token_reloads{}, token_reload_failures{};
};

unsigned http_status(std::string_view reply) noexcept;
std::string_view logged_method(std::string_view method) noexcept;
std::string json_text(std::string_view text);
std::string status_json(const Snapshot& value, const ApiCounters& api);

} // namespace dc24h::api::server_detail
