#pragma once

#include "../connection_internal.hpp"

#include <mysql.h>
#include <errmsg.h>
#include <openssl/crypto.h>
#include "dc24h/platform/inet.hpp"
#ifndef _WIN32
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <future>
#include <limits>
#include <new>
#include <semaphore>
#include <thread>
#include <type_traits>
#include <utility>

namespace dc24h::database::connection_detail {

using Clock = std::chrono::steady_clock;

inline constexpr std::chrono::milliseconds stop_poll_interval{50};

void close_session(MYSQL* handle) noexcept;
using Session = std::unique_ptr<MYSQL, decltype(&close_session)>;

enum class DeferredShape { none, rows, unknown };

std::uint64_t thread_identity() noexcept;
bool uncertain(Operation operation) noexcept;
Error native_error(unsigned int code, const char* state, Operation operation);
void check_parameters(std::string_view sql, const Parameters& parameters);
Parameters text_parameters(const std::vector<std::string>& values);
bool transactional_sql(std::string_view sql) noexcept;
DeferredShape deferred_shape(std::string_view sql, bool backslash_escapes) noexcept;

} // namespace dc24h::database::connection_detail
