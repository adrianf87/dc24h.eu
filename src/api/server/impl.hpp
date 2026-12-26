#pragma once

#include "internal.hpp"

namespace dc24h::api {
using namespace server_detail;

struct Server::Impl {
    logging::Logger& logger;
    Options options;
    StatusProvider status;
    FailureHandler failure;
    AccountHandler accounts;
    UsersProvider users;
    TlsReload tls_reload;
    AccountHandler live_kick;
    AccountHandler hub_profile;
    AccountHandler hublist;
    std::string moderation_instance;
    std::stop_token shutdown;
    std::vector<std::string_view> form_paths;
    std::array<char, 64> token{};
    bool token_available{};
    Clock::time_point next_token_check{};
    UnixListener listener;
    security::TokenBucket admission{{64, 128}};
    ApiCounters counters;
    struct CpuObservation {
        Clock::time_point at;
        std::uint64_t total_ms;
    };
    std::optional<CpuObservation> previous_cpu;
    Clock::duration handler_time{};
    bool started{};
    std::atomic<bool> failed{false};
    std::jthread worker;

    Impl(logging::Logger& log, Options config, StatusProvider provider, FailureHandler handler,
         AccountHandler account_handler, UsersProvider user_provider, TlsReload reload,
         AccountHandler kick_handler,std::string instance, AccountHandler name_handler, AccountHandler hublist_handler,
         std::stop_token stop);
    ~Impl();
    bool load_token();
    void check_token() noexcept;
    void bind_socket();
    std::string dispatch(const Request& request, int peer_pid, std::string_view& operation);
    std::string status_response();
    bool receive(Peer& peer);
    bool service(Peer& peer, short events);
    using Peers = std::vector<std::unique_ptr<Peer>>;
    void accept_peers(Peers& peers, Clock::time_point& accept_at, std::chrono::milliseconds& backoff, std::stop_token stop);
    void run(std::stop_token stop);
    void supervise(std::stop_token stop) noexcept;
};

} // namespace dc24h::api
