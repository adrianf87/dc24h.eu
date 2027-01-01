#pragma once

#include "internal.hpp"

namespace dc24h::network {

// Borrows the owner-thread state in run(); never owns or outlives its sockets.
struct TcpServer::Reactor {
    using Clock = tcp_detail::Clock;

    TcpServer& server;
    tcp_detail::Fd& epoll;
    std::vector<tcp_detail::Fd>& listeners;
    tcp_detail::Connections& connections;
    std::vector<bool>& secure_listeners;
    const std::size_t listener_count;
    std::shared_ptr<const LiveSettings>& active_settings;
    std::shared_ptr<const bans::Directory>& current_bans;
    tcp_detail::ClientQueue& modified;
    tcp_detail::ClientQueue& buffered;
    tcp_detail::Deadlines& deadlines;
    adc::LoginHub& login;
    security::PeerLimiter& peer_limiter;
    security::TokenBucket& accept_budget;
    security::TokenBucket& tls_start_budget;
    security::TokenBucket& parser_budget;
    std::array<std::uint64_t, static_cast<std::size_t>(adcs::IoError::count)>& tls_errors;
    std::uint64_t& tls_handshake_rejections;
    std::uint64_t& tls_unacknowledged_shutdowns;
    users::SessionIds& session_ids;
    tcp_detail::Clock::time_point& resume_accepting;
    users::CapacityAdmission& admission_capacity;
    std::size_t& next_listener;
    std::optional<tcp_detail::Clock::time_point>& drain_deadline;

    Statistics totals{};
    std::uint64_t published_presence_revision{};
    Clock::time_point next_descriptor_sample{};

    enum class Warning { invalid_frame, connection_limit, idle, tls_failure, handshake_timeout, peer_io, admission_quota,
        tls_handshake_limit, frame_quota, partial_frame, login_timeout, output_timeout, negotiation_limit, identity_limit,
        authentication_limit, session_id_limit, session_limit, tcp_protection, admission_memory, parser_memory,
        accept_rate, tls_rate, history_full, input_rate, parser_work, count };
    std::array<std::optional<Clock::time_point>, static_cast<std::size_t>(Warning::count)> last_warnings{};

    using Event = tcp_detail::Event;
    using Cause = tcp_detail::Cause;
    using Connection = tcp_detail::Connection;
    using Iterator = tcp_detail::Connections::iterator;
    using EventBatch = std::array<epoll_event, tcp_detail::epoll_batch + tcp_detail::tls_batch>;
    using ListenerEvents = std::array<std::uint32_t, tcp_detail::max_listeners>;

    bool processing() const;
    void warn_once(Warning category, std::string_view message);
    void note_tls_error(Connection& connection, const adcs::IoResult& result);
    void remove_listener_watch(std::size_t index);
    std::uint64_t pause_listeners(Clock::time_point until, users::AdmissionPause cause);
    void pause_accepting(std::string_view reason, int error);
    void rearm_listeners();
    void log_peer(std::string_view event, std::uint64_t id, const Connection& connection,
                  std::optional<Cause> transport_cause = {}) noexcept;
    void disconnect(Iterator iterator, Cause cause, std::optional<Event> diagnostic = {});
    void count_security_close(Connection& connection);
    void begin_close(Iterator iterator, adc::CloseReason reason, Clock::time_point now);
    tcp_detail::ClientDeadlines client_deadlines(const users::Session& session, const Connection& connection);
    bool expire(Iterator iterator, Clock::time_point now);
    bool finish_terminal_close(Iterator iterator, std::optional<std::uint32_t> readiness);
    void refresh_client(Iterator entry, Clock::time_point now);
    void publish_statistics(std::optional<Clock::time_point> work_started, bool wait_for_readers = false) noexcept;
    void update_access_policy();
    void update_live_settings();
    void update_running_hub();
    void admit_client(tcp_detail::Fd& client, const sockaddr_storage& remote, bool secure);
    void process_events(const EventBatch& events, int ready_count, ListenerEvents& listener_events);
    void accept_ready(const ListenerEvents& listener_events);
    void record_frame(Iterator found, std::uint64_t token, std::size_t frame_input_bytes, const adc::ParseResult& result);
    void close_on_tls_notify(Iterator found);
    // Returns true if deadline handling removed the client.
    bool flush_output(Iterator found, std::uint64_t token, const epoll_event& event, bool trace,
                      std::optional<Cause>& failure, int budget = 8);
    void read_input(Iterator found, std::uint64_t token, bool readable, bool write_blocks_read,
                    std::optional<Cause>& failure, bool& removed, bool& read_budget_exhausted);
    void log_stopped();
};

} // namespace dc24h::network
