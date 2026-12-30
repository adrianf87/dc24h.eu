#include "reactor.hpp"

#include <sys/resource.h>

namespace dc24h::network {
using namespace tcp_detail;

bool TcpServer::Reactor::processing() const { return drain_deadline ? Clock::now() < *drain_deadline : !server.stop_.stop_requested(); }

void TcpServer::Reactor::note_reactor(std::uint64_t milliseconds) noexcept {
    server.reactor_last_ms_.store(milliseconds);
    if (milliseconds > server.reactor_max_ms_.load()) { server.reactor_max_ms_.store(milliseconds); }
    const auto samples = server.reactor_samples_.load();
    if (samples != std::numeric_limits<std::uint64_t>::max()) { server.reactor_samples_.store(samples + 1); }
}

void TcpServer::run(const std::function<void()>& ready_callback, const std::function<void()>& draining_callback) {
    if (used_.exchange(true)) { throw std::logic_error("TcpServer::run() may only be called once"); }
    if (stop_.stop_requested()) { return; }

    // Reset active on all exits, including exceptions after partially completed startup.
    struct ResetActive {
        std::atomic<std::size_t>& value;
        std::atomic<std::uint64_t>& closed;
        std::atomic<std::size_t>& online;
        ~ResetActive() {
            // RAII closes all remaining sockets on exceptional exits too.
            closed.fetch_add(value.exchange(0));
            online.store(0);
        }
    } reset{active_, closed_, online_users_};
    Fd epoll;
    std::vector<Fd> listeners;
    Connections connections;
    // On failure close admission before RAII releases any listener or client.
    struct ReactorExit {
        std::atomic<ListenerState>& listeners;
        const std::function<void()>& draining;
        int exceptions{std::uncaught_exceptions()};
        bool begun{};
        void begin() {
            begun = true;
            listeners.store(ListenerState::inactive);
            if (draining) { draining(); }
        }
        void on_failure() noexcept {
            if (!begun) {
                try { begin(); } catch (...) { /* Preserve the reactor error. */ }
            }
        }
        ~ReactorExit() {
            if (std::uncaught_exceptions() > exceptions) { on_failure(); }
            listeners.store(ListenerState::inactive);
        }
    } reactor_exit{listener_state_, draining_callback};
    epoll = Fd(::epoll_create1(EPOLL_CLOEXEC));
    if (epoll.get() == -1) { system_failure("epoll_create1"); }
    watch(epoll.get(), wake_fd_, 0, EPOLLIN);
    if (!options_.tls_listeners.empty()) {
        try {
            std::atomic_store(&tls_context_, std::make_shared<const adcs::Context>(
                options_.tls_certificate, options_.tls_private_key, options_.tls_reload_hostname, stop_.get_token()));
        } catch (...) {
            if (stop_.stop_requested()) { return; }
            throw;
        }
    }
    std::vector<bool> secure_listeners;
    std::vector<std::string> addresses;
    auto add_listener = [&](const Endpoint& endpoint, bool secure) {
        if (stop_.stop_requested()) { return; }
        socklen_t size{};
        const auto storage = socket_address(endpoint, size);
        Fd listener(::socket(storage.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
        if (listener.get() == -1) { system_failure("socket"); }
        const int enabled = 1;
        if (::setsockopt(listener.get(), SOL_SOCKET, SO_REUSEADDR, &enabled, sizeof(enabled)) == -1) {
            system_failure("setsockopt SO_REUSEADDR");
        }
        // Separate IPv4/IPv6 listeners; never silently expose an IPv4 wildcard via IPv6.
        if (storage.ss_family == AF_INET6 &&
            ::setsockopt(listener.get(), IPPROTO_IPV6, IPV6_V6ONLY, &enabled, sizeof(enabled)) == -1) {
            system_failure("setsockopt IPV6_V6ONLY");
        }
        if (::bind(listener.get(), reinterpret_cast<const sockaddr*>(&storage), size) == -1) {
            system_failure("bind TCP listener");
        }
        if (::listen(listener.get(), listen_backlog) == -1) { system_failure("listen"); }
        watch(epoll.get(), listener.get(), listeners.size() + 1, EPOLLIN);
        addresses.push_back(bound_address(listener.get()));
        listeners.push_back(std::move(listener));
        secure_listeners.push_back(secure);
    };
    for (const auto& endpoint : options_.listeners) { add_listener(endpoint, false); }
    for (const auto& endpoint : options_.tls_listeners) { add_listener(endpoint, true); }
    if (stop_.stop_requested()) { return; }
    const auto listener_count = listeners.size();
    auto active_settings = options_.current_live_settings ? options_.current_live_settings() : nullptr;
    if (!active_settings) { active_settings = std::make_shared<const LiveSettings>(options_.idle_timeout, options_.chat); }
    adc::LoginLimits login_limits;
    login_limits.anti_flood = options_.chat.flood;
    login_limits.chat = active_settings->chat_policy;
    login_limits.search = options_.search;
    login_limits.transfers = options_.transfers;
    login_limits.welcome_text = active_settings->welcome;
    login_limits.motd_text = active_settings->motd;
    login_limits.connections=options_.max_connections;
    login_limits.users=options_.users;
    login_limits.output_per_client = options_.output_per_client_bytes;
    login_limits.authentication=std::move(options_.authentication);
    login_limits.authentication_limits=options_.authentication_limits;
    auto current_bans=std::atomic_load(&pending_bans_);
    login_limits.roles=options_.roles;login_limits.bans=current_bans;
    login_limits.moderation=options_.moderation;
    auto active_profile = options_.current_hub_profile ? options_.current_hub_profile() : nullptr;
    if (active_profile) { login_limits.hub_profile = *active_profile; }
    auto active_hublist = options_.current_hublist ? options_.current_hublist() : nullptr;
    login_limits.hublist = active_hublist;
    login_limits.hub_commands = options_.hub_commands;
    login_limits.command_bot = true;
    MaxMindLocation maxmind(options_.maxmind_directory);
    login_limits.locate_user = [&maxmind](const std::string& address) { return maxmind.lookup(address); };
    ClientQueue modified, buffered;
    Deadlines deadlines;
    adc::LoginHub login(std::move(login_limits), &logger_, [&](users::SessionId id) noexcept {
        if (const auto found = connections.find(id.value()); found != connections.end()) {
            modified.push(found->second.modified);
        }
    });
    auto next_hublist_sample = Clock::time_point{};
    std::uint64_t published_presence{};
    std::optional<users::CapacityStatus> published_capacity;
    users::CapacityAdmission admission_capacity;
    auto next_descriptor_sample = Clock::time_point{};
    security::PeerLimiter peer_limiter(options_.security, std::min(options_.max_connections, login.sessions().capacity()));
    auto publish_users = [&](bool wait_for_readers = false) noexcept {
        const auto value = login.sessions().statistics();
        peak_online_users_.store(value.peak_online);
        successful_logins_.store(value.successful_logins);
        online_users_.store(value.online());
        sessions_accepted_.store(static_cast<std::uint64_t>(value.sessions.accepted));
        sessions_negotiating_.store(static_cast<std::uint64_t>(value.sessions.negotiating));
        sessions_identified_.store(static_cast<std::uint64_t>(value.sessions.identified));
        sessions_closing_.store(static_cast<std::uint64_t>(value.sessions.closing));
        sessions_closed_.store(static_cast<std::uint64_t>(value.sessions.closed));
        sessions_created_.store(value.created_sessions);
        sessions_completed_.store(value.completed_sessions);
        login_samples_.store(value.login_samples);
        login_last_ms_.store(value.login_last_ms);
        login_max_ms_.store(value.login_max_ms);
        const auto search=login.search_statistics();
        for(std::size_t i=0;i<search_statistics_.size();++i){search_statistics_[i].store(search.values[i]);}
        tracked_searches_.store(search.tracked_searches);
        const auto transfers = login.transfer_statistics();
        for(std::size_t i=0;i<transfer_statistics_.size();++i){transfer_statistics_[i].store(transfers.values[i]);}
        const auto mute=login.mute_statistics();
        for(std::size_t i=0;i<mute_statistics_.size();++i){mute_statistics_[i].store(mute.values[i]);}
        const auto kick=login.kick_statistics();
        for(std::size_t i=0;i<kick_statistics_.size();++i){kick_statistics_[i].store(kick.values[i]);}
        const auto chat = login.chat_statistics();
        for (std::size_t i = 0; i < chat_statistics_.size(); ++i) { chat_statistics_[i].store(chat.values[i]); }
        const auto revision = login.sessions().presence_revision();
        const auto now = Clock::now();
        if (now >= next_descriptor_sample) {
            rlimit limit{};
            if (::getrlimit(RLIMIT_NOFILE, &limit) == 0) {
                admission_capacity.descriptor_limit = limit.rlim_cur == RLIM_INFINITY
                    ? std::nullopt : std::optional{static_cast<std::uint64_t>(limit.rlim_cur)};
            }
            next_descriptor_sample = now + std::chrono::seconds(1);
        }
        auto capacity = login.capacity_status(now, peer_limiter, !options_.tls_listeners.empty());
        capacity.admission = admission_capacity;
        if (revision != published_presence || capacity != published_capacity) {
            std::optional<users::PresenceDirectory> directory;
            if (revision != published_presence) { login.sessions().export_presence(directory.emplace()); }
            std::unique_lock lock(user_snapshot_mu_, std::defer_lock);
            if (wait_for_readers) { lock.lock(); }
            else { (void)lock.try_lock(); }
            if (lock.owns_lock()) {
                if (directory) {
                    presence_ = *directory;
                    published_presence = revision;
                }
                user_capacity_status_ = capacity;
                published_capacity = capacity;
            }
        }
        observed_at_.store(Clock::now(), std::memory_order_relaxed);
        observed_unix_ms_.store(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count(), std::memory_order_release);
    };
    security::TokenBucket accept_budget(options_.security.accept_attempts);
    security::TokenBucket tls_start_budget(options_.security.tls_starts);
    security::TokenBucket parser_budget(options_.security.parser_work);
    const auto publish_peer_history = [&] {
        tracked_ips_.store(peer_limiter.tracked_peers());
        tracked_ipv6_64_.store(peer_limiter.tracked_ipv6_64());
        tracked_ipv6_48_.store(peer_limiter.tracked_ipv6_48());
    };
    std::array<std::uint64_t, static_cast<std::size_t>(adcs::IoError::count)> tls_errors{};
    std::uint64_t tls_handshake_rejections{}, tls_unacknowledged_shutdowns{};
    users::SessionIds session_ids(static_cast<std::uint64_t>(listeners.size()+1));

    std::array<epoll_event, epoll_batch + tls_batch> events{};
    Clock::time_point resume_accepting{};
    std::size_t next_listener{};
    std::optional<Clock::time_point> drain_deadline;

    Reactor reactor{*this, epoll, listeners, connections, secure_listeners, listener_count,
        active_settings, current_bans, modified, buffered, deadlines, login, peer_limiter,
        accept_budget, tls_start_budget, parser_budget, tls_errors, tls_handshake_rejections,
        tls_unacknowledged_shutdowns, session_ids, resume_accepting, admission_capacity, next_listener,
        drain_deadline};
    const auto apply_live_policies = [&] {
        // Account refresh must use the current profile when a cap or share limit changes too.
        if (options_.current_hub_profile) {
            auto profile = options_.current_hub_profile();
            if (profile && profile != active_profile) {
                login.update_hub_profile(*profile);
                active_profile = std::move(profile);
            }
        }
        reactor.update_access_policy();
    };

    const auto abort_reactor = [&]() noexcept {
        reactor_exit.on_failure();
        listeners.clear();
        admission_capacity.paused.reset();
        try {
            while (!connections.empty()) { reactor.disconnect(connections.begin(), Cause::internal_error); }
        } catch (...) { /* Keep the original error if a cleanup invariant failed. */ }
        publish_peer_history();
        publish_users(true);
    };
    struct CloseOnFailure {
        const decltype(abort_reactor)& abort;
        int exceptions{std::uncaught_exceptions()};
        ~CloseOnFailure() {
            if (std::uncaught_exceptions() > exceptions) { abort(); }
        }
    } close_on_failure{abort_reactor};

    std::optional<Clock::time_point> busy_from;

    // All listener and session/transport initialization is complete.
    if (!stop_.stop_requested()) {
        publish_users(true);
        if (admission_capacity.descriptor_limit &&
            *admission_capacity.descriptor_limit <= login.sessions().capacity() + listener_count + 2) {
            logger_.warning("Open file descriptor limit [" + std::to_string(*admission_capacity.descriptor_limit) +
                "] leaves insufficient space for " + std::to_string(login.sessions().capacity()) + " hub sessions");
        }
        listener_state_.store(ListenerState::accepting);
        if (ready_callback) { ready_callback(); }
        for (std::size_t i = 0; i < addresses.size(); ++i) {
            const bool secure = secure_listeners[i];
            logger_.info(std::string(secure ? "ADCS" : "Network") + " listening on " + addresses[i]);
            logger_.event_json(JsonCategory::hub, "listener_ready", {
                {"local_endpoint", addresses[i]}, {"transport", secure ? "ADCS" : "ADC"},
            });
        }
        logger_.event_json(JsonCategory::hub, "hub_ready");
    }

    while (true) {
        if (!drain_deadline) {
            if (!stop_.stop_requested() && login.poll_hub_commands()) { restart_requested_ = true; }
            if (stop_.stop_requested() || restart_requested_) {
                reactor_exit.begin();
                listeners.clear();
                admission_capacity.paused.reset();
                std::shared_ptr<ModerationJob> moderation;
                {
                    const std::lock_guard lock(moderation_mu_);
                    moderation = std::move(moderation_job_);
                }
                if (moderation) {
                    const std::lock_guard lock(moderation->mutex);
                    moderation->cancelled = true;
                    moderation->done.notify_one();
                }
                const auto now = Clock::now();
                drain_deadline = now + drain_budget;
                for (auto it = connections.begin(); it != connections.end(); ++it) {
                    reactor.begin_close(it, adc::CloseReason::shutdown, now);
                    modified.push(it->second.modified);
                }
            } else {
                apply_live_policies();
                reactor.update_running_hub();
            }
        }
        if (drain_deadline && (!reactor.processing() || connections.empty())) { break; }
        // Both normal work and a batch of expired clients get a turn. Leftover
        // work makes the next epoll wait nonblocking, so listeners and stop run too.
        for (int batch = 0; batch < scheduler_batch && reactor.processing(); ++batch) {
            const auto token = modified.pop();
            if (!token) { break; }
            reactor.refresh_client(connections.find(*token), Clock::now());
        }
        for (int batch = 0; batch < scheduler_batch && !deadlines.empty() && reactor.processing(); ++batch) {
            const auto now = Clock::now();
            const auto first = deadlines.begin();
            if (first->first > now) { break; }
            const auto found = connections.find(first->second);
            ClientQueue::erase(found->second.modified);
            reactor.refresh_client(found, now);
        }
        if (drain_deadline && (!reactor.processing() || connections.empty())) { break; }
        const auto now = Clock::now();
        peer_limiter.expire_history(now);
        login.expire_searches(now);
        publish_peer_history();
        publish_users();
        if (busy_from) {
            const auto elapsed = Clock::now() - *busy_from;
            if (elapsed >= Clock::duration::zero()) {
                const auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count();
                reactor.note_reactor(milliseconds > 0 ? static_cast<std::uint64_t>(milliseconds) : 0);
            }
            busy_from.reset();
        }
        // The 250 ms ceiling also serves owner-thread polls for other subsystems.
        int timeout = buffered.empty() && modified.empty() ? 250 : 0;
        const auto wait_started_at = Clock::now();
        const auto limit_wait = [&](Clock::time_point deadline) {
            if (deadline == no_deadline) { return; }
            const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - wait_started_at).count();
            timeout = static_cast<int>(std::clamp<decltype(remaining)>(remaining, 0, timeout));
        };
        if (!deadlines.empty()) { limit_wait(deadlines.begin()->first); }
        if (drain_deadline) { limit_wait(*drain_deadline); }
        else if (listener_state_.load() == ListenerState::cooldown) { limit_wait(resume_accepting); }
        const int count = ::epoll_wait(epoll.get(), events.data(), epoll_batch, timeout);
        if (count == -1) {
            if (errno == EINTR) { continue; }
            system_failure("epoll_wait");
        }
        busy_from = Clock::now();
        // An API write can complete while epoll waits. Read the current profile
        // before handling the next client command or connection.
        if (!drain_deadline && !reactor.processing()) { continue; }
        if (!drain_deadline) { apply_live_policies(); }
        if (!drain_deadline) { login.poll_command_bot(); }
        if (!drain_deadline && options_.current_hublist) {
            auto settings = options_.current_hublist();
            if (settings != active_hublist) {
                active_hublist = std::move(settings);
                login.update_hublist(active_hublist);
                next_hublist_sample = {};
            }
            if (active_hublist && active_hublist->registers() && *busy_from >= next_hublist_sample) {
                const auto snapshot = login.hublist_statistics(*busy_from);
                const std::lock_guard lock(hublist_mu_);
                hublist_statistics_ = snapshot;
                sampled_hublist_ = active_hublist;
                next_hublist_sample = *busy_from + std::chrono::seconds(1);
            }
        }
        // OpenSSL may already hold decrypted data without kernel readiness.
        // Give that work its own bounded batch and coalesce redundant wakes.
        int ready_count = count;
        for (int batch = 0; batch < tls_batch; ++batch) {
            const auto pending = buffered.pop();
            if (!pending) { break; }
            const auto epoll_end = events.begin() + count;
            const auto match = std::find_if(events.begin(), epoll_end, [&](const auto& event) {
                return event.data.u64 == *pending;
            });
            if (match != epoll_end) { continue; }
            auto& ready = events[static_cast<std::size_t>(ready_count++)];
            // Buffered plaintext only drives SSL_read, never a socket retry.
            ready.events = 0;
            ready.data.u64 = *pending;
        }
        std::array<std::uint32_t, max_listeners> listener_events{};

        reactor.process_events(events, ready_count, listener_events);
        reactor.accept_ready(listener_events);
    }

    if (!connections.empty()) {
        logger_.warning("Network drain deadline exceeded; closing remaining connections");
        logger_.event_json(JsonCategory::hub, "network_drain_timeout", {{"connections", connections.size()}});
    }
    while (!connections.empty()) { reactor.disconnect(connections.begin(), Cause::shutdown); }
    active_.store(0);
    publish_peer_history();
    publish_users(true);

    reactor.log_stopped();
}

} // namespace dc24h::network
