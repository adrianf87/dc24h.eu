    void publish(Status& status) {
        const auto now = Clock::now();
        const auto observed = std::chrono::system_clock::now();
        const auto users = hub.sessions().statistics();
        const auto& profile = *active_profile;
        api::Snapshot view;
        view.observed_unix_ms = std::chrono::duration_cast<std::chrono::milliseconds>(observed.time_since_epoch()).count();
        view.observed_at = now;
        view.core_running = true;
        const auto uptime = std::chrono::duration_cast<std::chrono::milliseconds>(now - started).count();
        view.observed_uptime_ms = static_cast<std::uint64_t>(uptime);
        view.uptime_seconds = static_cast<std::uint64_t>(uptime / 1000);
        view.active_connections = counts.accepted - counts.closed;
        view.accepted_connections = counts.accepted;
        view.closed_connections = counts.closed;
        view.rejected_connections = counts.rejected;
        view.security_rejected = counts.security_rejected;
        view.security_closed = counts.security_closed;
        view.adc_frames = counts.frames;
        view.adcs_handshakes = counts.handshakes;
        view.received_bytes = counts.received;
        view.sent_bytes = counts.sent;
        view.peak_connections = counts.peak;
        view.listeners_started = !listeners.empty();
        view.accept_cooldown = accept_rate_paused || now < accept_cooldown;
        view.accept_pauses = counts.accept_pauses;
        view.connection_capacity_available = peers.size() < connection_limit;
        view.listeners_ready = view.listeners_started && !view.accept_cooldown;
        view.online_users = users.online();
        view.peak_online_users = users.peak_online;
        view.successful_logins = users.successful_logins;
        view.sessions_accepted = users.sessions.accepted;
        view.sessions_negotiating = users.sessions.negotiating;
        view.sessions_identified = users.sessions.identified;
        view.sessions_ready = users.sessions.ready;
        view.sessions_closing = users.sessions.closing;
        view.sessions_closed = users.sessions.closed;
        view.sessions_created = users.created_sessions;
        view.sessions_completed = users.completed_sessions;
        view.login_samples = users.login_samples;
        view.login_last_ms = users.login_last_ms;
        view.login_max_ms = users.login_max_ms;
        view.reactor_samples = counts.reactor_samples;
        view.reactor_last_ms = counts.reactor_last_ms;
        view.reactor_max_ms = counts.reactor_max_ms;
        view.chat = hub.chat_statistics();
        view.chat_settings = hub.chat_settings();
        view.search = hub.search_statistics();
        view.search_settings = settings.login.search;
        view.transfers = hub.transfer_statistics();
        view.transfer_settings = settings.login.transfers;
        view.kick = hub.kick_statistics();
        view.mute = hub.mute_statistics();
        view.transport_security = counts.transport;
        view.transport_security.tracked_ips = limiter.tracked_peers();
        view.transport_security.tracked_ipv6_64 = limiter.tracked_ipv6_64();
        view.transport_security.tracked_ipv6_48 = limiter.tracked_ipv6_48();
        view.database_enabled = settings.database.enabled;
        view.ban_refresh = ban_refresh;
        view.database_observation = database_observation;
        view.account_refresh = account_refresh;
        view.configuration = settings.configuration;
        view.hub_name = profile.name;
        view.hub_name_editable = !settings.live_token.empty() && settings.editable_profile && settings.editable_profile->editable();
        view.hub_description = profile.description;
        view.hub_topic = profile.topic;
        view.hub_profile_editable = !settings.live_token.empty() && settings.editable_profile && settings.editable_profile->profile_editable();
        view.bot_nickname = profile.bot_nickname;
        view.bot_description = profile.bot_description;
        view.share_limits = profile.share_limits;
        view.user_capacity = profile.user_capacity;
        view.user_limit_revision = profile.user_limit_revision;
        view.user_capacity_status = hub.capacity_status(now, limiter, !settings.adcs_listeners.empty());
        view.user_capacity_status->admission = admission_capacity;
        if (now >= accept_cooldown) {
            view.user_capacity_status->admission.paused = accept_rate_paused
                ? std::optional{users::AdmissionPause::rate} : std::nullopt;
        }
        view.hub_send_user_info = profile.send_user_info();
        if (const auto tls = std::atomic_load(&context)) {
            view.adcs_keyprint = tls->keyprint();
            if (active_hublist) {
                view.pinned_adcs_url = hublist::pinned_adcs_url(active_hublist->address, *view.adcs_keyprint);
            }
        }
        sample_process(view, now);

        auto snapshot = std::make_shared<const api::Snapshot>(std::move(view));
        const auto revision = hub.sessions().presence_revision();
        std::optional<users::PresenceDirectory> directory;
        if (revision != published_presence) { hub.sessions().export_presence(directory.emplace()); }
        std::lock_guard lock(status.mutex);
        if (directory) {
            status.users = std::move(*directory);
            published_presence = revision;
        }
        status.snapshot = std::move(snapshot);
        status.hublist_statistics = hub.hublist_statistics(now);
        status.sampled_hublist = active_hublist;
        status.ready = status.snapshot->listeners_ready;
        status.ban_degraded = status.snapshot->ban_refresh.degraded;
    }
