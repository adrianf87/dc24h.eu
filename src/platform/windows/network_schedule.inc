    void mark_modified(Id id) noexcept {
        if (const auto entry = peers.find(id); entry != peers.end() && entry->second.alive()) {
            modified.push(entry->second.modified);
        }
    }

    void set_idle_timeout(std::chrono::seconds timeout) noexcept {
        if (idle_timeout == timeout) { return; }
        idle_timeout = timeout;
        for (auto& [id, peer] : peers) {
            if (peer.alive()) { modified.push(peer.modified); }
        }
    }

    void clear_schedule(Peer& peer) noexcept {
        network::ClientQueue::erase(peer.modified);
        if (peer.deadline) {
            deadlines.erase(*peer.deadline);
            peer.deadline.reset();
        }
    }

    void reap_closed(Peers::iterator entry) noexcept {
        const auto& peer = entry->second;
        if (!peer.alive() && !peer.reading && !peer.writing) { peers.erase(entry); }
    }

    static TransportDeadlines peer_deadlines(const users::Session& session, const Peer& peer) noexcept {
        return {peer.accepted, peer.last, peer.output_deadline, peer.partial.next(), session.timeline().closing,
                peer.eof, session.immediate(), peer.handshake, peer.negotiating};
    }

    [[nodiscard]] Clock::time_point shutdown_notice_deadline(const Peer& peer) const noexcept {
        return shutdown_started && peer.notify_sent_at ? std::max(*shutdown_started, *peer.notify_sent_at) + 250ms
                                                        : Clock::time_point::max();
    }

    void refresh_peer(Peers::iterator entry, Clock::time_point now) {
        auto& [id, peer] = *entry;
        if (!check_deadline(id, peer, now) || !advance(id, peer)) {
            disconnect(entry);
            return;
        }
        const auto next = std::min(peer_deadlines(hub.session_model(id), peer).next(limits, idle_timeout),
                                   shutdown_notice_deadline(peer));
        const auto position = *peer.deadline;
        if (position->first != next) {
            auto node = deadlines.extract(position);
            node.key() = next;
            peer.deadline = deadlines.insert(std::move(node));
        }
    }

    void advance_peers() {
        // Give both active sockets and expired deadlines a bounded turn.
        constexpr int batch = 128;
        for (int count = 0; count < batch; ++count) {
            const auto id = modified.pop();
            if (!id) { break; }
            refresh_peer(peers.find(*id), Clock::now());
        }
        for (int count = 0; count < batch && !deadlines.empty(); ++count) {
            const auto now = Clock::now();
            const auto first = deadlines.begin();
            if (first->first > now) { break; }
            const auto entry = peers.find(first->second);
            network::ClientQueue::erase(entry->second.modified);
            refresh_peer(entry, now);
        }
    }

    [[nodiscard]] DWORD completion_wait() const noexcept {
        if (!modified.empty()) { return 0; }
        constexpr auto tick = 20ms;
        if (deadlines.empty()) { return static_cast<DWORD>(tick.count()); }
        const auto now = Clock::now();
        const auto next = deadlines.begin()->first;
        if (next <= now) { return 0; }
        if (next >= now + tick) { return static_cast<DWORD>(tick.count()); }
        return static_cast<DWORD>(std::chrono::ceil<std::chrono::milliseconds>(next - now).count());
    }
