#pragma once

#include "internal.hpp"

namespace dc24h::adc {

template<class Packet>
bool LoginHub::enqueue_shared(Peer& peer, std::shared_ptr<const Packet> frame) {
    if (peer.lifecycle.immediate() || peer.lifecycle.closing() || peer.quit_queued) { return false; }
    const auto size=frame->wire().size();
    if (size>limits_.output_per_client-peer.queued || size>limits_.output_total-queued_) {
        login_detail::check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::output_limit,users::Clock::now()));
        return false;
    }
    // No message copy or serialization per recipient; the front remains pinned
    // through partial TCP/TLS sends while other queues release their references.
    const bool notify = peer.output.empty();
    peer.output.push_back({std::move(frame),Completion::observe});
    peer.queued+=size;
    queued_+=size;
    if (notify && transport_changed_) { transport_changed_(peer.lifecycle.id()); }
    return true;
}

} // namespace dc24h::adc
