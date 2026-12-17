#pragma once

#include "internal.hpp"

namespace dc24h::adc {

template<class Packet>
bool LoginHub::enqueue_shared(Peer& peer, std::shared_ptr<const Packet> frame) {
    return enqueue_frame(peer, {std::move(frame), Completion::observe}, OutputPolicy::ordinary);
}

} // namespace dc24h::adc
