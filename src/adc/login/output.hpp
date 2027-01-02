#pragma once

#include "internal.hpp"

namespace dc24h::adc {

namespace login_detail {
[[nodiscard]] std::shared_ptr<const PreparedFrame> prepare_presence_frame(const Message& message);
}

template<class Packet>
bool LoginHub::enqueue_shared(Peer& peer, std::shared_ptr<const Packet> frame, OutputPolicy policy) {
    return enqueue_frame(peer, {std::move(frame), Completion::observe}, policy);
}

} // namespace dc24h::adc
