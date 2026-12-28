#pragma once

#include "internal.hpp"

namespace dc24h::adc::login_detail {

struct FrameReport {
    std::string_view outcome{};
    std::uint64_t queued{}, unavailable{}, refused{}, canceled{}, queue_errors{};
};

void log_frame(logging::EventSink& logger, std::string_view event, std::uint64_t id, users::Transport transport,
               const Message& message, std::size_t bytes, const FrameReport& report = {},
               std::string_view hub_command = {}) noexcept;

} // namespace dc24h::adc::login_detail
