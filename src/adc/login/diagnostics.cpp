#include "diagnostics.hpp"

namespace dc24h::adc {
using namespace login_detail;
using admin::HubCommand;
using logging::JsonCategory;

namespace login_detail {
void log_frame(logging::EventSink& logger, std::string_view event, std::uint64_t id, users::Transport transport,
               const Message& message, std::size_t bytes, const FrameReport& report,
               std::string_view hub_command) noexcept {
    const char type = static_cast<char>(message.type);
    const auto source = message.type != MessageType::udp && message.source
        ? std::string_view(*message.source) : std::string_view{};
    const auto status = message.kind == Command::sta && !message.parameters.empty() &&
        StatusCode::parse(message.parameters.front()) ? std::string_view(message.parameters.front()) : std::string_view{};
    logger.event_json(JsonCategory::adc, event, {
        {"connection_id", id}, {"transport", transport == users::Transport::adcs ? "ADCS" : "ADC"},
        {"command", message.kind == Command::unknown ? std::string_view("unknown") : std::string_view(message.command)},
        {"message_type", std::string_view(&type, 1)}, {"frame_bytes", bytes},
        {"source_sid", source}, {"target_sid", message.target ? std::string_view(*message.target) : std::string_view{}},
        {"adc_status_code", status}, {"hub_command", hub_command}, {"outcome", report.outcome},
        {"queued", report.queued}, {"unavailable", report.unavailable}, {"refused", report.refused},
        {"canceled", report.canceled}, {"queue_errors", report.queue_errors},
    });
}
} // namespace login_detail

LoginHub::ConnectionDiagnostic LoginHub::connection_diagnostic(Id id) const noexcept {
    const auto found = peers_.find(id);
    if (found == peers_.end()) { return {}; }
    const auto& peer = *found->second;
    ConnectionDiagnostic result{peer.session.sid(), {}, {}, {}, {}, peer.rejection_status};
    if (const auto& info = peer.session.info()) {
        result.nickname = info->field("NI").value_or("");
        result.client = info->field("AP").value_or("");
        result.client_version = info->field("VE").value_or("");
        if (peer.lifecycle.was_ready()) { result.role = accounts::role_key(info->authenticated_role()); }
    }
    return result;
}


} // namespace dc24h::adc
