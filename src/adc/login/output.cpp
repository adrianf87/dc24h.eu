#include "output.hpp"
#include "diagnostics.hpp"

#include <tuple>

namespace dc24h::adc {
using namespace login_detail;
using admin::HubCommand;
using logging::JsonCategory;

namespace {
std::string_view status_description(std::string_view code) noexcept {
    if (code == "211") { return "Hub session limit reached"; }
    if (code == "221") { return "Invalid nickname"; }
    if (code == "222") { return "Nickname already in use"; }
    if (code == "223") { return "Authentication failed"; }
    if (code == "224") { return "Client ID already in use"; }
    if (code == "227") { return "Invalid client identity"; }
    if (code == "243") { return "Required client information missing or invalid"; }
    if (code == "244") { return "Invalid connection state"; }
    if (code == "245") { return "Required feature missing"; }
    if (code == "246") { return "Invalid client address"; }
    if (code == "247") { return "No common session hash"; }
    if (code == "210") { return "Hub internal error"; }
    return "Protocol error";
}
} // namespace

std::shared_ptr<const PreparedFrame> login_detail::prepare_presence_frame(const Message& message) {
    try {
        auto encoded = serialize(message);
        auto* wire = std::get_if<std::string>(&encoded);
        if (!wire) { throw std::logic_error("Invalid locally generated ADC presence"); }
        return std::make_shared<const PreparedFrame>(PreparedFrame{message, std::move(*wire)});
    } catch (const std::bad_alloc&) {
        // Keep the original message available to each recipient's queue.
        return {};
    }
}

void LoginHub::discard_output(Peer& peer, bool keep_front) noexcept {
    peer.welcome_notices.reset();
    std::size_t remaining = 0;
    if (keep_front && !peer.output.empty()) {
        const auto& front = peer.output.front();
        // TLS may pin an exposed buffer before sending any bytes.
        const bool exposed = front.pinned || peer.offset != 0;
        // Cancel untouched chat, searches, connection requests and pending login confirmations.
        const auto command = front.message().kind;
        const bool cancel_unexposed = command == Command::msg || command == Command::sch || command == Command::res ||
            command == Command::ctm || command == Command::rcm || front.completion == Completion::own_inf;
        if (exposed || !cancel_unexposed) {
            remaining = front.wire().size();
        }
    }
    queued_ -= peer.queued - remaining;
    peer.queued = remaining;
    if (remaining == 0) { peer.offset = 0; }
    while (peer.output.size() > (remaining == 0 ? 0U : 1U)) { peer.output.pop_back(); }
}

void LoginHub::force_close_for_output(Peer& peer, users::CloseCause cause) {
    const auto now = std::max(users::Clock::now(), peer.lifecycle.last_mutation());
    check_model(sessions_.force_close(peer.lifecycle.id(), cause, now));
}

bool LoginHub::make_room_for_presence(Peer& peer, std::size_t bytes) {
    if (bytes <= limits_.output_total - queued_) { return true; }

    // Collect the nonempty queues once. A publication may need to reclaim
    // several small queues before it fits into the aggregate budget.
    struct Backlog {
        Peer* owner;
        std::size_t priority;
    };
    std::vector<Backlog> backlogs;
    backlogs.reserve(peers_.size());
    for (const auto& entry : peers_) {
        if (entry.second->queued != 0) {
            backlogs.push_back({entry.second.get(), peers_.size() - backlogs.size()});
        }
    }
    const auto priority = [](const Backlog& backlog) {
        // Prefer immediate closes, then the largest backlog, then the
        // first peer in traversal order when both priorities match.
        return std::tuple{backlog.owner->lifecycle.immediate(), backlog.owner->queued, backlog.priority};
    };
    const auto smaller = [&](const Backlog& a, const Backlog& b) { return priority(a) < priority(b); };
    std::make_heap(backlogs.begin(), backlogs.end(), smaller);
    while (bytes > limits_.output_total - queued_) {
        std::pop_heap(backlogs.begin(), backlogs.end(), smaller);
        auto& owner = *backlogs.back().owner;
        backlogs.pop_back();
        force_close_for_output(owner, users::CloseCause::output_limit);
        // The reactor drops an immediate-close transport without retrying its
        // pending write. Any other client's front remains intact.
        discard_output(owner, false);
        if (&owner == &peer) { return false; }
    }
    return true;
}

bool LoginHub::enqueue_frame(Peer& peer, OutputFrame frame, OutputPolicy policy, bool front) {
    if (peer.lifecycle.immediate() || peer.quit_queued ||
            (peer.lifecycle.closing() && policy != OutputPolicy::required)) { return false; }
    const auto size = frame.wire().size();
    const bool peer_full = size > limits_.output_per_client - peer.queued;
    const bool total_full = size > limits_.output_total - queued_;
    if (policy == OutputPolicy::best_effort && (peer_full || total_full)) { return false; }
    if (peer_full || (policy == OutputPolicy::required && total_full)) {
        force_close_for_output(peer, users::CloseCause::output_limit);
        return false;
    }
    if (policy == OutputPolicy::ordinary && total_full) { return false; }
    if (policy == OutputPolicy::presence && !make_room_for_presence(peer, size)) { return false; }
    const bool notify = peer.output.empty();
    if (front) { peer.output.push_front(std::move(frame)); }
    else { peer.output.push_back(std::move(frame)); }
    peer.queued += size;
    queued_ += size;
    if (notify && transport_changed_) { transport_changed_(peer.lifecycle.id()); }
    return true;
}

bool LoginHub::enqueue_prepared(Peer& peer, Message message, std::string wire, Completion completion, OutputPolicy policy) {
    return enqueue_frame(peer, {OutputFrame::Owned{std::move(message), std::move(wire)}, completion}, policy);
}
bool LoginHub::enqueue(Peer& peer, Message message, Completion completion, OutputPolicy policy) {
    if (peer.lifecycle.immediate() || peer.quit_queued) { return false; }
    auto encoded = serialize(message);
    auto* wire = std::get_if<std::string>(&encoded);
    if (!wire) { throw std::logic_error("Invalid locally generated ADC output"); }
    return enqueue_prepared(peer, std::move(message), std::move(*wire), completion, policy);
}

bool LoginHub::enqueue_presence(Peer& peer, const Message& message, const std::shared_ptr<const PreparedFrame>& frame) {
    return frame ? enqueue_shared(peer, frame, OutputPolicy::presence)
                 : enqueue(peer, message, Completion::observe, OutputPolicy::presence);
}

Message LoginHub::localized_status(StatusCode code, std::string_view text, std::optional<std::string_view> command) const {
    return make_status(code, limits_.hub_profile.message(text), command);
}

void LoginHub::reject(Peer& peer, std::string_view status, std::optional<std::string_view> command,
                      std::string_view description, users::CloseCause cause, users::TimePoint now,
                      std::optional<std::int64_t> reconnect_after, std::string_view status_parameter) {
    peer.authentication.cancel();
    if (peer.lifecycle.closing() || peer.lifecycle.immediate()) { return; }
    if (status.size() == 3 && std::ranges::all_of(status, [](char c) { return c >= '0' && c <= '9'; })) {
        peer.rejection_status = static_cast<unsigned>((status[0]-'0')*100 + (status[1]-'0')*10 + status[2]-'0');
    }
    check_model(sessions_.begin_close(peer.lifecycle.id(),cause,now));
    // Cancel ordinary output while preserving any partially sent or TLS-pinned front.
    discard_output(peer, true);
    std::optional<Sid> sid = Sid::parse(peer.session.sid());
    if (!sid && !peer.output.empty() && peer.output.front().message().kind == Command::sid) {
        // This already queued ISID must complete ahead of the terminal status.
        sid = Sid::parse(peer.output.front().message().parameters[0]);
    }
    description = limits_.hub_profile.message(description.empty() ? status_description(status) : description);
    auto terminal=make_status(*StatusCode::parse(status),description,command);
    if (!status_parameter.empty()) { terminal.parameters.emplace_back(status_parameter); }
    if(status=="232"&&reconnect_after){terminal.parameters.push_back("TL"+std::to_string(*reconnect_after));}
    if (!enqueue(peer, std::move(terminal), Completion::observe, OutputPolicy::required)) { return; }
    QuitOptions options{};
    options.message = description;options.reconnect_after=reconnect_after;
    if (sid && enqueue(peer, make_quit(*sid, options), Completion::observe, OutputPolicy::required)) { peer.quit_queued = true; }
}

bool LoginHub::reject_user_capacity(Peer& peer, users::RegistryError error, accounts::Role role) {
    const auto now = users::Clock::now();
    std::string_view description;
    switch (error) {
    case users::RegistryError::user_capacity_reached:
        note_capacity_denial(users::CapacityDenialTracker::Gate::global, now);
        description = "Hub user limit reached";
        break;
    case users::RegistryError::role_capacity_reached:
        capacity_denials_.record_role(role, now);
        description = "Hub user limit for this role reached";
        break;
    default: return false;
    }
    reject(peer, "211", {}, description, users::CloseCause::protocol_rejected, now);
    return true;
}

void LoginHub::reject_inf(Peer& peer, std::string_view status, std::string_view command, const InfFieldFailure& failure) {
    std::string parameter;
    if (status == "246") {
        parameter = peer.session.validator_.peer_ip_parameter();
    } else if (status == "243") {
        if (!failure.field().empty()) { parameter = std::string(failure.missing ? "FM" : "FB").append(failure.field()); }
    } else {
        reject(peer, status, command);
        return;
    }
    reject(peer, status, {}, {}, users::CloseCause::protocol_rejected, users::Clock::now(), {}, parameter);
}

std::string_view LoginHub::output(Id id) const {
    const auto& peer = *peers_.at(id);
    return peer.output.empty() ? std::string_view{} : peer.output.front().wire().substr(peer.offset);
}
std::string_view LoginHub::output_for_write(Id id) {
    auto& peer = *peers_.at(id);
    if (peer.lifecycle.immediate() || peer.output.empty()) { return {}; }
    auto& frame = peer.output.front();
    if (!frame.checked) {
        try {
            // The chat adapters validate immutable frames before sharing them.
            frame.checked = frame.is_shared_chat() ? frame.valid_chat_recipient(peer.session)
                                                   : !peer.session.check_outbound(frame.message());
        } catch (const std::bad_alloc&) {
            // Preserve a peer-local failure if message validation runs out of memory.
        }
        if (!frame.checked) {
            force_close_for_output(peer, users::CloseCause::internal_error);
            return {};
        }
    }
    frame.pinned = true;
    return frame.wire().substr(peer.offset);
}
void LoginHub::release_unwritten_output(Id id) {
    auto& peer = *peers_.at(id);
    if (!peer.output.empty()) { peer.output.front().pinned = false; }
}
bool LoginHub::consume(Id id, std::size_t bytes, users::TimePoint completed_at) {
    auto& peer = *peers_.at(id);
    if (peer.output.empty() || bytes == 0 || bytes > peer.output.front().wire().size() - peer.offset) {
        throw std::logic_error("Invalid transport send completion");
    }
    peer.offset += bytes;
    if (peer.offset != peer.output.front().wire().size()) { return false; }
    auto frame = std::move(peer.output.front());
    peer.output.pop_front();
    peer.offset = 0;
    peer.queued -= frame.wire().size();
    queued_ -= frame.wire().size();
    if (logger_ && logger_->connection_json_enabled()) {
        log_frame(*logger_, "adc_sent", id, peer.lifecycle.transport(), frame.message(), frame.wire().size());
    }
    const auto before = peer.session.state();
    if (frame.is_shared_chat()) {
        // Prepared MSG frames leave the recipient's protocol state unchanged.
        if (!frame.valid_chat_recipient(peer.session)) {
            force_close_for_output(peer, users::CloseCause::internal_error);
            return false;
        }
    } else {
        try {
            if (peer.session.observe(Direction::to_client, frame.message())) {
                force_close_for_output(peer, users::CloseCause::internal_error);
                return false;
            }
        } catch (const std::bad_alloc&) {
            force_close_for_output(peer, users::CloseCause::internal_error);
            return false;
        }
    }
    if (peer.lifecycle.closing()) { return false; }
    if (peer.session.state() == ConnectionState::disconnected || peer.session.state() == ConnectionState::closing) {
        check_model(sessions_.begin_close(peer.lifecycle.id(),users::CloseCause::protocol_rejected,users::Clock::now()));
        return false;
    }
    if (frame.completion == Completion::support) {
        try {
            if (const auto error = peer.session.prepare_sid()) { reject(peer, sid_status_code(*error)); return false; }
            if (!enqueue(peer, *peer.session.sid_reply(), Completion::observe, OutputPolicy::required)) { return false; }
            const auto& support = peer.session.support();
            const auto& local = support.local_features();
            if (limits_.hublist && limits_.hublist->pings() && support.peer_supports("PING") &&
                std::binary_search(local.begin(), local.end(), "PING")) {
                peer.hub_info_sent = enqueue(peer, hublist_information(limits_.hub_profile, *limits_.hublist, hublist_statistics()),
                    Completion::observe, OutputPolicy::required);
            }
        } catch (const std::bad_alloc&) {
            // The reactor will discard pending output and release the SID when this peer closes.
            check_model(sessions_.force_close(peer.lifecycle.id(), users::CloseCause::internal_error, users::Clock::now()));
        }
    } else if (frame.completion == Completion::authentication) {
        if (!peer.authentication.sent()) {
            check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now()));
        }
    } else if (frame.completion == Completion::own_inf) {
        if (before != ConnectionState::synchronizing ||
            user_login_.complete_welcome(peer.lifecycle.id(), peer.session, completed_at, peer.verified_account, peer.authentication_role)) {
            check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now()));
            return false;
        }
        if (const auto auth = peer.lifecycle.authentication()) {
            peer.search_permissions = {security::allows(auth->role,security::Permission::search_queries,limits_.roles),
                                       security::allows(auth->role,security::Permission::search_results,limits_.roles)};
            peer.transfer_permissions = {security::allows(auth->role,security::Permission::initiate_transfers,limits_.roles),
                                         security::allows(auth->role,security::Permission::receive_transfers,limits_.roles)};
        }
        peer.verified_account.reset();
        observe_message_statistics();
        observe_moderation_login(peer);
        if (limits_.hub_profile.send_user_info()) {
            // Deliver the optional notice on a best-effort basis after readiness.
            try { send_user_info(peer); }
            catch (const std::bad_alloc&) {}
        }
        // The reserved greeting is already at the front when it is enabled.
        if (peer.output.empty() || peer.output.front().completion != Completion::welcome_notice) {
            queue_welcome_notice(peer);
        }
        run_message_actions(hub::on_login, &peer, {}, completed_at);
        return true;
    }
    if (frame.completion == Completion::welcome_notice) { queue_welcome_notice(peer); }
    return false;
}


} // namespace dc24h::adc
