#include "output.hpp"
#include "diagnostics.hpp"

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

bool LoginHub::enqueue_prepared(Peer& peer, const Message& message, std::string wire, Completion completion) {
    if (peer.lifecycle.immediate() || peer.quit_queued) { return false; }
    if (wire.size() > limits_.output_per_client - peer.queued || wire.size() > limits_.output_total - queued_) {
        check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::output_limit,users::Clock::now()));
        // Owner closes immediately without disturbing a pinned TLS front.
        return false;
    }
    const auto size = wire.size();
    const bool notify = peer.output.empty();
    peer.output.push_back({Peer::Frame::Owned{message, std::move(wire)}, completion});
    peer.queued += size;
    queued_ += size;
    if (notify && transport_changed_) { transport_changed_(peer.lifecycle.id()); }
    return true;
}
bool LoginHub::enqueue(Peer& peer, Message message, Completion completion) {
    if (peer.lifecycle.immediate() || peer.quit_queued) { return false; }
    auto encoded = serialize(message);
    auto* wire = std::get_if<std::string>(&encoded);
    if (!wire) { throw std::logic_error("Invalid locally generated ADC output"); }
    return enqueue_prepared(peer, message, std::move(*wire), completion);
}

Message LoginHub::localized_status(StatusCode code, std::string_view text, std::optional<std::string_view> command) const {
    return make_status(code, limits_.hub_profile.message(text), command);
}

void LoginHub::reject(Peer& peer, std::string_view status, std::optional<std::string_view> command,
                      std::string_view description, users::CloseCause cause, users::TimePoint now, std::optional<std::int64_t> reconnect_after) {
    peer.authentication.cancel();
    if (peer.lifecycle.closing() || peer.lifecycle.immediate()) { return; }
    if (status.size() == 3 && std::ranges::all_of(status, [](char c) { return c >= '0' && c <= '9'; })) {
        peer.rejection_status = static_cast<unsigned>((status[0]-'0')*100 + (status[1]-'0')*10 + status[2]-'0');
    }
    check_model(sessions_.begin_close(peer.lifecycle.id(),cause,now));
    // Keep a possibly partially sent/TLS-pinned front, cancel all later ordinary
    // frames. Never mutate the immutable front pointer or its remaining length.
    while (peer.output.size() > 1) {
        queued_ -= peer.output.back().wire().size();
        peer.queued -= peer.output.back().wire().size();
        peer.output.pop_back();
    }
    std::optional<Sid> sid = Sid::parse(peer.session.sid());
    if (!sid && !peer.output.empty() && peer.output.front().message().kind == Command::sid) {
        // This already queued ISID must complete ahead of the terminal status.
        sid = Sid::parse(peer.output.front().message().parameters[0]);
    }
    description = limits_.hub_profile.message(description.empty() ? status_description(status) : description);
    auto terminal=make_status(*StatusCode::parse(status),description,command);
    if(status=="232"&&reconnect_after){terminal.parameters.push_back("TL"+std::to_string(*reconnect_after));}
    if (!enqueue(peer,std::move(terminal))) { return; }
    QuitOptions options{};
    options.message = description;options.reconnect_after=reconnect_after;
    if (sid && enqueue(peer, make_quit(*sid, options))) { peer.quit_queued = true; }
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
            frame.checked = !peer.session.check_outbound(frame.message());
        } catch (const std::bad_alloc&) {
            // Preserve a peer-local failure if message validation runs out of memory.
        }
        if (!frame.checked) {
            check_model(sessions_.force_close(peer.lifecycle.id(), users::CloseCause::internal_error, users::Clock::now()));
            return {};
        }
    }
    return frame.wire().substr(peer.offset);
}
bool LoginHub::consume(Id id, std::size_t bytes) {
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
    ClientSessionResult observed;
    try { observed = peer.session.observe(Direction::to_client, frame.message()); }
    catch (const std::bad_alloc&) {
        check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now())); return false;
    }
    if (observed) {
        check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now())); return false;
    }
    if (peer.lifecycle.closing()) { return false; }
    if (peer.session.state() == ConnectionState::disconnected || peer.session.state() == ConnectionState::closing) {
        check_model(sessions_.begin_close(peer.lifecycle.id(),users::CloseCause::protocol_rejected,users::Clock::now()));
        return false;
    }
    if (frame.completion == Completion::support) {
        if (const auto error = peer.session.prepare_sid()) { reject(peer, sid_status_code(*error)); return false; }
        if (!enqueue(peer, *peer.session.sid_reply())) { return false; }
        const auto& support = peer.session.support();
        const auto& local = support.local_features();
        if (limits_.hublist && limits_.hublist->pings() && support.peer_supports("PING") &&
            std::binary_search(local.begin(), local.end(), "PING")) {
            peer.hub_info_sent = enqueue(peer, hublist_information(limits_.hub_profile, *limits_.hublist, hublist_statistics()));
        }
    } else if (frame.completion == Completion::authentication) {
        if (!peer.authentication.sent()) {
            check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now()));
        }
    } else if (before == ConnectionState::synchronizing && peer.session.state() == ConnectionState::normal) {
        if (user_login_.complete_welcome(peer.lifecycle.id(), peer.session, users::Clock::now(), peer.verified_account, peer.authentication_role)) {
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
        if (limits_.hub_profile.send_user_info()) {
            // Deliver the optional notice on a best-effort basis after readiness.
            try { send_user_info(peer); }
            catch (const std::bad_alloc&) {}
        }
        return true;
    }
    return false;
}


} // namespace dc24h::adc
