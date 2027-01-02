#pragma once

#include "dc24h/hublist/settings.hpp"
#include "dc24h/admin/live_hub_commands.hpp"

#include "dc24h/adc/inf.hpp"
#include "dc24h/adc/login_limits.hpp"
#include "dc24h/adc/output_limits.hpp"
#include "dc24h/admin/kick.hpp"
#include "dc24h/admin/live_moderation.hpp"
#include "dc24h/admin/mute.hpp"
#include "dc24h/bans/bans.hpp"
#include "dc24h/adc/authentication.hpp"
#include "dc24h/security/roles.hpp"
#include "dc24h/security/authentication_limits.hpp"
#include "dc24h/adc/user_login.hpp"
#include "dc24h/adc/user_list.hpp"
#include "dc24h/adc/inf_updates.hpp"
#include "dc24h/adc/user_disconnect.hpp"
#include "dc24h/adc/user_location.hpp"
#include "dc24h/hub/message_action_status.hpp"
#include "dc24h/users/session_manager.hpp"
#include "dc24h/chat/core.hpp"
#include "dc24h/adc/message_routing.hpp"
#include "dc24h/adc/hub_messages.hpp"
#include "dc24h/chat/anti_flood.hpp"
#include "dc24h/chat/statistics.hpp"
#include "dc24h/adc/search_routing.hpp"
#include "dc24h/adc/result_routing.hpp"
#include "dc24h/adc/connection_routing.hpp"
#include "dc24h/adc/status_routing.hpp"
#include "dc24h/transfers/statistics.hpp"
#include "dc24h/search/security.hpp"
#include "dc24h/search/statistics.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <unordered_map>

namespace dc24h::logging { class EventSink; }
namespace dc24h::security { class PeerLimiter; }

namespace dc24h::adc {
enum class CloseReason { login_timeout, idle_timeout, partial_frame_timeout, security_quota, negotiation_limit, identity_limit, tls_closed, shutdown };

// Single reactor-thread owner of guest admission, public presence and ordered
// output. IDs are transport tokens, never fd numbers. No socket or SQL I/O.
// Chat, Search and Transfers delegate to their typed adapters and cores.
class LoginHub final : private transfers::PermissionSource {
public:
    using Id = std::uint64_t;
    // Signals new output or a closing transition on the owner thread. The
    // callback cannot throw or re-enter LoginHub.
    using TransportObserver = users::SessionManager::ClosingObserver;
    explicit LoginHub(LoginLimits limits = {}, logging::EventSink* logger = nullptr, TransportObserver transport_changed = {});
    ~LoginHub();
    LoginHub(const LoginHub&) = delete;
    LoginHub& operator=(const LoginHub&) = delete;
    void connect(Id id, std::string_view numeric_peer, users::Transport transport = users::Transport::adc,
                 users::TimePoint accepted = users::Clock::now());
    void transport_ready(Id id, users::TimePoint now = users::Clock::now(), std::string_view tls_version = {});
    void update_hub_profile(const hub::Profile& profile);
    void poll_command_bot();
    void poll_message_actions(users::TimePoint now = users::Clock::now(),
        std::optional<std::chrono::system_clock::time_point> wall_now = {});
    // Private administration calls run on the reactor, using the same profile as delivery.
    [[nodiscard]] bool uses_message_actions(const std::shared_ptr<const hub::MessageActions>& actions) const noexcept;
    [[nodiscard]] hub::MessageActionStatus message_action_status(const hub::MessageActionSource& source, users::TimePoint now,
        std::chrono::system_clock::time_point wall_now = std::chrono::system_clock::now());
    [[nodiscard]] std::string preview_hub_message(const hub::MessageActionSource& source, users::TimePoint now,
        std::optional<std::string_view> topic = {}, std::string_view country = {}) const;
    void update_hublist(std::shared_ptr<const hublist::Settings> settings) noexcept;
    void update_chat(chat::Policy policy, std::optional<std::string> welcome, const std::optional<std::string>& motd);
    [[nodiscard]] hublist::Statistics hublist_statistics(users::TimePoint now = users::Clock::now()) const noexcept;
    // Returns the aggregate chat outcome for this frame, including at saturation.
    std::optional<chat::Event> receive(Id id, const Message& message,
        chat::FloodClock::time_point chat_now = chat::FloodClock::now(), std::size_t frame_bytes = 0);
    // Trusted owner-thread capability update for a ready lifetime ID only.
    // Client INF/SUP never grants permissions. Revoking queries cancels that
    // owner's token windows; rate credits are preserved across permission changes.
    [[nodiscard]] bool set_search_permissions(Id id, search::Permissions permissions) noexcept;
    // Trusted owner-thread grant, reset with this connection's Peer lifetime.
    // Client metadata cannot grant or override transfer permissions.
    [[nodiscard]] bool set_transfer_permissions(Id id, transfers::Permissions permissions) noexcept;
    [[nodiscard]] bool needs_identity_check(Id id, const Message& message) const;
    // Hub-initiated notices are bounded by existing output caps. A peer TLS
    // close discards pending ADC output so the transport can send its alert.
    void close(Id id, CloseReason reason, users::TimePoint now = users::Clock::now());
    // Borrowed front for inspection. Closing can discard an unexposed frame.
    [[nodiscard]] std::string_view output(Id id) const;
    // Transport entry point. Returns the same buffer after validating the front
    // before its first write. A live TLS WANT retry keeps the original range.
    // A rejected frame closes the connection.
    [[nodiscard]] std::string_view output_for_write(Id id);
    // A synchronous TCP write that transferred no bytes retains no buffer.
    // Do not call this for an outstanding asynchronous write or TLS retry.
    void release_unwritten_output(Id id);
    // Bytes actually accepted by transport. Commits state only at the final LF.
    // True only on the first completed welcome: caller releases pending admission
    // and emits readiness once. Partial/terminal/ordinary sends return false.
    bool consume(Id id, std::size_t bytes, users::TimePoint completed_at = users::Clock::now());
    // Process shutdown can suppress public QUIT broadcasts to other sockets.
    void disconnect(Id id, bool announce = true, users::CloseCause cause = users::CloseCause::peer_closed,
                    users::TimePoint now = users::Clock::now());
    // Borrowed model is valid only while this ID remains registered, on the
    // owner thread. Snapshot is an owning copy; stale/missing IDs return nullopt.
    [[nodiscard]] const users::Session& session_model(Id id) const;
    [[nodiscard]] std::optional<users::Snapshot> snapshot(Id id) const;
    [[nodiscard]] const users::SessionManager& sessions() const noexcept { return sessions_; }
    void note_capacity_denial(users::CapacityDenialTracker::Gate gate, users::TimePoint now) noexcept {
        capacity_denials_.record(gate, now);
    }
    [[nodiscard]] users::CapacityStatus capacity_status(users::TimePoint now, const security::PeerLimiter& limiter,
                                                        bool tls_listener) noexcept;
    void expire_searches(users::TimePoint now) noexcept { (void)search_.expire_searches(now); }
    [[nodiscard]] search::Statistics search_statistics() const noexcept {
        auto value=search_statistics_;value.tracked_searches=search_.tracked_searches();return value;
    }
    [[nodiscard]] admin::MuteStatistics mute_statistics() const noexcept { return mute_statistics_; }
    [[nodiscard]] admin::KickStatistics kick_statistics() const noexcept { return kick_statistics_; }
    // Owner-thread only: publish a complete immutable policy and close matching lifetimes.
    void poll_moderation();
    [[nodiscard]] std::optional<users::SessionId> poll_hub_commands();
    std::size_t replace_bans(std::shared_ptr<const bans::Directory> policy);
    // Reapply cached IP bans when an exception expires, even without a fresh snapshot.
    std::size_t expire_ip_exceptions(std::optional<bans::Timestamp> observed_at = {});
    [[nodiscard]] bool ip_banned(std::string_view numeric_peer, bans::Timestamp now = bans::Directory::now()) const noexcept;
    [[nodiscard]] bool admission_ip_banned(std::string_view numeric_peer, bool secure) const noexcept;
    struct BanImpact {
        std::size_t ready{}, logging_in{}, staff{}, sampled{};
        bool truncated{};
        bans::Timestamp observed_at{};
    };
    struct BanTarget {
        bans::Kind kind;
        std::string subject;
        accounts::Role role;
    };
    struct BanObservation {
        std::shared_ptr<const bans::Directory> directory;
        std::uint64_t sequence{};
        bans::Timestamp applied_at{}, observed_at{};
    };
    [[nodiscard]] BanImpact ban_impact(const bans::Directory& proposal) const noexcept;
    [[nodiscard]] std::optional<BanTarget> ban_target(admin::VerifiedKickActor actor, Id target) const;
    [[nodiscard]] std::optional<BanTarget> kick_target(admin::VerifiedKickActor actor, Id target) const;
    [[nodiscard]] BanObservation ban_observation() noexcept;
    [[nodiscard]] std::optional<bans::Timestamp> previous_ban_observation(std::uint64_t id, std::uint64_t revision) const noexcept;
    struct BanWatchReport {
        std::uint64_t attempts{}, ready{}, refused{}, start_revision{}, latest_revision{};
        bans::Timestamp started_at{}, ends_at{};
        bool partial{}, finished{};
    };
    bool start_ban_watch(std::uint64_t actor, std::string token, const std::string& subject);
    [[nodiscard]] std::optional<BanWatchReport> ban_watch(std::uint64_t actor, const std::string& token) const;
    void observe_ip_admission(std::string_view address, bool refused) noexcept;
    // Null while a configured SQL policy is unavailable. Keep known nickname
    // reservations and revoke authenticated access until a complete read succeeds.
    void replace_authentication(std::shared_ptr<const AuthenticationSource> policy);
    [[nodiscard]] chat::Statistics chat_statistics() const noexcept { return chat_statistics_; }
    [[nodiscard]] chat::EffectiveSettings chat_settings() const noexcept;
    [[nodiscard]] transfers::Statistics transfer_statistics() const noexcept { return transfer_statistics_; }
    [[nodiscard]] bool closing(Id id) const;
    [[nodiscard]] bool must_close(Id id) const;
    [[nodiscard]] bool overloaded(Id id) const;
    [[nodiscard]] bool peer_fatal(Id id) const;
    [[nodiscard]] bool ready(Id id) const;
    // Trusted owner-thread account lookup, published only after final welcome LF.
    [[nodiscard]] std::optional<std::uint64_t> authenticated_account(Id id) const;
    [[nodiscard]] std::optional<users::AuthSession> authenticated_session(Id id) const noexcept;
    // Trusted owner-thread operation. Immediately disables this ready lifetime,
    // closes its transport on the next reactor pass; does not revoke credentials
    // or prevent a fresh GPA/PAS login. No allocations, SQL or automatic grants.
    [[nodiscard]] bool revoke_auth_session(Id id, users::TimePoint now = users::Clock::now()) noexcept;
    // Role policy only, never bypasses global feature switches, flood budgets or
    // per-session overrides. Ready unauthenticated lifetimes use Guest;
    // missing/pending/closing lifetimes deny.
    [[nodiscard]] bool role_allows(Id id, security::Permission permission) const noexcept;
    // Trusted adapter supplies the ACTUAL transport actor, never a client-chosen
    // account/SID. The actor must be authenticated; the ready target may be Guest.
    [[nodiscard]] bool revoke_auth_session_as(Id actor, Id target,
        users::TimePoint now = users::Clock::now()) noexcept;
    // Live kick: hierarchy checked, target immediately loses routing/auth access,
    // bounded terminal notice drains before transport close. No ban or SQL write.
    [[nodiscard]] admin::KickError kick(Id actor,Id target,std::string_view reason={},
        users::TimePoint now=users::Clock::now());
    // Trusted API actor has already proved account credentials and session.
    [[nodiscard]] admin::KickError kick_verified(admin::VerifiedKickActor actor,Id target,std::string_view reason,
        users::TimePoint now=users::Clock::now(), std::string_view redirect = {});
    void expect_reconnect(std::uint64_t event, std::uint64_t account, Id previous);
    [[nodiscard]] std::string_view reconnect_state(std::uint64_t event) const noexcept;
    [[nodiscard]] admin::KickError warn_verified(admin::VerifiedKickActor actor, Id target, std::string_view reason);
    [[nodiscard]] std::optional<bans::Timestamp> last_warning(Id target) const noexcept;
    struct FloodObservation { std::uint64_t refused{}; bans::Timestamp ends_at{}; };
    [[nodiscard]] admin::KickError observe_flood(admin::VerifiedKickActor actor, Id target, std::string_view reason);
    [[nodiscard]] std::optional<FloodObservation> observed_flood(admin::VerifiedKickActor actor, Id target) const noexcept;
    [[nodiscard]] admin::MuteError mute(Id actor,Id target,admin::MuteScope scope,bool enabled,
        users::TimePoint now=users::Clock::now());
    [[nodiscard]] std::optional<users::ChatMute> chat_mute(Id id) const noexcept;
    struct ConnectionDiagnostic {
        std::string_view sid, nickname, role, client, client_version;
        unsigned status{};
    };
    // Valid only until the next mutation of this peer; excludes private INF fields.
    [[nodiscard]] ConnectionDiagnostic connection_diagnostic(Id id) const noexcept;
    [[nodiscard]] ConnectionState state(Id id) const;
    [[nodiscard]] std::size_t queued_bytes() const noexcept { return queued_; }
    [[nodiscard]] std::size_t users() const noexcept { return sessions_.identified_users(); }
    // Trusted in-process API, never called with client-supplied text by receive.
    // No target means current ready users; a target is a lifetime ID, not a SID.
    // Preparation failures leave queues unchanged. The global budget can
    // refuse a delivery; an individual queue overflow closes its owner.
    [[nodiscard]] std::variant<chat::DispatchReport, HubMessageError> send_hub_message(
        std::string_view text, std::optional<users::SessionId> target = {});
private:
    [[nodiscard]] std::optional<transfers::Permissions> connection_permissions(users::SessionId id) const noexcept override;
    struct Peer;
    std::size_t enforce_bans(bans::Timestamp at);
    [[nodiscard]] static std::optional<bans::Decision> session_ban(const bans::Directory& policy,
        const Peer& peer, bans::Timestamp at) noexcept;
    [[nodiscard]] bool feature_restricted(const Peer& peer, bans::Feature feature) const noexcept;
    [[nodiscard]] std::optional<BanTarget> moderation_identity(Id target) const;
    void observe_moderation_login(const Peer& peer) noexcept;
    struct OutputFrame;
    struct ReceiveAttempts;
    struct RoleUpdate {
        Peer* peer;
        accounts::Role role;
        std::shared_ptr<const PreparedFrame> announcement;
    };
    enum class Completion { observe, support, authentication, own_inf, welcome_notice };
    enum class OutputPolicy { ordinary, required, presence, best_effort };
    void complete_login(Peer& peer);
    void queue_welcome_notice(Peer& peer);
    void send_user_info(Peer& peer);
    void limit_authentication(Peer& peer);
    [[nodiscard]] std::optional<RoleUpdate> prepare_role_update(Peer& peer, accounts::Role role) const;
    bool enqueue(Peer& peer, Message message, Completion completion = Completion::observe,
        OutputPolicy policy = OutputPolicy::ordinary);
    bool enqueue_prepared(Peer& peer, Message message, std::string wire, Completion completion,
        OutputPolicy policy = OutputPolicy::ordinary);
    template<class Packet> bool enqueue_shared(Peer& peer, std::shared_ptr<const Packet> frame,
        OutputPolicy policy = OutputPolicy::ordinary);
    bool enqueue_presence(Peer& peer, const Message& message, const std::shared_ptr<const PreparedFrame>& frame);
    bool enqueue_frame(Peer& peer, OutputFrame frame, OutputPolicy policy, bool front = false);
    void discard_output(Peer& peer, bool keep_front) noexcept;
    void force_close_for_output(Peer& peer, users::CloseCause cause);
    bool make_room_for_presence(Peer& peer, std::size_t bytes);
    [[nodiscard]] Message localized_status(StatusCode code, std::string_view text,
        std::optional<std::string_view> command = {}) const;
    void reject(Peer& peer, std::string_view status, std::optional<std::string_view> command = {},
                std::string_view description = {}, users::CloseCause cause = users::CloseCause::protocol_rejected,
                users::TimePoint now = users::Clock::now(), std::optional<std::int64_t> reconnect_after = {},
                std::string_view status_parameter = {});
    bool reject_user_capacity(Peer& peer, users::RegistryError error, accounts::Role role = accounts::Role::guest);
    void reject_inf(Peer& peer, std::string_view status, std::string_view command, const InfFieldFailure& failure);
    bool admit_search(Peer& peer, const Message& message, search::Operation operation, users::TimePoint now, search::Attempt& attempt);
    void receive_result(Id id, const Message& message, users::TimePoint now, search::Attempt& attempt);
    void receive_search(Id id, const Message& message, users::TimePoint now, search::Attempt& attempt);
    void receive_connection(Id id, const Message& message, users::TimePoint now, transfers::Attempt& attempt);
    void receive_impl(Id id, const Message& message, chat::FloodClock::time_point chat_now,
                      bool to_bot, ReceiveAttempts& attempts);
    void route_status(Id id, const Message& message, std::string_view command);
    void route_ban(Id id,const Message& message,users::TimePoint now);
    void route_mute(Id id,const Message& message,users::TimePoint now);
    [[nodiscard]] bool kick_duty_allows(std::uint64_t account, std::string_view channel) const noexcept;
    admin::KickError kick_impl(std::optional<Id> actor,std::optional<admin::VerifiedKickActor> verified,
        Id target,std::string_view reason,users::TimePoint now, std::string_view redirect = {});
    void route_kick(Id id,const Message& message,users::TimePoint now);
    void route_moderation_command(Id id, const Message& message, admin::HubCommand command, users::TimePoint now,
        bool plain_bot_message);
    [[nodiscard]] bool queue_kick(users::AuthSession actor, Id target, std::string_view reason, std::string_view category);
    void poll_scheduled_kicks();
    void route_hub_command(Id id, const Message& message, admin::HubCommand command, users::TimePoint now,
                           bool plain_bot_message);
    void reply_hub_info(Peer& peer, std::string_view topic, accounts::Role role, users::TimePoint now);
    [[nodiscard]] bool addressed_to_bot(const Message& message) const noexcept;
    bool reply_to_command(Peer& peer, std::string_view text, OutputPolicy policy = OutputPolicy::ordinary);
    bool send_command_reply(Peer& peer, std::string_view text, OutputPolicy policy = OutputPolicy::ordinary);
    std::size_t reply_to_command_chunk(Peer& peer, std::string_view text);
    admin::MuteError mute(Id actor, Id target, admin::MuteScope scope, bool enabled, users::TimePoint now, Peer* reply_to);
    admin::MuteError mute_impl(Id actor, Id target, admin::MuteScope scope, bool enabled, users::TimePoint now, Peer* reply_to);
    [[nodiscard]] bool bot_nickname_reserved(std::string_view nickname) const noexcept;
    const hub::MessageActionSource* find_message_action(const Message& message, bool to_bot) const;
    void sync_message_actions(users::TimePoint now);
    void observe_message_statistics() noexcept;
    void reply_message_notices(Peer& peer, std::string_view input, accounts::Role role, users::TimePoint now);
    [[nodiscard]] static bool receives_optional_broadcast(const Peer& peer, const hub::MessageActionSource& source,
        users::TimePoint now) noexcept;
    void run_message_actions(hub::MessageActionFlag event, Peer* actor, std::string_view input, users::TimePoint now);
    void route_message_action(const hub::MessageActionSource& source, Peer& peer, std::string_view input, users::TimePoint now);
    void reply_message_action_status(Peer& peer, std::string_view input, users::TimePoint now);
    enum class MessageActionPreview { manual, timer, topic_change, country };
    void preview_message_action(Peer& peer, std::string_view input, users::TimePoint now, MessageActionPreview mode);
    void run_message_action_timer(Peer& peer, std::string_view input, users::TimePoint now);
    struct MessageActionContext {
        const Peer* actor;
        std::string_view input;
        users::TimePoint now;
        std::optional<std::string_view> topic_override{};
        std::optional<std::size_t> active_users{};
        std::chrono::system_clock::time_point wall_now{std::chrono::system_clock::now()};
    };
    struct RenderedMessageAction { std::string text; bool missing_source{}; };
    [[nodiscard]] RenderedMessageAction render_message_action(const hub::MessageActionSource& source,
        MessageActionContext& context, std::string_view broadcast_country = {}) const;
    std::size_t publish_message_action(const hub::MessageActionSource& source, Peer* actor, std::string_view input,
        users::TimePoint now, hub::MessageActionTrigger trigger);
    void route_chat(Id id, const Message& message, users::TimePoint now, chat::Attempt& attempt);
    void relay(Peer& source, const std::shared_ptr<const PreparedFrame>& frame, bool include_source);
    void announce_departure(const Departure& departure, std::uint64_t recipient_cutoff);
    LoginLimits limits_;
    bool authentication_available_{true};
    logging::EventSink* const logger_;
    security::AuthenticationLimiter authentication_limiter_;
    std::shared_ptr<SidPool> pool_;
    struct CommandBot;
    std::unique_ptr<CommandBot> bot_;
    TransportObserver transport_changed_;
    users::SessionManager sessions_; // Outlives the peers that borrow models.
    users::CapacityDenialTracker capacity_denials_;
    admin::KickCore kick_core_;
    admin::MuteCore mute_core_;
    search::Core search_;
    SearchRouter search_router_;
    ResultRouter result_router_;
    transfers::Core transfers_;
    ConnectionRouter connection_router_;
    StatusRouter status_router_;
    chat::Core chat_;
    MessageRouter message_router_;
    HubMessages hub_messages_;
    SharedHubMessageFrame welcome_message_;
    std::array<SharedHubMessageFrame, accounts::role_catalog.size()> role_welcome_messages_;
    SharedHubMessageFrame motd_message_;
    SharedHubMessageFrame plain_motd_message_;
    SharedHubMessageFrame topic_message_;
    const users::TimePoint started_at_{users::Clock::now()};
    UserList user_list_;
    UserLogin user_login_;
    InfUpdates inf_updates_;
    UserDisconnect user_disconnect_;
    std::unordered_map<Id, std::unique_ptr<Peer>> peers_;
    struct MessageActionRuntime {
        users::TimePoint due, next_broadcast;
        std::optional<hub::MessageActionRun> last_run;
        std::uint64_t executions{}, queued_deliveries{};
    };
    std::shared_ptr<const hub::MessageActions> live_message_actions_;
    std::map<std::string, MessageActionRuntime, std::less<>> message_action_runtime_;
    std::size_t message_action_user_peak_{};
    std::uint64_t message_action_share_peak_{};
    std::uint64_t last_publication_{0};
    std::size_t queued_{0};
    admin::KickStatistics kick_statistics_{};
    struct DelayedKick {
        Id target;
        users::TimePoint due;
        std::string reason, category;
    };
    std::unordered_map<Id, DelayedKick> delayed_kicks_;
    std::uint64_t chat_policy_sequence_{};
    struct ReconnectWatch {
        std::uint64_t account{};
        Id previous{};
        users::TimePoint deadline;
        bool returned{};
    };
    std::map<std::uint64_t,ReconnectWatch> reconnects_;
    struct FloodWatch {
        Id target;
        std::uint64_t initial_count, policy;
        users::TimePoint deadline;
        bans::Timestamp ends_at;
    };
    std::unordered_map<std::uint64_t,FloodWatch> flood_watches_;
    struct AddressWatch {
        std::uint64_t actor;
        bans::Directory policy;
        users::TimePoint deadline;
        BanWatchReport report;
    };
    std::unordered_map<std::string,AddressWatch> address_watches_;
    std::uint64_t ban_observations_{};
    bans::Timestamp ban_applied_at_{bans::Directory::now()};
    bans::Timestamp ip_exceptions_checked_at_{ban_applied_at_};
    std::array<BanObservation,8> previous_bans_{};
    std::size_t next_previous_bans_{};
    admin::MuteStatistics mute_statistics_{};
    chat::Statistics chat_statistics_{};
    search::Statistics search_statistics_{};
    transfers::Statistics transfer_statistics_{};
};
} // namespace dc24h::adc
