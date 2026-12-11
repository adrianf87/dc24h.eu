#include "dc24h/api/server.hpp"
#include "dc24h/api/http.hpp"
#include "dc24h/api/webadmin.hpp"
#include "dc24h/logging/logger.hpp"
#include "dc24h/security/secret_file.hpp"
#include "dc24h/version.hpp"
#include "unix_listener.hpp"

#include <openssl/crypto.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <filesystem>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace dc24h::api {
namespace {
using logging::JsonCategory;

unsigned http_status(std::string_view reply) noexcept {
    constexpr std::string_view prefix = "HTTP/1.1 ";
    if (!reply.starts_with(prefix) || reply.size() < prefix.size() + 3) { return 0; }
    const auto code = reply.substr(prefix.size(), 3);
    unsigned status{};
    const auto [end, error] = std::from_chars(code.data(), code.data() + code.size(), status);
    return error == std::errc{} && end == code.data() + code.size() ? status : 0;
}

std::string_view logged_method(std::string_view method) noexcept {
    constexpr std::array<std::string_view, 7> methods{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"};
    return std::ranges::find(methods, method) == methods.end() ? std::string_view("other") : method;
}

template <std::size_t N>
constexpr std::size_t named_index(const std::array<std::string_view, N>& names, std::string_view key) noexcept {
    for (std::size_t i = 0; i < N; ++i) {
        if (names[i] == key) { return i; }
    }
    return N;
}
constexpr auto chat_received_index = named_index(chat::statistic_names, "received");
constexpr auto chat_public_index = named_index(chat::statistic_names, "public_dispatches");
constexpr auto chat_private_index = named_index(chat::statistic_names, "private_dispatches");
constexpr auto chat_rejected_index = named_index(chat::statistic_names, "rejected");
constexpr auto chat_flood_index = named_index(chat::statistic_names, "flood_limited");
constexpr auto search_queries_index = named_index(search::statistic_names, "queries_received");
constexpr auto search_routed_index = named_index(search::statistic_names, "queries_routed");
constexpr auto search_rejected_index = named_index(search::statistic_names, "queries_rejected");
constexpr auto search_results_index = named_index(search::statistic_names, "results_received");
constexpr auto transfer_ctm_index = named_index(transfers::statistic_names, "ctm_received");
constexpr auto transfer_rcm_index = named_index(transfers::statistic_names, "rcm_received");
constexpr auto transfer_unsupported_index = named_index(transfers::statistic_names, "peer_protocol_unsupported");
constexpr auto transfer_failed_index = named_index(transfers::statistic_names, "peer_connection_failed");
constexpr auto kick_succeeded_index = named_index(admin::kick_statistic_names, "succeeded");
constexpr auto kick_refused_index = named_index(admin::kick_statistic_names, "refused");
constexpr auto mute_applied_index = named_index(admin::mute_statistic_names, "applied");
constexpr auto mute_public_index = named_index(admin::mute_statistic_names, "public_blocked");
constexpr auto mute_private_index = named_index(admin::mute_statistic_names, "private_blocked");
static_assert(chat_received_index < chat::statistic_names.size());
static_assert(chat_public_index < chat::statistic_names.size());
static_assert(chat_private_index < chat::statistic_names.size());
static_assert(chat_rejected_index < chat::statistic_names.size());
static_assert(chat_flood_index < chat::statistic_names.size());
static_assert(search_queries_index < search::statistic_names.size());
static_assert(search_routed_index < search::statistic_names.size());
static_assert(search_rejected_index < search::statistic_names.size());
static_assert(search_results_index < search::statistic_names.size());
static_assert(transfer_ctm_index < transfers::statistic_names.size());
static_assert(transfer_rcm_index < transfers::statistic_names.size());
static_assert(transfer_unsupported_index < transfers::statistic_names.size());
static_assert(transfer_failed_index < transfers::statistic_names.size());
static_assert(kick_succeeded_index < admin::kick_statistic_names.size());
static_assert(kick_refused_index < admin::kick_statistic_names.size());
static_assert(mute_applied_index < admin::mute_statistic_names.size());
static_assert(mute_public_index < admin::mute_statistic_names.size());
static_assert(mute_private_index < admin::mute_statistic_names.size());
std::string json_text(std::string_view text) {
    constexpr std::string_view hex = "0123456789abcdef";
    std::string value = "\"";
    for (const char character : text) {
        const auto byte = static_cast<unsigned char>(character);
        if (byte < 0x20) {
            value += "\\u00";
            value += hex[byte >> 4];
            value += hex[byte & 0x0f];
        } else {
            if (byte == '"' || byte == '\\') { value += '\\'; }
            value += character;
        }
    }
    return value + '"';
}
}

std::string dashboard_json(const Snapshot& value) {
    std::string json{"{\"schema\":1,\"core_running\":"};
    json += value.core_running ? "true" : "false";
    json += ",\"database_enabled\":";
    json += value.database_enabled ? "true" : "false";
    const auto field = [&](std::string_view key, std::uint64_t count) {
        json += ",\"";
        json += key;
        json += "\":\"";
        json += std::to_string(count);
        json += '"';
    };
    field("uptime_seconds", value.uptime_seconds);
    field("users_online", value.online_users);
    field("users_peak", value.peak_online_users);
    field("users_logins", value.successful_logins);
    field("connections_active", value.active_connections);
    field("connections_peak", value.peak_connections);
    field("connections_accepted", value.accepted_connections);
    field("connections_rejected", value.rejected_connections);
    field("connections_closed", value.closed_connections);
    field("security_rejected", value.security_rejected);
    field("security_closed", value.security_closed);
    field("adc_frames", value.adc_frames);
    field("adcs_handshakes", value.adcs_handshakes);
    field("bytes_received", value.received_bytes);
    field("bytes_sent", value.sent_bytes);
    field("chat_received", value.chat.values[chat_received_index]);
    field("chat_public", value.chat.values[chat_public_index]);
    field("chat_private", value.chat.values[chat_private_index]);
    field("chat_rejected", value.chat.values[chat_rejected_index]);
    field("chat_flood_limited", value.chat.values[chat_flood_index]);
    field("search_queries", value.search.values[search_queries_index]);
    field("search_routed", value.search.values[search_routed_index]);
    field("search_rejected", value.search.values[search_rejected_index]);
    field("search_results", value.search.values[search_results_index]);
    field("search_tracked", value.search.tracked_searches);
    field("transfers_ctm", value.transfers.values[transfer_ctm_index]);
    field("transfers_rcm", value.transfers.values[transfer_rcm_index]);
    field("transfers_peer_unsupported", value.transfers.values[transfer_unsupported_index]);
    field("transfers_peer_failed", value.transfers.values[transfer_failed_index]);
    field("kicks_succeeded", value.kick.values[kick_succeeded_index]);
    field("kicks_refused", value.kick.values[kick_refused_index]);
    field("mutes_applied", value.mute.values[mute_applied_index]);
    field("mutes_public_blocked", value.mute.values[mute_public_index]);
    field("mutes_private_blocked", value.mute.values[mute_private_index]);
    json += '}';
    return json;
}

std::string share_limits_json(const users::ShareLimits& limits) {
    const auto range_json = [](const users::ShareRange& range) {
        return "{\"min_share\":\"" + std::to_string(range.minimum) + "\",\"max_share\":\"" + std::to_string(range.maximum) + "\"}";
    };
    std::string json = "{\"global\":" + range_json(limits.global);
    for (std::size_t rank = 0; rank < accounts::role_catalog.size(); ++rank) {
        json += "," + json_text(accounts::role_key(accounts::role_catalog[rank])) + ":" + range_json(limits.by_rank[rank]);
    }
    return json + '}';
}

std::string user_capacity_json(const users::UserCapacity& capacity) {
    std::string json = "{\"global\":" + std::to_string(capacity.global.value());
    for (std::size_t rank = 0; rank < accounts::role_catalog.size(); ++rank) {
        json += "," + json_text(accounts::role_key(accounts::role_catalog[rank])) + ":" + std::to_string(capacity.by_rank[rank].value());
    }
    return json + '}';
}

std::string users_json(const users::PresenceDirectory& directory) {
    std::string rows = "[";
    bool truncated = directory.truncated;
    bool first = true;
    const auto cap = static_cast<std::uint32_t>(users::presence_capacity);
    const auto limit = directory.count < cap ? directory.count : cap;
    for (std::uint32_t index = 0; index < limit; ++index) {
        const auto& user = directory.users[index];
        if (user.nickname_len == 0 || static_cast<std::size_t>(user.nickname_len) > user.nickname.size()) { truncated = true; continue; }
        bool controls = false;
        for (std::uint8_t byte_index = 0; byte_index < user.nickname_len; ++byte_index) {
            const auto byte = static_cast<unsigned char>(user.nickname[byte_index]);
            controls = controls || byte < 0x20 || byte == 0x7f;
        }
        bool sid_ok = true;
        for (const char value : user.sid) {
            const auto byte = static_cast<unsigned char>(value);
            sid_ok = sid_ok && ((byte >= 'A' && byte <= 'Z') || (byte >= '2' && byte <= '7'));
        }
        const auto role = accounts::role_key(user.role);
        if (controls || !sid_ok || role.empty()) { truncated = true; continue; }
        const std::string row = std::string("{\"session\":\"") + std::to_string(user.session_id) +
            "\",\"sid\":" + json_text(std::string_view(user.sid.data(), user.sid.size())) +
            ",\"nickname\":" + json_text(std::string_view(user.nickname.data(), user.nickname_len)) +
            ",\"transport\":\"" + (user.transport == users::Transport::adcs ? "adcs" : "adc") +
            "\",\"role\":" + json_text(role) +
            ",\"public_muted\":" + (user.public_muted ? "true" : "false") +
            ",\"private_muted\":" + (user.private_muted ? "true" : "false") + "}";
        if (rows.size() + row.size() > 11000) { truncated = true; break; }
        if (!first) { rows += ','; }
        first = false;
        rows += row;
    }
    rows += ']';
    return std::string("{\"schema\":1,\"truncated\":") + (truncated ? "true" : "false") + ",\"users\":" + rows + "}\n";
}

namespace {
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;
using storage::FileDescriptor;
constexpr auto header_timeout = 500ms;
constexpr auto poll_interval = 100ms;
constexpr auto token_check_interval = 1s;

struct Peer {
    FileDescriptor fd;
    int pid;
    std::array<char, max_request_bytes + 1> input;
    std::size_t received{};
    RequestParser parser;
    Request request;
    std::string output;
    std::size_t sent{};
    const Clock::time_point accepted{Clock::now()};
    const Clock::duration handler_time_at_accept;
    Clock::time_point output_ready{};
    bool authorized{};

    Peer(FileDescriptor socket, int process_id, Clock::duration handler_time)
        : fd(std::move(socket)), pid(process_id), handler_time_at_accept(handler_time) {}
    ~Peer() {
        erase_input();
        OPENSSL_cleanse(output.data(), output.size());
    }

    void erase_input() noexcept {
        OPENSSL_cleanse(input.data(), received);
        received = 0;
        request.erase_credentials();
    }
};

struct ApiCounters {
    std::uint64_t rate_pauses{}, resource_pauses{}, uid_rejected{}, capacity_rejected{};
    std::uint64_t pre_auth_evicted{}, pre_auth_timeouts{}, authentication_rejected{};
    std::uint64_t worker_failures{}, worker_restarts{}, token_reloads{}, token_reload_failures{};
};

std::string api_security_json(const ApiCounters& value) {
    return "{\"accept_rate_pauses\":" + std::to_string(value.rate_pauses) +
        ",\"accept_resource_pauses\":" + std::to_string(value.resource_pauses) +
        ",\"peer_uid_rejected\":" + std::to_string(value.uid_rejected) +
        ",\"capacity_rejected\":" + std::to_string(value.capacity_rejected) +
        ",\"pre_auth_evicted\":" + std::to_string(value.pre_auth_evicted) +
        ",\"pre_auth_timeouts\":" + std::to_string(value.pre_auth_timeouts) +
        ",\"authentication_rejected\":" + std::to_string(value.authentication_rejected) +
        ",\"worker_failures\":" + std::to_string(value.worker_failures) +
        ",\"worker_restarts\":" + std::to_string(value.worker_restarts) +
        ",\"token_reloads\":" + std::to_string(value.token_reloads) +
        ",\"token_reload_failures\":" + std::to_string(value.token_reload_failures) + "}";
}
bool path_text(const std::string& value) {
    return value.size() <= 4096 && std::none_of(value.begin(), value.end(), [](unsigned char c) { return c < 32 || c == 127; });
}
std::string search_json(const Snapshot& value) {
    std::string json{"{\"statistics\":{"};
    for(std::size_t i=0;i<search::statistic_names.size();++i){
        if(i){json+=',';}json+='\"';json+=search::statistic_names[i];json+="\":";json+=std::to_string(value.search.values[i]);
    }
    json+=",\"tracked_searches\":"+std::to_string(value.search.tracked_searches)+"},\"configuration\":{";
    const auto& s=value.search_settings;
    const auto boolean=[&](std::string_view key,bool enabled){json+='\"';json+=key;json+=enabled?"\":true,":"\":false,";};
    const auto number=[&](std::string_view key,std::uint64_t count){json+='\"';json+=key;json+="\":";json+=std::to_string(count);json+=',';};
    boolean("queries_enabled",s.queries_enabled);boolean("results_enabled",s.results_enabled);
    boolean("guest_queries",s.guests.queries);boolean("guest_results",s.guests.results);boolean("require_result_token",s.require_result_token);
    number("max_active_searches",s.tokens.total);number("max_active_per_user",s.tokens.per_owner);
    number("search_lifetime_seconds",static_cast<std::uint64_t>(s.tokens.lifetime.count()));
    number("query_rate",s.queries.rate);number("query_burst",s.queries.burst);number("query_byte_rate",s.queries.byte_rate);number("query_byte_burst",s.queries.byte_burst);
    number("result_rate",s.results.rate);number("result_burst",s.results.burst);number("result_byte_rate",s.results.byte_rate);number("result_byte_burst",s.results.byte_burst);
    json.pop_back();json+="}}";return json;
}
std::string transfers_json(const transfers::Statistics& statistics, const transfers::SecuritySettings& settings) {
    std::string json{"{\"statistics\":{"};
    for(std::size_t i=0;i<transfers::statistic_names.size();++i){
        if(i){json+=',';}json+='\"';json+=transfers::statistic_names[i];json+="\":";json+=std::to_string(statistics.values[i]);
    }
    json+="},\"configuration\":{";
    const auto boolean=[&](std::string_view key,bool enabled){json+='\"';json+=key;json+=enabled?"\":true,":"\":false,";};
    const auto number=[&](std::string_view key,std::uint32_t count){json+='\"';json+=key;json+="\":";json+=std::to_string(count);json+=',';};
    boolean("ctm_enabled",settings.ctm_enabled);boolean("rcm_enabled",settings.rcm_enabled);
    boolean("guest_initiate",settings.guests.initiate);boolean("guest_receive",settings.guests.receive);
    number("request_rate",settings.flood.requests.rate);number("request_burst",settings.flood.requests.burst);
    number("request_byte_rate",settings.flood.requests.byte_rate);number("request_byte_burst",settings.flood.requests.byte_burst);
    number("incoming_rate",settings.flood.incoming.rate);number("incoming_burst",settings.flood.incoming.burst);
    number("incoming_byte_rate",settings.flood.incoming.byte_rate);number("incoming_byte_burst",settings.flood.incoming.byte_burst);
    json+="\"allowed_protocols\":";
    if (settings.allowed_protocols.any()) { json+="\"any\""; }
    else {
        json+='[';
        bool first=true;
        for (const auto& name : settings.allowed_protocols.names()) {
            if (!first) { json+=','; } first=false;json+='\"';
            for (const char c : name) { if(c=='\"'||c=='\\'){json+='\\';}json+=c; }
            json+='\"';
        }
        json+=']';
    }
    json+="}}";return json;
}
std::string monitoring_json(const Snapshot& value) {
    std::string json = std::string("{\"available\":") + (value.process_available ? "true" : "false");
    const auto field = [&](std::string_view key, std::uint64_t count) {
        json += ",\"";
        json += key;
        json += "\":\"";
        json += std::to_string(count);
        json += '"';
    };
    field("cpu_user_ms", value.cpu_user_ms);
    field("cpu_system_ms", value.cpu_system_ms);
    field("cpu_window_ms", value.cpu_window_ms);
    field("cpu_delta_ms", value.cpu_delta_ms);
    field("rss_bytes", value.rss_bytes);
    field("sessions_accepted", value.sessions_accepted);
    field("sessions_negotiating", value.sessions_negotiating);
    field("sessions_identified", value.sessions_identified);
    field("sessions_ready", value.sessions_ready);
    field("sessions_closing", value.sessions_closing);
    field("sessions_closed", value.sessions_closed);
    field("sessions_created", value.sessions_created);
    field("sessions_completed", value.sessions_completed);
    field("login_samples", value.login_samples);
    field("login_last_ms", value.login_last_ms);
    field("login_max_ms", value.login_max_ms);
    field("reactor_samples", value.reactor_samples);
    field("reactor_last_ms", value.reactor_last_ms);
    field("reactor_max_ms", value.reactor_max_ms);
    field("tracked_ips", value.transport_security.tracked_ips);
    field("tracked_ipv6_64", value.transport_security.tracked_ipv6_64);
    field("tracked_ipv6_48", value.transport_security.tracked_ipv6_48);
    field("history_rejected", value.transport_security.history_rejected);
    field("accept_rate_pauses", value.transport_security.accept_rate_pauses);
    field("tls_rate_rejected", value.transport_security.tls_rate_rejected);
    field("input_rate_closed", value.transport_security.input_rate_closed);
    field("parser_work_closed", value.transport_security.parser_work_closed);
    json += '}';
    return json;
}
std::string status_json(const Snapshot& value, const ApiCounters& api) {
    // Emitted by the C++ status owner at the point of taking/serializing its
    // current snapshot. This UTC clock is not a monotonic time source: Node
    // bounds skew, and the browser ages the already-validated receipt using
    // performance.now() rather than trusting subsequent wall-clock changes.
    const auto observed_unix_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    std::string chat_json{"{"};
    // Names are a fixed allowlist; values contain aggregate counters only.
    for (std::size_t i = 0; i < chat::statistic_names.size(); ++i) {
        if (i != 0) { chat_json += ','; }
        chat_json += '\"'; chat_json += chat::statistic_names[i]; chat_json += "\":";
        chat_json += std::to_string(value.chat.values[i]);
    }
    chat_json += '}';
    std::string kick_json="{";
    for(std::size_t i=0;i<admin::kick_statistic_names.size();++i){
        if(i){kick_json+=',';}kick_json+='"';kick_json+=admin::kick_statistic_names[i];kick_json+="\":\"";
        kick_json+=std::to_string(value.kick.values[i]);kick_json+='"';
    }
    kick_json+='}';
    std::string mute_json="{";
    for(std::size_t i=0;i<admin::mute_statistic_names.size();++i){
        if(i){mute_json+=',';}mute_json+='"';mute_json+=admin::mute_statistic_names[i];mute_json+="\":\"";
        mute_json+=std::to_string(value.mute.values[i]);mute_json+='"';
    }
    mute_json+='}';
    const auto& ban=value.ban_refresh;
    const std::string ban_json=std::string("{\"enabled\":")+(ban.enabled?"true":"false")+
        ",\"degraded\":"+(ban.degraded?"true":"false")+",\"reads\":\""+std::to_string(ban.reads)+
        "\",\"failures\":\""+std::to_string(ban.failures)+"\",\"applied\":\""+std::to_string(ban.applied)+
        "\",\"sessions_closed\":\""+std::to_string(ban.sessions_closed)+"\",\"last_success_at\":"+std::to_string(ban.last_success_at)+"}";
    return "{\"api_version\":\"v1\",\"observation\":{\"schema\":1,\"observed_unix_ms\":" +
        std::to_string(observed_unix_ms) + "},\"server\":{\"product_id\":\"dc24h\",\"name\":\"dc24h.eu\",\"version\":\"" +
        std::string(dc24h::version) + "\"" +
        (value.hub_name.empty() ? std::string{} : ",\"hub_name\":" + json_text(value.hub_name) +
            ",\"hub_name_editable\":" + (value.hub_name_editable ? "true" : "false") +
            ",\"hub_description\":" + json_text(value.hub_description) + ",\"hub_topic\":" + json_text(value.hub_topic) +
            ",\"hub_profile_editable\":" + (value.hub_profile_editable ? "true" : "false")) +
        (value.bot_nickname.empty() ? std::string{} : ",\"bot_nickname\":" + json_text(value.bot_nickname) +
            ",\"bot_description\":" + json_text(value.bot_description)) +
        (value.share_limits ? ",\"share_limits\":" + share_limits_json(*value.share_limits) : std::string{}) +
        (value.user_capacity ? ",\"user_limits\":" + user_capacity_json(*value.user_capacity) : std::string{}) +
        (value.hub_send_user_info ? std::string(",\"hub_send_user_info\":") + (*value.hub_send_user_info ? "1" : "0") : std::string{}) +
        ",\"core_running\":" + (value.core_running ? "true" : "false") +
        ",\"uptime_seconds\":" + std::to_string(value.uptime_seconds) + "},\"network\":{\"active_connections\":" +
        std::to_string(value.active_connections) + ",\"accepted_connections\":" + std::to_string(value.accepted_connections) +
        ",\"adc_frames\":" + std::to_string(value.adc_frames) + ",\"adcs_handshakes\":" + std::to_string(value.adcs_handshakes) +
        ",\"security_rejected\":" + std::to_string(value.security_rejected) + ",\"security_closed\":" +
        std::to_string(value.security_closed) + ",\"rejected_connections\":" + std::to_string(value.rejected_connections) +
        ",\"closed_connections\":" + std::to_string(value.closed_connections) +
        ",\"received_bytes\":" + std::to_string(value.received_bytes) + ",\"sent_bytes\":" + std::to_string(value.sent_bytes) +
        ",\"peak_connections\":" + std::to_string(value.peak_connections) +
        ",\"listeners_started\":" + (value.listeners_started ? "true" : "false") +
        ",\"accepting\":" + (value.listeners_ready ? "true" : "false") +
        ",\"accept_cooldown\":" + (value.accept_cooldown ? "true" : "false") +
        ",\"connection_capacity_available\":" + (value.connection_capacity_available ? "true" : "false") +
        ",\"accept_pauses\":" + std::to_string(value.accept_pauses) + "},\"users\":{\"online\":" +
        std::to_string(value.online_users) + ",\"peak_online\":" + std::to_string(value.peak_online_users) +
        ",\"successful_logins\":" + std::to_string(value.successful_logins) + "},\"chat\":" + chat_json + ",\"kick\":"+kick_json+",\"mute\":"+mute_json+(ban.enabled?",\"ban_refresh\":"+ban_json:std::string{})+",\"search\":" + search_json(value) + ",\"transfers\":" + transfers_json(value.transfers, value.transfer_settings) + ",\"database\":{\"enabled\":" +
        (value.database_enabled ? "true" : "false") +
        (value.database_reachable ? std::string(",\"reachable\":") + (*value.database_reachable ? "true" : "false") : "") +
        "},\"dashboard\":" + dashboard_json(value) +
        (value.configuration ? ",\"configuration\":" + configuration_json(*value.configuration) : "") +
        ",\"monitoring\":" + monitoring_json(value) + ",\"api_security\":" + api_security_json(api) + "}\n";
}
} // namespace

void validate(const Options& options) {
    const auto path = std::filesystem::path(options.socket_path);
    if (!path_text(options.socket_path) || !path_text(options.token_file) ||
        options.max_connections == 0 || options.max_connections > 128 ||
        options.request_timeout == 0 || options.request_timeout > 30 ||
        (!options.socket_path.empty() && (!path.is_absolute() || options.socket_path.size() >= sizeof(sockaddr_un::sun_path) ||
            path.filename().empty() || path.filename().string().size() > 64 || path.filename() == "." || path.filename() == "..")) ||
        (options.enabled && (options.socket_path.empty() || options.token_file.empty()))) {
        throw std::invalid_argument("Invalid local API settings");
    }
}

struct Server::Impl {
    logging::Logger& logger;
    Options options;
    StatusProvider status;
    FailureHandler failure;
    AccountHandler accounts;
    UsersProvider users;
    TlsReload tls_reload;
    AccountHandler live_kick;
    AccountHandler hub_profile;
    AccountHandler hublist;
    std::string moderation_instance;
    std::stop_token shutdown;
    std::vector<std::string_view> form_paths;
    std::array<char, 64> token{};
    bool token_available{};
    Clock::time_point next_token_check{};
    UnixListener listener;
    security::TokenBucket admission{{64, 128}};
    ApiCounters counters;
    Clock::duration handler_time{};
    bool started{};
    std::atomic<bool> failed{false};
    std::jthread worker;

    Impl(logging::Logger& log, Options config, StatusProvider provider, FailureHandler handler,
         AccountHandler account_handler, UsersProvider user_provider, TlsReload reload,
         AccountHandler kick_handler,std::string instance, AccountHandler name_handler, AccountHandler hublist_handler,
         std::stop_token stop)
        : logger(log), options(std::move(config)), status(std::move(provider)), failure(std::move(handler)),
          accounts(std::move(account_handler)), users(std::move(user_provider)), tls_reload(std::move(reload)),
          live_kick(std::move(kick_handler)), hub_profile(std::move(name_handler)), hublist(std::move(hublist_handler)),
          moderation_instance(std::move(instance)), shutdown(std::move(stop)) {
        validate(options);
        if (!options.enabled || !status) { throw std::invalid_argument("Invalid local API settings"); }
        if (live_kick) { form_paths.push_back("/api/v1/stage4/kick"); }
        if (hub_profile) {
            form_paths.insert(form_paths.end(), {hub_name_path, stage4_hub_name_path, hub_profile_path, stage4_hub_profile_path,
                stage4_hub_language_path, hub_share_limits_path, stage4_hub_share_limits_path, hub_user_limits_path,
                stage4_hub_user_limits_path});
        }
        if (hublist) {
            form_paths.insert(form_paths.end(), {hublist_path, hublist_entry_path, hublist_limit_path, stage4_hublist_path,
                stage4_hublist_status_path, stage4_hublist_entry_path, stage4_hublist_limit_path});
        }
        (void)load_token();
        next_token_check = Clock::now() + token_check_interval;
    }

    ~Impl() {
        worker.request_stop();
        if (worker.joinable()) { worker.join(); }
        OPENSSL_cleanse(token.data(), token.size());
    }

    bool load_token() {
        std::string candidate;
        try { candidate = security::read_private_secret(options.token_file); }
        catch (const std::exception&) { throw std::runtime_error("Cannot read private API token file"); }
        struct Erase {
            std::string& value;
            ~Erase() { OPENSSL_cleanse(value.data(), value.size()); }
        } erase{candidate};
        if (!valid_token(candidate)) { throw std::runtime_error("API token must contain 64 hexadecimal characters"); }
        if (token_available && CRYPTO_memcmp(token.data(), candidate.data(), token.size()) == 0) { return false; }
        OPENSSL_cleanse(token.data(), token.size());
        std::ranges::copy(candidate, token.begin());
        token_available = true;
        return true;
    }

    void check_token() noexcept {
        const auto now = Clock::now();
        if (now < next_token_check) { return; }
        next_token_check = now + token_check_interval;
        try {
            if (load_token()) {
                ++counters.token_reloads;
                logger.info("Local API token reloaded");
                logger.event_json(JsonCategory::hub, "api_token_reloaded");
            }
        } catch (...) {
            ++counters.token_reload_failures;
            if (token_available) {
                OPENSSL_cleanse(token.data(), token.size());
                token_available = false;
                logger.warning("Local API token unavailable");
                logger.event_json(JsonCategory::hub, "api_token_unavailable");
            }
        }
    }

    void bind_socket() {
        listener.open(options.socket_path, static_cast<int>(options.max_connections));
    }

    std::string dispatch(const Request& request, int peer_pid, std::string_view& operation) {
        const bool head = request.method == "HEAD";
        if (shutdown.stop_requested() && request.method != "GET" && request.method != "HEAD") {
            operation = "shutdown";
            return response(503, "{\"error\":\"shutting_down\"}\n");
        }
        if (request.target == webadmin_host_path) {
            operation = "webadmin_host";
            if (!accounts || options.webadmin_hub_pid < 2) { return response(404, "{\"error\":\"not_found\"}", head); }
            if (peer_pid != options.webadmin_hub_pid) { return response(403, "{\"error\":\"forbidden\"}", head); }
            return accounts(request);
        }
        if (live_kick && request.target == "/api/v1/stage4/kick") { operation = "kick"; return live_kick(request); }
        if (hub_profile && (request.target == hub_name_path || request.target == stage4_hub_name_path ||
                            request.target == hub_profile_path || request.target == stage4_hub_profile_path ||
                            request.target == stage4_hub_language_path ||
                            request.target == hub_share_limits_path || request.target == stage4_hub_share_limits_path ||
                            request.target == hub_user_limits_path || request.target == stage4_hub_user_limits_path)) {
            operation = "hub_profile";
            return hub_profile(request);
        }
        if (hublist && (request.target == hublist_path || request.target == hublist_entry_path || request.target == hublist_limit_path ||
                        request.target == stage4_hublist_path || request.target == stage4_hublist_status_path ||
                        request.target == stage4_hublist_entry_path || request.target == stage4_hublist_limit_path)) {
            operation = "hublist";
            return hublist(request);
        }
        if (tls_reload.apply && request.target == "/api/v1/tls/reload") {
            operation = "tls_reload";
            if (!request.body.empty()) { return response(400, "{\"error\":\"bad_request\"}\n"); }
            if (request.method == "GET") {
                if (shutdown.stop_requested() || !status().listeners_started) { return response(503, "{\"error\":\"not_ready\"}\n"); }
                return response(200, "{\"schema\":1,\"hostname\":" + json_text(tls_reload.hostname) +
                    ",\"certificate_chain\":" + json_text(tls_reload.certificate_chain) +
                    ",\"private_key_path\":" + json_text(tls_reload.private_key) + "}\n");
            }
            if (request.method == "POST") {
                return tls_reload.apply() ? response(200, "{\"status\":\"reloaded\"}\n")
                                          : response(503, "{\"error\":\"tls_reload_refused\"}\n");
            }
            return response(405, "{\"error\":\"method_not_allowed\"}\n", head, "GET, POST");
        }
        // Route the subtree through AccessGate for exact Owner-only status and actions.
        const bool hub_action = request.target.starts_with("/api/v1/management/hub/");
        if (accounts && (request.target == "/api/v1/stage4/identity-summary" || request.target == "/api/v1/stage4/admin" ||
            request.target == "/api/v1/stage4/tls/renewal" ||
            request.target.starts_with("/api/v1/accounts") || request.target == "/api/v1/admin" ||
            request.target == "/api/v1/admin/access" || request.target.starts_with("/api/v1/bans") ||
            request.target == "/api/v1/audit" || request.target == "/api/v1/management" ||
            request.target == "/api/v1/management/authorize" ||
            request.target == "/api/v1/management/configuration" ||
            request.target == "/api/v1/management/configuration/write" ||
            request.target == "/api/v1/management/configuration/restore" || hub_action)) {
            operation = "administration";
            if (hub_action) { operation = "hub_service"; }
            else if (request.target.starts_with("/api/v1/accounts")) { operation = "accounts"; }
            else if (request.target.starts_with("/api/v1/bans")) { operation = "bans"; }
            else if (request.target.starts_with("/api/v1/management/configuration")) { operation = "configuration"; }
            return accounts(request);
        }
        if (request.method != "GET") { return response(405, "{\"error\":\"method_not_allowed\"}\n", head); }
        if (request.target == "/api/v1/health") { operation = "health"; return response(200, "{\"status\":\"ok\"}\n"); }
        // Do not overload the historical API-worker liveness check with a
        // readiness promise. This probe requires an active Core and the
        // complete ADC/ADCS listener set accepting connections.
        if (request.target == "/api/v1/ready") {
            operation = "readiness";
            if (shutdown.stop_requested()) { return response(503, "{\"error\":\"not_ready\"}\n"); }
            const auto snapshot = status();
            return !shutdown.stop_requested() && snapshot.core_running && snapshot.listeners_ready
                ? response(200, "{\"status\":\"ready\"}\n")
                : response(503, "{\"error\":\"not_ready\"}\n");
        }
        if (request.target == "/api/v1/status") { operation = "status"; return response(200, status_json(status(), counters)); }
        if (request.target == "/api/v1/users" && users) {
            operation = "users";
            auto json=users_json(users());
            if(live_kick&&!moderation_instance.empty()){
                json.resize(json.size()-2);
                json+=",\"moderation_instance\":"+json_text(moderation_instance)+"}\n";
            }
            return response(200,json);
        }
        return response(404, "{\"error\":\"not_found\"}\n");
    }
    bool receive(Peer& peer) {
        const auto count = ::recv(peer.fd.get(), peer.input.data() + peer.received, peer.input.size() - peer.received, 0);
        if (count == 0) { return false; }
        if (count < 0) { return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR; }
        peer.received += static_cast<std::size_t>(count);
        const std::string_view input(peer.input.data(), peer.received);
        const auto state = peer.parser.parse(input, peer.request, {bool(accounts), form_paths});
        std::string_view operation;
        if (state == ParseState::invalid) {
            operation = "invalid";
            peer.output = response(400, "{\"error\":\"bad_request\"}\n");
        } else if (state == ParseState::too_large) {
            operation = "too_large";
            peer.output = response(431, "{\"error\":\"headers_too_large\"}\n");
        } else if (peer.parser.headers_complete() && (!peer.authorized || state == ParseState::complete)) {
            check_token();
            // Recheck at dispatch in case the token rotated while a form body arrived.
            peer.authorized = token_available && authenticate(peer.request.authorization, {token.data(), token.size()});
            if (!peer.authorized) {
                ++counters.authentication_rejected;
                operation = "authentication";
                peer.output = response(401, "{\"error\":\"unauthorized\"}\n", peer.request.method == "HEAD");
            } else if (state == ParseState::complete) {
                operation = "unmatched";
                const auto started_at = Clock::now();
                peer.output = dispatch(peer.request, peer.pid, operation);
                handler_time += Clock::now() - started_at;
            }
        }
        if (!peer.output.empty()) {
            peer.output_ready = Clock::now();
            if (logger.connection_json_enabled()) {
                const auto code = http_status(peer.output);
                if (state == ParseState::invalid || state == ParseState::too_large) {
                    logger.event_json(JsonCategory::api, "api_request", {{"operation", operation}, {"status", code}});
                } else {
                    logger.event_json(JsonCategory::api, "api_request", {
                        {"operation", operation}, {"method", logged_method(peer.request.method)}, {"status", code},
                    });
                }
            }
            peer.erase_input();
        }
        return true;
    }

    bool service(Peer& peer, short events) {
        const auto now = Clock::now();
        const auto timeout = std::chrono::seconds(options.request_timeout);
        if (peer.output.empty()) {
            const auto elapsed = now - peer.accepted;
            // While another authenticated handler runs, the worker cannot read
            // this peer's headers. The total request deadline still applies.
            if (elapsed >= timeout || (!peer.authorized &&
                elapsed - (handler_time - peer.handler_time_at_accept) >= header_timeout)) {
                if (!peer.authorized) { ++counters.pre_auth_timeouts; }
                return false;
            }
        } else if (now - peer.output_ready >= (peer.authorized ? timeout : header_timeout)) {
            return false;
        }
        if ((events & (POLLERR | POLLNVAL)) != 0) { return false; }
        if (peer.output.empty() && (events & (POLLIN | POLLHUP)) != 0 && !receive(peer)) { return false; }
        if (!peer.output.empty() && (events & (POLLOUT | POLLHUP)) != 0) {
            const auto count = ::send(peer.fd.get(), peer.output.data() + peer.sent, peer.output.size() - peer.sent, MSG_NOSIGNAL);
            if (count == 0) { return false; }
            if (count < 0) { return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR; }
            peer.sent += static_cast<std::size_t>(count);
            if (peer.sent == peer.output.size()) { return false; }
        }
        return true;
    }

    using Peers = std::vector<std::unique_ptr<Peer>>;

    void accept_peers(Peers& peers, Clock::time_point& accept_at, std::chrono::milliseconds& backoff, std::stop_token stop) {
        const auto max_pending = std::max(1U, options.max_connections / 2);
        const auto pending_peer = [](const auto& peer) { return !peer->authorized; };
        auto pending = static_cast<unsigned>(std::ranges::count_if(peers, pending_peer));
        for (unsigned attempt = 0; attempt < 16 && !stop.stop_requested(); ++attempt) {
            const auto now = Clock::now();
            if (!admission.available(now)) {
                accept_at = admission.ready_at(now);
                ++counters.rate_pauses;
                return;
            }
            FileDescriptor socket(::accept4(listener.fd(), nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC));
            const auto error = errno;
            if (!socket && (error == EAGAIN || error == EWOULDBLOCK)) { return; }
            (void)admission.admit(now);
            if (!socket) {
                if (error == EINTR || error == ECONNABORTED) { continue; }
                if (error == EMFILE || error == ENFILE || error == ENOBUFS || error == ENOMEM) {
                    ++counters.resource_pauses;
                    accept_at = now + backoff;
                    backoff = std::min(backoff * 2, 1000ms);
                    return;
                }
                throw std::runtime_error("Local API worker failed");
            }
            backoff = poll_interval;
            ucred credentials{};
            socklen_t size = sizeof(credentials);
            if (::getsockopt(socket.get(), SOL_SOCKET, SO_PEERCRED, &credentials, &size) != 0 ||
                size != sizeof(credentials) || credentials.uid != ::geteuid()) {
                ++counters.uid_rejected;
                continue;
            }
            if (pending >= max_pending || peers.size() >= options.max_connections) {
                const auto oldest = std::ranges::find_if(peers, pending_peer);
                if (oldest == peers.end()) {
                    ++counters.capacity_rejected;
                    continue;
                }
                peers.erase(oldest);
                --pending;
                ++counters.pre_auth_evicted;
            }
            peers.push_back(std::make_unique<Peer>(std::move(socket), credentials.pid, handler_time));
            // Give pending peers a read before their slots can be recycled.
            if (++pending == max_pending) { return; }
        }
    }

    void run(std::stop_token stop) {
        Peers peers;
        peers.reserve(options.max_connections);
        std::vector<pollfd> watches;
        watches.reserve(options.max_connections + 1);
        auto accept_at = Clock::time_point::min();
        auto backoff = poll_interval;
        if (failed.exchange(false)) {
            ++counters.worker_restarts;
            logger.info("Local API worker recovered");
            logger.event_json(JsonCategory::hub, "api_recovered");
        }
        while (!stop.stop_requested()) {
            check_token();
            watches.clear();
            const auto now = Clock::now();
            const bool accepting = now >= accept_at;
            watches.push_back({accepting ? listener.fd() : -1, POLLIN, 0});
            for (const auto& peer : peers) {
                watches.push_back({peer->fd.get(), static_cast<short>(peer->output.empty() ? POLLIN : POLLOUT), 0});
            }
            const auto wait = accepting ? poll_interval : std::min(poll_interval, std::chrono::ceil<std::chrono::milliseconds>(accept_at - now));
            const int ready = ::poll(watches.data(), watches.size(), static_cast<int>(wait.count()));
            if (ready < 0 && errno == EINTR) { continue; }
            if (ready < 0 || (watches.front().revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                throw std::runtime_error("Local API worker failed");
            }
            if (stop.stop_requested()) { return; }
            for (std::size_t i = peers.size(); i-- > 0;) {
                if (!service(*peers[i], watches[i + 1].revents)) {
                    peers.erase(peers.begin() + static_cast<std::ptrdiff_t>(i));
                }
            }
            if ((watches.front().revents & POLLIN) != 0) { accept_peers(peers, accept_at, backoff, stop); }
        }
    }

    void supervise(std::stop_token stop) noexcept {
        auto delay = poll_interval;
        while (!stop.stop_requested()) {
            const auto started_at = Clock::now();
            try {
                if (listener.fd() < 0) {
                    if (shutdown.stop_requested()) { return; }
                    bind_socket();
                }
                run(stop);
                return;
            } catch (...) {
                listener.close();
                if (stop.stop_requested() || shutdown.stop_requested()) { return; }
                ++counters.worker_failures;
                if (!failed.exchange(true)) {
                    logger.warning("Local API worker failed");
                    logger.event_json(JsonCategory::hub, "api_degraded");
                }
                if (failure) {
                    try { failure(); } catch (...) {}
                    return;
                }
                if (Clock::now() - started_at >= 10s) { delay = poll_interval; }
                const auto retry_at = Clock::now() + delay;
                while (!stop.stop_requested() && !shutdown.stop_requested() && Clock::now() < retry_at) {
                    std::this_thread::sleep_until(std::min(retry_at, Clock::now() + poll_interval));
                }
                delay = std::min(delay * 2, 5000ms);
            }
        }
    }
};

Server::Server(logging::Logger& logger, Options options, StatusProvider status, FailureHandler failure,
               AccountHandler accounts, UsersProvider users, TlsReload tls_reload,
               AccountHandler live_kick,std::string moderation_instance, AccountHandler hub_profile, AccountHandler hublist,
               std::stop_token shutdown)
    : impl_(std::make_unique<Impl>(logger, std::move(options), std::move(status), std::move(failure),
                                  std::move(accounts), std::move(users), std::move(tls_reload),
                                  std::move(live_kick),std::move(moderation_instance),std::move(hub_profile),std::move(hublist),
                                  std::move(shutdown))) {}
Server::~Server() = default;
void Server::start() {
    if (impl_->started) { throw std::logic_error("Local API start may only be called once"); }
    impl_->started = true;
    if (impl_->shutdown.stop_requested()) { return; }
    try {
        impl_->bind_socket();
        if (impl_->shutdown.stop_requested()) { impl_->listener.close(); return; }
        impl_->worker = std::jthread([this](std::stop_token stop) { impl_->supervise(stop); });
        impl_->logger.info("Local API listening");
        impl_->logger.event_json(JsonCategory::hub, "api_listening");
    } catch (...) { impl_->listener.close(); throw; }
}
bool Server::failed() const noexcept { return impl_->failed.load(); }
} // namespace dc24h::api
