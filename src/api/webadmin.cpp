#include "dc24h/api/webadmin.hpp"
#include "dc24h/admin/live_hub_commands.hpp"
#include "dc24h/api/http.hpp"
#include "dc24h/audit/repository.hpp"
#include "dc24h/configuration/configuration.hpp"
#include "dc24h/security/secret_file.hpp"

#include <openssl/crypto.h>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <optional>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace dc24h::api {
bool active_hub_owner(database::Connection& connection, accounts::AccountId account) {
    return connection.scalar(
        "SELECT COUNT(*) FROM dc24h_accounts a JOIN dc24h_account_adc_credentials c ON c.account_id=a.id "
        "WHERE a.id=? AND a.role='owner' AND a.status='active'", {std::to_string(account.value())}) == "1";
}

namespace {
constexpr std::string_view hublist_prefix = "hublist.";
constexpr std::string_view users_prefix = "users.";
constexpr std::string_view send_user_info = "hub.send_user_info";
constexpr std::array profile_fields{
    std::pair{"hub.name", &hub::Profile::name},
    std::pair{"hub.description", &hub::Profile::description},
    std::pair{"hub.topic", &hub::Profile::topic},
    std::pair{"bot.nickname", &hub::Profile::bot_nickname},
    std::pair{"bot.description", &hub::Profile::bot_description},
};

bool host_setting(std::string_view key) {
    return key == certificate_settings[0] || key == certificate_settings[1] || key == tls_renewal_setting ||
        key == session_idle_setting;
}

std::string_view word(std::string_view& input) {
    const auto first = input.find_first_not_of(' ');
    if (first == std::string_view::npos) { input = {}; return {}; }
    input.remove_prefix(first);
    const auto end = input.find(' ');
    const auto result = input.substr(0, end);
    input.remove_prefix(end == std::string_view::npos ? input.size() : end + 1);
    return result;
}

void append_line(std::string& output, std::string_view line) {
    if (!output.empty()) { output += '\n'; }
    output += line;
}

std::string webadmin_values(const configuration::HubProfile& profile, const configuration::Hublist& hublist,
    std::string_view key) {
    std::string result;
    const auto add = [&](std::string_view name, std::string_view value) {
        if (key.empty() || key == name) { append_line(result, std::string(name) + '=' + std::string(value)); }
    };
    const auto current = profile.get();
    for (const auto& [name, field] : profile_fields) {
        if (profile.profile_editable() || (!key.empty() && std::string_view(name).starts_with("bot.")) ||
            (profile.editable() && field == &hub::Profile::name)) {
            add(name, current.get()->*field);
        }
    }
    add(hub_language_setting, current->language_code());
    if (profile.profile_editable() || !key.empty()) {
        add(send_user_info, current->send_user_info() ? "1" : "0");
        for (const auto& setting : users::share_settings()) {
            add(std::string(users_prefix) + setting.key(), std::to_string(setting.value(current->share_limits)));
        }
        if (current->user_capacity) {
            for (const auto& setting : users::user_capacity_keys()) {
                add(std::string(users_prefix) + setting.name(), std::to_string(setting.limit(*current->user_capacity).value()));
            }
        }
    }
    if (hublist.editable()) {
        const auto s = hublist.get();
        add("hublist.enabled", s->enabled ? "on" : "off");
        add("hublist.ping_enabled", s->ping_enabled ? "on" : "off");
        add("hublist.register_on_startup", s->register_on_startup ? "on" : "off");
        add("hublist.registration_interval", std::to_string(s->registration_interval));
        add("hublist.max_entries", std::to_string(s->max_entries));
        add("hublist.address", s->address);
        add("hublist.website", s->website);
        add("hublist.network", s->network);
        add("hublist.owner", s->owner);
        std::string targets, published;
        const auto add_word = [](std::string& list, std::string_view item) {
            if (!list.empty()) { list += ' '; }
            list += item;
        };
        for (const auto& target : s->targets()) { add_word(targets, target); }
        for (std::size_t i = 0; i < hublist::publish_fields.size(); ++i) {
            if (s->sends(static_cast<hublist::Field>(i))) { add_word(published, hublist::publish_fields[i]); }
        }
        add("hublist.targets", targets);
        add("hublist.published", published);
    }
    return result;
}

void edit_hub_settings(configuration::HubProfile& profile, configuration::Hublist& hublist,
    std::string_view key, std::string_view value) {
    if (key == send_user_info) {
        const auto enabled = hub::parse_send_user_info(value);
        if (!enabled) { throw std::invalid_argument("send_user_info must be 0 or 1"); }
        profile.edit([&](auto& current) { current.saved_send_user_info = enabled; });
        return;
    }
    if (key.starts_with(users_prefix)) {
        const auto name = key.substr(users_prefix.size());
        if (const auto share = users::share_setting(name)) {
            const auto bytes = users::parse_share_size(value);
            profile.edit([&](auto& current) { share->set(current.share_limits, bytes); });
        } else if (const auto capacity = users::user_capacity_key(name)) {
            const auto maximum = capacity->parse(value);
            profile.edit([&](auto& current) { capacity->set(current.user_capacity.value(), maximum); });
        } else {
            throw std::invalid_argument("Invalid user limit key");
        }
        return;
    }
    for (const auto& [name, field] : profile_fields) {
        if (key == name) {
            profile.edit([&](auto& current) { current.*field = value; });
            return;
        }
    }
    const auto field = key.substr(hublist_prefix.size());
    hublist.edit([&](auto& current) {
        if (field == "published") { hublist::set_published(current, value); }
        else if (field == "address" || field == "website" || field == "network" || field == "owner") {
            hublist::apply_setting(current, "hublist.identity", field, value);
        } else { hublist::apply_setting(current, "hublist", field, value); }
    });
}

struct Erase {
    std::string& value;
    ~Erase() { OPENSSL_cleanse(value.data(), value.size()); }
};

// The peer is the local account service. It authenticates the hub PID and the
// existing private API bearer, then uses its own restricted host controllers.
std::string request_host_settings(const Options& account_api, accounts::AccountId actor,
    std::string_view key, std::optional<std::string_view> value, std::stop_token stop) {
    if (!account_api.enabled || stop.stop_requested()) { return {}; }
    sockaddr_un address{};
    if (!account_api.socket_path.starts_with('/') || account_api.socket_path.size() >= sizeof(address.sun_path)) { return {}; }
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, account_api.socket_path.c_str(), account_api.socket_path.size() + 1);
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) { return {}; }
    struct Close { int fd; ~Close() { (void)::close(fd); } } close{fd};
    if (::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) { return {}; }
    struct ucred peer{};
    socklen_t size = sizeof(peer);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) != 0 || size != sizeof(peer) || peer.uid != ::geteuid()) {
        return {};
    }

    std::string token;
    try { token = security::read_private_secret(account_api.token_file); }
    catch (const std::runtime_error&) { return {}; }
    const Erase erase_token{token};
    if (!valid_token(token)) { return {}; }
    std::string body = value ? "operation=set" : "operation=get";
    body += "&actor_id=" + std::to_string(actor.value()) + "&key=" + std::string(key);
    if (value) {
        body += "&value=";
        constexpr std::string_view hex = "0123456789ABCDEF";
        for (const unsigned char byte : *value) {
            body += '%';
            body += hex[byte >> 4];
            body += hex[byte & 15];
        }
    }
    std::string request;
    request.reserve(256 + body.size());
    const Erase erase_request{request};
    request.append("POST ").append(webadmin_host_path).append(" HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer ")
        .append(token).append("\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: ")
        .append(std::to_string(body.size())).append("\r\nConnection: close\r\n\r\n").append(body);
    const auto deadline = users::Clock::now() + std::chrono::seconds(24);
    const auto ready = [&](short events) {
        while (!stop.stop_requested() && users::Clock::now() < deadline) {
            pollfd watch{fd, events, 0};
            const auto result = ::poll(&watch, 1, 100);
            if (result > 0) { return (watch.revents & (events | POLLHUP)) != 0; }
            if (result < 0 && errno != EINTR) { break; }
        }
        return false;
    };
    for (auto remaining = std::string_view(request); !remaining.empty();) {
        if (!ready(POLLOUT)) { return {}; }
        const auto count = ::send(fd, remaining.data(), remaining.size(), MSG_NOSIGNAL);
        if (count < 0 && (errno == EAGAIN || errno == EINTR)) { continue; }
        if (count <= 0) { return {}; }
        remaining.remove_prefix(static_cast<std::size_t>(count));
    }
    std::string reply;
    while (reply.size() < 4096 && ready(POLLIN)) {
        char buffer[1024];
        const auto count = ::recv(fd, buffer, sizeof(buffer), 0);
        if (count == 0 && reply.find("\r\n\r\n") != std::string::npos) { return reply; }
        if (count < 0 && (errno == EAGAIN || errno == EINTR)) { continue; }
        if (count <= 0) { break; }
        reply.append(buffer, static_cast<std::size_t>(count));
    }
    if (value) { throw configuration::WriteOutcomeUnknown(); }
    return {};
}

// The internal response contains a bounded JSON array of ASCII key=value strings.
// The host service emits only fixed keys and validated certificate lineages.
std::string host_values(std::string_view reply) {
    constexpr std::string_view prefix = "{\"settings\":[";
    if (!reply.starts_with(prefix) || !reply.ends_with("]}")) { return {}; }
    reply.remove_prefix(prefix.size());
    reply.remove_suffix(2);
    std::string result;
    while (!reply.empty()) {
        if (!reply.starts_with('"')) { return {}; }
        const auto end = reply.find('"', 1);
        if (end == std::string_view::npos) { return {}; }
        const auto line = reply.substr(1, end - 1);
        const auto equal = line.find('=');
        if (equal == std::string_view::npos || !host_setting(line.substr(0, equal)) ||
            line.find_first_of("\\\r\n") != std::string_view::npos) { return {}; }
        append_line(result, line);
        reply.remove_prefix(end + 1);
        if (reply.empty()) { break; }
        if (!reply.starts_with(',') || reply.size() == 1) { return {}; }
        reply.remove_prefix(1);
    }
    return result;
}

template<class Change>
void write_hub_setting(database::Connection& connection, std::uint64_t actor, Change change) {
    audit::Repository audit(connection);
    const auto event = audit.begin_configuration("configuration.write", actor, bans::Directory::now());
    try { change(); }
    catch (const configuration::WriteOutcomeUnknown&) { throw; }
    catch (...) {
        audit.finish_configuration(event, actor, false);
        throw;
    }
    try { audit.finish_configuration(event, actor, true); }
    catch (...) { throw configuration::WriteOutcomeUnknown(); }
}

} // namespace

void set_hub_language(database::Connection& connection, std::uint64_t actor, configuration::HubProfile& profile,
    std::string_view code, std::string_view expected) {
    write_hub_setting(connection, actor, [&] { profile.set_language(code, expected); });
}

std::string webadmin_reply(const admin::HubCommandJob& job, database::Connection& connection,
    configuration::HubProfile& profile, configuration::Hublist& hublist, const Options& account_api, std::stop_token stop) {
    auto input = std::string_view(job.input);
    const auto operation = word(input);
    auto key = word(input);
    const bool reading = operation == "get" && input.find_first_not_of(' ') == std::string_view::npos;
    const bool writing = operation == "set";
    if (!operation.empty() && (key.empty() || (!reading && !writing))) {
        return std::string(admin::webadmin_usage);
    }
    if (reading && key == "config") { key = {}; }
    if (key == "język" || key == "language") { key = hub_language_setting; }
    if (writing && key == hub_language_setting) {
        if (!profile.profile_editable()) { return "Hub language is read-only"; }
        const auto first = word(input);
        const auto second = word(input);
        if (!hub::valid_language_code(first) || (!second.empty() && !hub::valid_language_code(second)) ||
            !word(input).empty()) { return "Use !webadmin set język [current-code] <code>"; }
        const auto code = second.empty() ? first : second;
        set_hub_language(connection, job.actor.account_id.value(), profile, code,
            second.empty() ? std::string_view{} : first);
        const auto current = profile.get();
        return std::string(current->message("Saved")) + " " + std::string(hub_language_setting) + '=' + std::string(code);
    }
    const bool listing = key.empty();
    const bool host = host_setting(key);
    std::string local = host ? std::string{} : webadmin_values(profile, hublist, key);
    if (host || listing) {
        const auto reply = request_host_settings(account_api, job.actor.account_id, key,
            writing ? std::optional<std::string_view>{input} : std::nullopt, stop);
        const auto delimiter = reply.find("\r\n\r\n");
        const auto body = delimiter == std::string::npos ? std::string_view{} : std::string_view(reply).substr(delimiter + 4);
        if (writing) {
            if (reply.starts_with("HTTP/1.1 200 ") && body == "{\"saved\":true}") {
                return std::string(profile.get()->message("Saved")).append(" ").append(key);
            }
            if (reply.starts_with("HTTP/1.1 400 ")) { return "Invalid WebAdmin value"; }
            if (body == "{\"error\":\"renewal_refused\"}") { return "TLS renewal change refused"; }
            if (reply.starts_with("HTTP/1.1 200 ") || body == "{\"error\":\"outcome_unknown\"}") {
                throw configuration::WriteOutcomeUnknown();
            }
            return "WebAdmin setting unavailable";
        }
        if (reply.starts_with("HTTP/1.1 200 ")) {
            const auto values = host_values(body);
            if (!values.empty()) { append_line(local, values); }
        }
    }
    if (local.empty()) { return listing ? "No editable WebAdmin settings" : "WebAdmin setting unavailable"; }
    if (listing) {
        return ("\n" + local + "\n\n").append(profile.get()->message("Use !webadmin set <key> <value> to save a setting."));
    }
    if (!writing) { return local; }
    if (key.starts_with("bot.") && !profile.profile_editable()) { return "Bot settings are read-only"; }
    if (key.starts_with(users_prefix) && !profile.profile_editable()) { return "User settings are read-only"; }
    if (key == send_user_info && !profile.profile_editable()) { return "Hub profile is read-only"; }

    write_hub_setting(connection, job.actor.account_id.value(), [&] {
        edit_hub_settings(profile, hublist, key, input);
    });
    return std::string(profile.get()->message("Saved")).append(" ").append(key);
}

std::string hublist_reply(const admin::HubCommandJob& job, database::Connection& connection,
    configuration::Hublist& hublist) {
    auto input = std::string_view(job.input);
    const auto action = word(input);
    if (action.empty() || (action == "list" && word(input).empty())) {
        const auto settings = hublist.get();
        std::string reply = "Hublist registration entries (max_entries=" + std::to_string(settings->max_entries) + ")";
        for (std::size_t i = 0; i < settings->max_entries; ++i) {
            const auto& entry = settings->entries[i];
            reply += "\n" + std::to_string(i + 1) + ": ";
            if (!entry) {
                reply += "empty";
                continue;
            }
            reply += "address=" + (entry->address.empty() ? "-" : entry->address) +
                " port=" + (entry->port.empty() ? "-" : std::to_string(entry->port_number()));
        }
        return reply;
    }
    if (action == "set") {
        const auto key = word(input);
        const auto limit = word(input);
        if (key != "max_entries" || limit.empty() || !word(input).empty()) { return std::string(admin::hublist_usage); }
        if (!hublist.editable()) { return "Hublist entries are read-only. Configure the hublist settings file for edits."; }
        write_hub_setting(connection, job.actor.account_id.value(), [&] {
            hublist.edit([&](auto& settings) { hublist::apply_setting(settings, "hublist", key, limit); });
        });
        return "Saved hublist.max_entries=" + std::string(limit);
    }
    const auto slot = word(input);
    const auto field = word(input);
    const auto value = word(input);
    if ((action != "add" && action != "del") || slot.empty() ||
        (!field.empty() && (value.empty() || (field != "address" && field != "port"))) || !word(input).empty()) {
        return std::string(admin::hublist_usage);
    }
    if (!hublist.editable()) { return "Hublist entries are read-only. Configure the hublist settings file for edits."; }
    write_hub_setting(connection, job.actor.account_id.value(), [&] {
        hublist.edit([&](auto& settings) {
            if (!hublist::edit_entry(settings, action, slot, field.empty() ? "entry" : field, value)) {
                throw configuration::StaleReview();
            }
        });
    });
    if (action == "del" && field.empty()) { return "Deleted hublist entry " + std::string(slot); }
    return "Saved hublist entry " + std::string(slot);
}
}
