#include "internal.hpp"
#ifndef _WIN32
#include "storage.hpp"
#endif
#include "dc24h/adc/hub_commands.hpp"
#include "dc24h/configuration/message_actions.hpp"
#include "dc24h/security/roles.hpp"

#include <nlohmann/json.hpp>
#include <openssl/sha.h>

namespace dc24h::configuration {
namespace {

constexpr std::string_view config_prefix = "%[CFG]/";
constexpr auto country_marker = hub::message_country_marker;

std::string_view public_filename(std::string_view name) {
    if (name.starts_with(config_prefix)) { name.remove_prefix(config_prefix.size()); }
    const auto marker = name.find(country_marker);
    if (name.empty() || name.size() > 120 || name.front() == '.' || name.back() == '.' ||
        name.find("..") != name.npos || !name.ends_with(".txt")) { throw std::invalid_argument("Invalid message file name"); }
    for (std::size_t index = 0; index < name.size(); ++index) {
        if (index == marker) {
            index += country_marker.size() - 1;
            continue;
        }
        const auto ch = name[index];
        if ((ch < 'A' || ch > 'Z') && (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') &&
            ch != '.' && ch != '_' && ch != '-') { throw std::invalid_argument("Invalid message file name"); }
    }
    return name;
}

bool valid_definition_text(std::string_view input) {
    if (input.size() > hub::max_message_definition_bytes || !text::valid_chat_text(input)) { return false; }
    while (!input.empty()) {
        const auto end = input.find('\n');
        if (!text::valid_public_text(input.substr(0, end))) { return false; }
        input.remove_prefix(end == input.npos ? input.size() : end + 1);
    }
    return true;
}

std::string message_file_text(std::string_view bytes) {
    const auto content = text::without_utf8_bom(bytes);
    std::string normalized;
    for (std::size_t i = 0; i < content.size(); ++i) {
        if (content[i] == '\r' && i + 1 < content.size() && content[i + 1] == '\n') { continue; }
        normalized += content[i];
    }
    if (normalized.size() > hub::max_message_definition_bytes || !valid_definition_text(normalized)) {
        throw std::invalid_argument("Invalid message file content");
    }
    return normalized;
}

bool number_in_range(const nlohmann::json& value, unsigned limit) {
    if (value.is_number_unsigned()) { return value.get<std::uint64_t>() <= limit; }
    if (!value.is_number_integer()) { return false; }
    const auto number = value.get<std::int64_t>();
    return number >= 0 && static_cast<std::uint64_t>(number) <= limit;
}

} // namespace

nlohmann::json message_action_json(const hub::MessageAction& rule) {
    nlohmann::json value{{"command", rule.command}, {"definition", rule.definition}, {"description", rule.description},
        {"sender", rule.sender}, {"minimum", accounts::role_key(rule.minimum)}, {"maximum", accounts::role_key(rule.maximum)},
        {"flags", rule.flags}, {"interval_seconds", rule.interval_seconds}};
    if (rule.schedule_window) { value["schedule_window"] = hub::message_schedule_spec(*rule.schedule_window); }
    return value;
}

hub::MessageAction parse_message_action(const nlohmann::json& value) {
    try {
        if (!value.is_object() || value.size() != (value.contains("schedule_window") ? 9 : 8)) {
            throw std::invalid_argument("Invalid message action fields");
        }
        hub::MessageAction rule;
        rule.command = hub::canonical_message_command(value.at("command").get_ref<const std::string&>());
        rule.definition = value.at("definition").get<std::string>();
        rule.description = value.at("description").get<std::string>();
        rule.sender = value.at("sender").get<std::string>();
        const auto minimum = accounts::parse_role(value.at("minimum").get_ref<const std::string&>());
        const auto maximum = accounts::parse_role(value.at("maximum").get_ref<const std::string&>());
        const auto& flags = value.at("flags");
        const auto& interval = value.at("interval_seconds");
        if (!hub::valid_message_command(rule.command) || adc::reserved_hub_command(rule.command) || !minimum || !maximum ||
            !security::role_rank(*minimum) || !security::role_rank(*maximum) ||
            security::role_rank(*minimum) > security::role_rank(*maximum) ||
            !number_in_range(flags, hub::message_action_flags) || !number_in_range(interval, hub::max_message_interval_seconds) ||
            rule.description.size() > 160 || !text::valid_public_text(rule.description) ||
            rule.sender.size() > 64 || !text::valid_public_text(rule.sender)) {
            throw std::invalid_argument("Invalid message action");
        }
        rule.minimum = *minimum;
        rule.maximum = *maximum;
        rule.flags = flags.get<unsigned>();
        rule.interval_seconds = interval.get<unsigned>();
        if (const auto window = value.find("schedule_window"); window != value.end()) {
            rule.schedule_window = hub::parse_message_schedule_window(window->get_ref<const std::string&>());
            if (!rule.schedule_window || !rule.interval_seconds) {
                throw std::invalid_argument("Invalid message schedule window");
            }
        }
        if ((rule.flags & ~hub::message_action_flags) ||
            ((rule.flags & (hub::optional_broadcast | hub::on_topic_change | hub::localized_broadcast)) &&
                !(rule.flags & hub::broadcast)) ||
            ((rule.flags & hub::localized_broadcast) &&
                ((rule.flags & hub::inline_text) || rule.definition.find(country_marker) == rule.definition.npos)) ||
            (rule.interval_seconds && (!(rule.flags & hub::broadcast) || rule.interval_seconds < hub::min_message_interval_seconds))) {
            throw std::invalid_argument("Invalid message action flags or interval");
        }
        if (rule.flags & hub::inline_text) {
            if (!valid_definition_text(rule.definition)) {
                throw std::invalid_argument("Invalid message action text");
            }
        } else {
            (void)public_filename(rule.definition);
        }
        return rule;
    } catch (const nlohmann::json::exception&) {
        throw std::invalid_argument("Invalid message action fields");
    }
}

hub::MessageAction parse_message_action_line(std::string_view value) {
    if (value.size() > 3072) { throw std::invalid_argument("Message action exceeds the definition limit"); }
    return parse_message_action(nlohmann::json::parse(value, nullptr, false));
}

std::string message_actions_revision(const hub::MessageActions* actions) {
    std::string bytes;
    if (actions) {
        for (const auto& [name, action] : *actions) {
            bytes.append(message_action_json(action.rule).dump()).append("\n");
        }
    }
    std::array<unsigned char, SHA256_DIGEST_LENGTH> digest{};
    if (!SHA256(reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size(), digest.data())) {
        throw std::runtime_error("Cannot compute the message actions revision");
    }
    constexpr std::string_view hex = "0123456789abcdef";
    std::string revision;
    revision.reserve(digest.size() * 2);
    for (const auto byte : digest) {
        revision += hex[byte >> 4];
        revision += hex[byte & 15];
    }
    return revision;
}

hub::MessageTemplateCheck check_message_action(const hub::MessageActionSource& source) {
    hub::MessageTemplateCheck result;
    const auto& rule = source.rule;
    const bool broadcast = (rule.flags & hub::broadcast) != 0;
    const auto add_warning = [&](std::string_view code, std::string_view field, std::string_view description,
                                 std::string_view variable = {}, std::string_view country = {}) {
        hub::MessageTemplateWarning warning{code, field, description, std::string(variable), std::string(country)};
        if (std::ranges::find(result.warnings, warning) != result.warnings.end()) { return; }
        if (result.warnings.size() == hub::max_message_template_warnings) {
            result.truncated = true;
            return;
        }
        result.warnings.push_back(std::move(warning));
    };
    const auto scan = [&](std::string_view text, bool sender, std::string_view country = {}) {
        const auto warn = [&](std::string_view code, std::string_view description, std::string_view variable = {}) {
            add_warning(code, sender ? "sender" : "text", description, variable, country);
        };
        while (!result.truncated) {
            const auto placeholder = hub::message_placeholder(text);
            if (!placeholder) { return; }
            if (!sender && !(rule.flags & hub::substitute)) {
                warn("substitution_disabled", "Variable substitution is disabled.");
                return;
            }
            if (!placeholder->closed()) {
                warn("malformed_variable", "Malformed variable placeholder.");
                return;
            }
            const auto key = placeholder->key;
            const auto valid_name = [](char ch) noexcept {
                return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_';
            };
            const auto* variable = hub::message_variable(key);
            if (key.empty() || key.size() > 32 || !std::ranges::all_of(key, valid_name)) {
                warn("malformed_variable", "Malformed variable placeholder.");
            } else if (!variable) {
                warn("unknown_variable", "Unknown variable.", key);
            } else if (sender && !variable->sender) {
                warn("sender_variable", "This variable is unavailable in sender labels.", key);
            } else {
                if (broadcast && variable->scope == hub::MessageVariableScope::private_caller) {
                    warn("broadcast_variable", "This variable is omitted in broadcasts.", key);
                }
                if (rule.interval_seconds && variable->scope != hub::MessageVariableScope::hub) {
                    warn("timer_variable", "This variable stays as written when the timer runs.", key);
                }
                if ((rule.flags & hub::on_topic_change) && variable->scope != hub::MessageVariableScope::hub) {
                    warn("topic_variable", "This variable stays as written when the hub topic changes.", key);
                }
            }
            text.remove_prefix(placeholder->end + 1);
        }
    };
    scan(rule.sender, true);
    if (rule.flags & hub::inline_text) {
        scan(rule.definition, false);
    } else if (source.files.empty()) {
        add_warning("source_unavailable", "source", "Message source file is unavailable.");
    } else {
        if (hub::missing_message_fallback(source)) {
            add_warning("broadcast_fallback", "source", "Broadcasts need an XX fallback file.");
        }
        for (const auto& [country, text] : source.files) {
            scan(text, false, country);
            if (result.truncated) { break; }
        }
    }
    return result;
}

namespace detail {

static void load_message_action_files(hub::MessageActionSource& result, const std::string& profile_file) {
    if (result.rule.flags & hub::inline_text) { return; }
    const auto root = file_path(profile_file).parent_path() / "messages";
    std::error_code error;
    if (!fs::is_directory(fs::symlink_status(root, error)) || error) {
        throw std::invalid_argument("Public message directory is unavailable");
    }
    // Pin the Linux directory while opening each leaf; Windows read_file pins and verifies every ancestor.
#ifndef _WIN32
    const OwnedFd directory(::open(root.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (directory.fd < 0) { throw std::invalid_argument("Public message directory is unavailable"); }
#endif
    const auto read_named = [&](std::string_view name) {
#ifdef _WIN32
        return message_file_text(read_file(path_text_utf8(root / file_path(name))));
#else
        const auto leaf = file_path(name);
        const OwnedFd file(::openat(directory.fd, leaf.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY));
        struct stat state{};
        if (file.fd < 0 || ::fstat(file.fd, &state) != 0 || state.st_nlink != 1) {
            throw std::invalid_argument("Unsafe public message file");
        }
        auto bytes = read_fd(file.fd);
        struct stat after{};
        if (::fstat(file.fd, &after) != 0 || !unchanged(state, after)) {
            throw std::invalid_argument("Public message file changed during the read");
        }
        return message_file_text(bytes);
#endif
    };
    const auto filename = public_filename(result.rule.definition);
    const auto marker = filename.find(country_marker);
    if (marker == filename.npos) {
        result.files.emplace("", read_named(filename));
        return;
    }
    const auto prefix = filename.substr(0, marker);
    const auto suffix = filename.substr(marker + country_marker.size());
    for (const auto& entry : fs::directory_iterator(root)) {
        const auto name = path_text_utf8(entry.path().filename());
        if (name.size() != prefix.size() + 2 + suffix.size() || !name.starts_with(prefix) || !name.ends_with(suffix)) {
            continue;
        }
        const auto code = name.substr(prefix.size(), 2);
        if (!hub::valid_message_country(code)) { continue; }
        result.files.emplace(code, read_named(name));
    }
    if (result.files.empty()) { throw std::invalid_argument("No country-specific message files found"); }
}

hub::MessageActionSource load_message_action(hub::MessageAction rule, const std::string& profile_file, bool required) {
    hub::MessageActionSource result{std::move(rule), {}};
    try { load_message_action_files(result, profile_file); }
    catch (const std::runtime_error&) {
        if (required) { throw std::invalid_argument("Message source file is unavailable"); }
        result.files.clear();
    }
    catch (const std::invalid_argument&) {
        if (required) { throw; }
        result.files.clear();
    }
    return result;
}

} // namespace detail
} // namespace dc24h::configuration
