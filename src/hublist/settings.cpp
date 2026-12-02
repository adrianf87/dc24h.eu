#include "dc24h/hublist/settings.hpp"
#include "dc24h/text/public_text.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <charconv>
#include <stdexcept>

namespace dc24h::hublist {
namespace {
bool alnum(char c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}
bool boolean(std::string_view value) {
    if (value == "on" || value == "true") { return true; }
    if (value == "off" || value == "false") { return false; }
    throw std::invalid_argument("Invalid hublist switch");
}
std::uint32_t number(std::string_view value, std::uint32_t maximum) {
    std::uint32_t result{};
    const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), result);
    if (error != std::errc{} || end != value.data() + value.size() || result > maximum) {
        throw std::invalid_argument("Invalid hublist number");
    }
    return result;
}
bool hostname(std::string_view host) noexcept {
    if (host.empty() || host.size() > 253 || host.ends_with('.')) { return false; }
    while (!host.empty()) {
        const auto dot = host.find('.');
        const auto label = host.substr(0, dot);
        if (label.empty() || label.size() > 63 || !alnum(label.front()) || !alnum(label.back()) ||
            !std::all_of(label.begin(), label.end(), [](char c) { return alnum(c) || c == '-'; })) {
            return false;
        }
        if (dot == std::string_view::npos) { return true; }
        host.remove_prefix(dot + 1);
    }
    return false;
}
bool authority(std::string_view text) {
    std::string_view port;
    if (text.starts_with('[')) {
        const auto end = text.find(']');
        if (end == std::string_view::npos) { return false; }
        in6_addr address{};
        if (::inet_pton(AF_INET6, std::string(text.substr(1, end - 1)).c_str(), &address) != 1) { return false; }
        const auto suffix = text.substr(end + 1);
        if (suffix.empty()) { return true; }
        if (!suffix.starts_with(':')) { return false; }
        port = suffix.substr(1);
    } else {
        const auto colon = text.find(':');
        if (!hostname(text.substr(0, colon))) { return false; }
        if (colon == std::string_view::npos) { return true; }
        port = text.substr(colon + 1);
    }
    unsigned value{};
    const auto [end, error] = std::from_chars(port.data(), port.data() + port.size(), value);
    return error == std::errc{} && end == port.data() + port.size() && value >= 1 && value <= 65535;
}
std::string_view next(std::string_view& values) noexcept {
    const auto first = values.find_first_not_of(' ');
    if (first == std::string_view::npos) { values = {}; return {}; }
    values.remove_prefix(first);
    const auto end = values.find(' ');
    const auto value = values.substr(0, end);
    values.remove_prefix(end == std::string_view::npos ? values.size() : end + 1);
    return value;
}
std::uint32_t field_bit(std::string_view name) {
    const auto found = std::find(publish_fields.begin(), publish_fields.end(), name);
    if (found == publish_fields.end()) { throw std::invalid_argument("Unknown hublist field"); }
    return 1U << static_cast<unsigned>(found - publish_fields.begin());
}
std::string_view on_off(bool value) noexcept { return value ? "on" : "off"; }
}

std::optional<Url> parse_url(std::string_view text, bool hub_address) {
    if (text.size() > 256) { return {}; }
    const auto separator = text.find("://");
    if (separator == std::string_view::npos) { return {}; }
    const auto name = text.substr(0, separator);
    const auto scheme = name == "adc" ? Scheme::adc : name == "adcs" ? Scheme::adcs :
                        name == "http" ? Scheme::http : name == "https" ? Scheme::https : Scheme::adc;
    if (name != "adc" && name != "adcs" && name != "http" && name != "https") { return {}; }
    text.remove_prefix(separator + 3);
    const auto slash = text.find('/');
    const auto host = text.substr(0, slash);
    const auto path = slash == std::string_view::npos ? std::string_view{} : text.substr(slash);
    if (!authority(host)) { return {}; }
    const Url url{scheme, host, path};
    if (hub_address && !url.native()) { return {}; }
    if (url.native()) {
        if (path.empty() || path == "/") { return url; }
        constexpr std::string_view prefix = "/?kp=SHA256/";
        if (hub_address && scheme == Scheme::adcs && path.starts_with(prefix) && path.size() == prefix.size() + 52 &&
            path.substr(prefix.size()).find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") == std::string_view::npos) {
            return url;
        }
        return {};
    }
    if (!std::all_of(path.begin(), path.end(), [](char c) {
        return alnum(c) || std::string_view("/._~%+:@-").find(c) != std::string_view::npos;
    })) { return {}; }
    return url;
}

void apply_setting(Settings& s, std::string_view section, std::string_view key, std::string_view value) {
    if (section == "hublist.publish") {
        const auto bit = field_bit(key);
        if (boolean(value)) { s.published |= bit; }
        else { s.published &= ~bit; }
        return;
    }
    if (section == "hublist.identity") {
        if (key == "address") { s.address = value; }
        else if (key == "website") { s.website = value; }
        else if (key == "network") { s.network = value; }
        else if (key == "owner") { s.owner = value; }
        else { throw std::invalid_argument("Unknown hublist identity setting"); }
        return;
    }
    if (key == "enabled") { s.enabled = boolean(value); }
    else if (key == "ping_enabled") { s.ping_enabled = boolean(value); }
    else if (key == "register_on_startup") { s.register_on_startup = boolean(value); }
    else if (key == "registration_interval") { s.registration_interval = number(value, max_interval); }
    else if (key == "targets") {
        if (value.size() > max_target_bytes) { throw std::invalid_argument("Hublist targets exceed size limit"); }
        s.targets.clear();
        for (auto url = next(value); !url.empty(); url = next(value)) {
            if (s.targets.size() == max_targets) { throw std::invalid_argument("Too many hublist targets"); }
            s.targets.emplace_back(url);
        }
    } else { throw std::invalid_argument("Unknown hublist setting"); }
}

void set_published(Settings& s, std::string_view fields) {
    s.published = 0;
    for (auto field = next(fields); !field.empty(); field = next(fields)) {
        const auto bit = field_bit(field);
        if (s.published & bit) { throw std::invalid_argument("Duplicate hublist field"); }
        s.published |= bit;
    }
}

void validate(const Settings& s) {
    if (s.registration_interval > max_interval || s.targets.size() > max_targets ||
        (!s.address.empty() && !parse_url(s.address, true)) || (s.registers() && s.address.empty())) {
        throw std::invalid_argument("Invalid hublist schedule or public address");
    }
    if (!s.website.empty()) {
        const auto website = parse_url(s.website);
        if (!website || website->native()) { throw std::invalid_argument("Invalid hublist website"); }
    }
    for (const auto* field : {&s.network, &s.owner}) {
        if (field->size() > 128 || !text::valid_public_text(*field) ||
            (!field->empty() && (field->front() == ' ' || field->back() == ' '))) {
            throw std::invalid_argument("Invalid hublist public metadata");
        }
    }
    std::size_t size = 0;
    for (auto it = s.targets.begin(); it != s.targets.end(); ++it) {
        size += it->size() + (it != s.targets.begin() ? 1U : 0U);
        if (!parse_url(*it) || std::find(s.targets.begin(), it, *it) != it || size > max_target_bytes) {
            throw std::invalid_argument("Invalid or duplicate hublist target");
        }
    }
}

std::string ini(const Settings& s) {
    std::string result("[hublist]\nenabled = ");
    result.append(on_off(s.enabled)).append("\nping_enabled = ").append(on_off(s.ping_enabled))
          .append("\nregister_on_startup = ").append(on_off(s.register_on_startup))
          .append("\nregistration_interval = ").append(std::to_string(s.registration_interval)).append("\ntargets =");
    for (const auto& target : s.targets) { result.append(" ").append(target); }
    result.append("\n\n[hublist.identity]\naddress = ").append(s.address)
          .append("\nwebsite = ").append(s.website).append("\nnetwork = ").append(s.network)
          .append("\nowner = ").append(s.owner).append("\n\n[hublist.publish]\n");
    for (std::size_t i = 0; i < publish_fields.size(); ++i) {
        result.append(publish_fields[i]).append(" = ").append(on_off(s.sends(static_cast<Field>(i)))).append("\n");
    }
    return result;
}
} // namespace dc24h::hublist
