#include "dc24h/hublist/settings.hpp"
#include "dc24h/text/public_text.hpp"

#include <algorithm>
#include "dc24h/platform/inet.hpp"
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

std::size_t entry_index(std::string_view slot) {
    const auto index = number(slot, static_cast<std::uint32_t>(max_targets));
    if (index == 0 || slot.front() == '0') { throw std::invalid_argument("Invalid hublist entry number"); }
    return index - 1;
}

std::uint32_t port_number(std::string_view port) {
    const auto value = number(port, 65535);
    if (value == 0) { throw std::invalid_argument("Invalid hublist port"); }
    return value;
}

std::string base_url(std::string_view address) {
    return address.find("://") == std::string_view::npos ? "adc://" + std::string(address) : std::string(address);
}

std::size_t port_separator(std::string_view authority) noexcept {
    return authority.starts_with('[') ? authority.find(':', authority.find(']') + 1) : authority.find(':');
}

std::string_view default_port(const Url& url) noexcept {
    if (url.native()) { return "1511"; }
    return url.secure() ? "443" : "80";
}

std::string endpoint_key(const Url& url) {
    const auto separator = port_separator(url.authority);
    std::string host(url.authority.substr(0, separator));
    if (host.starts_with('[')) {
        in6_addr address{};
        std::array<char, INET6_ADDRSTRLEN> normalized{};
        if (::inet_pton(AF_INET6, host.substr(1, host.size() - 2).c_str(), &address) != 1 ||
            !::inet_ntop(AF_INET6, &address, normalized.data(), normalized.size())) {
            throw std::invalid_argument("Invalid failover address");
        }
        host = '[' + std::string(normalized.data()) + ']';
    } else {
        for (auto& ch : host) {
            if (ch >= 'A' && ch <= 'Z') { ch = static_cast<char>(ch - 'A' + 'a'); }
        }
    }
    const auto port = separator == std::string_view::npos ? default_port(url) : url.authority.substr(separator + 1);
    return host + ':' + std::to_string(port_number(port));
}

Entry legacy_entry(std::string_view target) {
    const auto url = parse_url(target);
    if (!url) { throw std::invalid_argument("Invalid hublist target"); }
    const auto separator = port_separator(url->authority);
    if (separator == std::string_view::npos) { return {std::string(target), std::string(default_port(*url)), true}; }
    const auto port_offset = target.find("://") + 3 + separator;
    return {std::string(target.substr(0, port_offset)) + std::string(url->path),
        std::string(url->authority.substr(separator + 1)), false};
}

void validate_entry(const Entry& entry) {
    if (!entry.port.empty()) { (void)entry.port_number(); }
    if (entry.address.empty()) {
        if (entry.implicit_port) { throw std::invalid_argument("Missing hublist address"); }
        return;
    }
    const auto base = base_url(entry.address);
    const auto url = parse_url(base);
    if (!url || port_separator(url->authority) != std::string_view::npos ||
        (entry.implicit_port && entry.port != default_port(*url))) {
        throw std::invalid_argument("Invalid hublist entry address");
    }
}
}

FailoverAddresses FailoverAddresses::parse(std::string_view addresses) {
    FailoverAddresses result;
    if (addresses.empty()) { return result; }
    for (;;) {
        const auto comma = addresses.find(',');
        auto item = addresses.substr(0, comma);
        const auto first = item.find_first_not_of(" \t");
        if (first != item.npos) { item = item.substr(first, item.find_last_not_of(" \t") - first + 1); }
        const auto url = parse_url(item, true);
        if (!url || !url->secure() || result.endpoints_.size() == max_targets) {
            throw std::invalid_argument("Invalid ADCS failover list");
        }
        auto endpoint = endpoint_key(*url);
        if (std::ranges::find(result.endpoints_, endpoint) != result.endpoints_.end()) {
            throw std::invalid_argument("Duplicate ADCS failover endpoint");
        }
        result.endpoints_.push_back(std::move(endpoint));
        if (!result.wire_.empty()) { result.wire_ += ','; }
        result.wire_ += item;
        if (comma == addresses.npos) { return result; }
        addresses.remove_prefix(comma + 1);
    }
}

bool FailoverAddresses::contains_endpoint(std::string_view address) const {
    if (endpoints_.empty()) { return false; }
    const auto url = parse_url(address, true);
    return url && std::ranges::find(endpoints_, endpoint_key(*url)) != endpoints_.end();
}

std::string Entry::target() const {
    if (!complete()) { return {}; }
    auto url = base_url(address);
    if (!implicit_port) {
        const auto slash = url.find('/', url.find("://") + 3);
        url.insert(slash == std::string::npos ? url.size() : slash, ":" + port);
    }
    return url;
}

std::uint32_t Entry::port_number() const {
    return port.empty() ? 0 : hublist::port_number(port);
}

bool Settings::registers() const noexcept {
    return enabled && registration_interval != 0 && std::ranges::any_of(entries, [](const auto& entry) {
        return entry && entry->complete();
    });
}

std::vector<std::string> Settings::targets() const {
    std::vector<std::string> urls;
    for (const auto& entry : entries) {
        if (entry && entry->complete()) { urls.push_back(entry->target()); }
    }
    return urls;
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

std::string pinned_adcs_url(std::string_view advertised_address, const adcs::Keyprint& keyprint) {
    const auto url = parse_url(advertised_address, true);
    if (!url || url->scheme != Scheme::adcs) { return {}; }
    auto pinned = std::string("adcs://").append(url->authority).append("/?kp=").append(adcs::keyprint_prefix);
    pinned.append(keyprint.data(), keyprint.size());
    if (!parse_url(pinned, true)) { return {}; }
    return pinned;
}

void apply_setting(Settings& s, std::string_view section, std::string_view key, std::string_view value) {
    if (section == "hublist.entries") {
        auto& entry = s.entries[entry_index(key)];
        const auto address = next(value);
        const auto port = next(value);
        const auto mode = next(value);
        if (address.empty() || port.empty() || (!mode.empty() && mode != "default") || !next(value).empty()) {
            throw std::invalid_argument("Invalid hublist entry");
        }
        entry = Entry{address == "-" ? std::string{} : std::string(address),
            port == "-" ? std::string{} : std::string(port), mode == "default"};
        return;
    }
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
    else if (key == "max_entries") {
        s.max_entries = entry_index(value) + 1;
    }
    else if (key == "targets") {
        if (value.size() > max_bulk_target_bytes) { throw std::invalid_argument("Hublist targets exceed size limit"); }
        s.entries = {};
        std::size_t index = 0;
        for (auto url = next(value); !url.empty(); url = next(value)) {
            if (index == max_targets) { throw std::invalid_argument("Too many hublist targets"); }
            s.entries[index++] = legacy_entry(url);
        }
    } else { throw std::invalid_argument("Unknown hublist setting"); }
}

bool edit_entry(Settings& s, std::string_view action, std::string_view slot,
                std::string_view field, std::string_view value) {
    const auto index = entry_index(slot);
    if (index >= s.max_entries) { throw std::invalid_argument("Hublist entry number exceeds the current limit"); }
    auto& entry = s.entries[index];
    if (action != "add" && action != "del") { throw std::invalid_argument("Invalid hublist entry action"); }
    const bool adding = action == "add";
    if (field == "entry" && value.empty()) {
        if (adding) {
            if (!entry) { entry.emplace(); }
        } else { entry.reset(); }
        return true;
    }
    if ((field != "address" && field != "port") || value.empty()) {
        throw std::invalid_argument("Invalid hublist entry field");
    }
    const auto port = field == "port" ? port_number(value) : 0;
    if (!adding && !entry) { return false; }
    if (!entry) { entry.emplace(); }
    if (field == "address") {
        if (!adding && entry->address != value) { return false; }
        if (adding && entry->address == value) { return true; }
        entry->address = adding ? value : std::string_view{};
    } else {
        if (!adding && entry->port_number() != port) { return false; }
        entry->port = adding ? std::to_string(port) : std::string{};
    }
    entry->implicit_port = false;
    return true;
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
    if (s.max_entries == 0 || s.max_entries > max_targets || s.registration_interval > max_interval ||
        (!s.address.empty() && !parse_url(s.address, true)) || (s.registers() && s.address.empty())) {
        throw std::invalid_argument("Invalid hublist schedule or public address");
    }
    if (!s.website.empty()) {
        const auto website = parse_url(s.website);
        if (!website || website->native()) { throw std::invalid_argument("Invalid hublist website"); }
    }
    const auto metadata_ok = [](std::string_view field, std::string_view value) {
        return value.size() <= 128 && (value.empty() || (value.front() != ' ' && value.back() != ' ')) &&
            text::valid_public_text(std::string(field).append(value));
    };
    if (!metadata_ok("NE", s.network) || !metadata_ok("OW", s.owner)) {
        throw std::invalid_argument("Invalid hublist public metadata");
    }
    for (std::size_t i = 0; i < s.entries.size(); ++i) {
        if (!s.entries[i]) { continue; }
        if (i >= s.max_entries) { throw EntryLimitInUse(); }
        validate_entry(*s.entries[i]);
    }
    const auto targets = s.targets();
    for (auto it = targets.begin(); it != targets.end(); ++it) {
        if (!parse_url(*it) || std::find(targets.begin(), it, *it) != it) {
            throw std::invalid_argument("Invalid or duplicate hublist target");
        }
    }
}

std::string ini(const Settings& s) {
    const auto targets = s.targets();
    decltype(Settings::entries) ordered_entries;
    std::size_t bulk_bytes = 0;
    for (std::size_t i = 0; i < targets.size(); ++i) {
        ordered_entries[i] = legacy_entry(targets[i]);
        bulk_bytes += targets[i].size() + (i == 0 ? 0U : 1U);
    }
    const bool numbered = bulk_bytes > max_bulk_target_bytes || ordered_entries != s.entries;
    std::string result("[hublist]\nenabled = ");
    result.append(on_off(s.enabled)).append("\nping_enabled = ").append(on_off(s.ping_enabled))
          .append("\nregister_on_startup = ").append(on_off(s.register_on_startup))
          .append("\nregistration_interval = ").append(std::to_string(s.registration_interval));
    if (s.max_entries != default_max_entries) {
        result.append("\nmax_entries = ").append(std::to_string(s.max_entries));
    }
    if (!numbered) {
        result.append("\ntargets =");
        for (const auto& target : targets) { result.append(" ").append(target); }
    }
    result.append("\n\n[hublist.identity]\naddress = ").append(s.address)
          .append("\nwebsite = ").append(s.website).append("\nnetwork = ").append(s.network)
          .append("\nowner = ").append(s.owner).append("\n\n[hublist.publish]\n");
    for (std::size_t i = 0; i < publish_fields.size(); ++i) {
        result.append(publish_fields[i]).append(" = ").append(on_off(s.sends(static_cast<Field>(i)))).append("\n");
    }
    if (numbered) {
        result.append("\n[hublist.entries]\n");
        for (std::size_t i = 0; i < s.entries.size(); ++i) {
            const auto& entry = s.entries[i];
            if (!entry) { continue; }
            result.append(std::to_string(i + 1)).append(" = ")
                .append(entry->address.empty() ? "-" : entry->address).append(" ")
                .append(entry->port.empty() ? "-" : entry->port);
            if (entry->implicit_port) { result.append(" default"); }
            result.append("\n");
        }
    }
    return result;
}
} // namespace dc24h::hublist
