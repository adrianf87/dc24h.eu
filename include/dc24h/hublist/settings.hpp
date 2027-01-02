#pragma once

#include "dc24h/adcs/keyprint.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace dc24h::hublist {
enum class Field {
    website, network, owner, software, version, users, total_share, total_files,
    minimum_share, maximum_share, minimum_slots, maximum_slots, minimum_hubs,
    maximum_hubs, maximum_users, uptime,
};
inline constexpr std::array<std::string_view, 16> publish_fields{
    "website", "network", "owner", "software", "version", "users", "total_share", "total_files",
    "minimum_share", "maximum_share", "minimum_slots", "maximum_slots", "minimum_hubs",
    "maximum_hubs", "maximum_users", "uptime",
};
inline constexpr std::size_t default_max_entries = 5;
// Full address lists must fit the ADC frame and the gateway's JSON response limit.
inline constexpr std::size_t max_targets = 50;
inline constexpr std::size_t max_bulk_target_bytes = 1024;
inline constexpr std::uint32_t max_interval = 31'536'000;

struct Entry {
    std::string address, port;
    bool implicit_port{};

    [[nodiscard]] bool complete() const noexcept { return !address.empty() && !port.empty(); }
    [[nodiscard]] std::string target() const;
    [[nodiscard]] std::uint32_t port_number() const;
    friend bool operator==(const Entry&, const Entry&) = default;
};

struct Settings {
    bool enabled{};
    bool ping_enabled{true};
    bool register_on_startup{true};
    std::uint32_t registration_interval{21600};
    std::size_t max_entries{default_max_entries};
    std::string address, website, network, owner;
    std::array<std::optional<Entry>, max_targets> entries;
    std::uint32_t published{(1U << publish_fields.size()) - 1U};

    [[nodiscard]] bool sends(Field field) const noexcept {
        return (published & (1U << static_cast<unsigned>(field))) != 0;
    }
    [[nodiscard]] bool registers() const noexcept;
    [[nodiscard]] std::vector<std::string> targets() const;
    [[nodiscard]] bool pings() const noexcept { return enabled && ping_enabled; }
    friend bool operator==(const Settings&, const Settings&) = default;
};

class EntryLimitInUse : public std::invalid_argument {
public:
    EntryLimitInUse() : std::invalid_argument("Remove hublist entries above the new limit first") {}
};

struct Statistics {
    std::uint64_t users{}, shared_bytes{}, shared_files{}, maximum_users{}, uptime{};
};

enum class Scheme { adc, adcs, http, https };
struct Url {
    Scheme scheme;
    std::string_view authority, path;
    [[nodiscard]] bool native() const noexcept { return scheme == Scheme::adc || scheme == Scheme::adcs; }
    [[nodiscard]] bool secure() const noexcept { return scheme == Scheme::adcs || scheme == Scheme::https; }
};

// Only authority and a bounded absolute path. Public hub addresses may also
// carry an ADC TLS keyprint. No credentials, fragments or registration queries.
[[nodiscard]] std::optional<Url> parse_url(std::string_view text, bool hub_address = false);
[[nodiscard]] std::string pinned_adcs_url(std::string_view advertised_address, const adcs::Keyprint& keyprint);

class FailoverAddresses {
public:
    static constexpr std::size_t max_targets = 5;
    [[nodiscard]] static FailoverAddresses parse(std::string_view addresses);
    [[nodiscard]] bool contains_endpoint(std::string_view address) const;
    [[nodiscard]] std::string_view wire_value() const noexcept { return wire_; }
    friend bool operator==(const FailoverAddresses&, const FailoverAddresses&) = default;
private:
    std::string wire_;
    std::vector<std::string> endpoints_;
};

void apply_setting(Settings& settings, std::string_view section, std::string_view key, std::string_view value);
// A field deletion returns false when the saved value differs from the request.
bool edit_entry(Settings& settings, std::string_view action, std::string_view slot,
                std::string_view field, std::string_view value);
void set_published(Settings& settings, std::string_view fields);
void validate(const Settings& settings);
[[nodiscard]] std::string ini(const Settings& settings);
} // namespace dc24h::hublist
