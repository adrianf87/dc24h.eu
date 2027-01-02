#include "maxmind_location.hpp"
#include "../operations/stage4/maxmind_editions.hpp"
#include "../operations/stage4/maxmind_files.hpp"
#include "dc24h/platform/inet.hpp"
#include "dc24h/text/public_text.hpp"

#include <cstring>
#include <string_view>
#include <utility>

namespace dc24h::network {
namespace {
template<class... Keys>
std::string field(MMDB_entry_s& entry, Keys... keys) {
    MMDB_entry_data_s value{};
    if (MMDB_get_value(&entry, &value, keys..., static_cast<const char*>(nullptr)) != MMDB_SUCCESS ||
        !value.has_data || value.type != MMDB_DATA_TYPE_UTF8_STRING || value.data_size > 256) { return {}; }
    const std::string_view text(value.utf8_string, value.data_size);
    return dc24h::text::valid_public_text(text) ? std::string(text) : std::string{};
}

void read_country(adc::UserLocation& location, MMDB_entry_s& entry) {
    location.country_code = field(entry, "country", "iso_code");
    location.country_name = field(entry, "country", "names", "en");
    location.country = location.country_code;
    if (!location.country_name.empty()) {
        if (!location.country.empty()) { location.country += '='; }
        location.country += location.country_name;
    }
}
}

MaxMindLocation::Database::~Database() {
    if (opened) { MMDB_close(&handle); }
}

bool MaxMindLocation::Database::open(const std::filesystem::path& directory, const stage4::maxmind::Edition& edition) noexcept {
    if (opened) { return true; }
    try {
        const auto path = directory / (std::string(edition.name) + ".mmdb");
        const auto mapping = stage4::maxmind::files::map_database(path, edition.limit);
        if (!mapping || MMDB_open(mapping->filename.c_str(), MMDB_MODE_MMAP, &handle) != MMDB_SUCCESS) { return false; }
        const auto& metadata = handle.metadata;
        if (!metadata.database_type || std::string_view(metadata.database_type) != edition.name ||
            metadata.binary_format_major_version != 2 || (metadata.ip_version != 4 && metadata.ip_version != 6)) {
            MMDB_close(&handle);
            handle = {};
            return false;
        }
        opened = true;
        return true;
    } catch (const std::exception&) { return false; }
}

std::optional<MMDB_entry_s> MaxMindLocation::Database::lookup(const sockaddr& address) const noexcept {
    if (!opened) { return {}; }
    int error{};
    const auto match = MMDB_lookup_sockaddr(&handle, &address, &error);
    if (error != MMDB_SUCCESS || !match.found_entry) { return {}; }
    return match.entry;
}

MaxMindLocation::MaxMindLocation(std::filesystem::path directory) : directory_(std::move(directory)) {}

void MaxMindLocation::refresh() {
    const auto now = std::chrono::steady_clock::now();
    if (now < next_refresh_) { return; }
    next_refresh_ = now + std::chrono::seconds(1);

    namespace maxmind = stage4::maxmind;
    try {
        if (!maxmind::files::private_directory(directory_)) {
            generation_.reset();
            return;
        }
        auto selected = maxmind::files::read_current(directory_);
        if (!selected) {
            generation_.reset();
            return;
        }
        if (!maxmind::files::valid_generation_name(*selected)) { return; }
        const bool same_generation = generation_ && generation_->name == *selected;
        if (same_generation && generation_->city.opened && generation_->country.opened) { return; }

        const auto installed = directory_ / *selected;
        if (!maxmind::files::private_directory(installed)) { return; }
        if (same_generation) {
            (void)generation_->city.open(installed, maxmind::city_edition);
            (void)generation_->country.open(installed, maxmind::country_edition);
            return;
        }

        auto candidate = std::make_unique<Generation>();
        const bool city = candidate->city.open(installed, maxmind::city_edition);
        const bool country = candidate->country.open(installed, maxmind::country_edition);
        if ((!city && !country) || (generation_ && !(city && country))) { return; }

        // A newer publication may supersede this set while the files are being opened.
        if (maxmind::files::read_current(directory_) == selected) {
            candidate->name = std::move(*selected);
            generation_ = std::move(candidate);
        }
    } catch (const std::exception&) {
        // Keep serving the last opened generation when storage is temporarily unavailable.
    }
}

adc::UserLocation MaxMindLocation::lookup(const std::string& numeric_address) {
    if (directory_.empty() || numeric_address.size() >= INET6_ADDRSTRLEN ||
        numeric_address.find('\0') != std::string::npos) { return {}; }
    sockaddr_in ipv4{};
    sockaddr_in6 ipv6{};
    ipv4.sin_family = AF_INET;
    ipv6.sin6_family = AF_INET6;
    const auto* address = reinterpret_cast<const sockaddr*>(&ipv4);
    if (::inet_pton(AF_INET, numeric_address.c_str(), &ipv4.sin_addr) != 1) {
        if (::inet_pton(AF_INET6, numeric_address.c_str(), &ipv6.sin6_addr) != 1) { return {}; }
        if (IN6_IS_ADDR_V4MAPPED(&ipv6.sin6_addr)) {
            std::memcpy(&ipv4.sin_addr, &ipv6.sin6_addr.s6_addr[12], sizeof(ipv4.sin_addr));
        } else {
            address = reinterpret_cast<const sockaddr*>(&ipv6);
        }
    }

    refresh();
    if (!generation_) { return {}; }
    adc::UserLocation location;
    if (auto match = generation_->city.lookup(*address)) {
        read_country(location, *match);
        location.city = field(*match, "city", "names", "en");
    }
    if (location.country.empty()) {
        if (auto match = generation_->country.lookup(*address)) { read_country(location, *match); }
    }
    return location;
}
}
