#include "maxmind_location.hpp"
#include "dc24h/text/public_text.hpp"
#ifdef _WIN32
#include "../operations/stage4/maxmind_files.hpp"
#endif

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

std::string country_label(MMDB_entry_s& entry) {
    const auto code = field(entry, "country", "iso_code");
    const auto name = field(entry, "country", "names", "en");
    if (code.empty()) { return name; }
    return name.empty() ? code : code + '=' + name;
}
}

MaxMindLocation::Database::~Database() { close(); }

void MaxMindLocation::Database::open(const std::filesystem::path& path) noexcept {
    if (opened) { return; }
#ifdef _WIN32
    try {
        const auto mapping = stage4::maxmind::files::map_database(path, 128U << 20);
        opened = mapping && MMDB_open(mapping->filename.c_str(), MMDB_MODE_MMAP, &handle) == MMDB_SUCCESS;
    } catch (const std::exception&) {
        // Location is optional when the managed databases are unavailable.
    }
#else
    opened = MMDB_open(path.c_str(), MMDB_MODE_MMAP, &handle) == MMDB_SUCCESS;
#endif
}

void MaxMindLocation::Database::close() noexcept {
    if (opened) {
        MMDB_close(&handle);
        opened = false;
    }
}

std::optional<MMDB_entry_s> MaxMindLocation::Database::lookup(const std::string& address) const noexcept {
    if (!opened) { return {}; }
    int address_error{}, database_error{};
    const auto match = MMDB_lookup_string(&handle, address.c_str(), &address_error, &database_error);
    if (address_error || database_error != MMDB_SUCCESS || !match.found_entry) { return {}; }
    return match.entry;
}

MaxMindLocation::MaxMindLocation(std::filesystem::path directory) : directory_(std::move(directory)) {}

void MaxMindLocation::refresh() {
    const auto now = std::chrono::steady_clock::now();
    if (now < next_refresh_) { return; }
    next_refresh_ = now + std::chrono::seconds(1);
#ifdef _WIN32
    std::filesystem::path generation;
    try {
        if (stage4::maxmind::files::private_directory(directory_)) {
            const auto selected = stage4::maxmind::files::read_current(directory_);
            if (selected && stage4::maxmind::files::valid_generation_name(*selected) &&
                stage4::maxmind::files::private_directory(directory_ / *selected)) { generation = *selected; }
        }
    } catch (const std::exception&) { return; }
#else
    std::error_code error;
    auto generation = std::filesystem::read_symlink(directory_ / "current", error);
    const auto& name = generation.native();
    if (error || name.size() != 36 || !name.starts_with("set-") ||
        name.find_first_not_of("0123456789abcdef", 4) != std::string::npos) { generation.clear(); }
#endif
    if (generation != generation_) {
        city_.close();
        country_.close();
        generation_ = std::move(generation);
    }
    if (!generation_.empty()) {
        const auto installed = directory_ / generation_;
        city_.open(installed / "GeoLite2-City.mmdb");
        country_.open(installed / "GeoLite2-Country.mmdb");
    }
}

adc::UserLocation MaxMindLocation::lookup(const std::string& numeric_address) {
    if (directory_.empty()) { return {}; }
    refresh();
    adc::UserLocation location;
    if (auto match = city_.lookup(numeric_address)) {
        location.country = country_label(*match);
        location.city = field(*match, "city", "names", "en");
    }
    if (location.country.empty()) {
        if (auto match = country_.lookup(numeric_address)) { location.country = country_label(*match); }
    }
    return location;
}
}
