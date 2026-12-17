#pragma once

#include "maxminddb.hpp"

#include <array>
#include <cstdint>

namespace dc24h::stage4::maxmind {

struct Edition {
    const char* name;
    std::size_t limit;
    const char* invalid_archive;
};
inline constexpr std::array editions{
    Edition{"GeoLite2-ASN", 48U << 20, "invalid_asn_archive"},
    Edition{"GeoLite2-City", 128U << 20, "invalid_city_archive"},
    Edition{"GeoLite2-Country", 24U << 20, "invalid_country_archive"}};
inline constexpr std::int64_t maximum_epoch = 253402300799;
nlohmann::json metadata(const std::filesystem::path& path, const Edition& edition);
nlohmann::json read_json(const std::filesystem::path& path);
void prepare_archives(const Read& read, std::size_t length, const std::filesystem::path& generation);
std::pair<bool, bool> prepare_downloads(const nlohmann::json& settings, const std::filesystem::path& current,
                                       const std::filesystem::path& generation, const Check& check,
                                       const DownloadRequest& download);

} // namespace dc24h::stage4::maxmind
