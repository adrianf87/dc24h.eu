#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace dc24h::stage4::maxmind {

struct Edition {
    const char* name;
    std::size_t limit;
    const char* invalid_archive;
};

inline constexpr Edition asn_edition{"GeoLite2-ASN", 48U << 20, "invalid_asn_archive"};
inline constexpr Edition city_edition{"GeoLite2-City", 128U << 20, "invalid_city_archive"};
inline constexpr Edition country_edition{"GeoLite2-Country", 24U << 20, "invalid_country_archive"};
inline constexpr std::array editions{asn_edition, city_edition, country_edition};
inline constexpr std::int64_t maximum_epoch = 253402300799;

} // namespace dc24h::stage4::maxmind
