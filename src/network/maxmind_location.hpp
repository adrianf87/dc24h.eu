#pragma once

#include "dc24h/adc/user_location.hpp"

#include <chrono>
#include <filesystem>
#include <maxminddb.h>
#include <memory>
#include <optional>
#include <string>

namespace dc24h::stage4::maxmind { struct Edition; }

namespace dc24h::network {
// Read the same atomically published GeoLite2 set that Stage IV WebAdmin manages.
class MaxMindLocation final {
public:
    explicit MaxMindLocation(std::filesystem::path directory);
    [[nodiscard]] adc::UserLocation lookup(const std::string& numeric_address);

private:
    struct Database {
        Database() = default;
        ~Database();
        Database(const Database&) = delete;
        Database& operator=(const Database&) = delete;

        [[nodiscard]] bool open(const std::filesystem::path& directory, const stage4::maxmind::Edition& edition) noexcept;
        [[nodiscard]] std::optional<MMDB_entry_s> lookup(const sockaddr& address) const noexcept;

        MMDB_s handle{};
        bool opened{};
    };

    struct Generation {
        std::string name;
        Database city, country;
    };

    void refresh();

    std::filesystem::path directory_;
    std::unique_ptr<Generation> generation_;
    std::chrono::steady_clock::time_point next_refresh_{};
};
}
