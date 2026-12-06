#pragma once

#include <chrono>
#include <filesystem>
#include <maxminddb.h>
#include <optional>
#include <string>

namespace dc24h::adc { struct UserLocation; }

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

        void open(const std::filesystem::path& path) noexcept;
        void close() noexcept;
        [[nodiscard]] std::optional<MMDB_entry_s> lookup(const std::string& address) const noexcept;

        MMDB_s handle{};
        bool opened{};
    };

    void refresh();

    std::filesystem::path directory_, generation_;
    Database city_, country_;
    std::chrono::steady_clock::time_point next_refresh_{};
};
}
