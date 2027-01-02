#pragma once

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace dc24h::hub {

inline constexpr std::array<std::string_view, 7> message_schedule_days{"MO", "TU", "WE", "TH", "FR", "SA", "SU"};
inline constexpr std::uint8_t all_message_schedule_days = (1U << message_schedule_days.size()) - 1;

// The closing time is exclusive. An overnight window belongs to its opening day.
struct MessageScheduleWindow {
    std::chrono::minutes start, end;
    std::uint8_t weekdays{all_message_schedule_days};

    [[nodiscard]] std::chrono::system_clock::duration wait_at(std::chrono::system_clock::time_point now) const noexcept {
        using namespace std::chrono;
        const auto day = floor<days>(now);
        const bool overnight = start > end;
        for (int offset = overnight ? -1 : 0; offset <= 7; ++offset) {
            const auto date = day + days(offset);
            const auto day_bit = 1U << (weekday(date).iso_encoding() - 1);
            if (!(weekdays & day_bit)) { continue; }
            const auto closing = date + end + (overnight ? days(1) : days(0));
            if (now >= closing) { continue; }
            const auto opening = time_point_cast<system_clock::duration>(date + start);
            return std::max(now, opening) - now;
        }
        return duration_cast<system_clock::duration>(days(7));
    }

    bool operator==(const MessageScheduleWindow&) const = default;
};

[[nodiscard]] inline std::optional<MessageScheduleWindow> parse_message_schedule_window(std::string_view input) noexcept {
    if (input.size() < 11 || input.size() > 32 || input[5] != '-') { return std::nullopt; }
    const auto parse_time = [](std::string_view text) -> std::optional<std::chrono::minutes> {
        const auto digit = [](char value) { return value >= '0' && value <= '9'; };
        if (!digit(text[0]) || !digit(text[1]) || text[2] != ':' || !digit(text[3]) || !digit(text[4])) {
            return std::nullopt;
        }
        const auto hours = (text[0] - '0') * 10 + text[1] - '0';
        const auto minutes = (text[3] - '0') * 10 + text[4] - '0';
        if (hours >= 24 || minutes >= 60) { return std::nullopt; }
        return std::chrono::minutes(hours * 60 + minutes);
    };
    const auto start = parse_time(input.substr(0, 5));
    const auto end = parse_time(input.substr(6, 5));
    if (!start || !end || *start == *end) { return std::nullopt; }
    if (input.size() == 11) { return MessageScheduleWindow{*start, *end}; }
    if (input[11] != '@') { return std::nullopt; }

    std::uint8_t weekdays{};
    auto selection = input.substr(12);
    while (true) {
        const auto comma = selection.find(',');
        const auto day = std::ranges::find(message_schedule_days, selection.substr(0, comma));
        if (day == message_schedule_days.end()) { return std::nullopt; }
        const auto bit = static_cast<std::uint8_t>(1U << (day - message_schedule_days.begin()));
        if (weekdays & bit) { return std::nullopt; }
        weekdays |= bit;
        if (comma == selection.npos) { break; }
        selection.remove_prefix(comma + 1);
    }
    return MessageScheduleWindow{*start, *end, weekdays};
}

[[nodiscard]] inline std::string message_schedule_spec(const MessageScheduleWindow& window) {
    auto result = std::string("00:00-00:00");
    const auto format = [&](std::size_t offset, std::chrono::minutes time) {
        const auto hours = time.count() / 60;
        const auto minutes = time.count() % 60;
        result[offset] = static_cast<char>('0' + hours / 10);
        result[offset + 1] = static_cast<char>('0' + hours % 10);
        result[offset + 3] = static_cast<char>('0' + minutes / 10);
        result[offset + 4] = static_cast<char>('0' + minutes % 10);
    };
    format(0, window.start);
    format(6, window.end);
    if (window.weekdays != all_message_schedule_days) {
        auto separator = '@';
        for (std::size_t n = 0; n < message_schedule_days.size(); ++n) {
            if (window.weekdays & (1U << n)) {
                result += separator;
                result += message_schedule_days[n];
                separator = ',';
            }
        }
    }
    return result;
}

} // namespace dc24h::hub
