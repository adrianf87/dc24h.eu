#include "internal.hpp"

namespace dc24h::configuration::detail {

std::string trim(std::string_view value) {
    // INI whitespace is deliberately ASCII and independent of the process locale.
    while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) { value.remove_prefix(1); }
    while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) { value.remove_suffix(1); }
    return std::string(value);
}

unsigned int bounded_number(std::string_view value, unsigned int minimum, unsigned int maximum) {
    unsigned int parsed{};
    const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), parsed);
    if (error != std::errc{} || end != value.data() + value.size() || parsed < minimum || parsed > maximum) {
        throw std::invalid_argument("Invalid numeric configuration value");
    }
    return parsed;
}

unsigned int positive_number(std::string_view value, unsigned int maximum) {
    return bounded_number(value, 1, maximum);
}

std::chrono::seconds idle_timeout(std::string_view value) {
    if (value == "0") { return std::chrono::seconds::zero(); }
    return std::chrono::seconds(positive_number(value, static_cast<unsigned int>(network::max_idle_timeout.count())));
}

logging::Level level(std::string_view value) {
    if (value == "info") { return logging::Level::info; }
    if (value == "warning") { return logging::Level::warning; }
    if (value == "error") { return logging::Level::error; }
    if (value == "off") { return logging::Level::off; }
    throw std::invalid_argument("Log level must be info, warning, error or off");
}

bool connection_logging(std::string_view value) {
    if (value == "on") { return true; }
    if (value == "off") { return false; }
    throw std::invalid_argument("Connection logging must be on or off");
}
void read_security_setting(security::Limits& limits, std::string_view key, std::string_view value) {
    constexpr auto rate_max = security::max_operation_rate;
    constexpr auto work_max = security::max_work_rate;
    struct NumberSetting { std::string_view name; std::uint32_t& field; unsigned int max; unsigned int min{1}; };
    const NumberSetting numbers[]{
        {"max_accepts_per_minute", limits.max_accepts_per_minute, rate_max},
        {"max_frames_per_second", limits.max_frames_per_second, rate_max},
        {"max_invalid_frames", limits.max_invalid_frames, 65535},
        {"max_login_frames", limits.max_login_frames, 65535},
        {"max_identity_checks_per_minute", limits.max_identity_checks_per_minute, rate_max},
        {"max_identity_checks_per_second", limits.max_identity_checks_per_second, rate_max},
        {"accept_attempts_per_second", limits.accept_attempts.rate, rate_max},
        {"accept_attempt_burst", limits.accept_attempts.burst, rate_max},
        {"tls_starts_per_second", limits.tls_starts.rate, rate_max},
        {"tls_start_burst", limits.tls_starts.burst, rate_max},
        {"input_bytes_per_second", limits.input_per_connection.rate, work_max},
        {"input_byte_burst", limits.input_per_connection.burst, work_max, security::min_input_burst},
        {"ip_input_bytes_per_second", limits.input_per_ip.rate, work_max},
        {"ip_input_byte_burst", limits.input_per_ip.burst, work_max, security::min_input_burst},
        {"parser_work_per_second", limits.parser_work.rate, work_max},
        {"parser_work_burst", limits.parser_work.burst, work_max, security::parser_work_units(security::min_input_burst - 1)},
        {"ipv6_64_admissions_per_minute", limits.ipv6_64.admissions.rate, rate_max},
        {"ipv6_64_admission_burst", limits.ipv6_64.admissions.burst, rate_max},
        {"ipv6_48_admissions_per_minute", limits.ipv6_48.admissions.rate, rate_max},
        {"ipv6_48_admission_burst", limits.ipv6_48.admissions.burst, rate_max},
    };
    for (const auto& option : numbers) {
        if (option.name == key) { option.field = bounded_number(value, option.min, option.max); return; }
    }
    const std::pair<std::string_view, std::size_t*> slots[]{
        {"max_connections_per_ip", &limits.max_connections_per_ip},
        {"max_pending_logins", &limits.max_pending_logins},
        {"max_pending_per_ip", &limits.max_pending_per_ip},
        {"max_tls_handshakes", &limits.max_tls_handshakes},
        {"max_tls_handshakes_per_ip", &limits.max_tls_handshakes_per_ip},
        {"ipv6_64_max_connections", &limits.ipv6_64.connections},
        {"ipv6_64_max_pending", &limits.ipv6_64.pending},
        {"ipv6_48_max_connections", &limits.ipv6_48.connections},
        {"ipv6_48_max_pending", &limits.ipv6_48.pending},
    };
    for (const auto& [name, field] : slots) {
        if (name == key) { *field = positive_number(value, 65535); return; }
    }
    const std::pair<std::string_view, std::optional<std::uint32_t>*> bursts[]{
        {"accept_burst_per_ip", &limits.accept_burst_per_ip},
        {"frame_burst", &limits.frame_burst},
        {"identity_burst_per_ip", &limits.identity_burst_per_ip},
        {"identity_burst", &limits.identity_burst},
    };
    for (const auto& [name, field] : bursts) {
        if (name == key) { *field = positive_number(value, rate_max); return; }
    }
    const std::pair<std::string_view, std::chrono::seconds*> deadlines[]{
        {"tls_handshake_timeout", &limits.tls_handshake_timeout},
        {"partial_frame_timeout", &limits.partial_frame_timeout},
        {"discard_timeout", &limits.discard_timeout},
        {"login_timeout", &limits.login_timeout},
        {"output_timeout", &limits.output_timeout},
        {"close_timeout", &limits.close_timeout},
    };
    for (const auto& [name, field] : deadlines) {
        if (name == key) { *field = std::chrono::seconds(positive_number(value, 3600)); return; }
    }
    if (key == "max_login_bytes") { limits.max_login_bytes = positive_number(value, 16777216); return; }
    if (key == "ipv6_48_enabled" && (value == "on" || value == "off")) {
        limits.limit_ipv6_48 = value == "on";
        return;
    }
    throw std::invalid_argument("Invalid or unknown security setting");
}

bool transfer_switch(std::string_view value) {
    if (value == "on") { return true; }
    if (value == "off") { return false; }
    throw std::invalid_argument("Transfer switches must be on or off");
}

bool send_user_info_value(std::string_view value) {
    if (const auto enabled = hub::parse_send_user_info(value)) { return *enabled; }
    throw std::invalid_argument("send_user_info must be 0 or 1");
}

} // namespace dc24h::configuration::detail
