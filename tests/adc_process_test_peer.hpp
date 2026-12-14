#pragma once

#include "process_test_support.hpp"

#include <array>
#include <cstdint>
#include <functional>

namespace process_test {

struct AdcIdentity {
    std::string pid;
    std::string cid;
};

AdcIdentity adc_identity(unsigned seed);
std::string hub_welcome(std::string_view nick, std::string_view hub_name);

inline constexpr std::string_view adc_default_welcome = R"(IMSG Welcome\s<user-login>\sto\s<hub-name>)";

struct AdcLoginOptions {
    bool ipv6 = false;
    bool fragmented = false;
    std::optional<std::string_view> welcome = adc_default_welcome;
    std::string_view hub_name = "dc24h.eu";
    std::optional<std::uint64_t> share = std::nullopt;
};

class AdcPeer {
public:
    explicit AdcPeer(Fd socket, const TlsContext* context = nullptr, const char* hostname = "localhost");

    std::string sid;

    int socket() const { return socket_.get(); }
    const std::string& bot_sid() const { return bot_sid_; }

    void send(const std::string& frame);
    void write(std::string_view bytes);
    void write_fragmented(std::string_view bytes, std::size_t fragment_size);
    std::string line();
    std::string line(const std::function<void()>& pump);
    bool input_ready(std::chrono::milliseconds timeout) const;
    std::string drain_until_closed(bool allow_reset = true);
    void expect_eof(std::source_location where = std::source_location::current());
    bool has_buffered_input() const { return !pending_.empty(); }
    int tls_version() const;
    void finish_tls();
    void reset_on_close() const;

    void handshake(bool fragmented = false);
    std::string identity(const std::string& nick, const AdcIdentity& identity, bool ipv6 = false) const;
    std::vector<std::string> login(const std::string& nick, unsigned seed, AdcLoginOptions options = {});
    std::vector<std::string> read_roster();
    std::array<std::string, 5> read_welcome(std::string_view nick, std::string_view hub_name = "dc24h.eu");
    std::string bot_reply(std::optional<std::string_view> frame = std::nullopt);

private:
    std::size_t receive(std::array<char, 4096>& buffer, bool allow_reset = true);

    Fd socket_;
    TlsSession tls_{nullptr, SSL_free};
    std::string pending_;
    std::string bot_sid_;
};

} // namespace process_test
