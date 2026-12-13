#pragma once

#include "process_test_support.hpp"

#include "dc24h/adc/identity_hash.hpp"
#include "dc24h/version.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <iterator>
#include <regex>
#include <sstream>
#include <utility>

#include <sys/socket.h>

namespace process_test {

inline void send_all(int socket, std::string_view bytes) {
    while (!bytes.empty()) {
        const auto size = ::send(socket, bytes.data(), bytes.size(), MSG_NOSIGNAL);
        if (size < 0 && errno == EINTR) {
            continue;
        }
        require(size > 0, "Fixture socket write failed");
        bytes.remove_prefix(static_cast<std::size_t>(size));
    }
}

struct AdcIdentity {
    std::string pid;
    std::string cid;
};

inline AdcIdentity adc_identity(unsigned seed) {
    dc24h::adc::TigerDigest pid{};
    for (std::size_t i = 0; i < pid.size(); ++i) {
        pid[i] = static_cast<std::uint8_t>(seed + i);
    }
    const auto cid = dc24h::adc::tiger192(pid);
    require(cid.has_value(), "Cannot hash the fixture PID");
    return {dc24h::adc::tiger_base32(pid), dc24h::adc::tiger_base32(*cid)};
}

struct AdcLoginOptions {
    bool ipv6 = false;
    bool fragmented = false;
};

class AdcPeer {
public:
    explicit AdcPeer(Fd socket, const TlsContext* context = nullptr) : socket_(std::move(socket)) {
        if (context != nullptr) {
            tls_ = connect_loopback_tls(*context, socket_.get());
        }
    }

    std::string sid;

    int socket() const { return socket_.get(); }

    void send(const std::string& frame) { write(frame + '\n'); }

    void write(std::string_view bytes) {
        if (!tls_) {
            send_all(socket_.get(), bytes);
            return;
        }
        std::size_t written = 0;
        require(SSL_write_ex(tls_.get(), bytes.data(), bytes.size(), &written) == 1 && written == bytes.size(),
                "Fixture TLS write failed");
    }

    void write_fragmented(std::string_view bytes, std::size_t fragment_size) {
        require(fragment_size > 0, "Invalid ADC fragment size");
        while (!bytes.empty()) {
            const auto part = bytes.substr(0, fragment_size);
            write(part);
            bytes.remove_prefix(part.size());
        }
    }

    std::string line() {
        std::array<char, 4096> buffer{};
        for (;;) {
            const auto end = pending_.find('\n');
            if (end != pending_.npos) {
                auto frame = pending_.substr(0, end);
                pending_.erase(0, end + 1);
                return frame;
            }
            const auto size = receive(buffer);
            require(size > 0, "Hub closed before sending a complete ADC reply");
            pending_.append(buffer.data(), size);
            require(pending_.size() <= 256 * 1024, "ADC reply exceeded its bound");
        }
    }

    std::string drain_until_closed() {
        std::array<char, 4096> buffer{};
        auto reply = std::exchange(pending_, {});
        for (auto size = receive(buffer); size > 0; size = receive(buffer)) {
            reply.append(buffer.data(), size);
            require(reply.size() <= 1024 * 1024, "ADC shutdown reply exceeded its bound");
        }
        return reply;
    }

    void expect_eof(std::source_location where = std::source_location::current()) {
        std::array<char, 4096> buffer{};
        require(pending_.empty() && receive(buffer, false) == 0, "Expected end of ADC stream", where);
    }

    void handshake(bool fragmented = false) {
        constexpr std::string_view greeting = "HSUP ADBASE ADTIGR\n";
        if (fragmented) {
            write_fragmented(greeting, 1);
        } else {
            write(greeting);
        }
        require(line() == "ISUP ADBASE ADTIGR", "Invalid support reply");
        const auto sid_frame = line();
        static const std::regex sid_format(R"(ISID [A-Z2-7]{4})");
        require(std::regex_match(sid_frame, sid_format), "Invalid fixture SID");
        sid = sid_frame.substr(5);
    }

    std::string identity(const std::string& nick, const AdcIdentity& identity, bool ipv6 = false) const {
        const auto address = ipv6 ? " I6::" : " I40.0.0.0";
        return "BINF " + sid + " NI" + nick + " ID" + identity.cid + " PD" + identity.pid +
               address + R"( DEHello\sworld XXPrivateUnknown)";
    }

    std::vector<std::string> login(const std::string& nick, unsigned seed, AdcLoginOptions options = {}) {
        handshake(options.fragmented);
        const auto wire = identity(nick, adc_identity(seed), options.ipv6) + '\n';
        if (options.fragmented) {
            write_fragmented(wire, 1);
        } else {
            write(wire);
        }
        auto frames = read_roster();
        auto welcome = read_welcome(nick);
        std::move(welcome.begin(), welcome.end(), std::back_inserter(frames));
        return frames;
    }

    std::array<std::string, 5> read_welcome(const std::string& nick) {
        std::array frames{line(), line(), line(), line(), line()};
        require(frames[0] == R"(IMSG Welcome\s)" + nick + R"(\sto\sdc24h.eu)", "Invalid personalized welcome");
        require(frames[1] == R"(IMSG Software:\sdc24h.eu\s)" + std::string(dc24h::version), "Invalid software version");

        static const std::regex uptime(R"(IMSG Uptime:\\s[0-9]+\\s(?:year|week|day|hour|minute|second)s?)");
        static const std::regex users(R"(IMSG Users:\\s[1-9][0-9]*)");
        static const std::regex share(R"(IMSG Share:\\s[0-9]+(?:\.[0-9]{2})?\\s(?:[KMGTPEZY]i)?B)");
        require(std::regex_search(frames[2], uptime, std::regex_constants::match_continuous), "Invalid uptime summary");
        require(std::regex_match(frames[3], users), "Invalid user count summary");
        require(std::regex_match(frames[4], share), "Invalid share summary");
        for (const auto& frame : frames) {
            require_public(frame);
        }
        return frames;
    }

private:
    static void require_public(std::string_view frame) {
        require(frame.find(" PD") == frame.npos && frame.find(" XX") == frame.npos, "Reply exposed a private field");
    }

    std::size_t receive(std::array<char, 4096>& buffer, bool allow_reset = true) {
        if (tls_) {
            errno = 0;
            const auto size = SSL_read(tls_.get(), buffer.data(), static_cast<int>(buffer.size()));
            if (size > 0) {
                return static_cast<std::size_t>(size);
            }
            const auto error = SSL_get_error(tls_.get(), size);
            require(error == SSL_ERROR_ZERO_RETURN ||
                    (allow_reset && error == SSL_ERROR_SYSCALL && errno == ECONNRESET),
                    "Fixture TLS read failed or timed out");
            return 0;
        }

        ssize_t size;
        do {
            size = ::recv(socket_.get(), buffer.data(), buffer.size(), 0);
        } while (size < 0 && errno == EINTR);
        if (allow_reset && size < 0 && errno == ECONNRESET) {
            return 0;
        }
        require(size >= 0, "Fixture ADC read failed or timed out");
        return static_cast<std::size_t>(size);
    }

    std::vector<std::string> read_roster() {
        std::vector frames{line()};
        require(frames.front().starts_with("IINF "), "Missing hub information");
        const auto own_prefix = "BINF " + sid + " ";
        while (frames.size() < 100) {
            require_public(frames.back());
            if (frames.back().starts_with(own_prefix)) {
                std::istringstream bot(frames[frames.size() - 2]);
                std::string command, bot_sid, field;
                require((bot >> command >> bot_sid) && command == "BINF" && bot_sid != sid, "Invalid bot INF");
                while (bot >> field) {
                    if (field == "CT23") {
                        return frames;
                    }
                }
                throw std::runtime_error("Roster bot lacks its client type");
            }
            frames.push_back(line());
        }
        throw std::runtime_error("Roster did not reach the peer's own INF");
    }

    Fd socket_;
    TlsSession tls_{nullptr, SSL_free};
    std::string pending_;
};

} // namespace process_test
