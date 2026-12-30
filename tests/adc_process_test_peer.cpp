#include "adc_process_test_peer.hpp"

#include "dc24h/adc/identity_hash.hpp"
#include "dc24h/version.hpp"

#include <openssl/err.h>

#include <algorithm>
#include <cerrno>
#include <iterator>
#include <regex>
#include <sstream>
#include <utility>

#include <poll.h>
#include <fcntl.h>
#include <sys/socket.h>

namespace process_test {
namespace {

void require_public(std::string_view frame) {
    require(frame.find(" PD") == frame.npos && frame.find(" XX") == frame.npos,
            "ADC reply exposed a private field");
}

void append_escaped(std::string& wire, std::string_view text) {
    for (const char byte : text) {
        switch (byte) {
        case '\\': wire += R"(\\)"; break;
        case ' ': wire += R"(\s)"; break;
        default: wire += byte; break;
        }
    }
}

} // namespace

AdcIdentity adc_identity(unsigned seed) {
    dc24h::adc::TigerDigest pid{};
    for (std::size_t i = 0; i < pid.size(); ++i) {
        pid[i] = static_cast<std::uint8_t>(seed + i);
    }
    const auto cid = dc24h::adc::tiger192(pid);
    require(cid.has_value(), "Cannot hash the fixture PID");
    return {dc24h::adc::tiger_base32(pid), dc24h::adc::tiger_base32(*cid)};
}

std::string hub_welcome(std::string_view nick, std::string_view hub_name) {
    std::string wire = R"(IMSG Welcome\s)";
    append_escaped(wire, nick);
    wire += R"(\sto\s)";
    append_escaped(wire, hub_name);
    return wire;
}

AdcPeer::AdcPeer(Fd socket, const TlsContext* context, const char* hostname) : socket_(std::move(socket)) {
    if (context != nullptr) {
        tls_ = connect_loopback_tls(*context, socket_.get(), hostname);
    }
}

void AdcPeer::send(const std::string& frame) { write(frame + '\n'); }

void AdcPeer::write(std::string_view bytes) {
    if (!tls_) {
        send_all(socket_.get(), bytes);
        return;
    }
    std::size_t written = 0;
    require(SSL_write_ex(tls_.get(), bytes.data(), bytes.size(), &written) == 1 && written == bytes.size(),
            "Fixture TLS write failed");
}

void AdcPeer::write_fragmented(std::string_view bytes, std::size_t fragment_size) {
    require(fragment_size > 0, "Invalid ADC fragment size");
    while (!bytes.empty()) {
        const auto part = bytes.substr(0, fragment_size);
        write(part);
        bytes.remove_prefix(part.size());
    }
}

std::string AdcPeer::line() { return line({}); }

std::string AdcPeer::line(const std::function<void()>& pump) {
    std::array<char, 4096> buffer{};
    const auto deadline = std::chrono::steady_clock::now() + 3s;
    for (;;) {
        const auto end = pending_.find('\n');
        if (end != pending_.npos) {
            auto frame = pending_.substr(0, end);
            pending_.erase(0, end + 1);
            return frame;
        }
        if (pump) {
            do {
                pump();
                require(std::chrono::steady_clock::now() < deadline, "ADC reply timed out while reading terminal");
            } while (!input_ready(20ms));
        }
        const auto size = receive(buffer);
        require(size > 0, "Hub closed before sending a complete ADC reply");
        pending_.append(buffer.data(), size);
        require(pending_.size() <= 256 * 1024, "ADC reply exceeded its bound");
    }
}

bool AdcPeer::input_ready(std::chrono::milliseconds timeout) const {
    if (!pending_.empty() && pending_.find('\n') != pending_.npos) {
        return true;
    }
    if (!tls_) {
        pollfd input{socket_.get(), POLLIN, 0};
        const int ready = ::poll(&input, 1, static_cast<int>(timeout.count()));
        require(ready >= 0 || errno == EINTR, "Cannot poll ADC peer");
        return ready > 0;
    }
    // TLS post-handshake records can wake poll without carrying application data.
    const int fd = socket_.get();
    const int flags = ::fcntl(fd, F_GETFL);
    require(flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0, "Cannot configure TLS readiness probe");
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    int result = 0;
    for (;;) {
        char byte;
        ERR_clear_error();
        const int size = SSL_peek(tls_.get(), &byte, 1);
        const int error = SSL_get_error(tls_.get(), size);
        if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) {
            result = 1;
            break;
        }
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
        if (remaining <= 0ms) {
            break;
        }
        pollfd input{fd, static_cast<short>(error == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT), 0};
        const int ready = ::poll(&input, 1, static_cast<int>(remaining.count()));
        if (ready <= 0 && (ready == 0 || errno != EINTR)) {
            result = ready;
            break;
        }
    }
    require(::fcntl(fd, F_SETFL, flags) == 0 && result >= 0, "Cannot poll TLS peer");
    return result > 0;
}

std::string AdcPeer::drain_until_closed(bool allow_reset) {
    std::array<char, 4096> buffer{};
    auto reply = std::exchange(pending_, {});
    for (auto size = receive(buffer, allow_reset); size > 0; size = receive(buffer, allow_reset)) {
        reply.append(buffer.data(), size);
        require(reply.size() <= 1024 * 1024, "ADC shutdown reply exceeded its bound");
    }
    return reply;
}

void AdcPeer::expect_eof(std::source_location where) {
    std::array<char, 4096> buffer{};
    require(pending_.empty() && receive(buffer, false) == 0, "Expected end of ADC stream", where);
}

int AdcPeer::tls_version() const {
    require(tls_ != nullptr, "Expected a TLS peer");
    return SSL_version(tls_.get());
}

void AdcPeer::reset_on_close() const {
    const linger reset{1, 0};
    require(::setsockopt(socket_.get(), SOL_SOCKET, SO_LINGER, &reset, sizeof(reset)) == 0,
            "Cannot configure fixture socket reset");
}

void AdcPeer::finish_tls() {
    require(tls_ != nullptr, "Expected a TLS peer");
    // Let any queued application replies arrive before exchanging close_notify.
    std::array<char, 4096> buffer{};
    pollfd input{socket_.get(), POLLIN, 0};
    while (SSL_pending(tls_.get()) > 0 || ::poll(&input, 1, 100) > 0) {
        if (receive(buffer, false) == 0) {
            break;
        }
    }
    auto closed = SSL_shutdown(tls_.get());
    if (closed == 0) {
        closed = SSL_shutdown(tls_.get());
    }
    require(closed == 1, "TLS close_notify exchange failed");
}

void AdcPeer::handshake(bool fragmented) {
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

std::string AdcPeer::identity(const std::string& nick, const AdcIdentity& identity, bool ipv6) const {
    const auto address = ipv6 ? " I6::" : " I40.0.0.0";
    return "BINF " + sid + " NI" + nick + " ID" + identity.cid + " PD" + identity.pid +
           address + R"( DEHello\sworld XXPrivateUnknown)";
}

std::vector<std::string> AdcPeer::login(const std::string& nick, unsigned seed, AdcLoginOptions options) {
    handshake(options.fragmented);
    auto wire = identity(nick, adc_identity(seed), options.ipv6);
    if (options.share) {
        wire += " SS" + std::to_string(*options.share);
    }
    wire += '\n';
    if (options.fragmented) {
        write_fragmented(wire, 1);
    } else {
        write(wire);
    }
    auto frames = read_roster();
    if (options.welcome == adc_default_welcome) {
        auto welcome = read_welcome(nick, options.hub_name);
        std::move(welcome.begin(), welcome.end(), std::back_inserter(frames));
    } else if (options.welcome) {
        auto welcome = line();
        require(welcome == *options.welcome, "Invalid configured welcome");
        require_public(welcome);
        frames.push_back(std::move(welcome));
    }
    return frames;
}

std::array<std::string, 5> AdcPeer::read_welcome(std::string_view nick, std::string_view hub_name) {
    std::array frames{line(), line(), line(), line(), line()};
    require(frames[0] == hub_welcome(nick, hub_name), "Invalid personalized welcome");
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

std::size_t AdcPeer::receive(std::array<char, 4096>& buffer, bool allow_reset) {
    if (tls_) {
        ERR_clear_error();
        errno = 0;
        const auto size = SSL_read(tls_.get(), buffer.data(), static_cast<int>(buffer.size()));
        if (size > 0) {
            return static_cast<std::size_t>(size);
        }
        const auto system_error = errno;
        const auto error = SSL_get_error(tls_.get(), size);
        if (error != SSL_ERROR_ZERO_RETURN &&
            !(allow_reset && error == SSL_ERROR_SYSCALL && system_error == ECONNRESET)) {
            require(false, "Fixture TLS read failed with SSL error " + std::to_string(error) +
                           " and errno " + std::to_string(system_error));
        }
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

std::vector<std::string> AdcPeer::read_roster() {
    std::vector frames{line()};
    require(frames.front().starts_with("IINF "), "Missing hub information");
    const auto own_prefix = "BINF " + sid + " ";
    while (frames.size() < 100) {
        require_public(frames.back());
        if (frames.back().starts_with(own_prefix)) {
            std::istringstream bot(frames[frames.size() - 2]);
            std::string command, sid_from_roster, field;
            require((bot >> command >> sid_from_roster) && command == "BINF" && sid_from_roster != sid,
                    "Invalid bot INF");
            while (bot >> field) {
                if (field == "CT23") {
                    bot_sid_ = std::move(sid_from_roster);
                    return frames;
                }
            }
            throw std::runtime_error("Roster bot lacks its client type");
        }
        frames.push_back(line());
    }
    throw std::runtime_error("Roster did not reach the peer's own INF");
}

std::string AdcPeer::bot_reply(std::optional<std::string_view> frame) {
    require(!bot_sid_.empty(), "Bot SID is unavailable before the ADC roster");
    const auto wire = frame ? std::string(*frame) : line();
    const auto prefix = "DMSG " + bot_sid_ + ' ' + sid + ' ';
    const auto suffix = " PM" + bot_sid_;
    require(wire.size() >= prefix.size() + suffix.size() && wire.starts_with(prefix) && wire.ends_with(suffix),
            "Invalid bot reply: " + wire);
    return wire.substr(prefix.size(), wire.size() - prefix.size() - suffix.size());
}

} // namespace process_test
