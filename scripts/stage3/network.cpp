#include "network.hpp"

#include "dc24h/adc/identity_hash.hpp"
#include "ncdc_terminal_client.hpp"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <cctype>
#include <sstream>
#include <system_error>

#include <arpa/inet.h>
#include <poll.h>

namespace stage3 {
namespace {

bool valid_sid(std::string_view sid) {
    return sid.size() == 4 && sid.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") == sid.npos;
}

bool retry_tls(SSL* session, int result, int fd, Clock::time_point deadline) {
    const auto error = SSL_get_error(session, result);
    if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) {
        return false;
    }
    if (!wait_socket(fd, static_cast<short>(error == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT), deadline)) {
        throw Deadline("TLS operation exceeded its observation deadline");
    }
    return true;
}

std::string base32(std::span<const unsigned char> bytes) {
    constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    std::string result;
    unsigned bits = 0;
    unsigned pending = 0;
    for (const auto byte : bytes) {
        pending = (pending << 8U) | byte;
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            result += alphabet[(pending >> bits) & 31U];
        }
        pending &= (1U << bits) - 1U;
    }
    if (bits) {
        result += alphabet[pending << (5U - bits)];
    }
    return result;
}

bool ncdc_identity(const std::string& frame, const std::string& nick) {
    auto version = inf_field(frame, "AP") + " " + inf_field(frame, "VE");
    std::ranges::transform(version, version.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    return is_guest(frame, nick) && valid_sid(fields(frame).at(1)) && inf_field(frame, "ID").size() == 39 &&
           version.find("ncdc") != version.npos;
}

std::string ncdc_binary() {
    auto binary = tool("ncdc");
    if (binary.empty()) {
        throw Blocked("Packaged ncdc is unavailable");
    }
    return binary;
}

void ncdc_command(TerminalClient& terminal, const std::string& command) {
    terminal.command("\x15" + command);
}

std::string terminal_frame(TerminalClient& terminal, Guest& peer, const Predicate& predicate, std::string_view label) {
    return peer.until(predicate, label, 12s, [&] {
        expect(terminal.running(), "ncdc exited during an observer check");
        terminal.poll(0ms);
    });
}

void terminal_select_hub(TerminalClient& terminal) {
    terminal.input("\x1b" "2");
}

} // namespace

bool wait_socket(int fd, short events, Clock::time_point deadline) {
    pollfd input{fd, events, 0};
    for (;;) {
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now());
        if (remaining <= 0ms) {
            return false;
        }
        const int result = ::poll(&input, 1, static_cast<int>(remaining.count()));
        if (result < 0 && errno == EINTR) {
            continue;
        }
        if (result < 0) {
            throw std::system_error(errno, std::generic_category(), "Poll qualification socket");
        }
        return result > 0;
    }
}

Fd connect_tcp(const Endpoint& endpoint, std::chrono::milliseconds timeout) {
    Fd socket(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
    if (socket.get() < 0) {
        throw std::system_error(errno, std::generic_category(), "Open qualification socket");
    }
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<std::uint16_t>(endpoint.port));
    require(::inet_pton(AF_INET, endpoint.address.c_str(), &address.sin_addr) == 1, "Invalid qualification IPv4");
    if (::connect(socket.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) < 0) {
        int error = errno;
        if (error == EINPROGRESS || error == EINTR) {
            if (!wait_socket(socket.get(), POLLOUT, Clock::now() + timeout)) {
                throw Deadline("TCP connect exceeded its observation deadline");
            }
            socklen_t size = sizeof(error);
            if (::getsockopt(socket.get(), SOL_SOCKET, SO_ERROR, &error, &size) != 0) {
                error = errno;
            }
        }
        if (error == ETIMEDOUT) {
            throw Deadline("TCP connect exceeded its observation deadline");
        }
        if (error != 0) {
            throw std::system_error(error, std::generic_category(), "Connect qualification socket");
        }
    }
    return socket;
}

TlsContext client_context(const fs::path& ca, int protocol) {
    TlsContext ctx(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
    require(ctx && SSL_CTX_set_min_proto_version(ctx.get(), protocol == 0 ? TLS1_2_VERSION : protocol) == 1 &&
            (protocol == 0 || SSL_CTX_set_max_proto_version(ctx.get(), protocol) == 1),
            "Cannot configure TLS qualification client");
    SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
    SSL_CTX_set_options(ctx.get(), SSL_OP_IGNORE_UNEXPECTED_EOF);
    require((ca.empty() ? SSL_CTX_set_default_verify_paths(ctx.get()) :
             SSL_CTX_load_verify_locations(ctx.get(), ca.c_str(), nullptr)) == 1, "Cannot load TLS trust anchors");
    return ctx;
}

Tls::Tls(const TlsContext& context, const Endpoint& endpoint)
    : socket_(connect_tcp(endpoint)), session_(SSL_new(context.get()), SSL_free) {
    require(session_ && SSL_set_fd(session_.get(), socket_.get()) == 1 &&
            SSL_set_tlsext_host_name(session_.get(), endpoint.hostname.c_str()) == 1 &&
            SSL_set1_host(session_.get(), endpoint.hostname.c_str()) == 1, "Cannot configure TLS peer identity");
    SSL_set_hostflags(session_.get(), X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
    const auto deadline = Clock::now() + 6s;
    for (;;) {
        ERR_clear_error();
        const int result = SSL_connect(session_.get());
        if (result == 1) {
            return;
        }
        if (retry_tls(session_.get(), result, socket_.get(), deadline)) {
            continue;
        }
        const long code = SSL_get_verify_result(session_.get());
        if (code != X509_V_OK) {
            throw CertificateError(code);
        }
        throw Mismatch("Verified TLS handshake failed");
    }
}

std::string Tls::read(Clock::time_point deadline) {
    std::array<char, 4096> buffer{};
    for (;;) {
        ERR_clear_error();
        const int result = SSL_read(session_.get(), buffer.data(), static_cast<int>(buffer.size()));
        if (result > 0) {
            return std::string(buffer.data(), static_cast<std::size_t>(result));
        }
        if (!retry_tls(session_.get(), result, socket_.get(), deadline)) {
            expect(SSL_get_error(session_.get(), result) == SSL_ERROR_ZERO_RETURN, "TLS peer read failed");
            return {};
        }
    }
}

void Tls::write(std::string_view bytes) {
    const auto deadline = Clock::now() + 6s;
    while (!bytes.empty()) {
        ERR_clear_error();
        std::size_t written = 0;
        const int result = SSL_write_ex(session_.get(), bytes.data(), bytes.size(), &written);
        if (result == 1 && written > 0) {
            bytes.remove_prefix(written);
        } else {
            expect(retry_tls(session_.get(), result, socket_.get(), deadline), "TLS peer write failed");
        }
    }
}

void Tls::reset_on_close() const {
    const linger reset{1, 0};
    require(::setsockopt(socket_.get(), SOL_SOCKET, SO_LINGER, &reset, sizeof(reset)) == 0,
            "Cannot configure fixture transport interruption");
}

Identity new_identity() {
    dc24h::adc::TigerDigest pid{};
    require(RAND_bytes(pid.data(), static_cast<int>(pid.size())) == 1, "Cannot generate synthetic guest identity");
    const auto cid = dc24h::adc::tiger192(pid);
    require(cid.has_value(), "Cannot hash synthetic guest identity");
    return {dc24h::adc::tiger_base32(pid), dc24h::adc::tiger_base32(*cid)};
}

std::string suffix() { return random_token().substr(0, 12); }

std::vector<std::string> fields(std::string_view frame) {
    std::istringstream input{std::string(frame)};
    std::vector<std::string> result;
    for (std::string word; input >> word;) {
        result.push_back(std::move(word));
    }
    return result;
}

std::string inf_field(const std::string& frame, std::string_view name) {
    const auto parts = fields(frame);
    for (std::size_t i = 2; i < parts.size(); ++i) {
        if (parts[i].starts_with(name)) {
            return parts[i].substr(name.size());
        }
    }
    return {};
}

bool is_guest(const std::string& frame, const std::string& nick, const std::string& cid) {
    const auto parts = fields(frame);
    if (parts.size() < 3 || parts.front() != "BINF" || !valid_sid(parts[1])) {
        return false;
    }
    bool named = false;
    bool identified = cid.empty();
    for (std::size_t i = 2; i < parts.size(); ++i) {
        const auto& field = parts[i];
        if (field.starts_with("PD") || (field.starts_with("CT") && field != "CT0" && field != "CT1")) {
            return false;
        }
        named |= field == "NI" + nick;
        identified |= field == "ID" + cid;
    }
    return named && identified;
}

bool has_prefix(const std::string& frame, std::string_view command, std::string_view sid) {
    const auto parts = fields(frame);
    return parts.size() >= 2 && parts[0] == command && parts[1] == sid;
}

bool attributed(const std::string& frame, std::string_view command, const std::string& marker, const std::string& expected) {
    const auto parts = fields(frame);
    if (parts.empty() || parts.front() != command || std::ranges::find(parts, marker) == parts.end()) {
        return false;
    }
    expect(frame == expected, "Synthetic frame arrived with incorrect attribution or fields");
    return true;
}

Guest::Guest(const TlsContext& context, const Endpoint& endpoint, const std::string& nick, const Identity& identity)
    : tls_(context, endpoint) {
    const auto deadline = Clock::now() + 6s;
    send("HSUP ADBASE ADTIGR");
    expect(line(deadline) == "ISUP ADBASE ADTIGR", "Unexpected ADCS SUP negotiation");
    const auto reply = line(deadline);
    expect(reply.starts_with("ISID ") && valid_sid(std::string_view(reply).substr(5)), "ADCS did not assign a valid SID");
    sid_ = reply.substr(5);
    send("BINF " + sid_ + " NI" + nick + " ID" + identity.cid + " PD" + identity.pid + " I40.0.0.0 DEStageIIIProbe");
    std::string roster;
    for (unsigned i = 0; i < 1024 && Clock::now() < deadline; ++i) {
        const auto frame = line(deadline);
        expect(!frame.starts_with("IGPA ") && !frame.starts_with("ISTA 1") &&
               !frame.starts_with("ISTA 2") && !has_prefix(frame, "IQUI", sid_), "Guest login was rejected");
        if (has_prefix(frame, "BINF", sid_)) {
            expect(is_guest(frame, nick, identity.cid), "Guest login identity or privilege did not match");
            expect(roster.size() + pending_.size() <= 65536, "Initial guest list exceeded its bound");
            pending_.insert(0, roster);
            return;
        }
        if (frame.starts_with("BINF ")) {
            roster += frame + '\n';
            expect(roster.size() <= 65536, "Initial guest list exceeded its bound");
        }
    }
    throw Mismatch("Guest login did not reach NORMAL within its bounds");
}

std::string Guest::line(Clock::time_point deadline, const std::function<void()>& pump) {
    while (Clock::now() < deadline) {
        if (pump) {
            pump();
        }
        const auto end = pending_.find('\n');
        if (end != pending_.npos) {
            auto frame = pending_.substr(0, end);
            pending_.erase(0, end + 1);
            return frame;
        }
        std::string chunk;
        try {
            chunk = tls_.read(pump ? std::min(deadline, Clock::now() + 100ms) : deadline);
        } catch (const Deadline&) {
            continue;
        }
        expect(!chunk.empty() && pending_.size() + chunk.size() <= 65536, "ADC session closed or exceeded the frame bound");
        pending_ += chunk;
    }
    throw Deadline("ADC frame observation timed out");
}

std::string Guest::until(const Predicate& predicate, std::string_view label, std::chrono::milliseconds timeout,
                         const std::function<void()>& pump) {
    const auto deadline = Clock::now() + timeout;
    try {
        for (;;) {
            auto frame = line(deadline, pump);
            if (frame.starts_with("BMSG ")) {
                ++message_frames_;
            }
            if (predicate(frame)) {
                return frame;
            }
            if (frame.starts_with("ISTA 1") || frame.starts_with("ISTA 2")) {
                const auto parts = fields(frame);
                const auto code = parts.size() >= 2 && parts[1].size() == 3 &&
                    parts[1].find_first_not_of("0123456789") == std::string::npos ? parts[1] : "unknown";
                throw Mismatch("ADC rejected " + std::string(label) + " with ISTA " + code);
            }
            expect(!has_prefix(frame, "IQUI", sid_), "Own ADC session disconnected during " + std::string(label));
        }
    } catch (const Deadline&) {
        throw Mismatch("Timed out waiting for " + std::string(label));
    }
}

void Guest::send(const std::string& frame) { tls_.write(frame + '\n'); }

void Guest::see_exact(const std::string& frame, std::string_view label) {
    until([&](const auto& observed) { return observed == frame; }, label);
}

std::string Guest::see_identity(const std::string& nick, const std::string& cid, const std::string& sid) {
    const auto frame = until([&](const auto& candidate) {
        return is_guest(candidate, nick, cid) && (sid.empty() || has_prefix(candidate, "BINF", sid));
    }, "guest identity visibility");
    return fields(frame).at(1);
}

void Guest::see_quit(const std::string& sid) {
    until([&](const auto& frame) { return has_prefix(frame, "IQUI", sid); }, "guest disconnect");
}

void Guest::expect_closed() {
    expect(pending_.empty() && tls_.read(Clock::now() + 3s).empty(), "Unexpected data after closing the guest session");
}

std::string certificate_der(SSL* session) {
    const X509* cert = SSL_get0_peer_certificate(session);
    require(cert != nullptr, "TLS peer did not present its certificate");
    const int size = i2d_X509(cert, nullptr);
    require(size > 0, "Cannot measure peer certificate DER");
    std::string der(static_cast<std::size_t>(size), '\0');
    auto* out = reinterpret_cast<unsigned char*>(der.data());
    require(i2d_X509(cert, &out) == size, "Cannot encode peer certificate DER");
    return der;
}

std::string keyprint(std::string_view der) {
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned size = 0;
    require(EVP_Digest(der.data(), der.size(), digest.data(), &size, EVP_sha256(), nullptr) == 1, "Cannot hash certificate");
    return base32(std::span(digest.data(), size));
}

std::string keyprint_url(const TlsContext& context, const Endpoint& endpoint, const std::string& url_host) {
    const Tls peer(context, endpoint);
    return "adcs://" + url_host + ":" + std::to_string(endpoint.port) + "/?kp=SHA256/" +
           keyprint(certificate_der(peer.session()));
}

void two_client_protocol(Suite& suite, const TlsContext& context, const Endpoint& endpoint) {
    const auto nick_a = "StageIIIQOne" + suffix();
    const auto nick_b = "StageIIIQTwo" + suffix();
    const auto id_a = new_identity();
    const auto id_b = new_identity();
    std::optional<Guest> a;
    std::optional<Guest> b;
    suite.check("guests.visibility", [&] {
        a.emplace(context, endpoint, nick_a, id_a);
        b.emplace(context, endpoint, nick_b, id_b);
        expect(a->sid() != b->sid(), "Two connected guests shared a SID");
        a->see_identity(nick_b, id_b.cid, b->sid());
        b->see_identity(nick_a, id_a.cid, a->sid());
    });
    const auto chat = [](Guest& sender, Guest& receiver, bool direct) {
        const auto marker = "stage3-chat-" + suffix();
        const std::string command = direct ? "DMSG" : "BMSG";
        const auto frame = command + " " + sender.sid() +
            (direct ? " " + receiver.sid() + " " + marker + " PM" + sender.sid() : " " + marker);
        sender.send(frame);
        receiver.until([&](const auto& line) { return attributed(line, command, marker, frame); }, "attributed guest chat");
    };
    suite.check("chat.public", [&] { chat(*a, *b, false); chat(*b, *a, false); });
    suite.check("chat.private", [&] { chat(*a, *b, true); chat(*b, *a, true); });
    suite.check("search.broadcast", [&] {
        const auto frame = "BSCH " + a->sid() + " ANStageIIIsearch" + suffix() + " TOStageIII" + suffix();
        a->send(frame);
        b->see_exact(frame, "broadcast search");
    });
    const auto query = "StageIIISpecific" + suffix();
    const auto token = "TOStageIIIDirect" + suffix();
    suite.check("search.direct", [&] {
        const auto frame = "DSCH " + a->sid() + " " + b->sid() + " AN" + query + " " + token;
        a->send(frame);
        b->see_exact(frame, "directed search");
    });
    suite.check("search.result", [&] {
        const auto frame = "DRES " + b->sid() + " " + a->sid() + " FN/" + query +
            ".txt SI12 TRLWPNACQDBZRYXW3VHJVCJ64QBZNGHOHHHZWCLNQ " + token;
        b->send(frame);
        a->until([&](const auto& line) { return attributed(line, "DRES", token, frame); }, "search-result routing");
    });
    suite.check("transfer.ctm", [&] {
        a->send("BINF " + a->sid() + " SUTCP4");
        b->until([&](const auto& frame) {
            const auto parts = fields(frame);
            return has_prefix(frame, "BINF", a->sid()) && std::ranges::find(parts, "SUTCP4") != parts.end();
        }, "TCP-active metadata");
        const auto signal = "DCTM " + a->sid() + " " + b->sid() + " ADCS/1.0 1515 StageIII" + suffix();
        a->send(signal);
        b->see_exact(signal, "CTM signaling");
    });
    suite.check("transfer.rcm", [&] {
        const auto signal = "DRCM " + b->sid() + " " + a->sid() + " ADC/1.0 StageIII" + suffix();
        b->send(signal);
        a->see_exact(signal, "RCM signaling");
    });
    const auto old_sid = b->sid();
    suite.check("guests.disconnect", [&] { b.reset(); a->see_quit(old_sid); });
    suite.check("guests.reconnect", [&] {
        b.emplace(context, endpoint, nick_b, id_b);
        expect(b->sid() != old_sid && b->sid() != a->sid(), "Guest reconnected with a previous or active SID");
        a->see_identity(nick_b, id_b.cid, b->sid());
        b->see_identity(nick_a, id_a.cid, a->sid());
    });
}

void real_ncdc(Suite* suite, const TlsContext& context, const Endpoint& endpoint, const std::string& url_host) {
    const auto check = [&](const std::string& id, const std::function<void()>& action) {
        if (suite) {
            suite->check(id, action);
        } else {
            action();
        }
    };
    const auto nick = "StageIIINcdc" + suffix();
    std::optional<TestDirectory> profile;
    std::optional<Guest> observer;
    std::optional<TerminalClient> client;
    std::string sid;
    std::string cid;
    check("ncdc.login", [&] {
        const auto binary = ncdc_binary();
        const auto url = keyprint_url(context, endpoint, url_host);
        profile.emplace("stage3-ncdc");
        observer.emplace(context, endpoint, "StageIIIObserver" + suffix());
        client.emplace(binary, profile->path, 140, true);
        const auto capability = "BINF " + observer->sid() + " SUTCP4";
        observer->send(capability);
        observer->see_exact(capability, "observer capabilities");
        ncdc_command(*client, "/set nick " + nick);
        ncdc_command(*client, "/open stage3hub " + url);
        const auto login = terminal_frame(*client, *observer, [&](const auto& frame) { return ncdc_identity(frame, nick); }, "ncdc guest login");
        sid = fields(login).at(1);
        cid = inf_field(login, "ID");
        expect(sid != observer->sid(), "ncdc shared its observer's SID");
    });
    const auto inbound = [&](const std::string& marker) {
        terminal_select_hub(*client);
        client->poll(0ms);
        const auto start = client->mark();
        observer->send("BMSG " + observer->sid() + " " + marker);
        client->expect_text(marker, start);
    };
    const auto outbound = [&](const std::string& marker) {
        ncdc_command(*client, marker);
        const auto expected = "BMSG " + sid + " " + marker;
        terminal_frame(*client, *observer, [&](const auto& frame) {
            return attributed(frame, "BMSG", marker, expected);
        }, "ncdc public chat");
    };
    check("ncdc.inbound", [&] { inbound("stage3-ncdc-in-" + suffix()); });
    check("ncdc.outbound", [&] { outbound("stage3-ncdc-out-" + suffix()); });
    check("ncdc.search", [&] {
        const auto marker = "stage3ncdc" + suffix();
        ncdc_command(*client, "/search " + marker);
        terminal_frame(*client, *observer, [&](const auto& frame) {
            const auto parts = fields(frame);
            return (has_prefix(frame, "BSCH", sid) || has_prefix(frame, "FSCH", sid)) &&
                   std::ranges::find(parts, "AN" + marker) != parts.end();
        }, "ncdc search");
    });
    check("ncdc.reconnect", [&] {
        terminal_select_hub(*client);
        ncdc_command(*client, "/disconnect");
        terminal_frame(*client, *observer, [&](const auto& frame) { return has_prefix(frame, "IQUI", sid); }, "ncdc disconnect");
        ncdc_command(*client, "/connect");
        const auto login = terminal_frame(*client, *observer, [&](const auto& frame) { return ncdc_identity(frame, nick); }, "ncdc reconnect");
        const auto new_sid = fields(login).at(1);
        expect(new_sid != sid && new_sid != observer->sid() && inf_field(login, "ID") == cid,
               "ncdc did not retain its identity under a new SID");
        sid = new_sid;
        inbound("stage3-ncdc-return-" + suffix());
        outbound("stage3-ncdc-reply-" + suffix());
    });
    check("ncdc.cleanup", [&] {
        client->quit();
        observer->see_quit(sid);
        const auto path = profile->path;
        client.reset();
        observer.reset();
        profile.reset();
        expect(!fs::exists(path), "Temporary ncdc profile remained after cleanup");
    });
}

void check_pin(const TlsContext& context, const Endpoint& endpoint, const std::string& url, bool accepted) {
    const auto binary = ncdc_binary();
    const TestDirectory profile("stage3-ncdc-pin");
    TerminalClient client(binary, profile.path, 140, true);
    if (!accepted) {
        const auto start = client.mark();
        ncdc_command(client, "/open stage3pin " + url);
        client.expect_text("TLS certificate of this hub has changed!", start);
        client.quit();
        return;
    }
    Guest observer(context, endpoint, "StageIIIPinWitness" + suffix());
    const auto nick = "StageIIIPin" + suffix();
    ncdc_command(client, "/set nick " + nick);
    ncdc_command(client, "/open stage3pin " + url);
    const auto login = terminal_frame(client, observer, [&](const auto& frame) { return ncdc_identity(frame, nick); }, "pinned ncdc login");
    client.quit();
    observer.see_quit(fields(login).at(1));
}

} // namespace stage3
