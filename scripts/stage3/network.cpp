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

#include "network_tls_client.inc"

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
