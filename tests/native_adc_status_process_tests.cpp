// Native STA/QUI integration against the real isolated ADC/ADCS reactor.
// All four cases reproduce the removed Python process suite's checks.
#include "native_adc_peer_fixture.hpp"
#include <chrono>
#include <iostream>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace {
using native_adc::Hub;
using native_adc::Peer;
using native_adc::TlsContext;
using native_hub::require;
using native_hub::clock;

std::unique_ptr<Hub> status_hub(const std::string& binary, int idle_timeout = 30,
    std::map<std::string, std::string> overrides = {}) {
    std::map<std::string, std::string> security{
        {"max_frames_per_second", "100000"}, {"close_timeout", "1"}
    };
    for (const auto& [key, value] : overrides) security[key] = value;
    std::string fields;
    for (const auto& [key, value] : security) fields += key + "=" + value + "\n";
    return std::make_unique<Hub>(binary, "idle_timeout=" + std::to_string(idle_timeout) + "\n", fields);
}

void contains(std::string_view data, std::string_view value, std::string_view failure) {
    require(data.find(value) != std::string_view::npos, failure);
}

void excludes(std::string_view data, std::string_view value, std::string_view failure) {
    require(data.find(value) == std::string_view::npos, failure);
}

std::string terminal(Peer& peer, std::string_view code, bool own = true,
                     std::string_view command = {}) {
    const auto status = peer.line();
    require(status.starts_with("ISTA " + std::string(code) + " "),
            "Terminal status code was not delivered first");
    if (!command.empty()) contains(status, " FC" + std::string(command),
                                   "Rejected command missing from terminal status");
    if (own) {
        const auto quit = peer.line();
        require(quit.starts_with("IQUI " + peer.sid + " MS"),
                "Own final QUI missing after status");
        excludes(quit, " RD", "Unrequested reconnect directive in terminal QUI");
        excludes(quit, " TL", "Unrequested ban directive in terminal QUI");
    }
    require(peer.pending_empty(), "Buffered application data after terminal status");
    char byte = 0;
    require(peer.read(&byte, 1) == 0, "Application data followed final QUI");
    return status;
}

void rejections_self_quit_and_foreign_forgery(const std::string& binary) {
    auto hub = status_hub(binary);
    TlsContext tls(hub->certificate());
    Peer owner(hub->process(), tls, false);
    owner.login("Owner", 1);
    for (bool encrypted : {false, true}) {
        Peer duplicate(hub->process(), tls, encrypted);
        duplicate.handshake();
        duplicate.send(duplicate.identity("Owner", 2));
        contains(terminal(duplicate, "222"), "Nickname\\salready\\sin\\suse",
                 "Duplicate ADC nickname not rejected");
        Peer spoof(hub->process(), tls, encrypted);
        spoof.handshake();
        spoof.send("HQUI " + owner.sid + " MSUntrustedReason RDadcs://evil.invalid/ TL-1 DI");
        const auto denied = terminal(spoof, "240", true, "HQUI");
        excludes(denied, "UntrustedReason", "Forged QUI reason reflected to peer");
        Peer invalid(hub->process(), tls, encrypted);
        invalid.handshake();
        invalid.send("HSTA 999 UntrustedStatus PDPrivateStatus");
        (void)terminal(invalid, "240", true, "HSTA");
    }
    owner.send("BINF " + owner.sid + " DEStillHere");
    contains(owner.line(), "DEStillHere", "Forgery closed legitimate owner");
    Peer early(hub->process(), tls, false);
    early.send("BMSG AAAB Early");
    (void)terminal(early, "244", false, "BMSG");
    hub->stop();
    for (const auto& secret : {"UntrustedReason", "UntrustedStatus", "PrivateStatus", "evil.invalid"})
        excludes(hub->log(), secret, "Forged source/reason leaked to hub logs");
    excludes(hub->log(), native_adc::pair(1).first, "Private ADC PID leaked to log");
}

void peer_success_recoverable_fatal_and_reconnect(const std::string& binary) {
    auto hub = status_hub(binary);
    TlsContext tls(hub->certificate());
    Peer observer(hub->process(), tls, false);
    observer.login("Observer", 1);
    for (bool encrypted : {false, true}) {
        Peer peer(hub->process(), tls, encrypted);
        peer.login("Peer", 2);
        require(observer.line().starts_with("BINF " + peer.sid + " "),
                "Observer did not see the ready peer");
        peer.send("HSTA 000 Confirm FCHSUP");
        peer.send("HSTA 199 UnknownFutureError");
        peer.send("BINF " + peer.sid + " DECheckpoint");
        contains(peer.line(), "DECheckpoint", "Successful HSTA closed peer session");
        contains(observer.line(), "DECheckpoint", "Successful HSTA closed observer session");
        peer.send("HSTA 299 PrivateFatalReason");
        require(peer.drain().empty(), "Fatal client status caused a reply loop");
        require(observer.line() == "IQUI " + peer.sid, "Observer missed fatal peer quit");
        Peer again(hub->process(), tls, encrypted);
        again.login("Peer", 2);
        require(observer.line().starts_with("BINF " + again.sid + " "),
                "Fatal peer could not reconnect");
        again.close();
        require(observer.line() == "IQUI " + again.sid, "Replacement disconnect not observed");
    }
    hub->stop();
    require(native_hub::count(hub->log(), "event=peer_status") == 2,
            "Recoverable/fatal status counters incorrect");
    excludes(hub->log(), "PrivateFatalReason", "Private fatal status reason logged");
}

void direct_echo_broadcast_feature_statuses(const std::string& binary) {
    auto hub = status_hub(binary);
    TlsContext tls(hub->certificate());
    Peer first(hub->process(), tls, false);
    first.login("First", 1);
    Peer second(hub->process(), tls, true);
    second.login("Second", 2);
    (void)first.line();
    Peer third(hub->process(), tls, false);
    third.login("Third", 3);
    (void)first.line(); (void)second.line();
    const std::vector<Peer*> peers{&first, &second, &third};
    for (auto* peer : {&first, &third}) {
        // Each feature announcement is received by all ready sessions.
        peer->send("BINF " + peer->sid + " SUBASE,TCP4");
        for (auto* recipient : peers)
            contains(recipient->line(), "SUBASE,TCP4", "Feature status relay missed a peer");
    }
    first.send("DSTA " + first.sid + " " + second.sid +
               " 299 PrivateTarget FCDMSG XXdiscard PDdiscard");
    require(second.line() == "DSTA " + first.sid + " " + second.sid +
                             " 299 PrivateTarget FCDMSG", "DSTA private fields not removed");
    first.send("ESTA " + first.sid + " " + second.sid + " 100 Echo");
    require(first.line() == second.line(), "ESTA echo or relay mismatch");
    first.send("FSTA " + first.sid + " -TCP4 100 Feature");
    require(second.line().starts_with("FSTA " + first.sid), "FSTA feature relay missing");
    first.send("BSTA " + first.sid + " 199 Broadcast");
    for (auto* peer : peers)
        require(peer->line().starts_with("BSTA " + first.sid), "BSTA broadcast missing");
    first.send("DSTA " + first.sid + " AAAA 100 Missing");
    require(first.line().starts_with("ISTA 140 "), "Unavailable status target not rejected");
    second.send("DSTA " + first.sid + " " + third.sid + " 200 Forged");
    (void)terminal(second, "240");
    require(first.line() == "IQUI " + second.sid, "First missed forged status terminal");
    require(third.line() == "IQUI " + second.sid, "Third missed forged status terminal");
    first.send("BINF " + first.sid + " DEAlive");
    contains(first.line(), "DEAlive", "Spurious status rejected legitimate first peer");
    contains(third.line(), "DEAlive", "Spurious status rejected legitimate third peer");
    hub->stop();
    excludes(hub->log(), "PrivateTarget", "Private status target leaked to logs");
    excludes(hub->log(), "Forged", "Spoofed status leaked to logs");
}

void deadlines_and_quotas_notify_before_closing(const std::string& binary) {
    for (bool encrypted : {false, true}) {
        {
            auto hub = status_hub(binary, 5,
                {{"login_timeout", "1"}, {"partial_frame_timeout", "1"}});
            TlsContext tls(hub->certificate());
            Peer identify(hub->process(), tls, encrypted);
            identify.handshake();
            const auto started = clock::now();
            (void)terminal(identify, "240");
            require(std::chrono::duration<double>(clock::now() - started).count() < 2.5,
                    "Login deadline unexpectedly extended");
            Peer normal(hub->process(), tls, encrypted);
            normal.login("Partial", 3);
            normal.write("BINF " + normal.sid + " DEunfinished");
            (void)terminal(normal, "240");
            hub->stop();
            contains(hub->log(), "event=login_timeout", "Login deadline was not enforced");
            contains(hub->log(), "event=partial_frame_timeout", "Partial-frame deadline was not enforced");
            contains(hub->log(), "Security stopped; rejected=0 closed=2",
                     "Terminal deadline closure accounting changed");
        }
        {
            auto hub = status_hub(binary, 1);
            TlsContext tls(hub->certificate());
            Peer idle(hub->process(), tls, encrypted);
            idle.login("Idle", 4);
            (void)terminal(idle, "230");
            hub->stop();
            contains(hub->log(), "event=idle_timeout", "Idle timeout was not enforced");
        }
        {
            auto hub = status_hub(binary, 30, {{"max_invalid_frames", "2"}});
            TlsContext tls(hub->certificate());
            Peer quota(hub->process(), tls, encrypted);
            quota.login("Quota", 5);
            quota.write("HMSG bad\\q\nHMSG bad\\q\n");
            (void)terminal(quota, "240");
            hub->stop();
            contains(hub->log(), "event=security_quota", "Invalid frame quota was not enforced");
            contains(hub->log(), "Security stopped; rejected=0 closed=1",
                     "Quota closure accounting changed");
        }
    }
}

struct Case { std::string_view name; void (*run)(const std::string&); };
constexpr Case cases[] = {
    {"test_rejections_self_quit_and_foreign_quit_forgery", rejections_self_quit_and_foreign_forgery},
    {"test_peer_success_recoverable_fatal_and_reconnect", peer_success_recoverable_fatal_and_reconnect},
    {"test_direct_echo_broadcast_feature_statuses_keep_hub_sessions", direct_echo_broadcast_feature_statuses},
    {"test_deadlines_and_quotas_notify_before_closing", deadlines_and_quotas_notify_before_closing},
};
static_assert(std::size(cases) == 4);
} // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "Usage: native_adc_status_process_tests BUILT_DC24H\n";
        return 2;
    }
    unsigned failures = 0;
    for (const auto& test : cases) {
        try {
            test.run(argv[1]);
            std::cout << "PASS adc.status.process." << test.name << '\n';
        } catch (const std::exception& error) {
            ++failures;
            std::cerr << "FAIL adc.status.process." << test.name << ": " << error.what() << '\n';
        }
    }
    std::cout << "Native ADC status cases: " << (std::size(cases) - failures)
              << '/' << std::size(cases) << " passed\n";
    return failures ? 1 : 0;
}
