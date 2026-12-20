#include "adc_process_test_hub.hpp"

#include <iostream>

namespace {
using namespace process_test;

AdcHub status_hub(const std::string& binary, const std::string& openssl, unsigned idle_timeout = 30,
                  std::string security = {}) {
    return AdcHub(binary, openssl, "dc24h-status",
                  {.log_connections = true, .network_settings = "idle_timeout=" + std::to_string(idle_timeout) + '\n',
                   .extra_sections = "[security]\nmax_frames_per_second=100000\nclose_timeout=1\n" + security});
}

std::string terminal(AdcPeer& peer, std::string_view code, bool own = true, std::string_view command = {},
                     std::source_location where = std::source_location::current()) {
    const auto status = peer.line();
    require(status.starts_with("ISTA " + std::string(code) + ' '), "Unexpected terminal STA", where);
    if (!command.empty()) {
        require(status.find(" FC" + std::string(command)) != status.npos, "Missing failed command in STA", where);
    }
    if (own) {
        const auto quit = peer.line();
        require(quit.starts_with("IQUI " + peer.sid + " MS"), "Missing final self QUIT", where);
        require(quit.find(" RD") == quit.npos && quit.find(" TL") == quit.npos, "Unexpected reconnect policy", where);
    }
    peer.expect_eof(where);
    return status;
}

void rejections_and_foreign_quit(const std::string& binary, const std::string& openssl) {
    auto hub = status_hub(binary, openssl);
    auto owner = hub.connect();
    owner->login("Owner", 1);
    for (const bool encrypted : {false, true}) {
        auto duplicate = hub.connect(encrypted);
        duplicate->handshake();
        duplicate->send(duplicate->identity("Owner", adc_identity(2)));
        require(terminal(*duplicate, "222").find(R"(Nickname\salready\sin\suse)") != std::string::npos,
                "Missing duplicate nickname reason");
        auto spoof = hub.connect(encrypted);
        spoof->handshake();
        spoof->send("HQUI " + owner->sid + " MSUntrustedReason RDadcs://evil.invalid/ TL-1 DI");
        expect_private_values_absent(terminal(*spoof, "240", true, "HQUI"), {"UntrustedReason"});
        auto bad = hub.connect(encrypted);
        bad->handshake();
        bad->send("HSTA 999 UntrustedStatus PDPrivateStatus");
        bad->send("HSTA 001 InvalidSuccess");
        bad->send("BSTA " + bad->sid + " 100 BeforeLogin");
        terminal(*bad, "244", true, "BSTA");
    }
    owner->send("BINF " + owner->sid + " DEStillHere");
    require(owner->line().find("DEStillHere") != std::string::npos, "Owner session did not survive invalid reports");
    auto early = hub.connect();
    early->send("BSTA AAAB 100 Early");
    terminal(*early, "244", false, "BSTA");
    expect_private_values_absent(hub.stop(),
                                 {"UntrustedReason", "UntrustedStatus", "PrivateStatus", "evil.invalid", adc_identity(1).pid});
}

void peer_reports_and_reconnect(const std::string& binary, const std::string& openssl) {
    auto hub = status_hub(binary, openssl);
    auto observer = hub.connect();
    observer->login("Observer", 1);
    for (const bool encrypted : {false, true}) {
        auto peer = hub.connect(encrypted);
        peer->login("Peer", 2);
        expect_prefix(*observer, "BINF " + peer->sid + ' ');
        peer->send("HSTA 000 Confirm FCHSUP");
        peer->send("HSTA 199 UnknownFutureError");
        const auto checkpoint = "BINF " + peer->sid + " DECheckpoint";
        peer->send(checkpoint);
        expect_line(*peer, checkpoint);
        expect_line(*observer, checkpoint);
        peer->send("HSTA 299 PrivateFatalReason");
        require(peer->drain_until_closed().empty(), "Unexpected reply to fatal peer report");
        expect_line(*observer, "IQUI " + peer->sid);
        auto replacement = hub.connect(encrypted);
        replacement->login("Peer", 2);
        expect_prefix(*observer, "BINF " + replacement->sid + ' ');
        const auto sid = replacement->sid;
        replacement.reset();
        expect_line(*observer, "IQUI " + sid);
    }
    const auto log = hub.stop();
    const std::string_view event = "event=peer_status";
    const auto first = log.find(event);
    const auto second = first == log.npos ? log.npos : log.find(event, first + event.size());
    require(second != log.npos && log.find(event, second + event.size()) == log.npos, "Expected two peer status events");
    expect_private_values_absent(log, {"PrivateFatalReason"});
}

void status_routing(const std::string& binary, const std::string& openssl) {
    auto hub = status_hub(binary, openssl);
    auto first = hub.connect();
    auto second = hub.connect(true);
    auto third = hub.connect();
    first->login("First", 1);
    second->login("Second", 2);
    expect_prefix(*first, "BINF " + second->sid + ' ');
    third->login("Third", 3);
    expect_prefix(*first, "BINF " + third->sid + ' ');
    expect_prefix(*second, "BINF " + third->sid + ' ');
    const std::array peers{first.get(), second.get(), third.get()};
    for (auto* peer : {first.get(), third.get()}) {
        const auto value = "BINF " + peer->sid + " SUBASE,TCP4";
        peer->send(value);
        for (auto* recipient : peers) {
            expect_line(*recipient, value);
        }
    }
    const auto direct = "DSTA " + first->sid + ' ' + second->sid + " 299 PrivateTarget FCDMSG";
    first->send(direct + " XXdiscard PDdiscard");
    expect_line(*second, direct);
    const auto echo = "ESTA " + first->sid + ' ' + second->sid + " 100 Echo";
    first->send(echo);
    expect_line(*first, echo);
    expect_line(*second, echo);
    const auto feature = "FSTA " + first->sid + " -TCP4 100 Feature";
    first->send(feature);
    expect_prefix(*second, "FSTA " + first->sid);
    const auto broadcast = "BSTA " + first->sid + " 199 Broadcast";
    first->send(broadcast);
    for (auto* peer : peers) {
        expect_prefix(*peer, "BSTA " + first->sid);
    }
    first->send("DSTA " + first->sid + " AAAA 100 Missing");
    expect_line(*first, R"(ISTA 140 Status\srecipient\sunavailable FCDSTA)");
    second->send("DSTA " + first->sid + ' ' + third->sid + " 200 Forged");
    terminal(*second, "240");
    expect_line(*first, "IQUI " + second->sid);
    expect_line(*third, "IQUI " + second->sid);
    const auto update = "BINF " + first->sid + " DEAlive";
    first->send(update);
    expect_line(*first, update);
    expect_line(*third, update);
    expect_private_values_absent(hub.stop(), {"PrivateTarget", "Forged"});
}

void deadlines_and_quotas(const std::string& binary, const std::string& openssl, bool encrypted) {
    auto hub = status_hub(binary, openssl, 5, "login_timeout=1\npartial_frame_timeout=1\n");
    auto identify = hub.connect(encrypted);
    identify->handshake();
    const auto start = std::chrono::steady_clock::now();
    terminal(*identify, "240");
    require(std::chrono::steady_clock::now() - start < 2500ms, "Login deadline exceeded");
    auto normal = hub.connect(encrypted);
    normal->login("Partial", 3);
    normal->write("BINF " + normal->sid + " DEunfinished");
    terminal(*normal, "240");
    const auto log = hub.stop();
    for (const auto entry : {"event=login_timeout", "event=partial_frame_timeout", "Security stopped; rejected=0 closed=2"}) {
        require(log.find(entry) != log.npos, "Missing login or partial-frame deadline log");
    }

    auto idle_hub = status_hub(binary, openssl, 1);
    auto idle = idle_hub.connect(encrypted);
    idle->login("Idle", 4);
    terminal(*idle, "230");
    require(idle_hub.stop().find("event=idle_timeout") != std::string::npos, "Missing idle timeout log");

    auto quota_hub = status_hub(binary, openssl, 30, "max_invalid_frames=2\n");
    auto quota = quota_hub.connect(encrypted);
    quota->login("Quota", 5);
    quota->write("HMSG bad\\q\nHMSG bad\\q\n");
    terminal(*quota, "240");
    const auto quota_log = quota_hub.stop();
    require(quota_log.find("event=security_quota") != quota_log.npos &&
            quota_log.find("Security stopped; rejected=0 closed=1") != quota_log.npos, "Missing invalid-frame quota log");
}
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 3, "Expected the hub and OpenSSL executables");
        ::signal(SIGPIPE, SIG_IGN);
        rejections_and_foreign_quit(argv[1], argv[2]);
        peer_reports_and_reconnect(argv[1], argv[2]);
        status_routing(argv[1], argv[2]);
        for (const bool encrypted : {false, true}) {
            std::cout << (encrypted ? "ADCS" : "ADC") << " deadlines and quotas" << std::endl;
            deadlines_and_quotas(argv[1], argv[2], encrypted);
        }
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
