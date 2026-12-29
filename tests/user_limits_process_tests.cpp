#include "user_process_test_support.hpp"

#include <set>
#include <sys/resource.h>

namespace {
using namespace process_test;
using Json = nlohmann::json;

Json denials(std::string_view count) { return Json{{"total", count}, {"last_minute", count}}; }

Json slots(int maximum, int reserved) {
    return Json{{"maximum", maximum}, {"reserved", reserved}, {"available", maximum - reserved}};
}

AdcHubOptions options(int connections, int sessions, int users, int pending = 8) {
    return {.api = true, .log_connections = true, .network_settings = "max_connections=" + std::to_string(connections) + '\n',
        .extra_sections = "[users]\nmax_sessions=" + std::to_string(sessions) + "\nmax_users=" + std::to_string(users) +
            "\n[security]\nmax_connections_per_ip=8\nmax_pending_logins=" + std::to_string(pending) + '\n'};
}

void check_effective_limits(const AdcHub& hub, int connections, int sessions, int users) {
    const auto session_limit = std::min(connections, sessions);
    contains(hub.log(), "max_connections=" + std::to_string(connections) + " max_sessions=" +
             std::to_string(session_limit) + " max_users=" + std::to_string(std::min(session_limit, users)));
    const auto capacity = hub.status().at("user_capacity");
    require(capacity.at("sessions").at("maximum") == session_limit &&
        capacity.at("global").at("maximum") == std::min(session_limit, users) &&
        capacity.at("global").at("reserved") == 0, "Startup capacity did not match the live limits");
}

Json wait_active(const AdcHub& hub, int expected) {
    Json result;
    wait_for([&] {
        const auto status = hub.status();
        result = status.at("network");
        return result.at("active_connections") == expected &&
            status.at("user_capacity").at("sessions").at("reserved") == expected;
    }, 3s, "Active connections did not reach " + std::to_string(expected));
    return result;
}

void check_connection_ceiling(const char* binary, const char* openssl, int connections, int sessions) {
    AdcHub hub(binary, openssl, "dc24h-limits", options(connections, sessions, 8));
    check_effective_limits(hub, connections, sessions, 8);
    auto first = hub.connect();
    first->handshake();
    {
        const auto waiting = hub.connect_socket(true);
        wait_for([&] { return count_text(hub.log(), "event=accepted") == 2; }, 3s, "Two connections were not accepted");
        for (const bool encrypted : {false, true}) {
            AdcPeer(hub.connect_socket(encrypted)).expect_eof();
        }
        const auto snapshot = wait_active(hub, 2);
        require(snapshot.at("accepted_connections") == 2 && snapshot.at("adcs_handshakes") == 0 &&
                snapshot.at("security_rejected") == 0, "Excess connections reached security or TLS processing");
        const auto capacity = hub.status().at("user_capacity");
        require(capacity.at("sessions") == slots(2, 2) && capacity.at("global") == slots(2, 0) &&
                capacity.at("transports") == Json{{"adc", 1}, {"adcs", 1}} &&
                capacity.at("negotiation").at("pending_logins") == slots(8, 2),
            "A full session pool obscured the remaining user and pending-login slots");
    }
    wait_active(hub, 1);
    auto replacement = hub.connect(true);
    replacement->login("Replacement", 3);
    require(wait_active(hub, 2).at("accepted_connections") == 3, "Released session slot was not reused");
    first.reset();
    replacement.reset();
    wait_active(hub, 0);
    const bool connections_full = connections <= sessions;
    const auto causes = hub.status().at("user_capacity").at("denials");
    require(causes.at("connections") == denials(connections_full ? "2" : "0") &&
        causes.at("sessions") == denials(connections_full ? "0" : "2") &&
        causes.at("global") == denials("0"), "Transport admission was attributed to the wrong gate");
    const auto log = hub.stop();
    require(count_text(log, connections_full ? "Network connection limit reached" : "User session limit reached") == 1,
            "Capacity warning was not limited");
    contains(log, "accepted=3 rejected=2");
}

void check_negotiation_ceilings(const char* binary, const char* openssl) {
    AdcHub hub(binary, openssl, "dc24h-negotiation-capacity", options(8, 6, 4, 2));
    {
        const auto stalled = hub.connect_socket(true);
        wait_active(hub, 1);
        const auto capacity = hub.status().at("user_capacity");
        require(capacity.at("negotiation").at("pending_logins") == slots(2, 1) &&
                capacity.at("negotiation").at("tls_handshakes") == slots(1, 1),
            "The effective TLS limit did not reserve a place for a plain negotiation");
        AdcPeer(hub.connect_socket(true, 3s, "127.0.0.2")).expect_eof();
        const auto plain = hub.connect();
        plain->handshake();
        wait_active(hub, 2);
        for (const bool encrypted : {false, true}) {
            AdcPeer(hub.connect_socket(encrypted, 3s, "127.0.0.2")).expect_eof();
        }
        wait_for([&] {
            const auto view = hub.status().at("user_capacity");
            return view.at("denials").at("pending_logins") == denials("2") &&
                view.at("denials").at("tls_handshakes") == denials("1");
        }, 3s, "Negotiation denials did not identify the saturated gate");
        const auto view = hub.status().at("user_capacity");
        require(view.at("negotiation").at("pending_logins") == slots(2, 2) &&
                view.at("sessions") == slots(6, 2) && view.at("global") == slots(4, 0) &&
                view.at("denials").at("sessions") == denials("0") && view.at("denials").at("global") == denials("0"),
            "Negotiation refusals were confused with session or identified-user capacity");
    }
    wait_active(hub, 0);
    const auto secure = hub.connect(true);
    secure->handshake();
    wait_active(hub, 1);
    const auto view = hub.status().at("user_capacity");
    require(view.at("transports") == Json{{"adc", 0}, {"adcs", 1}} &&
            view.at("negotiation").at("pending_logins") == slots(2, 1) &&
            view.at("negotiation").at("tls_handshakes") == slots(1, 0),
        "TLS completion did not independently release the handshake reservation");
    secure->send(secure->identity("ReadyAfterWait", adc_identity(5)));
    (void)secure->read_roster();
    wait_for([&] {
        const auto ready = hub.status().at("user_capacity");
        return ready.at("negotiation").at("pending_logins") == slots(2, 0) && ready.at("global") == slots(4, 1);
    }, 3s, "Delivery of the own INF did not release pending capacity");
}

void check_plain_listener(const char* binary, const char* openssl) {
    auto configuration = options(8, 6, 4);
    configuration.adcs = false;
    AdcHub hub(binary, openssl, "dc24h-plain-capacity", std::move(configuration));
    auto peer = hub.connect();
    peer->login("PlainOnly", 6);
    wait_active(hub, 1);
    const auto capacity = hub.status().at("user_capacity");
    require(capacity.at("transports") == Json{{"adc", 1}, {"adcs", 0}} &&
            !capacity.at("negotiation").contains("tls_handshakes"),
        "Plain-only hub reported TLS negotiation slots");
}

void check_descriptor_pressure(const char* binary, const char* openssl) {
    auto configuration = options(96, 80, 60);
    configuration.adcs = false;
    configuration.extra_sections = "[users]\nmax_sessions=80\nmax_users=60\n"
        "[security]\nmax_connections_per_ip=96\nmax_pending_logins=80\nmax_pending_per_ip=80\n";
    AdcHub hub(binary, openssl, "dc24h-descriptor-capacity", std::move(configuration));
    rlimit original{};
    require(::prlimit(hub.pid(), RLIMIT_NOFILE, nullptr, &original) == 0, "Cannot read the fixture descriptor limit");
    const rlimit reduced{32, original.rlim_max};
    require(::prlimit(hub.pid(), RLIMIT_NOFILE, &reduced, nullptr) == 0, "Cannot lower the fixture descriptor limit");
    wait_for([&] {
        return hub.status().at("user_capacity").at("admission").at("descriptor_limit") == "32";
    }, 3s, "The published descriptor limit did not follow the process limit");

    std::vector<Fd> waiting;
    for (int attempt = 0; attempt < 36; ++attempt) { waiting.push_back(hub.connect_socket(false)); }
    wait_for([&] { return hub.log().find("TCP accept resource limit") != std::string::npos; },
        3s, "The fixture did not run out of descriptors");
    // Let the private API accept its socket while the network listeners are still paused.
    require(::prlimit(hub.pid(), RLIMIT_NOFILE, &original, nullptr) == 0, "Cannot restore the fixture descriptor limit");
    wait_for([&] {
        const auto capacity = hub.status().at("user_capacity");
        const auto& admission = capacity.at("admission");
        return admission.at("paused") == "descriptors" && admission.at("descriptor_pauses") == "1" &&
            admission.at("resource_pauses") == "0" && capacity.at("sessions").at("available") > 0;
    }, 900ms, "Descriptor exhaustion was not visible independently of free session slots");
    waiting.clear();
    auto recovered = hub.connect(false);
    recovered->login("RecoveredCapacity", 8);
    wait_for([&] {
        const auto capacity = hub.status().at("user_capacity");
        const auto& admission = capacity.at("admission");
        return admission.at("paused").is_null() && admission.at("descriptor_pauses") == "1" &&
            capacity.at("denials").at("sessions") == denials("0") && capacity.at("global").at("reserved") == 1;
    }, 3s, "Recovery did not clear the pause or preserve its counter");
}

void check_accept_rate_pause(const char* binary, const char* openssl) {
    auto configuration = options(8, 6, 4);
    configuration.adcs = false;
    configuration.extra_sections += "accept_attempts_per_second=1\naccept_attempt_burst=1\n";
    AdcHub hub(binary, openssl, "dc24h-rate-capacity", std::move(configuration));
    const auto first = hub.connect_socket(false);
    const auto second = hub.connect_socket(false);
    wait_for([&] {
        const auto status = hub.status();
        const auto& admission = status.at("user_capacity").at("admission");
        return admission.at("paused") == "rate" && admission.at("descriptor_pauses") == "0" &&
            admission.at("resource_pauses") == "0" && status.at("network").at("accept_cooldown") == true;
    }, 3s, "Accept throttling was confused with resource exhaustion");
}

void check_user_ceiling(const char* binary, const char* openssl, bool encrypted) {
    AdcHub hub(binary, openssl, "dc24h-users-limit", options(8, 6, 2));
    check_effective_limits(hub, 8, 6, 2);
    const auto watcher = hub.connect(!encrypted);
    watcher->login("Watcher", 1);
    const auto owner = hub.connect(encrypted);
    owner->login("Owner", 2);
    expect_prefix(*watcher, "BINF " + owner->sid + ' ');
    wait_active(hub, 2);
    wait_for([&] {
        const auto capacity = hub.status().at("user_capacity");
        return capacity.at("global").at("reserved") == 2 && capacity.at("global").at("available") == 0 &&
            capacity.at("roles").at("guest").at("reserved") == 2;
    }, 3s, "Mixed ADC/ADCS occupancy did not share the quota");
    for (int cycle = 0; cycle < 3; ++cycle) {
        const auto rejected = hub.connect(encrypted);
        rejected->handshake();
        rejected->send(rejected->identity("OverCapacityPrivate", adc_identity(3)));
        expect_line(*rejected, R"(ISTA 211 Hub\suser\slimit\sreached)");
        expect_quit(*rejected, rejected->sid);
        rejected->expect_eof();
        wait_active(hub, 2);
        const auto fence = "BINF " + watcher->sid + " DEFence";
        watcher->send(fence);
        expect_line(*watcher, fence);
        expect_line(*owner, fence);
    }
    owner->send("HSTA 299 Done");
    owner->expect_eof();
    expect_line(*watcher, "IQUI " + owner->sid);
    wait_active(hub, 1);
    const auto replacement = hub.connect(encrypted);
    const auto frames = replacement->login("Owner", 2);
    std::set<std::string> sids;
    for (const auto& frame : frames) {
        if (frame.starts_with("BINF ")) {
            sids.insert(frame.substr(5, 4));
        }
    }
    require(sids == std::set{watcher->sid, replacement->sid, replacement->bot_sid()} && replacement->sid != owner->sid,
            "Unexpected membership after reuse of an online user slot");
    expect_prefix(*watcher, "BINF " + replacement->sid + ' ');
    const auto causes = hub.status().at("user_capacity").at("denials");
    require(causes.at("global") == denials("3") && causes.at("roles").at("guest") == denials("0") &&
        causes.at("sessions") == denials("0") && causes.at("connections") == denials("0"),
        "Each rejected login should count once at the global gate");
    const auto log = hub.stop();
    require(count_text(log, "event=login_ready") == 3 && count_text(log, "event=login_rejected") == 3,
            "Unexpected user quota admission events");
    excludes(log, "OverCapacityPrivate");
    ConnectionEvents(log).expect_one_departure_per_connection(6);
}

void check_welcome_output_ceiling(const char* binary, const char* openssl) {
    for (const int budget : {128, 2048}) {
        auto configuration = options(8, 8, 6);
        configuration.network_settings += "output_per_client_bytes=" + std::to_string(budget) + '\n';
        AdcHub hub(binary, openssl, "dc24h-output-limit", std::move(configuration));
        auto client = hub.connect(true);
        if (budget == 128) {
            client->handshake();
            client->send(client->identity("WelcomeBudget", adc_identity(9)));
            client->expect_eof();
            wait_for([&] {
                const auto capacity = hub.status().at("user_capacity");
                return capacity.at("denials").at("welcome_output") == denials("1") &&
                    capacity.at("sessions").at("reserved") == 0;
            }, 3s, "The roster output denial was not published");
            const auto capacity = hub.status().at("user_capacity");
            require(capacity.at("denials").at("global") == denials("0") &&
                capacity.at("global").at("reserved") == 0, "Roster output was counted as a user slot refusal");
        } else {
            client->login("WelcomeBudget", 9);
            wait_active(hub, 1);
        }
        require(hub.status().at("user_capacity").at("output").at("per_client_bytes") == budget,
            "The live welcome output budget did not match the startup configuration");
        client.reset();
        const auto log = hub.stop();
        require(count_text(log, "event=output_limit") == (budget == 128 ? 1U : 0U), "Unexpected roster output event count");
    }
}
} // namespace

int main(int argc, char** argv) {
    return chat_process_test::run(argc, argv, [](const auto* binary, const auto* openssl) {
        check_connection_ceiling(binary, openssl, 2, 4);
        check_connection_ceiling(binary, openssl, 4, 2);
        check_connection_ceiling(binary, openssl, 2, 2);
        check_negotiation_ceilings(binary, openssl);
        check_plain_listener(binary, openssl);
        check_descriptor_pressure(binary, openssl);
        check_accept_rate_pause(binary, openssl);
        for (const bool encrypted : {false, true}) {
            check_user_ceiling(binary, openssl, encrypted);
        }
        check_welcome_output_ceiling(binary, openssl);
    });
}
