#include "adc_process_test_hub.hpp"
#include "ncdc_ports.hpp"
#include "ncdc_test_support.hpp"
#include "process_test_command.hpp"

#include <algorithm>
#include <charconv>
#include <iostream>
#include <iterator>
#include <map>
#include <mutex>
#include <regex>
#include <set>
#include <sstream>
#include <system_error>

#include <sqlite3.h>

namespace {
using namespace process_test;
using Json = nlohmann::json;

#include "ncdc_login_test_login_fixture.inc"

void LoginScenario::chat_and_reconnect() {
    ncdc_.expect_text("3 users");
    ncdc_.expect_text("Welcome to dc24h.eu.");
    ncdc_.expect_text("Configured ncdc chat.");
    ncdc_.input("!help\r/msg dc24h.eu\r");
    ncdc_.expect_text("!help [command]");
    open_hub();
    echo("BMSG " + observer_->sid + " dc24hIncomingChat");
    ncdc_.expect_text("dc24hIncomingChat");
    ncdc_.command("dc24hLoginProbe");
    expect("BMSG " + replacement_sid_ + " dc24hLoginProbe");
    ncdc_.expect_text("dc24hLoginProbe");
    ncdc_.command("dc24hPublicŻółw 😀 \u0301path\\folder");
    expect("BMSG " + replacement_sid_ + " dc24hPublicŻółw\\s😀\\s\u0301path\\\\folder");
    ncdc_.expect_text("dc24hPublicŻółw");
    echo("BMSG " + observer_->sid + R"( dc24hValidatedŻółw\s😀\nsecond\\line ME0)");
    ncdc_.expect_text("dc24hValidatedŻółw");

    for (const std::string command : {"/me dc24hActionProbe likes cats", "/msg ListObserver dc24hPrivateProbe"}) {
        const auto before = hub_.status()["network"]["adc_frames"].get<unsigned>();
        ncdc_.command(command);
        const auto state = snapshot([&](const Json& status) { return status["network"]["adc_frames"] > before; });
        require(state["users"]["online"] == 2, "Unexpected user count after chat");
        if (command.starts_with("/me ")) {
            expect("BMSG " + replacement_sid_ + R"( dc24hActionProbe\slikes\scats ME1)");
        } else {
            expect(outgoing("EMSG") + "dc24hPrivateProbe PM" + replacement_sid_);
            ncdc_.expect_text("dc24hPrivateProbe");
        }
    }
    echo(incoming("EMSG") + "dc24hPrivateReply PM" + observer_->sid);
    ncdc_.expect_text("dc24hPrivateReply");
    const auto flagged_reply = [&](std::string_view marker, std::string_view flag, std::string_view canonical) {
        const auto reply = incoming("EMSG") + std::string(marker);
        observer_->send(reply + ' ' + std::string(flag) + " PM" + observer_->sid);
        expect(reply + " PM" + observer_->sid + ' ' + std::string(canonical));
        ncdc_.expect_text(marker);
    };
    flagged_reply("dc24hPrivatePlainFlag", "ME-0", "ME0");
    flagged_reply("dc24hPrivateActionFlag", "ME01", "ME1");
    ncdc_.command("/me dc24hPrivateAction");
    expect(outgoing("EMSG") + "dc24hPrivateAction PM" + replacement_sid_ + " ME1");
    open_hub();
    ncdc_.expect_text("3 users");
    const auto status = hub_.status();
    require(status["network"]["adc_frames"] >= 3 &&
            status["users"] == Json{{"online", 2}, {"peak_online", 2}, {"successful_logins", 2}},
            "Unexpected counters after initial ncdc login");
    ncdc_.command("/hset description dc24hINFUpdate");
    const auto update = words(read());
    require(update.size() >= 3 && update[0] == "BINF" && update[1] == replacement_sid_ &&
            std::find(update.begin() + 2, update.end(), "DEdc24hINFUpdate") != update.end() &&
            std::all_of(update.begin() + 2, update.end(), [](const auto& value) {
                return value == "DEdc24hINFUpdate" || value == "HN1";
            }), "Unexpected INF delta from ncdc");

    const auto initial_sid = replacement_sid_;
    const auto initial_join = replacement_join_;
    // Login and status waits can already read the terminal's reconnect update.
    const auto reconnect_output = ncdc_.mark();
    ncdc_.command("/nick " + renamed);
    ncdc_.command("/reconnect");
    wait_logins(3);
    expect("IQUI " + initial_sid);
    replacement_join_ = read();
    require(replacement_join_.starts_with("BINF "), "Missing reconnect INF");
    replacement_sid_ = words(replacement_join_).at(1);
    require(field(replacement_join_, "NI") == renamed, "Public reconnect INF changed the Polish nickname");
    require(initial_sid != replacement_sid_ && field(replacement_join_, "ID") == cid_,
            "ncdc reconnect did not keep its CID and obtain a fresh SID");
    snapshot([](const Json& stats) {
        return stats["users"] == Json{{"online", 2}, {"peak_online", 2}, {"successful_logins", 3}};
    });
    ncdc_.expect_text(renamed + " @ ", reconnect_output);
    ncdc_.clear();
    ncdc_.command("dc24hRenamedProbe");
    expect("BMSG " + replacement_sid_ + " dc24hRenamedProbe");
    ncdc_.expect_text("dc24hRenamedProbe");
    inspect_login_wire(initial_join);
    if (options_.has("--mixed-roster")) {
        ncdc_.command("/msg ListObserver dc24hReconnectedRoster");
        expect(outgoing("EMSG") + "dc24hReconnectedRoster PM" + replacement_sid_);
        open_hub();
        echo(presence("NIUpdatedObserver"));
        echo("BMSG " + observer_->sid + " dc24hRosterUpdateFence");
        ncdc_.expect_text("dc24hRosterUpdateFence");
        ncdc_.command("/msg UpdatedObserver dc24hUpdatedRoster");
        expect(outgoing("EMSG") + "dc24hUpdatedRoster PM" + replacement_sid_);
    }
}

void LoginScenario::inspect_login_wire(const std::string& initial_join) {
    const auto wire = proxy_.captured(true);
    const auto replies = proxy_.captured(false);
    if (options_.encrypted()) {
        require(wire.starts_with("\x16\x03"), "ncdc wire does not start with TLS");
        expect_private_values_absent(wire, {"HSUP", "dc24hLoginProbe"});
        excludes(replies, "BINF");
        return;
    }
    contains(wire, "BMSG ");
    contains(wire, "dc24hLoginProbe");
    contains(replies, "BINF ");
    contains(replies, std::string(welcome) + '\n');
    contains(replies, " NI" + nick);
    contains(replies, " NI" + renamed);
    excludes(replies, " PD");
    require(count_text(replies, "ISUP ADBASE ADTIGR\n") == 2 && count_text(replies, " NIListObserver") == 2,
            "Unexpected ADC welcome or roster count");

    std::istringstream frames(wire);
    std::string messages;
    std::vector<std::string> identities;
    bool pm = false;
    bool action = false;
    for (std::string frame; std::getline(frames, frame);) {
        if (frame.starts_with("BMSG ") || frame.starts_with("EMSG ") || frame.starts_with("DMSG ")) {
            messages += frame + '\n';
            pm |= frame.starts_with("EMSG ") && frame.find(" PM") != frame.npos;
            action |= frame.find(" ME1") != frame.npos;
        }
        if (frame.starts_with("BINF ") && frame.find(" PD") != frame.npos) {
            identities.push_back(frame);
        }
    }
    require(pm && action, "Captured ncdc frames lack private chat or an action");
    require(identities.size() == 2 && words(identities[0]).at(1) == words(initial_join).at(1) &&
            words(identities[1]).at(1) == replacement_sid_ && field(identities[0], "ID") == cid_ &&
            field(identities[1], "ID") == cid_, "Unexpected wire identities across ncdc reconnect");

    const auto input = directory_.path / "msg-input";
    write_private_file(input, messages);
    const CommandStreams streams(input);
    Child codec({msg_codec_, "--roundtrip"}, streams.in.get(), streams.out.get(), streams.err.get());
    const auto result = streams.wait(codec, 5s);
    result.expect(0);
    require(result.out == messages, "MSG codec changed captured ncdc frames");
}

#include "ncdc_login_test_search_and_connections.inc"

void LoginScenario::direct_connection() {
    const auto port = activate().first;
    ncdc_.input("/open dc24h_login\r/browse ListObserver\r");
    const auto offer = read();
    const auto parts = words(offer);
    require(offer.starts_with(outgoing("DCTM")) && parts.size() == 6 && parts[3] == protocol_ &&
            number(parts[4]) == port && !parts[5].empty(), "Invalid ncdc CTM endpoint or token");
    receive_ctm(parts[5], port, true);
    echo("BMSG " + observer_->sid + " CtmNcdcHandshakeRecovery");
    ncdc_.expect_text("CtmNcdcHandshakeRecovery");
    if (!options_.encrypted()) {
        capture_contains(true, offer + '\n');
    }
    excludes(hub_.log(), "CINF ID");
}

#include "ncdc_login_test_transfer_limits.inc"

void LoginScenario::shutdown() {
    ncdc_.quit();
    expect("IQUI " + replacement_sid_);
    observer_->send(incoming("DSTA") + "100 Departed");
    require(read().starts_with("ISTA 140 "), "Hub accepted a peer status for the departed ncdc");
    const auto stats = snapshot([](const Json& status) {
        return status["users"]["online"] == 1 && status["network"]["closed_connections"] == 2;
    });
    const auto& search = stats["search"]["statistics"];
    const auto* disposition = options_.has("--search-security") ? "queries_rejected" : "queries_routed";
    require(search["queries_received"] >= 1 && search[disposition] >= 1, "Missing ncdc search counters");
    if (options_.has("--active-passive")) {
        // Two initial passive results and two DRES fallbacks pass through the hub.
        require(search["results_received"] == 4, "Unexpected hub result count for the UDP and DRES transitions");
    }
    observer_.reset();
    require(stats["chat"]["public_dispatches"] > 0 && stats["chat"]["private_dispatches"] > 0,
            "Missing ncdc chat dispatch counters");
    proxy_.finish();
    const auto log = hub_.stop();
    contains(log, "Chat event=public_dispatch");
    contains(log, "Chat event=private_dispatch");
    contains(log, "Users stopped; online=0 peak_online=2 successful_logins=3");
    require(count_text(log, "event=login_ready") == 3, "Unexpected ncdc login count");
    const std::regex record(R"(Connection id=(\d+) transport=(ADC|ADCS) event=([a-z_]+))");
    std::vector<std::string> accepted;
    std::map<std::string, std::vector<std::string>> events;
    for (std::sregex_iterator it(log.begin(), log.end(), record), end; it != end; ++it) {
        const auto id = (*it)[1].str();
        const auto event = (*it)[3].str();
        if (event == "accepted") {
            accepted.push_back(id);
        }
        events[id].push_back(event);
    }
    require(accepted.size() == 3 && number(accepted[1]) < number(accepted[2]), "Reconnect reused a local session identity");
    for (const auto& id : accepted) {
        const auto& sequence = events.at(id);
        const bool encrypted = id == accepted.front() ? options_.observer_encrypted() : options_.encrypted();
        require(std::ranges::count(sequence, "login_ready") == 1 &&
                std::ranges::count(sequence, "tls_ready") == (encrypted ? 1 : 0) &&
                sequence.size() == (encrypted ? 4 : 3), "Unexpected or missing ncdc connection events");
    }
    require(std::regex_search(log, std::regex(R"(ADC stopped; frames=\d+ unknown_commands=\d+ invalid_frames=0 keepalives=\d+)")),
            "Hub logged invalid ADC frames or omitted shutdown counters");
    expect_private_values_absent(log, {nick, renamed, "dc24hLoginProbe", "dc24hINFUpdate", "dc24hActionProbe",
        "dc24hPrivateProbe", "dc24hPrivateReply", "dc24hPrivateAction", "SearchCoreSecret", "SecurityDeniedSecret",
        "SecurityRecoveryProbe", "ErrorNcdcPrivate", test_tth, "FeatureRoutingProbe", "FeatureDirectoryProbe", "dc24hIncomingChat",
        "dc24hPublic", "dc24hValidated", "event=login_rejected"});
}

void LoginScenario::run() {
    if (!options_.database.empty()) {
        require(hub_.status()["database"]["enabled"] == true, "Hub database fixture is disabled");
    }
    observer_->login("ListObserver", 99, {.welcome = welcome});
    echo(presence(options_.peer_tls() ? "SUTCP4,ADCS" : "SUTCP4"));
    ncdc_.command("/set nick " + nick);
    if (options_.peer_tls()) {
        ncdc_.command("/set tls_policy prefer");
    }
    ncdc_.command("/open dc24h_login " + ncdc_url(options_.encrypted(), proxy_.port()));
    wait_logins(2);
    replacement_join_ = read();
    require(replacement_join_.starts_with("BINF "), "Missing ncdc login INF");
    require(field(replacement_join_, "NI") == nick, "Public login INF changed the Polish nickname");
    replacement_sid_ = words(replacement_join_).at(1);
    cid_ = field(replacement_join_, "ID");
    require(std::regex_match(cid_, tiger_id), "Invalid public ncdc CID");
    chat_and_reconnect();

    if (options_.has("--transfer-core")) {
        echo(presence("SU"));
        ncdc_.clear();
        ncdc_.command("/browse ListObserver");
        ncdc_.expect_text("RCM requires passive sender and active recipient");
        ncdc_.input("/open dc24h_login\rdc24hTransferBoundaryRecovery\r");
        expect("BMSG " + replacement_sid_ + " dc24hTransferBoundaryRecovery");
        echo(presence("SUTCP4"));
    }
    if (options_.features()) {
        index_share();
    }
    search();
    if (options_.has("--transfer-configuration")) {
        transfer_configuration();
    } else if (options_.peer_tls()) {
        const std::string token = R"(ProtocolPrivate\sŻółw)";
        observer_->send(incoming("DCTM") + "future/1.0 1515 " + token);
        expect(outgoing("DSTA") + R"(141 Unknown\sprotocol PRfuture/1.0 TO)" + token);
    }
    if (options_.reverse()) {
        reverse_connections();
    }
    if (options_.has("--client-capabilities")) {
        capabilities();
    }
    if (options_.has("--ctm")) {
        direct_connection();
    }
    if (options_.has("--transfer-errors")) {
        transfer_errors();
    }
    if (options_.connection_security()) {
        connection_security();
    }
    if (options_.has("--transfer-limits")) {
        transfer_limits();
    }
    if (options_.has("--transfer-core") || options_.has("--ctm") || options_.reverse() ||
        options_.has("--transfer-errors") || options_.has("--transfer-limits") || options_.connection_security()) {
        check_transfer_statistics();
    }
    shutdown();
}
} // namespace

int main(int argc, char** argv) try {
    require(argc >= 5, "Usage: ncdc_login_test HUB NCDC MSG_CODEC OPENSSL [OPTIONS]");
    ::signal(SIGPIPE, SIG_IGN);
    LoginScenario(argc, argv).run();
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
