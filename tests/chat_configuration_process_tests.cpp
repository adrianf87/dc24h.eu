#include "chat_process_test_support.hpp"

namespace {
using namespace chat_process_test;
using namespace std::string_view_literals;

AdcHubOptions options(std::string_view policy, std::optional<std::string> motd = {}) {
    return {.api = true, .log_connections = true,
        .extra_sections = std::string("[chat]\nmax_messages_per_second=1000\nmessage_burst=1000\n"
                                      "max_bytes_per_second=16777216\nbyte_burst=16777216\n") + std::string(policy),
        .motd = std::move(motd)};
}

void fence(AdcPeer& source, std::initializer_list<AdcPeer*> peers) {
    const auto wire = "BSTA " + source.sid + " 000 ConfigFence";
    source.send(wire);
    for (auto* peer : peers) {
        expect_line(*peer, wire);
    }
}

std::string escaped_message(std::string_view text) {
    std::string wire = "IMSG ";
    for (const char byte : text) {
        switch (byte) {
        case '\\': wire += R"(\\)"; break;
        case ' ': wire += R"(\s)"; break;
        case '\n': wire += R"(\n)"; break;
        default: wire += byte; break;
        }
    }
    return wire;
}

void check_private_status(const AdcHub& hub) {
    const auto status = hub.status();
    require(status.at("users").at("online") == 3, "Expected three clients online");
    expect_private_values_absent(status.dump(), {"CFGSecret"});
}

void disabled_operations(const std::string& binary, const std::string& openssl, bool encrypted) {
    for (const auto key : {"public_enabled"sv, "private_enabled"sv, "actions_enabled"sv}) {
        AdcHub hub(binary, openssl, "dc24h-chat-config",
                   options(std::string(key) + "=off\nwelcome_enabled=off\nwelcome_message=\n"));
        const auto peers = login_peers(hub, "ConfigUser", {encrypted, !encrypted, !encrypted},
                                       {.welcome = std::nullopt});
        const auto& [source, target, observer] = peers;
        for (const auto kind : {"BMSG"sv, "DMSG"sv, "EMSG"sv}) {
            const bool broadcast = kind == "BMSG";
            const auto header = std::string(kind) + ' ' + source->sid + (broadcast ? "" : " " + target->sid);
            const auto pm = broadcast ? "" : " PM" + source->sid;
            for (const auto flags : {""sv, " ME0"sv, " ME01"sv}) {
                const auto canonical = flags == " ME01" ? " ME1"sv : flags;
                source->send(header + " CFGSecret" + std::string(flags) + pm);
                const bool denied = (key == "public_enabled" && broadcast) ||
                                    (key == "private_enabled" && !broadcast) ||
                                    (key == "actions_enabled" && canonical == " ME1");
                if (denied) {
                    expect_line(*source, R"(ISTA 125 Chat\soperation\sis\sdisabled FC)" + std::string(kind));
                } else {
                    const auto expected = header + " CFGSecret" + pm + std::string(canonical);
                    expect_line(*target, expected);
                    if (kind != "DMSG") {
                        expect_line(*source, expected);
                    }
                    if (broadcast) {
                        expect_line(*observer, expected);
                    }
                }
                fence(*source, {source.get(), target.get(), observer.get()});
            }
        }
        check_private_status(hub);
        const auto status = hub.status();
        const auto& configuration = status.at("chat_configuration");
        require(configuration.at("public_enabled") == (key != "public_enabled") &&
            configuration.at("private_enabled") == (key != "private_enabled") &&
            configuration.at("actions_enabled") == (key != "actions_enabled") &&
            configuration.at("welcome_enabled") == false && configuration.at("motd_enabled") == false,
            "API did not describe the active chat switches");
        source->send("BMSG " + observer->sid + " CFGSecretForged");
        const auto terminal = source->drain_until_closed();
        require(terminal.starts_with("ISTA 240 "), "Missing terminal response for invalid sender SID");
        expect_private_values_absent(terminal, {"CFGSecret"});
        expect_line(*target, "IQUI " + source->sid);
        expect_line(*observer, "IQUI " + source->sid);
        expect_private_values_absent(hub.status().dump(), {"CFGSecret"});
        expect_private_values_absent(hub.stop(), {"CFGSecret"});
    }
}

void welcome_templates(const std::string& binary, const std::string& openssl) {
    for (const auto text : {"Welcome to dc24h.eu. Guest access is enabled.",
                            "Welcome to dc24h.eu. Version: <version>.",
                            "Welcome <user-login> to <version>.",
                            "Welcome <user-login> to dc24h.eu Version: <version>.",
                            "Welcome <user-login> to <hub-name>"}) {
        AdcHub hub(binary, openssl, "dc24h-chat-config", options("welcome_message=" + std::string(text) + '\n'));
        const auto peers = login_peers(hub, "ConfigUser", {true, false, false});
        fence(*peers[0], {peers[0].get(), peers[1].get(), peers[2].get()});
        hub.stop();
    }
}

void motd_files(const std::string& binary, const std::string& openssl) {
    {
        AdcHub hub(binary, openssl, "dc24h-chat-config",
                   options("motd_file = motd\n", "\r\nMOTD:\r\n   Witaj na hubie  \r\n\r\n      Druga linia\r\n"));
        const auto expected = escaped_message("\nMOTD:\n   Witaj na hubie  \n\n      Druga linia\n");
        auto adc = hub.connect();
        adc->login("MotdADC", 1);
        expect_line(*adc, expected);
        auto adcs = hub.connect(true);
        adcs->login("MotdADCS", 2);
        expect_line(*adcs, expected);
        expect_prefix(*adc, "BINF " + adcs->sid + ' ');
        fence(*adc, {adc.get(), adcs.get()});
        hub.stop();
    }
    for (const auto& contents : {std::optional<std::string>{}, std::optional{std::string{}}}) {
        AdcHub hub(binary, openssl, "dc24h-chat-config", options("motd_file = motd\n", contents));
        auto peer = hub.connect(true);
        peer->login("OptionalMotd", 1);
        fence(*peer, {peer.get()});
        hub.stop();
    }
}

void decoded_text_limit(const std::string& binary, const std::string& openssl, bool encrypted) {
    const std::string text = R"(CFGSecret Żółw\n PMAAAB ME1)";
    const auto welcome = escaped_message(text);
    AdcHub hub(binary, openssl, "dc24h-chat-config", options("max_text_bytes=4\nwelcome_message=" + text + '\n'));
    const auto peers = login_peers(hub, "ConfigUser", {encrypted, !encrypted, !encrypted}, {.welcome = welcome});
    const auto& [source, target, observer] = peers;
    for (const auto valid : {"abcd", "😀", R"(\s\s\s\s)"}) {
        const auto frame = "BMSG " + source->sid + ' ' + valid + " ME0";
        source->send(frame);
        expect_all(peers, frame);
    }
    for (const auto kind : {"BMSG"sv, "DMSG"sv, "EMSG"sv}) {
        const auto header = std::string(kind) + ' ' + source->sid + (kind == "BMSG" ? "" : " " + target->sid);
        for (const auto invalid : {"abcde", "😀x", "Żółw"}) {
            source->send(header + ' ' + invalid);
            expect_line(*source, R"(ISTA 100 Chat\stext\slimit\sexceeded FC)" + std::string(kind));
            fence(*source, {source.get(), target.get(), observer.get()});
        }
    }
    source->send("BMSG " + source->sid + " abcde PM" + source->sid);
    expect_line(*source, R"(ISTA 125 Command\snot\simplemented FCBMSG)");
    source->send("EMSG " + source->sid + ' ' + target->sid + " abcde PM" + target->sid);
    expect_line(*source, R"(ISTA 125 Command\snot\simplemented FCEMSG)");
    fence(*source, {source.get(), target.get(), observer.get()});
    const auto recovery = "BMSG " + source->sid + " ok";
    source->send(recovery);
    expect_all(peers, recovery);
    check_private_status(hub);
    const auto status = hub.status();
    const auto& configuration = status.at("chat_configuration");
    require(configuration.at("max_text_bytes") == 4 && configuration.at("welcome_enabled") == true &&
        configuration.at("anti_flood") == nlohmann::json{{"max_messages_per_second", 1000}, {"message_burst", 1000},
            {"max_bytes_per_second", 16777216}, {"byte_burst", 16777216}},
        "API did not report the effective text and Anti-Flood limits");
    expect_private_values_absent(hub.stop(), {"CFGSecret"});
}

void full_welcome(const std::string& binary, const std::string& openssl, bool encrypted) {
    std::string text = R"(CFGSecret Żółw\n )";
    while (text.size() + 2 < 4096) {
        text += "\\ ";
    }
    text.append(4096 - text.size(), 'x');
    const auto welcome = escaped_message(text);
    AdcHub hub(binary, openssl, "dc24h-chat-config", options("welcome_message = " + text + '\n'));
    const auto peers = login_peers(hub, "ConfigUser", {encrypted, !encrypted, !encrypted}, {.welcome = welcome});
    const auto frame = "BMSG " + peers[0]->sid + " ready";
    peers[0]->send(frame);
    expect_all(peers, frame);
    check_private_status(hub);
    expect_private_values_absent(hub.stop(), {"CFGSecret"});
}

void guest_slow_mode(const std::string& binary, const std::string& openssl) {
    for (const auto mode : {"observe"sv, "enforce"sv}) {
        AdcHub hub(binary, openssl, "dc24h-chat-slow-mode",
                   options("guest_slow_mode=" + std::string(mode) + "\nguest_slow_mode_seconds=30\n"));
        const auto peers = login_peers(hub, "SlowGuest", {true, false, false});
        const auto& source = peers[0];
        const auto frame = "BMSG " + source->sid;
        source->send(frame + " First");
        expect_all(peers, frame + " First");
        source->send(frame + " Second");
        if (mode == "observe") {
            expect_all(peers, frame + " Second");
        } else {
            expect_prefix(*source, R"(ISTA 100 Guest\sslow\smode)");
        }
        fence(*source, {peers[0].get(), peers[1].get(), peers[2].get()});
        const auto status = hub.status();
        const auto& configuration = status.at("chat_configuration").at("guest_slow_mode");
        require(configuration.at("mode") == mode && configuration.at("interval_seconds") == 30,
            "The API omitted the effective slow-mode policy");
        require(status.at("chat").at("slow_mode_observed") == (mode == "observe" ? "1" : "0") &&
            status.at("chat").at("slow_mode_limited") == (mode == "enforce" ? "1" : "0"),
            "The API missed an observation or refusal");
        hub.stop();
    }
}
} // namespace

int main(int argc, char** argv) {
    return chat_process_test::run(argc, argv, [](const auto& binary, const auto& openssl) {
        for (const bool encrypted : {false, true}) {
            disabled_operations(binary, openssl, encrypted);
            decoded_text_limit(binary, openssl, encrypted);
            full_welcome(binary, openssl, encrypted);
        }
        welcome_templates(binary, openssl);
        motd_files(binary, openssl);
        guest_slow_mode(binary, openssl);
    });
}
