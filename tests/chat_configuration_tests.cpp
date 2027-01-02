#include "dc24h/chat/settings.hpp"
#include "dc24h/adc/chat_validation.hpp"
#include "dc24h/adc/login.hpp"
#include "dc24h/adc/identity_hash.hpp"

#include <iostream>
#include <stdexcept>

namespace {
using namespace dc24h;
using namespace dc24h::adc;
void require(bool value,const char* reason) { if (!value) { throw std::runtime_error(reason); } }
template<class F> void invalid(F function) {
    bool rejected=false; try { function(); } catch (const std::invalid_argument&) { rejected=true; }
    require(rejected,"Invalid chat setting accepted");
}
users::SessionId id(std::uint64_t value) { return *users::SessionId::from_value(value); }
Message parse(std::string_view value) { return std::get<Message>(parse_line(value)); }
void add(users::SessionManager& sessions,std::uint64_t owner,std::string_view sid) {
    require(std::holds_alternative<const users::Session*>(sessions.add(id(owner),users::Transport::adc,{})) &&
        !sessions.start_negotiation(id(owner),{}) && !sessions.identify(id(owner),
        *users::User::create(*users::Identity::create(sid,"C"+std::to_string(owner),"Nick"+std::to_string(owner))),{}) &&
        !sessions.mark_ready(id(owner),{}),"Session setup failed");
}
std::string drain(LoginHub& hub,std::uint64_t owner) {
    std::string result;
    while (!hub.output(owner).empty() && !hub.must_close(owner)) { const std::string wire(hub.output(owner)); result+=wire; hub.consume(owner,wire.size()); }
    return result;
}
std::string join(LoginHub& hub,std::uint64_t owner,std::string& welcome) {
    hub.connect(owner,"127.0.0.1"); hub.receive(owner,parse("HSUP ADBASE ADTIGR"));
    hub.consume(owner,hub.output(owner).size()); const std::string sid(hub.output(owner).substr(5,4)); hub.consume(owner,hub.output(owner).size());
    TigerDigest pid{}; pid[0]=static_cast<std::uint8_t>(owner);
    hub.receive(owner,parse("BINF "+sid+" NIUser"+std::to_string(owner)+" ID"+tiger_base32(*tiger192(pid))+" PD"+tiger_base32(pid)));
    welcome=drain(hub,owner); require(hub.ready(owner),"Configured welcome prevented readiness"); return sid;
}
void settings_and_policy() {
    chat::Settings defaults; chat::validate_settings(defaults);
    require(defaults.policy.public_enabled && defaults.policy.private_enabled && defaults.policy.actions_enabled &&
        defaults.welcome_enabled && defaults.welcome_message == hub_welcome_text && defaults.policy.max_text_bytes == 16384 &&
        defaults.flood.messages_per_second == 5 && defaults.flood.message_burst == 10,"Defaults changed existing behavior");
    auto settings=defaults; settings.policy.max_text_bytes=0; invalid([&] { chat::validate_settings(settings); });
    settings.policy.max_text_bytes=16385; invalid([&] { chat::validate_settings(settings); });
    settings=defaults; settings.policy.guest_slow_mode_interval=std::chrono::seconds(301);
    invalid([&] { chat::validate_settings(settings); });
    settings=defaults; settings.welcome_message=""; invalid([&] { chat::validate_settings(settings); });
    settings.welcome_enabled=false; chat::validate_settings(settings);
    settings.welcome_message="e\xcc\x81"; invalid([&] { chat::validate_settings(settings); });
    settings.welcome_message="Cześć \u202e"; invalid([&] { chat::validate_settings(settings); });
    settings=defaults; settings.motd="Cześć \u0085"; invalid([&] { chat::validate_settings(settings); });
    settings=defaults; settings.welcome_message=std::string(4096,' '); chat::validate_settings(settings);
    settings.welcome_message+=' '; invalid([&] { chat::validate_settings(settings); });
    users::SessionManager sessions(2); add(sessions,1,"AAAB"); add(sessions,2,"AAAC"); chat::Core core(sessions);
    chat::Policy policy; policy.max_text_bytes=4;
    MessageRouter router(core,policy);
    for (const auto text : {"abcd","😀","    "}) {
        auto message=parse("BMSG AAAB placeholder"); message.parameters[0]=text;
        require(std::holds_alternative<RoutedMessage>(router.prepare(id(1),message)),"Exact decoded policy limit rejected or whitespace trimmed");
    }
    for (const auto text : {"abcde","😀x","Żółw"}) {
        auto message=parse("EMSG AAAB AAAC placeholder PMAAAB"); message.parameters[0]=text;
        require(std::get<RoutingError>(router.prepare(id(1),message)) == RoutingError::text_limit,"Decoded UTF-8 bytes not enforced");
        require(std::get<PrivateChatError>(PrivateChat(core,policy).prepare(id(1),message)) == PrivateChatError::text_limit,"Direct private adapter bypassed policy");
    }
    policy={}; policy.public_enabled=false;
    require(std::get<PublicChatError>(PublicChat(core,policy).prepare(id(1),parse("BMSG AAAB Text"))) == PublicChatError::disabled &&
        std::holds_alternative<PrivateDelivery>(PrivateChat(core,policy).prepare(id(1),parse("DMSG AAAB AAAC Text PMAAAB"))),"Public/private switches not independent");
    policy={}; policy.private_enabled=false;
    require(std::holds_alternative<PublicBroadcast>(PublicChat(core,policy).prepare(id(1),parse("BMSG AAAB Text"))) &&
        std::get<PrivateChatError>(PrivateChat(core,policy).prepare(id(1),parse("EMSG AAAB AAAC Text PMAAAB"))) == PrivateChatError::disabled,"Private switch leaked echo");
    policy={}; policy.actions_enabled=false;
    require(std::get<RoutingError>(MessageRouter(core,policy).prepare(id(1),parse("EMSG AAAB AAAC Text ME01 PMAAAB"))) == RoutingError::disabled &&
        std::holds_alternative<RoutedMessage>(MessageRouter(core,policy).prepare(id(1),parse("BMSG AAAB Text ME0"))),"Action alias bypassed switch or ME0 was blocked");
    const PublicChat snapshot(core,policy); policy.public_enabled=false;
    require(std::holds_alternative<PublicBroadcast>(snapshot.prepare(id(1),parse("BMSG AAAB Text"))),"Adapter borrowed mutable startup settings");
    require(std::get<PublicChatError>(PublicChat(core,policy).prepare(id(2),parse("BMSG AAAB Text"))) == PublicChatError::wrong_source,"Policy masked source ownership");
    policy.max_text_bytes = 4;
    require(std::get<PublicChatError>(PublicChat(core, policy).prepare(id(1), parse("BMSG AAAB Longer PMAAAB"))) ==
            PublicChatError::private_message, "Chat policy masked the unsupported public PM flag");
    require(std::get<PrivateChatError>(PrivateChat(core, policy).prepare(id(1), parse("EMSG AAAB AAAC Longer PMAAAC ME1"))) ==
            PrivateChatError::unsupported_group, "Chat policy masked the unsupported private PM group");
    policy.max_text_bytes=0; invalid([&] { MessageRouter bad(core,policy); });
}

void policy_changes_before_dispatch() {
    users::SessionManager sessions(2);
    add(sessions, 1, "AAAB");
    add(sessions, 2, "AAAC");
    chat::Core core(sessions);
    MessageRouter router(core);
    const auto prepare = [&](std::string_view wire) {
        return std::get<RoutedMessage>(router.prepare(id(1), parse(wire)));
    };
    const auto public_message = prepare("BMSG AAAB Plain ME0");
    const auto action = prepare("BMSG AAAB Action ME1");
    const auto private_message = prepare("EMSG AAAB AAAC Private PMAAAB");
    const auto oversized = prepare("EMSG AAAB AAAC 😀x PMAAAB");
    unsigned queued = 0;
    const MessageRouter::Sink sink = [&](users::SessionId, const RoutedFrame&) { ++queued; return true; };

    chat::Policy policy;
    policy.public_enabled = false;
    router.update_policy(policy);
    require(std::get<chat::Error>(router.dispatch(public_message, sink)) == chat::Error::disabled && queued == 0,
        "A prepared public message bypassed the updated switch");
    require(std::get<chat::DispatchReport>(router.dispatch(private_message, sink)).queued == 2 && queued == 2,
        "Disabling public chat changed private dispatch");

    policy.public_enabled = true;
    policy.actions_enabled = false;
    router.update_policy(policy);
    require(std::get<chat::Error>(router.dispatch(action, sink)) == chat::Error::disabled && queued == 2,
        "A prepared action bypassed the updated switch");
    require(std::get<chat::DispatchReport>(router.dispatch(public_message, sink)).queued == 2 && queued == 4,
        "Disabling actions blocked an ordinary public message with ME0");

    policy.max_text_bytes = 4;
    router.update_policy(policy);
    require(std::get<chat::Error>(router.dispatch(oversized, sink)) == chat::Error::text_limit && queued == 4,
        "A prepared private message bypassed the updated decoded byte limit");
    router.update_policy({});
    require(std::get<chat::Error>(router.dispatch(oversized, sink)) == chat::Error::already_consumed && queued == 4,
        "Reapplying a more permissive policy replayed a refused private attempt");
}

void welcome_and_runtime() {
    LoginLimits limits;
    limits.welcome_text.reset();
    limits.chat.public_enabled = false;
    limits.chat.private_enabled = false;
    LoginHub disabled(limits); std::string welcome;
    const auto first=join(disabled,1,welcome);
    require(welcome.starts_with("IINF ") && welcome.find("IMSG ") == std::string::npos && welcome.ends_with("\n"),"Disabled welcome still queued system text");
    const auto second=join(disabled,2,welcome); (void)drain(disabled,1);
    disabled.receive(1,parse("BMSG "+first+" SecretDisabled"));
    require(drain(disabled,1) == "ISTA 125 Chat\\soperation\\sis\\sdisabled FCBMSG\n" && disabled.output(2).empty() && disabled.ready(1),"Disabled public chat published or closed source");
    disabled.receive(1,parse("EMSG "+first+" "+second+" SecretDisabled PM"+first));
    require(drain(disabled,1).starts_with("ISTA 125 ") && disabled.output(2).empty(),"Disabled private chat leaked a copy");
    require(std::get<chat::DispatchReport>(disabled.send_hub_message("System remains enabled")).queued == 2,"Client switches suppressed trusted system output");
    (void)drain(disabled,1); (void)drain(disabled,2); disabled.disconnect(1,false); disabled.disconnect(2,false);
    require(disabled.queued_bytes() == 0,"Disabled-policy cleanup leaked charges");
    limits={}; limits.chat.max_text_bytes=4; limits.welcome_text="CFGSecret Żółw\\n PMAAAB ME1";
    LoginHub custom(limits); const auto source=join(custom,1,welcome);
    const auto expected=std::get<SharedHubMessageFrame>(make_hub_message(*limits.welcome_text))->wire();
    require(welcome.ends_with(expected) && expected.find("\\\\n") != std::string::npos &&
        expected.find(" PM") == std::string::npos,"Custom welcome was interpreted as flags/escapes or subject to client length");
    const auto target=join(custom,2,welcome); (void)drain(custom,1);
    custom.receive(1,parse("EMSG "+source+" "+target+" abcde PM"+source));
    require(drain(custom,1) == "ISTA 100 Chat\\stext\\slimit\\sexceeded FCEMSG\n" && custom.output(2).empty() && custom.ready(1),"Configured length denial not recoverable/private");
    custom.receive(1,parse("BMSG "+source+" 😀"));
    require(drain(custom,1) == "BMSG "+source+" 😀\n" && drain(custom,2) == "BMSG "+source+" 😀\n","Length recovery failed");
    custom.disconnect(1,false); custom.disconnect(2,false); require(custom.queued_bytes() == 0,"Configured queue charges leaked");
    limits.welcome_text=""; invalid([&] { LoginHub bad(limits); });

    const auto startup = custom.chat_settings();
    require(startup.policy.max_text_bytes == 4 && startup.welcome_enabled && !startup.motd_enabled && !startup.anti_flood,
        "Settings snapshot differed from the active startup policy");
    chat::Policy updated{.max_text_bytes = 8, .private_enabled = false};
    invalid([&] { custom.update_chat(updated, std::nullopt, std::string{}); });
    require(custom.chat_settings().policy == startup.policy && custom.chat_settings().welcome_enabled,
        "A refused live update changed effective settings");
    custom.update_chat(updated, std::nullopt, std::string("Current MOTD"));
    const auto current = custom.chat_settings();
    require(current.policy == updated && !current.welcome_enabled && current.motd_enabled,
        "The reactor snapshot missed the live chat settings");
    (void)join(custom, 3, welcome);
    require(welcome.ends_with("IMSG Current\\sMOTD\n") && welcome.find("CFGSecret") == std::string::npos,
        "A subsequent login did not use the reported greeting settings");
}

void guest_slow_mode() {
    using namespace std::chrono_literals;
    LoginLimits limits;
    limits.chat.guest_slow_mode = chat::SlowMode::observe;
    LoginHub hub(limits);
    std::string welcome;
    const auto sender = join(hub, 1, welcome);
    const auto recipient = join(hub, 2, welcome);
    (void)drain(hub, 1);
    const auto now = users::Clock::now();
    const auto broadcast = "BMSG " + sender + " ";
    const auto send = [&](std::string_view text, users::TimePoint at) {
        return hub.receive(1, parse(broadcast + std::string(text)), at);
    };
    require(send("First", now) == chat::Event::public_dispatch, "First guest message failed");
    require(send("Observed", now + 1s) == chat::Event::public_dispatch, "Observation suppressed a message");
    require(drain(hub, 2) == broadcast + "First\n" + broadcast + "Observed\n",
        "Observer received an unexpected broadcast");
    (void)drain(hub, 1);
    auto policy = limits.chat;
    policy.guest_slow_mode = chat::SlowMode::enforce;
    hub.update_chat(policy, limits.welcome_text, std::nullopt);
    require(send("Blocked", now + 2s) == chat::Event::rejected && hub.output(2).empty(),
        "Enforced slow mode published a second message");
    require(drain(hub, 1).starts_with("ISTA 100 Guest\\sslow\\smode"), "Missing private slow-mode notice");
    require(send("BlockedAgain", now + 3s) == chat::Event::rejected && hub.output(1).empty(),
        "Repeated slow-mode notice was not suppressed");
    require(send("Invalid PM" + sender, now + 3s) == chat::Event::rejected &&
        drain(hub, 1).starts_with("ISTA 125 "), "Slow mode masked an invalid group in BMSG");
    hub.receive(1, parse("EMSG " + sender + " " + recipient + " Private PM" + sender), now + 3s);
    require(drain(hub, 2).find(" Private ") != std::string::npos, "Guest slow mode blocked PM");
    (void)drain(hub, 1);
    require(!send("!hubinfo\\schat", now + 4s) && drain(hub, 1).find("Guest\\sslow\\smode") != std::string::npos,
        "Guest slow mode blocked the help path");
    hub.receive(2, parse("BMSG " + recipient + " Independent"), now + 4s);
    require(drain(hub, 1) == "BMSG " + recipient + " Independent\n",
        "A guest shared another guest's cooldown");
    (void)drain(hub, 2);
    require(send("AtBoundary", now + 5s) == chat::Event::public_dispatch &&
        drain(hub, 2) == broadcast + "AtBoundary\n", "Suppressed attempts moved the cooldown boundary");
    const auto statistics = hub.chat_statistics();
    require(statistics.slow_mode_observed == 1 && statistics.slow_mode_limited == 2,
        "Slow-mode counters include other errors or omit suppressed attempts");
}
}
int main() {
    try { settings_and_policy(); policy_changes_before_dispatch(); welcome_and_runtime(); guest_slow_mode(); std::cout << "PASS: checked chat settings, live policy, recoverable mode/text limits and optional/custom welcome\n"; }
    catch (const std::exception& error) { std::cerr << "FAIL: " << error.what() << '\n'; return 1; }
}
