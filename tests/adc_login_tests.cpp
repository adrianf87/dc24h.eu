#include "dc24h/adc/login.hpp"
#include "dc24h/adc/identity_hash.hpp"
#include "dc24h/adc/serializer.hpp"

#include <algorithm>
#include <array>
#include <iostream>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using namespace dc24h::adc;
void require(bool value, const char* reason) { if (!value) { throw std::runtime_error(reason); } }
Message parse(std::string_view text) {
    auto result = parse_line(text);
    require(std::holds_alternative<Message>(result), "Invalid fixture");
    return std::get<Message>(std::move(result));
}
std::vector<std::string> drain(LoginHub& hub, LoginHub::Id id, bool bytewise = false) {
    std::vector<std::string> lines;
    std::string current;
    for (auto view = hub.output_for_write(id); !view.empty(); view = hub.output_for_write(id)) {
        const auto size = bytewise ? 1U : view.size();
        current.append(view.substr(0, size));
        hub.consume(id, size);
        if (current.back() == '\n') { lines.push_back(std::move(current)); current.clear(); }
    }
    return lines;
}
std::string handshake(LoginHub& hub, LoginHub::Id id, std::string_view address = "127.0.0.1",
                      dc24h::users::Transport transport = dc24h::users::Transport::adc) {
    hub.connect(id, address, transport);
    if (transport == dc24h::users::Transport::adcs) { hub.transport_ready(id); }
    hub.receive(id, parse("HSUP ADBASE ADTIGR"));
    const auto reply = hub.output_for_write(id);
    require(reply == "ISUP ADBASE ADTIGR\n", "SUP output");
    hub.consume(id, reply.size()-1);
    require(hub.state(id) == ConnectionState::protocol, "Partial SUP advanced state");
    hub.consume(id, 1);
    const std::string sid_line(hub.output_for_write(id));
    require(sid_line.starts_with("ISID "), "Missing managed SID");
    hub.consume(id, sid_line.size()-1);
    require(hub.state(id) == ConnectionState::protocol, "Partial SID advanced state");
    hub.consume(id, 1);
    require(hub.state(id) == ConnectionState::identify, "Missing IDENTIFY");
    return sid_line.substr(5,4);
}
Message identity(std::string_view sid, unsigned seed, std::string_view nickname) {
    TigerDigest pid{};
    for (std::size_t i=0; i<pid.size(); ++i) { pid[i] = static_cast<std::uint8_t>(i+seed); }
    return parse("BINF " + std::string(sid) + " NI" + std::string(nickname) + " ID" +
        tiger_base32(*tiger192(pid)) + " PD" + tiger_base32(pid) + " I40.0.0.0 DEHello\\sworld XXprivate");
}
void serialization() {
    for (const auto* line : {"HSUP ADBASE ADTIGR", "IINF CT32 NIHub", "BMSG ABC2 Cześć\\s😀\\n\\\\",
             "DMSG ABC2 XYZ7 hello PMABC2", "FMSG ABC2 +TCP4-NAT0 hello", "CGET file /a 0 -1", "HZ99 future"}) {
        auto message = parse(line);
        auto result = serialize(message);
        require(std::holds_alternative<std::string>(result) && std::get<std::string>(result) == std::string(line)+'\n', "Round trip/escaping");
    }
    auto message = parse("IMSG ok");
    message.parameters[0] = std::string(max_frame_bytes-5, 'x');
    require(std::get<std::string>(serialize(message)).size() == max_frame_bytes+1, "Exact output bound");
    message.parameters[0] += 'x';
    require(std::get<SerializeError>(serialize(message)) == SerializeError::frame_too_long, "Oversize output accepted");
    for (const auto& text : {std::string("\xff"), std::string("a\0b",3), std::string("e\xcc\x81"), std::string(1,'\r'), std::string{}}) {
        message.parameters[0] = text;
        require(std::holds_alternative<SerializeError>(serialize(message)), "Invalid outbound text accepted");
    }
    message = parse("HSUP ADBASE"); message.source = "ABC2";
    require(std::holds_alternative<SerializeError>(serialize(message)), "Extraneous header accepted");
    message = parse("HSUP ADBASE"); message.kind = Command::msg;
    require(std::holds_alternative<SerializeError>(serialize(message)), "Mismatched kind accepted");
}
void guests() {
    LoginHub hub;
    const auto one = handshake(hub,1), two = handshake(hub,2);
    require(one != two, "SID collision");
    hub.receive(1, identity(one,1,"Żółw"));
    require(hub.state(1) == ConnectionState::synchronizing && !hub.ready(1), "Admission/readiness ordering");
    // Both admissions before either welcome completes: no missing user lists.
    hub.receive(2, identity(two,2,"Second"));
    auto first = drain(hub,1,true), second = drain(hub,2,true);
    require(first.size()==8 && second.size()==8 && hub.ready(1) && hub.ready(2), "Concurrent welcome/join");
    require(first[1].starts_with("BINF "+one) && first[2].starts_with("IMSG Welcome") && first.back().starts_with("BINF "+two), "First list ordering");
    require(second[1].starts_with("BINF "+one) && second[2].starts_with("BINF "+two), "Own INF is not last");
    for (const auto& list : {first,second}) {
        for (const auto& line : list) { require(line.find(" PD")==std::string::npos && line.find("XX")==std::string::npos, "Private field leaked"); }
    }
    require(first[1].find("I4127.0.0.1") != std::string::npos, "Unnormalized peer address");
    hub.receive(1,parse("BINF "+one+" DE NIrenamed XX"));
    const auto sender_delta = hub.output_for_write(1);
    const auto observer_delta = hub.output_for_write(2);
    require(!sender_delta.empty() && sender_delta.data() == observer_delta.data() &&
            hub.queued_bytes() == sender_delta.size() + observer_delta.size(),
            "Presence update did not share its encoding or charge each recipient");
    first=drain(hub,1); second=drain(hub,2);
    require(first==second && first.size()==1 && first[0].find(" DE ")!=std::string::npos && first[0].find("XX")==std::string::npos &&
        first[0].find(" ID")==std::string::npos, "Incremental update cancellation/privacy");
    hub.receive(1,parse("HMSG no-dispatch"));
    require(drain(hub,1).front().starts_with("ISTA 125 "), "Unimplemented dispatch claimed");
    require(hub.output(2).empty(), "Unsupported hub command was forwarded");
    hub.disconnect(1);
    require(drain(hub,2)==std::vector<std::string>{"IQUI "+one+'\n'}, "Presence cleanup");
    hub.disconnect(2); hub.disconnect(2);
    require(hub.users()==0 && hub.queued_bytes()==0, "Registry/queue leak");
}
void partial_roster() {
    LoginHub hub;
    const auto observer = handshake(hub,1);
    hub.receive(1,identity(observer,1,"Observer")); drain(hub,1);
    const auto joining = handshake(hub,2);
    hub.receive(2,identity(joining,2,"Joining")); drain(hub,1);
    for (const auto& prefix : {std::string("IINF "), "BINF "+observer+" "}) {
        const auto frame = hub.output_for_write(2);
        require(frame.starts_with(prefix) && !hub.consume(2,frame.size()), "Roster frame advanced readiness");
    }
    const auto own = hub.output_for_write(2);
    require(own.starts_with("BINF "+joining+" ") && !hub.consume(2,own.size()-1), "Own INF prefix advanced readiness");
    require(hub.state(2)==ConnectionState::synchronizing && !hub.ready(2), "Missing LF published readiness");
    hub.receive(2,parse("BMSG "+joining+" EarlyChat"));
    require(hub.closing(2) && hub.output(1).empty(), "Partial roster allowed chat");
    const auto terminal = drain(hub,2);
    require(terminal.size()==3 && terminal[0]=="\n" && terminal[1].starts_with("ISTA 244 ") &&
            terminal[2].starts_with("IQUI "+joining+" ") && !hub.ready(2) && hub.must_close(2),
            "Rejected roster reached readiness or sent output after IQUI");
}
void live_hublist_totals() {
    auto options = LoginLimits{};
    options.welcome_text.reset();
    LoginHub hub(options);
    const auto sample_time = dc24h::users::Clock::now();
    const auto expect = [&](std::uint64_t users, std::uint64_t bytes, std::uint64_t files) {
        const auto snapshot = hub.hublist_statistics(sample_time);
        require(snapshot.users == users && snapshot.shared_bytes == bytes && snapshot.shared_files == files,
                "Hublist totals disagree with the current ready users or declarations");
    };
    constexpr auto upper_bound = std::numeric_limits<std::int64_t>::max();
    const auto largest = std::to_string(upper_bound);
    const auto announce = [&](LoginHub::Id id, std::string_view sid, std::string_view nickname,
                              std::string_view bytes, std::string_view files) {
        auto initial = identity(sid, static_cast<unsigned>(id), nickname);
        initial.parameters.emplace_back("SS").append(bytes);
        initial.parameters.emplace_back("SF").append(files);
        hub.receive(id, initial);
    };

    expect(0, 0, 0);
    const auto first = handshake(hub, 1);
    announce(1, first, "First", largest, largest);
    expect(0, 0, 0);
    drain(hub, 1);
    expect(1, upper_bound, upper_bound);

    const auto second = handshake(hub, 2, "127.0.0.1", dc24h::users::Transport::adcs);
    const auto third = handshake(hub, 3);
    announce(2, second, "Second", largest, largest);
    announce(3, third, "Third", "27", "19");
    drain(hub, 2);
    expect(2, upper_bound, upper_bound);
    drain(hub, 3);
    expect(3, upper_bound, upper_bound);

    hub.receive(1, parse("BINF " + first + " SF SS"));
    expect(3, upper_bound, upper_bound);
    hub.close(2, CloseReason::shutdown);
    expect(2, 27, 19);
    hub.disconnect(2, false);
    expect(2, 27, 19);

    hub.receive(1, parse("BINF " + first + " NIRenamed SS12 SF5"));
    expect(2, 39, 24);
    hub.receive(1, parse("BINF " + first + " SF7"));
    expect(2, 39, 26);
    drain(hub, 1);
    hub.receive(1, parse("BMSG " + first + " !hubinfo"), sample_time);
    const auto replies = drain(hub, 1);
    require(replies.size() == 1 && replies.front().starts_with("IMSG ") &&
            replies.front().find(R"(\nUsers:\s2\s/\s)") != std::string::npos &&
            replies.front().ends_with("\\nShare:\\s39\\sB\n"),
            "Hubinfo mixed current users with a stale share value");

    hub.disconnect(3, false);
    expect(1, 12, 7);
    hub.disconnect(1, false);
    expect(0, 0, 0);
}

void localized_announcements() {
    auto options = LoginLimits{};
    std::vector<std::string> lookups;
    options.locate_user = [&](const std::string& address) {
        lookups.push_back(address);
        UserLocation location;
        if (address == "127.0.0.1" || address == "127.0.0.2") { location.country_code = "PL"; }
        if (address == "127.0.0.3" || address == "127.0.0.4") { location.country_code = "GB"; }
        return location;
    };
    using namespace dc24h::hub;
    const MessageAction rule{"+news", "news_%[CC].txt", "", "", dc24h::accounts::Role::guest,
        dc24h::accounts::Role::owner, broadcast | localized_broadcast | optional_broadcast | substitute};
    options.hub_profile.message_actions = std::make_shared<const MessageActions>(MessageActions{{rule.command,
        {rule, {{"PL", "Wiadomość %[NICK] [%[IP]]"}, {"XX", "News %[NICK] [%[IP]]"}}}}});

    LoginHub hub(options);
    const auto one = handshake(hub, 1, "127.0.0.1");
    const auto two = handshake(hub, 2, "127.0.0.2");
    const auto three = handshake(hub, 3, "127.0.0.3");
    const auto four = handshake(hub, 4, "127.0.0.4");
    hub.receive(1, identity(one, 1, "First"));
    hub.receive(2, identity(two, 2, "Second"));
    hub.receive(3, identity(three, 3, "Third"));
    hub.receive(4, identity(four, 4, "Muted"));
    for (unsigned id = 1; id <= 4; ++id) { drain(hub, id); }
    for (unsigned id = 1; id <= 3; ++id) { drain(hub, id); }
    hub.receive(4, parse("BMSG " + four + R"( !hubinfo\snotices\soff\s+news)"));
    drain(hub, 4);
    lookups.clear();

    hub.receive(1, parse("BMSG " + one + " +news"));
    const auto polish = hub.output_for_write(1);
    require(polish == "IMSG Wiadomość\\sFirst\\s[]\n" && polish.data() == hub.output_for_write(2).data(),
        "Country variant was delivered incorrectly or encoded more than once");
    require(hub.output_for_write(3) == "IMSG News\\sFirst\\s[]\n", "Missing country variant did not use XX");
    require(hub.output(4).empty() && std::ranges::find(lookups, "127.0.0.4") == lookups.end(),
        "Muted recipient was looked up or received a localized announcement");
    for (unsigned id = 1; id <= 3; ++id) { drain(hub, id); }

    using namespace std::chrono_literals;
    const auto snoozing = dc24h::users::Clock::now() + 20s;
    hub.receive(2, parse("BMSG " + two + R"( !hubinfo\snotices\ssnooze\s1)"), snoozing);
    drain(hub, 2);
    hub.receive(1, parse("BMSG " + one + " +news"), snoozing + 1s);
    require(hub.output(2).empty(), "Snoozed recipient received an optional announcement");
    drain(hub, 1);
    drain(hub, 3);
    hub.receive(1, parse("BMSG " + one + " +news"), snoozing + 1min);
    require(hub.output(2) == "IMSG Wiadomość\\sFirst\\s[]\n", "Expired snooze continued suppressing announcements");
    require(hub.output(4).empty(), "A different recipient's snooze changed an individual mute");
    for (unsigned id = 1; id <= 3; ++id) { drain(hub, id); }

    auto fallback_profile = options.hub_profile;
    auto actions = *fallback_profile.message_actions;
    actions.at(rule.command).files.erase("PL");
    fallback_profile.message_actions = std::make_shared<const MessageActions>(std::move(actions));
    hub.update_hub_profile(fallback_profile);
    lookups.clear();
    hub.receive(1, parse("BMSG " + one + " +news"), snoozing + 90s);
    require(hub.output(2) == "IMSG News\\sFirst\\s[]\n" && lookups.empty(), "Fallback-only broadcast looked up recipient countries");
}

void scheduled_announcement_window() {
    using namespace std::chrono;
    using namespace dc24h::hub;
    const auto midnight = sys_days{2027y / January / 2};
    const auto overnight = parse_message_schedule_window("22:00-02:00");
    require(overnight && overnight->wait_at(midnight + 2h - 1s) == 0s &&
        overnight->wait_at(midnight + 2h) == 20h && overnight->wait_at(midnight + 22h) == 0s,
        "Cross-midnight window boundaries are incorrect");
    require(!parse_message_schedule_window("25:00-02:00") && !parse_message_schedule_window("02:00-02:00"),
        "Invalid daily windows were accepted");
    const auto selected_days = parse_message_schedule_window("22:00-03:00@FR,MO");
    require(selected_days && message_schedule_spec(*selected_days) == "22:00-03:00@MO,FR" &&
        selected_days->wait_at(midnight + 3h - 1s) == 0s && selected_days->wait_at(midnight + 3h) == 67h,
        "A selected overnight window did not follow its opening weekday");
    require(!parse_message_schedule_window("08:00-09:00@MO,MO") &&
        !parse_message_schedule_window("08:00-09:00@MO,") && !parse_message_schedule_window("08:00-09:00@"),
        "An invalid weekday selection was accepted");

    LoginLimits limits;
    const MessageAction rule{.command = "+hours", .definition = "Scheduled notice", .description = {}, .sender = {},
        .flags = inline_text | broadcast, .interval_seconds = 10, .schedule_window = parse_message_schedule_window("08:00-09:00@SA")};
    limits.hub_profile.message_actions = std::make_shared<const MessageActions>(MessageActions{{rule.command, {rule, {}}}});
    LoginHub hub(limits);
    const auto first_poll = dc24h::users::Clock::now();
    const auto start = first_poll + dc24h::users::Clock::duration{1};
    const auto wall = midnight + 8h - 20s;
    // The steady clock may advance while a coarser wall clock shows the same sample.
    hub.poll_message_actions(first_poll, wall);
    const auto sid = handshake(hub, 1);
    hub.receive(1, identity(sid, 1, "First"));
    drain(hub, 1);
    const auto& rule_source = limits.hub_profile.message_actions->at(rule.command);
    hub.poll_message_actions(start, wall);
    require(hub.message_action_status(rule_source, start, wall).next_run == 20s,
        "Status did not report the first permitted send time");
    hub.poll_message_actions(start + 10s, wall + 10s);
    require(hub.output(1).empty(), "Scheduled announcement ran outside its window");
    hub.poll_message_actions(start + 20s, wall + 20s);
    require(drain(hub, 1) == std::vector<std::string>{"IMSG Scheduled\\snotice\n"}, "Timer missed its window opening");
    hub.poll_message_actions(start + 50s, wall + 50s);
    hub.poll_message_actions(start + 50s, wall + 50s);
    const auto status = hub.message_action_status(rule_source, start + 50s, wall + 50s);
    require(drain(hub, 1) == std::vector<std::string>{"IMSG Scheduled\\snotice\n"} && status.executions == 2 &&
        status.next_run == 10s, "Timer replayed missed executions or lost its interval");
    const auto next_day = 24h + 20s;
    hub.poll_message_actions(start + next_day, wall + next_day);
    require(hub.output(1).empty() && hub.message_action_status(rule_source, start + next_day, wall + next_day).next_run == days(6),
        "A weekday timer ran on a closed day or predicted the wrong next day");
}

void announcement_delivery_failures() {
    using namespace dc24h::hub;
    LoginLimits limits;
    limits.chat.max_text_bytes = 40;
    limits.locate_user = [](const std::string& address) {
        UserLocation location;
        constexpr std::array countries{"PL", "GB", "DE", "US"};
        location.country_code = countries.at(static_cast<std::size_t>(address.back() - '1'));
        return location;
    };
    const MessageAction rule{.command = "+news", .definition = "news_%[CC].txt", .description = {}, .sender = {},
        .flags = broadcast | localized_broadcast | substitute};
    limits.hub_profile.message_actions = std::make_shared<const MessageActions>(MessageActions{{rule.command,
        {rule, {{"PL", std::string(45, 'x')}, {"DE", "%[IP]"}, {"US", "News"}}}}});

    LoginHub hub(limits);
    const auto one = handshake(hub, 1, "127.0.0.1");
    hub.receive(1, identity(one, 1, "Test1"));
    drain(hub, 1);
    for (unsigned id = 2; id <= 4; ++id) {
        const auto sid = handshake(hub, id, "127.0.0." + std::to_string(id));
        hub.receive(id, identity(sid, id, "Test" + std::to_string(id)));
        drain(hub, id);
    }
    for (unsigned id = 1; id <= 3; ++id) { drain(hub, id); }
    const auto now = dc24h::users::Clock::now();
    hub.receive(1, parse("BMSG " + one + " +news"), now);
    require(drain(hub, 4) == std::vector<std::string>{"IMSG News\n"}, "Working country variant did not reach its recipient");
    const auto status = hub.message_action_status(limits.hub_profile.message_actions->at(rule.command), now);
    require(status.last_run && status.last_run->completed && status.last_run->eligible == 4 && status.last_run->queued == 1,
        "Delivery failures changed the last run totals");
    const auto& failures = status.last_run->failures;
    require(failures[static_cast<std::size_t>(MessageDeliveryFailure::missing_source)] == 1 &&
        failures[static_cast<std::size_t>(MessageDeliveryFailure::invalid_message)] == 1 &&
        failures[static_cast<std::size_t>(MessageDeliveryFailure::chat_policy)] == 1 &&
        failures[static_cast<std::size_t>(MessageDeliveryFailure::output_rejected)] == 0,
        "Delivery diagnostics did not distinguish file, template and chat failures");
}

void rejection() {
    LoginHub hub;
    const auto one=handshake(hub,1);
    hub.receive(1,identity(one,1,"Taken")); drain(hub,1);
    auto duplicate=[&](std::uint64_t id, unsigned seed, const char* nick, std::string_view status) {
        const auto sid=handshake(hub,id);
        hub.receive(id,identity(sid,seed,nick));
        require(hub.closing(id), "Duplicate accepted");
        const auto frames=drain(hub,id);
        require(frames.size()==2 && frames[0].starts_with("ISTA "+std::string(status)) && frames[1].starts_with("IQUI "+sid+" "), "Wrong duplicate status");
        require(hub.must_close(id) && !hub.ready(id), "Rejected login became ready");
        hub.disconnect(id);
        require(hub.users()==1 && hub.output(1).empty(), "Rejected guest announced/removed another owner");
    };
    duplicate(2,2,"Taken","222"); duplicate(3,1,"Other","224");
    const auto sid=handshake(hub,4);
    auto bad=identity(sid,4,"Bad");
    for (auto& token : bad.parameters) { if (token.starts_with("PD")) { token="PD"+std::string(39,'A'); } }
    hub.receive(4,bad);
    require(drain(hub,4)[0].starts_with("ISTA 227"), "Bad Tiger proof accepted"); hub.disconnect(4);
    hub.receive(1,parse("BINF "+one+" NIChanged")); drain(hub,1);
    const auto other=handshake(hub,5); hub.receive(5,identity(other,5,"Taken")); drain(hub,5); drain(hub,1);
    hub.receive(5,parse("BMSG "+one+" spoof"));
    require(hub.closing(5), "Spoofed source accepted"); hub.disconnect(5); drain(hub,1);
    // Fatal inbound status clears ClientSession; presence still retains its SID.
    hub.receive(1,parse("HSTA 200 Goodbye")); require(hub.must_close(1), "Fatal status ignored"); hub.disconnect(1);
    require(hub.users()==0 && hub.queued_bytes()==0, "Failure cleanup leak");
    hub.connect(6,"127.0.0.1"); hub.receive(6,parse("HSUP ADBASE"));
    require(drain(hub,6)[0].starts_with("ISTA 247"), "Missing hash accepted"); hub.disconnect(6);
    hub.connect(7,"127.0.0.1"); hub.receive(7,parse("HSUP ADBASE ADTIGR"));
    const auto pinned=hub.output(7); const auto* pointer=pinned.data();
    hub.receive(7,parse("BINF AAAB NIearly"));
    require(hub.closing(7) && hub.output(7).data()==pointer && hub.output(7)==pinned, "Pipeline bypass/TLS retry storage mutation");
    drain(hub,7); require(!hub.ready(7), "Pipeline became ready"); hub.disconnect(7);

    hub.connect(8, "127.0.0.1");
    hub.receive(8, parse("HSUP ADBASE ADTIGR"));
    hub.receive(8, parse("HSUP ADBASE ADTIGR"));
    const auto replay = drain(hub, 8);
    require(replay.size() == 2 && replay[0] == "ISUP ADBASE ADTIGR\n" &&
            replay[1].starts_with("ISTA 244 ") && replay[1].ends_with(" FCHSUP\n"),
            "Repeated initial HSUP must report invalid state without assigning a SID");
    require(hub.must_close(8), "Repeated initial HSUP must close the session");
    hub.disconnect(8);
}
void output_limits() {
    LoginLimits limits;
    limits.output_per_client = 128;
    limits.output_total = 256;
    LoginHub hub(limits);
    const auto sid=handshake(hub,1);
    auto info = identity(sid, 1, "Limit");
    info.parameters[4] = "DE" + std::string(120, 'x');
    hub.receive(1, info);
    require(hub.must_close(1) && hub.queued_bytes()<=128, "Per-client queue bound"); hub.disconnect(1);
    require(hub.queued_bytes()==0 && hub.users()==0, "Overflow cleanup");
}

void welcome_budget() {
    LoginLimits limits;
    limits.command_bot = true;
    limits.welcome_text.reset();
    LoginHub reference(limits);
    const auto first = handshake(reference, 1);
    reference.receive(1, identity(first, 1, "First"));
    std::size_t first_welcome_bytes = 0;
    for (const auto& frame : drain(reference, 1)) { first_welcome_bytes += frame.size(); }
    const auto second = handshake(reference, 2);
    reference.receive(2, identity(second, 2, "Second"));
    const auto frames = drain(reference, 2);
    require(frames.size() == 4 && frames[0].starts_with("IINF ") && frames[2].starts_with("BINF 7777 ") &&
            frames[3].starts_with("BINF " + second + " "), "Reference welcome order");
    std::size_t welcome_bytes = 0;
    for (const auto& frame : frames) { welcome_bytes += frame.size(); }

    auto exact_limits = limits;
    exact_limits.output_per_client = exact_limits.output_total = first_welcome_bytes;
    LoginHub exact(exact_limits);
    const auto accepted = handshake(exact, 1);
    exact.receive(1, identity(accepted, 1, "First"));
    require(exact.queued_bytes() == first_welcome_bytes && drain(exact, 1).size() == 3 && exact.ready(1),
            "Exact hub output budget failed");

    for (const bool fits : {true, false}) {
        limits.output_per_client = welcome_bytes - (fits ? 0 : 1);
        LoginHub hub(limits);
        const auto observer = handshake(hub, 1);
        hub.receive(1, identity(observer, 1, "First"));
        drain(hub, 1);
        const auto joining = handshake(hub, 2);
        hub.receive(2, identity(joining, 2, "Second"));
        if (fits) {
            require(hub.queued_bytes() == welcome_bytes + hub.output(1).size() &&
                    drain(hub, 2).size() == frames.size() && hub.ready(2), "Exact welcome budget failed");
        } else {
            require(hub.overloaded(2) && hub.must_close(2) && !hub.session_model(2).identity() &&
                    hub.output(1).empty() && hub.output(2).empty() && hub.queued_bytes() == 0,
                    "One-byte-short welcome published a join or queued a partial list");
        }
    }

    const std::string notice(100, 'x');
    const auto notice_bytes = notice.size() + std::string_view("IMSG \n").size();
    limits.output_per_client = welcome_bytes;
    limits.output_total = welcome_bytes + notice_bytes - 1;
    LoginHub hub(limits);
    const auto observer = handshake(hub, 1);
    hub.receive(1, identity(observer, 1, "First"));
    drain(hub, 1);
    const auto joining = handshake(hub, 2);
    const auto recipient = dc24h::users::SessionId::from_value(1);
    require(std::get<dc24h::chat::DispatchReport>(hub.send_hub_message(notice, recipient)).queued == 1,
            "Global welcome limit fixture failed");
    const auto pinned = hub.output_for_write(1);
    hub.receive(2, identity(joining, 2, "Second"));
    require(hub.overloaded(2) && !hub.session_model(2).identity() && hub.output(2).empty() &&
            hub.queued_bytes() == notice_bytes && hub.output_for_write(1).data() == pinned.data(),
            "Global welcome limit touched existing output or registered the joiner");
}

#include "adc_login_tests_roster_and_output.inc"

#include "adc_login_tests_greeting_and_diagnostics.inc"
}
int main() {
    try {
        serialization(); guests(); partial_roster(); live_hublist_totals(); rejection(); output_limits(); welcome_budget();
        updated_roster_limits(); nickname_update_policy();
        snapshot_roster(); nickname_reuse_during_welcome(); late_nickname_reuse_during_welcome(); closing_member(); global_output_pressure();
        presence_reclaims_multiple_backlogs(); localized_greeting_boundary(); command_bot_roster(); inf_diagnostics();
        private_network_diagnostics();
        localized_announcements();
        scheduled_announcement_window();
        announcement_delivery_failures();
        pending_login_uses_current_hub_profile(); welcome_topic_under_queue_pressure();
        hub_failover_publication();
        plain_notice_preference();
        std::cout << "PASS: streamed guest login, queue bounds, registry and INF diagnostics\n";
    }
    catch (const std::exception& error) { std::cerr << "FAIL: " << error.what() << '\n'; return 1; }
}
