#include "dc24h/adc/login.hpp"
#include "dc24h/adc/identity_hash.hpp"
#include "dc24h/adc/serializer.hpp"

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

void updated_roster_limits() {
    LoginLimits limits;
    limits.output_per_client = 256;
    limits.welcome_text.reset();
    LoginHub hub(limits);
    const auto sid = handshake(hub, 1);
    hub.receive(1, identity(sid, 1, "Owner"));
    const auto original = drain(hub, 1);
    require(hub.ready(1) && original.size() == 2, "Roster limit fixture failed");
    const auto observer = handshake(hub, 2);
    hub.receive(2, identity(observer, 2, "Observer"));
    drain(hub, 2);
    drain(hub, 1);
    require(hub.ready(2), "Observer could not complete its initial roster");

    // The full roster entry fits exactly after escaping its new field.
    const auto padding = limits.output_per_client - original.back().size() - 3;
    std::string email;
    for (std::size_t n = 0; n < padding / 2; ++n) { email += R"(\s)"; }
    if (padding % 2 != 0) { email += 'x'; }
    const auto delta = "BINF " + sid + " EM" + email;
    hub.receive(1, parse(delta));
    require(drain(hub, 1) == std::vector<std::string>{delta + '\n'}, "Exactly fitting INF was rejected");
    require(drain(hub, 2) == std::vector<std::string>{delta + '\n'}, "Observer missed the fitting INF delta");

    const auto joining = handshake(hub, 3);
    hub.receive(3, identity(joining, 3, "Joining"));
    require(hub.overloaded(3) && hub.output(3).empty() && hub.users() == 2,
            "A single fitting INF left room for an oversized welcome");

    hub.receive(1, parse(delta + 'x'));
    const auto* model = hub.sessions().find(*dc24h::users::SessionId::from_value(1));
    require(hub.overloaded(1) && hub.must_close(1) && hub.output(2).empty() && model && model->user() &&
            model->user()->profile().data().email.size() == padding / 2 + padding % 2,
            "Over-limit roster entry committed or reached an observer");
    hub.disconnect(1);
    require(drain(hub, 2) == std::vector<std::string>{"IQUI " + sid + '\n'}, "Roster departure was not published");
}

void nickname_update_policy() {
    using namespace std::chrono_literals;
    LoginHub hub;
    const auto owner = handshake(hub, 1);
    const auto guest = handshake(hub, 2);
    hub.receive(1, identity(owner, 1, "Owner"));
    drain(hub, 1);
    hub.receive(2, identity(guest, 2, "Guest"));
    drain(hub, 2);
    drain(hub, 1);
    const auto now = dc24h::chat::FloodClock::now();
    hub.receive(2, parse("BINF " + guest + " NIOwner SS-1"), now);
    const auto invalid = drain(hub, 2);
    require(invalid.size() == 2 && invalid.front().starts_with("ISTA 243 ") && invalid.front().ends_with(" FBSS\n"),
            "Nickname policy took precedence over invalid metadata");
    hub.disconnect(2);
    drain(hub, 1);

    const auto replacement = handshake(hub, 3);
    hub.receive(3, identity(replacement, 3, "Guest"));
    drain(hub, 3);
    drain(hub, 1);
    for (unsigned index = 0; index < 8; ++index) {
        hub.receive(3, parse("BINF " + replacement + " SS" + std::to_string(index)), now);
    }
    drain(hub, 3);
    drain(hub, 1);
    const auto rename = parse("BINF " + replacement + " NIOwner");
    hub.receive(3, rename, now);
    const auto denied = drain(hub, 3);
    require(denied.size() == 1 && denied.front().starts_with("ISTA 100 ") && hub.ready(3) && hub.output(1).empty(),
            "Throttled rename reached nickname policy");
    hub.receive(3, rename, now + 250ms);
    const auto duplicate = drain(hub, 3);
    require(duplicate.size() == 2 && duplicate.front().starts_with("ISTA 222 ") && hub.output(1).empty(),
            "Admitted rename lost duplicate-nickname handling");
}

void snapshot_roster() {
    LoginLimits limits;
    limits.output_per_client = 4096;
    limits.welcome_text.reset();
    LoginHub hub(limits);
    const auto late = handshake(hub, 1);
    std::vector<std::string> sids;
    for (LoginHub::Id id = 2; id <= 8; ++id) {
        sids.push_back(handshake(hub, id));
        auto info = identity(sids.back(), static_cast<unsigned>(id), "User" + std::to_string(id));
        info.parameters[4] = "DE" + std::string(72, 'x');
        hub.receive(id, info);
        for (LoginHub::Id observer = 2; observer <= id; ++observer) { drain(hub, observer); }
        require(hub.ready(id), "Roster fixture login failed");
    }

    const auto joining = handshake(hub, 9);
    hub.receive(9, identity(joining, 9, "Joining"));
    const auto hub_info = hub.output_for_write(9);
    require(hub_info.starts_with("IINF ") && !hub.consume(9, hub_info.size()), "Hub INF ended synchronization");
    const auto staged = hub.output_for_write(9);
    require(staged.starts_with("BINF " + sids[0] + " "), "First roster entry is missing");
    const auto* address = staged.data();
    const std::string original(staged);
    hub.receive(2, parse("BINF " + sids[0] + " DEStaged"));
    hub.receive(4, parse("BINF " + sids[2] + " DELive"));
    hub.disconnect(3);
    hub.receive(1, identity(late, 1, "Late"));
    require(hub.output_for_write(9).data() == address && hub.output(9) == original,
            "Presence update changed the staged write");

    std::vector<std::string> lines;
    for (auto frame = hub.output_for_write(9); !frame.empty(); frame = hub.output_for_write(9)) {
        require(hub.queued_bytes() <= limits.output_total, "Roster exceeded the aggregate queue cap");
        lines.emplace_back(frame);
        const bool own = lines.back().starts_with("BINF " + joining + " ");
        require(hub.consume(9, frame.size()) == own, "Only the final own INF can finish synchronization");
    }
    require(hub.ready(9) && lines.size() == 12, "Snapshot or subsequent presence events were lost");
    for (std::size_t index = 0; index < sids.size(); ++index) {
        require(lines[index].starts_with("BINF " + sids[index] + " ") &&
                lines[index].find(" DE" + std::string(72, 'x')) != std::string::npos,
                "Initial entries changed after admission or went out of order");
    }
    require(lines[7].starts_with("BINF " + joining + " ") &&
        lines[8] == "BINF " + sids[0] + " DEStaged\n" && lines[9] == "BINF " + sids[2] + " DELive\n" &&
        lines[10] == "IQUI " + sids[1] + "\n" && lines[11].starts_with("BINF " + late + " "),
        "Presence updates did not follow the snapshot in FIFO order");
    drain(hub, 1);
    require(hub.ready(1), "Concurrent admission did not finish");
}

void nickname_reuse_during_welcome() {
    for (const bool disconnect : {false, true}) {
        LoginLimits limits;
        limits.welcome_text.reset();
        LoginHub hub(limits);
        const auto first = handshake(hub, 1);
        hub.receive(1, identity(first, 1, "Original"));
        drain(hub, 1);
        const auto second = handshake(hub, 2);
        hub.receive(2, identity(second, 2, "Second"));
        drain(hub, 2);
        drain(hub, 1);

        const auto joining = handshake(hub, 3);
        hub.receive(3, identity(joining, 3, "Joining"));
        require(!hub.consume(3, hub.output_for_write(3).size()), "Hub INF ended synchronization");
        const auto staged = hub.output_for_write(3);
        require(staged.starts_with("BINF " + first + " ") && staged.find(" NIOriginal") != staged.npos,
                "First roster entry is missing");
        const auto* remaining_data = staged.data() + 1;
        const std::string original(staged);
        require(!hub.consume(3, 1), "Partial roster entry ended synchronization");

        std::string release;
        if (disconnect) {
            hub.disconnect(1);
            release = "IQUI " + first + '\n';
        } else {
            release = "BINF " + first + " NIRenamed\n";
            hub.receive(1, parse(std::string_view(release).substr(0, release.size() - 1)));
        }
        hub.receive(2, parse("BINF " + second + " NIOriginal"));
        const auto remaining = hub.output_for_write(3);
        require(remaining.data() == remaining_data && remaining == std::string_view(original).substr(1),
                "Nickname reuse changed a partially written roster entry");
        require(!hub.consume(3, remaining.size()), "Roster entry ended synchronization");
        const auto frames = drain(hub, 3);
        require(hub.ready(3) && frames.size() == 4 &&
                frames[0].starts_with("BINF " + second + " ") && frames[0].find(" NISecond") != frames[0].npos &&
                frames[1].starts_with("BINF " + joining + " ") && frames[2] == release &&
                frames[3] == "BINF " + second + " NIOriginal\n",
                "Welcome published a reused nickname before releasing its previous owner");
    }
}

void late_nickname_reuse_during_welcome() {
    LoginLimits limits;
    limits.welcome_text.reset();
    limits.hub_profile.topic = "Old topic";
    LoginHub hub(limits);
    const auto first = handshake(hub, 1);
    hub.receive(1, identity(first, 1, "First"));
    drain(hub, 1);
    const auto second = handshake(hub, 2);
    hub.receive(2, identity(second, 2, "Second"));
    drain(hub, 2);
    drain(hub, 1);
    const auto joining = handshake(hub, 3);
    hub.receive(3, identity(joining, 3, "Joining"));
    require(!hub.consume(3, hub.output_for_write(3).size()), "Hub INF ended synchronization");

    const auto late = handshake(hub, 4);
    hub.receive(4, identity(late, 4, "Original"));
    drain(hub, 4);
    auto profile = limits.hub_profile;
    profile.name = "Renamed";
    profile.topic = "New topic";
    hub.update_hub_profile(profile);
    hub.receive(4, parse("BINF " + late + " NIRenamed"));
    hub.receive(2, parse("BINF " + second + " NIOriginal"));

    const auto frames = drain(hub, 3);
    require(hub.ready(3) && frames.size() == 8 && frames[0].starts_with("BINF " + first + " ") &&
            frames[1].starts_with("BINF " + second + " ") && frames[1].find(" NISecond") != frames[1].npos &&
            frames[2].starts_with("BINF " + joining + " ") &&
            frames[3].starts_with("BINF " + late + " ") && frames[3].find(" NIOriginal") != frames[3].npos &&
            frames[4].starts_with("IINF CT32 NIRenamed ") && frames[5] == "IMSG Topic:\\sNew\\stopic\n" &&
            frames[6] == "BINF " + late + " NIRenamed\n" && frames[7] == "BINF " + second + " NIOriginal\n",
            "Welcome reordered a live profile update or sent the previous topic");
}

void welcome_topic_under_queue_pressure() {
    LoginLimits limits;
    limits.welcome_text.reset();
    limits.hub_profile.topic = "Old topic";
    limits.output_per_client = limits.output_total = 512;
    LoginHub hub(limits);
    const auto observer = handshake(hub, 1);
    hub.receive(1, identity(observer, 1, "Observer"));
    drain(hub, 1);
    const auto joining = handshake(hub, 2);
    hub.receive(2, identity(joining, 2, "Joining"));
    drain(hub, 1);
    auto profile = limits.hub_profile;
    profile.topic = "Intermediate topic";
    hub.update_hub_profile(profile);
    require(drain(hub, 1) == std::vector<std::string>{"IMSG Topic:\\sIntermediate\\stopic\n"},
            "The intermediate topic did not enter the live queue");
    require(hub.queued_bytes() + 6 < limits.output_total, "Welcome already filled the hub queue");
    const auto backlog = hub.send_hub_message(std::string(limits.output_total - hub.queued_bytes() - 6, 'x'),
        dc24h::users::SessionId::from_value(1));
    require(std::get<dc24h::chat::DispatchReport>(backlog).queued == 1 && hub.queued_bytes() == limits.output_total,
            "Topic pressure fixture failed");

    profile.topic = "New topic";
    hub.update_hub_profile(profile);
    require(drain(hub, 1).size() == 1, "Topic unexpectedly fit in a full queue");
    const auto welcome = drain(hub, 2);
    require(hub.ready(2) && welcome.size() == 5 && welcome[3] == "IMSG Topic:\\sIntermediate\\stopic\n" &&
            welcome[4] == "IMSG Topic:\\sNew\\stopic\n", "Welcome reordered two live topic changes under queue pressure");
}

void closing_member() {
    LoginLimits limits;
    limits.welcome_text.reset();
    LoginHub hub(limits);
    const auto joining = handshake(hub, 1); // Older session ID, later admission.
    const auto closing = handshake(hub, 2);
    hub.receive(2, identity(closing, 2, "Closing"));
    drain(hub, 2);
    const auto observer = handshake(hub, 3);
    hub.receive(3, identity(observer, 3, "Observer"));
    drain(hub, 3);
    drain(hub, 2);

    hub.close(2, CloseReason::idle_timeout);
    hub.receive(1, identity(joining, 1, "Joining"));
    hub.disconnect(2);
    const auto frames = drain(hub, 1);
    require(hub.ready(1) && frames.size() == 3 && frames[1].starts_with("BINF " + observer + " ") &&
            frames.back().starts_with("BINF " + joining + " "), "Closing user appeared in a later roster or sent it a quit");
    const auto observed = drain(hub, 3);
    require(observed.size() == 2 && observed[0].starts_with("BINF " + joining + " ") &&
            observed[1] == "IQUI " + closing + "\n", "Existing observer missed the departure");
}

void global_output_pressure() {
    LoginLimits limits;
    limits.output_per_client = 640;
    limits.output_total = 640;
    limits.welcome_text.reset();
    LoginHub hub(limits);
    const auto first = handshake(hub, 1);
    const auto second = handshake(hub, 2);
    const auto third = handshake(hub, 3);
    hub.receive(1, identity(first, 1, "First"));
    drain(hub, 1);
    hub.receive(2, identity(second, 2, "Second"));
    drain(hub, 2);
    hub.receive(3, identity(third, 3, "Third"));
    for (LoginHub::Id id = 1; id <= 3; ++id) {
        drain(hub, id);
        require(hub.ready(id), "Pressure fixture login failed");
    }
    const auto congested = dc24h::users::SessionId::from_value(2);
    const auto healthy = dc24h::users::SessionId::from_value(3);
    const auto queued = std::get<dc24h::chat::DispatchReport>(hub.send_hub_message(std::string(628, 'x'), congested));
    const auto refused = std::get<dc24h::chat::DispatchReport>(hub.send_hub_message("Optional notice", healthy));
    require(queued.queued == 1 && refused.queued == 0 && hub.ready(3) && hub.output(3).empty(),
            "Aggregate pressure on ordinary output closed a healthy recipient");
    hub.receive(1, parse("BINF " + first + " DEUpdated"));
    require(hub.overloaded(2) && hub.must_close(2) && hub.ready(1) && hub.ready(3) &&
            hub.queued_bytes() <= limits.output_total, "Presence overflow did not reclaim the congested queue");
    hub.disconnect(2);
    for (const auto id : {1U, 3U}) {
        require(drain(hub, id) == std::vector<std::string>{"BINF " + first + " DEUpdated\n", "IQUI " + second + "\n"},
                "Presence update and departure did not reach a healthy client in order");
    }
    hub.disconnect(1, false);
    hub.disconnect(3, false);
    require(hub.queued_bytes() == 0, "Aggregate output accounting leaked");
}

void presence_reclaims_multiple_backlogs() {
    LoginLimits limits;
    limits.output_per_client = limits.output_total = 1024;
    limits.welcome_text.reset();
    LoginHub hub(limits);
    const auto first = handshake(hub, 1);
    hub.receive(1, identity(first, 1, "First"));
    const auto second = handshake(hub, 2);
    hub.receive(2, identity(second, 2, "Second"));
    const auto third = handshake(hub, 3);
    hub.receive(3, identity(third, 3, "Third"));
    for (const auto id : {1U, 2U, 3U}) {
        drain(hub, id);
        require(hub.ready(id), "Pressure fixture login failed");
    }
    const auto queue = [&](LoginHub::Id id, std::size_t length) {
        const auto result = hub.send_hub_message(std::string(length, 'x'), dc24h::users::SessionId::from_value(id));
        require(std::get<dc24h::chat::DispatchReport>(result).queued == 1, "Fixture notice did not fit");
    };
    queue(1, 194);
    queue(2, 294);
    queue(3, 344);
    const auto pinned = hub.output_for_write(1);
    const auto update = "BINF " + first + " DE" + std::string(550, 'x');
    hub.receive(1, parse(update));
    require(hub.ready(1) && hub.overloaded(2) && hub.overloaded(3) && hub.queued_bytes() <= limits.output_total,
            "Required presence did not reclaim the two larger backlogs");
    require(hub.output_for_write(1).data() == pinned.data(), "Reclamation moved a surviving peer's pinned output");
    require(drain(hub, 1) == std::vector<std::string>{"IMSG " + std::string(194, 'x') + '\n', update + '\n'},
            "The surviving peer missed a queued frame");
}

void command_bot_roster() {
    LoginLimits limits;
    limits.output_per_client = 512;
    limits.output_total = 512;
    limits.command_bot = true;
    limits.welcome_text.reset();
    LoginHub hub(limits);
    const auto first = handshake(hub, 1);
    hub.receive(1, identity(first, 1, "First"));
    drain(hub, 1);

    const auto second = handshake(hub, 2);
    hub.receive(2, identity(second, 2, "Second"));
    drain(hub, 1);
    auto profile = limits.hub_profile;
    profile.bot_nickname = "UpdatedBot";
    hub.update_hub_profile(profile);
    hub.poll_command_bot();
    require(drain(hub, 1) == std::vector<std::string>{"BINF 7777 NIUpdatedBot\n"},
            "An online user missed the bot rename");
    for (const auto& prefix : {std::string("IINF "), "BINF " + first + " "}) {
        const auto frame = hub.output_for_write(2);
        require(frame.starts_with(prefix) && !hub.consume(2, frame.size()), "Welcome roster lost an earlier entry");
    }
    const auto staged = hub.output_for_write(2);
    require(staged.starts_with("BINF 7777 ID") && staged.find(" NIdc24h.eu ") != std::string_view::npos,
            "Welcome roster did not keep the snapshotted bot nickname");
    profile.bot_nickname = "StagedBot";
    hub.update_hub_profile(profile);
    hub.poll_command_bot();
    require(hub.output_for_write(2).data() == staged.data(), "Bot rename moved a staged welcome frame");
    require(drain(hub, 1) == std::vector<std::string>{"BINF 7777 NIStagedBot\n"},
            "An online user missed the staged bot rename");
    const auto roster = drain(hub, 2);
    require(hub.ready(2) && roster.size() == 4 && roster[0].find(" NIdc24h.eu ") != std::string::npos &&
            roster[1].starts_with("BINF " + second + " ") && roster[2] == "BINF 7777 NIUpdatedBot\n" &&
            roster[3] == "BINF 7777 NIStagedBot\n",
            "Bot renames duplicated the roster or crossed the own-INF boundary");

    profile.name = "SharedHub";
    profile.bot_description = "Shared description";
    hub.update_hub_profile(profile);
    hub.poll_command_bot();
    const auto check_shared = [&](std::string_view expected) {
        const auto first_frame = hub.output_for_write(1);
        const auto second_frame = hub.output_for_write(2);
        require(first_frame.starts_with(expected) && first_frame == second_frame &&
                first_frame.data() == second_frame.data(), "Live profile update encoded the same frame per recipient");
        const auto queued = hub.queued_bytes();
        hub.consume(1, first_frame.size());
        hub.consume(2, second_frame.size());
        require(hub.queued_bytes() == queued - first_frame.size() - second_frame.size(),
                "Live profile update was not charged per recipient");
    };
    check_shared("IINF CT32 NISharedHub ");
    check_shared("BINF 7777 DEShared\\sdescription\n");

    const auto congested = dc24h::users::SessionId::from_value(2);
    const auto backlog = hub.send_hub_message(std::string(500, 'x'), congested);
    require(std::get<dc24h::chat::DispatchReport>(backlog).queued == 1, "Bot pressure fixture failed");
    profile.bot_nickname = "RenamedBot";
    hub.update_hub_profile(profile);
    hub.poll_command_bot();
    require(hub.overloaded(2) && hub.ready(1) && hub.queued_bytes() <= limits.output_total &&
            drain(hub, 1) == std::vector<std::string>{"BINF 7777 NIRenamedBot\n"},
            "Aggregate queue pressure left an online client with a stale bot nickname");
}

void pending_login_uses_current_hub_profile() {
    LoginLimits limits;
    dc24h::hublist::Settings listing;
    listing.enabled = true;
    limits.hublist = std::make_shared<const dc24h::hublist::Settings>(listing);
    limits.hub_profile.name = "OriginalHub";
    limits.welcome_text.reset();
    LoginHub hub(limits);

    hub.connect(1, "127.0.0.1");
    hub.receive(1, parse("HSUP ADBASE ADTIGR ADPING"));
    const auto intro = drain(hub, 1);
    require(intro.size() == 3 && intro[0] == "ISUP ADBASE ADTIGR ADPING\n" &&
            intro[1].starts_with("ISID ") && intro[2].starts_with("IINF CT32 NIOriginalHub "),
            "Expected early hub information for ADPING");
    const auto sid = intro[1].substr(5, 4);

    auto profile = limits.hub_profile;
    profile.name = "RenamedHub";
    profile.description = "Updated";
    hub.update_hub_profile(profile);
    hub.receive(1, identity(sid, 1, "Guest"));
    const auto welcome = drain(hub, 1);
    require(hub.ready(1) && welcome.size() == 2 && welcome[0] == "IINF CT32 NIRenamedHub DEUpdated\n" &&
            welcome[1].starts_with("BINF " + sid + ' '), "Guest kept stale hub information after login");
}

void localized_greeting_boundary() {
    LoginLimits limits;
    limits.hub_profile.name = "Café";
    auto language = std::make_shared<dc24h::hub::LanguagePack>();
    // Both the translation and the nickname are NFC. Their concatenation is not.
    language->messages.emplace(dc24h::chat::default_welcome_message, "Welcome <user-login>\u0301 to <hub-name>");
    limits.hub_profile.language_pack = std::move(language);
    LoginHub hub(limits);
    const auto sid = handshake(hub, 1);
    hub.receive(1, identity(sid, 1, "Zoe"));
    const auto lines = drain(hub, 1);
    require(hub.ready(1) && lines.size() == 7 && lines[1].starts_with("BINF " + sid) &&
            lines[2] == "IMSG Welcome\\sZoe\\sto\\sCafé\n" &&
            lines[3].starts_with("IMSG Software:") && lines.back().starts_with("IMSG Share:"),
            "An invalid rendered translation should fall back to the default greeting");
}

void inf_diagnostics() {
    LoginHub hub;
    const auto expect = [&](LoginHub::Id id, std::string_view code, std::string_view field) {
        const auto frames = drain(hub, id);
        require(frames.size() == 2 && frames.back().starts_with("IQUI "), "INF diagnostic lost terminal ordering");
        const auto status = parse(std::string_view(frames.front()).substr(0, frames.front().size() - 1));
        require(status.kind == Command::sta && status.parameters.size() == 3 &&
                status.parameters[0] == code && status.parameters[2] == field, "Wrong INF status or diagnostic field");
        hub.disconnect(id, false);
    };
    const auto missing = handshake(hub, 1);
    hub.receive(1, parse("BINF " + missing + " NIMissing"));
    expect(1, "243", "FMID");

    const auto invalid = handshake(hub, 2);
    auto invalid_info = identity(invalid, 2, "Guest");
    invalid_info.parameters.push_back("U4unknown");
    hub.receive(2, invalid_info);
    expect(2, "243", "FBU4");

    const auto mapped = handshake(hub, 3, "::ffff:127.0.0.1");
    auto mapped_info = identity(mapped, 3, "Mapped");
    mapped_info.parameters[3] = "I4127.0.0.2";
    hub.receive(3, mapped_info);
    expect(3, "246", "I4127.0.0.1");

    const auto v6 = handshake(hub, 4, "2001:0DB8:0:0:0:0:0:1");
    auto v6_info = identity(v6, 4, "IPv6");
    v6_info.parameters[3] = "I6::";
    hub.receive(4, v6_info);
    drain(hub, 4);
    require(hub.ready(4), "IPv6 login fixture failed");
    hub.receive(4, parse("BINF " + v6 + " I62001:db8::2"));
    expect(4, "246", "I62001:db8::1");
}
}
int main() {
    try {
        serialization(); guests(); partial_roster(); live_hublist_totals(); rejection(); output_limits(); welcome_budget();
        updated_roster_limits(); nickname_update_policy();
        snapshot_roster(); nickname_reuse_during_welcome(); late_nickname_reuse_during_welcome(); closing_member(); global_output_pressure();
        presence_reclaims_multiple_backlogs(); localized_greeting_boundary(); command_bot_roster(); inf_diagnostics();
        pending_login_uses_current_hub_profile(); welcome_topic_under_queue_pressure();
        std::cout << "PASS: streamed guest login, queue bounds, registry and INF diagnostics\n";
    }
    catch (const std::exception& error) { std::cerr << "FAIL: " << error.what() << '\n'; return 1; }
}
