#include "dc24h/adc/sup.hpp"
#include "dc24h/adc/login.hpp"
#include "dc24h/adc/serializer.hpp"

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <new>
#include <stdexcept>
#include <string>
#include <type_traits>

namespace { long fail_after = -1; unsigned faults = 0; }
[[gnu::noinline]] void* operator new(std::size_t n) {
    if (fail_after == 0) { fail_after = -1; ++faults; throw std::bad_alloc(); }
    if (fail_after > 0) { --fail_after; }
    if (auto* p = std::malloc(n ? n : 1)) { return p; }
    throw std::bad_alloc();
}
[[gnu::noinline]] void* operator new[](std::size_t n) { return ::operator new(n); }
[[gnu::noinline]] void operator delete(void* p) noexcept { std::free(p); }
[[gnu::noinline]] void operator delete[](void* p) noexcept { std::free(p); }
[[gnu::noinline]] void operator delete(void* p, std::size_t) noexcept { std::free(p); }
[[gnu::noinline]] void operator delete[](void* p, std::size_t) noexcept { std::free(p); }

namespace {
using namespace dc24h::adc;
constexpr auto in = Direction::from_client;
constexpr auto out = Direction::to_client;
void require(bool value, const char* reason) {
    if (!value) { throw std::runtime_error(reason); }
}
Message parse(std::string_view text) {
    auto result = parse_line(text);
    require(std::holds_alternative<Message>(result), "Invalid test frame");
    return std::get<Message>(std::move(result));
}
void accept(ProtocolConnection& connection, Direction direction, std::string_view text) {
    require(!connection.observe(direction, parse(text)), "Expected accepted protocol event");
}
void support_error(ProtocolConnection& connection, Direction direction, std::string_view text,
                   SupportError expected) {
    const auto phase = connection.state();
    const auto features = connection.support().peer_features();
    const auto hash = connection.support().selected_hash();
    const std::string sid(connection.sid());
    const auto message = parse(text);
    if (direction == out) { require(connection.check_outbound(message) == ProtocolError{expected}, "Wrong SUP preflight error"); }
    require(connection.observe(direction, message) == ProtocolError{expected}, "Wrong SUP error");
    require(connection.state() == phase && connection.sid() == sid &&
            connection.support().peer_features() == features && connection.support().selected_hash() == hash,
            "Rejected SUP mutated connection");
}
void normal(ProtocolConnection& connection) {
    accept(connection, in, "HSUP ADBASE ADTIGR ADTCP4");
    require(connection.support().initial_reply().has_value(), "Reply must exist");
    require(!connection.observe(out, *connection.support().initial_reply()), "Reply must pass state gate");
    accept(connection, out, "ISID ABCD");
    accept(connection, in, "BINF ABCD NIalice");
    require(!connection.approve_identity(IdentityMode::guest), "Fixture identity decision");
    accept(connection, out, "BINF ABCD NIalice");
}
std::string feature(unsigned value) {
    std::string result = "Q000";
    for (unsigned i = 0; i < 3; ++i) {
        result[3 - i] = static_cast<char>('0' + value % 10);
        value /= 10;
    }
    return result;
}

void negotiation_and_reply() {
    SupportNegotiation support;
    require(!support.selected_hash() && !support.initial_reply() && !support.initial_reply_line(), "No early reply");
    require(support.update_peer(parse("HSUP ADTCP4")) == SupportError::invalid_sequence, "No pre-login updates");
    require(!support.accept_initial(parse("HSUP ADTCP4 ADTIGR ADBASE ADX123 ADTIGR")), "Initial SUP");
    require(support.selected_hash() == SessionHash::tiger192, "Only common registered hash must be chosen");
    require(hash_feature(*support.selected_hash()) == "TIGR" && hash_bytes(*support.selected_hash()) == 24,
            "Tiger metadata");
    require(hash_feature(static_cast<SessionHash>(99)).empty() && hash_bytes(static_cast<SessionHash>(99)) == 0,
            "Invalid session hash returned metadata");
    require(support.peer_features() == std::vector<std::string>({"BASE", "TCP4", "TIGR", "X123"}),
            "Canonical owned peer set");
    require(!support.peer_supports("TCP6") && support.peer_supports("X123"), "Peer feature lookup");
    require(support.initial_reply_line() == "ISUP ADBASE ADTIGR\n", "Exact default response");
    const auto reply = *support.initial_reply();
    require(reply.type == MessageType::info && reply.kind == Command::sup && !reply.source && !reply.target &&
            reply.features.empty() && reply.positional_count == 2, "Owned reply layout");
    const auto wire = *support.initial_reply_line();
    require(parse(std::string_view(wire).substr(0, wire.size()-1)).parameters == reply.parameters, "Reply round trip");
    require(support.accept_initial(parse("HSUP ADBASE ADTIGR")) == SupportError::invalid_sequence, "No renegotiation");

    // Local optional features are advertised independently of peer features;
    // peer-only extensions are never echoed into local capabilities.
    SupportNegotiation configured({{"ZLIF", "TIGR", "BASE", "BZIP", "BASE", "AAA0", "C000"}});
    require(!configured.accept_initial(parse("HSUP ADBASE ADTIGR ADUCMD")), "Configured profile");
    require(configured.initial_reply_line() == "ISUP ADBASE ADTIGR ADAAA0 ADBZIP ADC000 ADZLIF\n", "Deterministic local order");
    require(std::get<std::string>(serialize(*configured.initial_reply())) == *configured.initial_reply_line(),
            "ISUP serializer mismatch");
    require(!configured.local_features().empty() && !configured.peer_supports("BZIP"), "Separate advertisements");
    auto owned = *configured.initial_reply();
    owned.parameters.clear();
    require(configured.initial_reply()->parameters.size() == 6, "Reply must not alias negotiation");
    require(configured.accept_initial(parse("ISUP ADBASE ADTIGR")) == SupportError::invalid_message,
            "Malformed replay must report invalid_message");
    SupportNegotiation uninitialized;
    require(uninitialized.update_peer(parse("ISUP ADTCP4")) == SupportError::invalid_message,
            "Malformed pre-login update must report invalid_message");
}

void failures_and_validation() {
    for (const auto& features : std::vector<std::vector<std::string>>{
            {}, {"BASE"}, {"TIGR"}, {"BASE", "TIGR", "bad!"},
            {"BASE", "TIGR", "TOOLONG"}, {"BASE", "TIGR", "1ABC"},
            std::vector<std::string>(129, "BASE")}) {
        bool failed = false;
        try { const SupportNegotiation invalid(SupportPolicy{features}); }
        catch (const std::invalid_argument&) { failed = true; }
        require(failed, "Invalid local policy accepted");
    }
    ProtocolConnection connection;
    for (const auto* line : {"HSUP ADTIGR", "HSUP RMTIGR", "HSUP ADBASE RMBASE ADTIGR"}) {
        support_error(connection, in, line, SupportError::missing_base);
    }
    for (const auto* line : {"HSUP ADBASE", "HSUP ADBASE ADXXXX", "HSUP ADBASE ADTIGR RMTIGR"}) {
        support_error(connection, in, line, SupportError::no_common_hash);
    }
    for (const auto* line : {"ISUP ADBASE ADTIGR", "CSUP ADBASE ADTIGR", "BSUP ABCD ADBASE ADTIGR"}) {
        support_error(connection, in, line, SupportError::invalid_message);
    }
    require(connection.observe(out, parse("ISID ABCD")) == ProtocolError{StateError::invalid_sequence},
            "Rejected negotiation must not approve state");
    require(support_status_code(SupportError::missing_base) == "245" &&
            support_status_code(SupportError::no_common_hash) == "247" &&
            support_status_code(SupportError::feature_limit) == "240", "Fixed status codes");

    const auto valid = parse("HSUP ADBASE ADTIGR");
    for (unsigned mode = 0; mode < 9; ++mode) {
        auto bad = valid;
        switch (mode) {
        case 0: bad.command = "INF"; break;
        case 1: bad.kind = Command::inf; break;
        case 2: bad.source = "ABCD"; break;
        case 3: bad.target = "ABCD"; break;
        case 4: bad.features.push_back({true, "TCP4"}); break;
        case 5: bad.parameters = {"ADBASE", "ADTIGR", "XXTCP4"}; break;
        case 6: bad.parameters.clear(); break;
        case 7: bad.positional_count = 1; break;
        default: bad.parameters.push_back("ADbad!"); break;
        }
        SupportNegotiation standalone;
        require(standalone.accept_initial(bad) == SupportError::invalid_message, "Hand-built SUP guard");
        require(!standalone.selected_hash() && standalone.peer_features().empty(), "Bad input retained data");
    }
    auto too_many = valid;
    too_many.parameters.resize(129, "ADBASE");
    SupportNegotiation standalone;
    require(standalone.accept_initial(too_many) == SupportError::invalid_message, "Token budget guard");
    accept(connection, in, "HSUP ADBASE ADTIGR"); // Error recovery with no prior mutation.
}

void updates_and_budgets() {
    SupportPolicy largest_policy;
    std::string largest_initial = "HSUP ADBASE ADTIGR";
    for (unsigned i = 0; i < 126; ++i) {
        largest_policy.features.push_back(feature(i));
        largest_initial += " AD" + feature(i);
    }
    SupportNegotiation largest(std::move(largest_policy));
    require(!largest.accept_initial(parse(largest_initial)), "Exact initial/local feature bound");
    const auto line = *largest.initial_reply_line();
    require(line.size() <= max_frame_bytes && line.back() == '\n' &&
            parse(std::string_view(line).substr(0, line.size()-1)).parameters.size() == max_parameters,
            "Largest response must fit one parsed SUP frame");
    ProtocolConnection connection;
    normal(connection);
    accept(connection, in, "HSUP ADTCP6 RMTCP4 ADTCP6 RMX123 ADX123 RMX123");
    require(connection.support().peer_features() == std::vector<std::string>({"BASE", "TCP6", "TIGR"}),
            "Ordered idempotent AD/RM updates");
    accept(connection, in, "HSUP RMBASE ADBASE RMTIGR ADTIGR");
    require(connection.support().selected_hash() == SessionHash::tiger192, "Net no-op keeps session hash");
    support_error(connection, in, "HSUP ADUCMD RMBASE", SupportError::missing_base);
    support_error(connection, in, "HSUP ADUCMD RMTIGR", SupportError::session_hash_removed);
    require(!connection.support().peer_supports("UCMD"), "Failed update leaked partial changes");
    support_error(connection, out, "ISUP ADUCMD", SupportError::local_update_unsupported);

    ProtocolConnection bounded;
    normal(bounded);
    accept(bounded, in, "HSUP RMTCP4");
    std::string updates = "HSUP";
    for (unsigned i = 0; i < 126; ++i) { updates += " AD" + feature(i); }
    accept(bounded, in, updates);
    require(bounded.support().peer_features().size() == max_support_features, "Exact cumulative limit");
    accept(bounded, in, "HSUP ADQ000"); // Duplicate does not consume capacity.
    support_error(bounded, in, "HSUP ADQ999", SupportError::feature_limit);
    support_error(bounded, in, "HSUP ADQ999 RMQ000", SupportError::feature_limit);
    accept(bounded, in, "HSUP RMQ000 ADQ999"); // Remove first frees capacity.
    require(!bounded.support().peer_supports("Q000") && bounded.support().peer_supports("Q999"), "Slot reuse");
    const auto snapshot = bounded.support().peer_features();
    auto malformed = parse("HSUP RMQ001");
    malformed.parameters.push_back("BAD");
    require(bounded.observe(in, malformed) == ProtocolError{SupportError::invalid_message}, "Invalid final token");
    require(bounded.support().peer_features() == snapshot, "Invalid update must roll back removal");
    auto over_then_bad = parse("HSUP ADQ998");
    over_then_bad.parameters.push_back("BAD");
    require(bounded.observe(in, over_then_bad) == ProtocolError{SupportError::invalid_message},
            "Malformed token after capacity check must report invalid_message");
    require(bounded.support().peer_features() == snapshot, "Malformed over-cap update mutated peer features");
    auto bad_positional = parse("HSUP RMQ001");
    bad_positional.positional_count = 0;
    require(bounded.observe(in, bad_positional) == ProtocolError{SupportError::invalid_message},
            "Mismatched positional_count must be rejected");
    require(bounded.support().peer_features() == snapshot, "Bad positional_count mutated peer features");
    require(bounded.check_outbound(parse("HSUP ADUCMD")) == ProtocolError{StateError::invalid_type} &&
            bounded.observe(out, parse("HSUP ADUCMD")) == ProtocolError{StateError::invalid_type},
            "Wrong-type outbound SUP in NORMAL must report invalid_type");
}

void state_composition() {
    ProtocolConnection connection;
    support_error(connection, out, "ISUP ADBASE ADTIGR", SupportError::reply_mismatch);
    accept(connection, in, "HSUP ADBASE ADTIGR ADX123");
    require(connection.state() == ConnectionState::protocol, "Negotiation is not completed output");
    require(connection.observe(in, parse("BINF ABCD NIearly")) == ProtocolError{StateError::invalid_state},
            "Early INF bypass");
    support_error(connection, in, "HSUP ADBASE ADTIGR", SupportError::invalid_sequence);
    support_error(connection, in, "ISUP ADBASE ADTIGR", SupportError::invalid_message);
    for (const char* text : {"ISUP ADTIGR ADBASE", "ISUP ADBASE", "ISUP ADBASE ADTIGR ADX123", "HSUP ADBASE ADTIGR"}) {
        support_error(connection, out, text, SupportError::reply_mismatch);
    }
    auto wrong_positional_reply = *connection.support().initial_reply();
    wrong_positional_reply.positional_count = 1;
    require(connection.check_outbound(wrong_positional_reply) == ProtocolError{SupportError::reply_mismatch} &&
            connection.observe(out, wrong_positional_reply) == ProtocolError{SupportError::reply_mismatch},
            "Mismatched ISUP positional_count accepted");
    accept(connection, out, "ISUP ADBASE ADTIGR");
    require(connection.state() == ConnectionState::protocol, "Still waiting for SID send");
    require(connection.observe(out, parse("ISUP ADBASE ADTIGR")) == ProtocolError{StateError::invalid_sequence},
            "Repeated ISUP");
    accept(connection, out, "ISID ABCD");
    require(connection.state() == ConnectionState::identify, "Ordered SID transition");
    require(connection.observe(in, parse("HSUP ADTCP6")) == ProtocolError{StateError::invalid_state},
            "No SUP update in IDENTIFY");
    support_error(connection, in, "ISUP ADBASE ADTIGR", SupportError::invalid_message);
    require(connection.check_outbound(parse("ISUP ADBASE ADTIGR")) == ProtocolError{StateError::invalid_state} &&
            connection.observe(out, parse("ISUP ADBASE ADTIGR")) == ProtocolError{StateError::invalid_state},
            "No outbound ISUP in IDENTIFY");
    require(connection.check_outbound(parse("HSUP ADBASE ADTIGR")) == ProtocolError{StateError::invalid_type} &&
            connection.observe(out, parse("HSUP ADBASE ADTIGR")) == ProtocolError{StateError::invalid_type},
            "Wrong-type outbound SUP in IDENTIFY");
    accept(connection, in, "BINF ABCD NIregistered");
    require(!connection.approve_identity(IdentityMode::password_required), "Password path approval");
    require(connection.observe(in, parse("HSUP ADTCP6")) == ProtocolError{StateError::invalid_state},
            "No SUP update in VERIFY");
    support_error(connection, in, "CSUP ADBASE ADTIGR", SupportError::invalid_message);
    require(connection.check_outbound(parse("HSUP ADTCP6")) == ProtocolError{StateError::invalid_type},
            "Wrong-type outbound SUP in VERIFY");
    accept(connection, out, "IGPA challenge");
    accept(connection, in, "HPAS response");
    require(!connection.approve_password(), "Password outcome");
    require(connection.state() == ConnectionState::synchronizing, "Must enter SYNCHRONIZING");
    require(connection.observe(in, parse("HSUP ADTCP6")) == ProtocolError{StateError::invalid_state},
            "No SUP update in SYNCHRONIZING");
    support_error(connection, in, "BSUP ABCD ADBASE ADTIGR", SupportError::invalid_message);
    require(connection.check_outbound(parse("ISUP ADBASE ADTIGR")) == ProtocolError{StateError::invalid_state} &&
            connection.check_outbound(parse("HSUP ADBASE ADTIGR")) == ProtocolError{StateError::invalid_type},
            "Outbound SUP checks in SYNCHRONIZING");
    accept(connection, out, "BINF ABCD NIregistered");
    accept(connection, in, "HSUP ADTCP6");
    require(connection.observe(in, parse("BMSG EFGH spoof")) == ProtocolError{StateError::wrong_source},
            "Composition must preserve source gate");
    accept(connection, out, "ISTA 245 Required\\sfeature\\smissing FCBASE");
    require(connection.state() == ConnectionState::closing, "Fatal ISTA must enter CLOSING");
    require(connection.observe(in, parse("HSUP ADTCP4")) == ProtocolError{StateError::disconnected} &&
            connection.check_outbound(parse("ISUP ADTCP4")) == ProtocolError{StateError::disconnected} &&
            connection.observe(out, parse("ISUP ADTCP4")) == ProtocolError{StateError::disconnected} &&
            connection.keepalive() == StateError::disconnected, "Closing SUP gate");
    require(connection.observe(out, parse("IQUI EFGH")) == ProtocolError{StateError::wrong_target},
            "Foreign QUI during closing");
    accept(connection, out, "IQUI ABCD");
    require(connection.observe(in, parse("HSUP ADTCP4")) == ProtocolError{StateError::disconnected}, "Closed SUP");
    require(connection.keepalive() == StateError::disconnected, "Closed keepalive");
    require(connection.approve_identity(IdentityMode::guest) == StateError::disconnected, "Closed approval");
    ProtocolConnection other;
    require(!other.support().selected_hash() && other.support().peer_features().empty(), "Instance isolation");
    normal(other);
    require(!other.support().peer_supports("X123"), "Features must not leak across sessions");
}

void allocation_faults() {
    const auto initial = parse("HSUP ADBASE ADTIGR ADTCP4 ADUDP4 ADUCMD");
    for (long step = 0; step < 32; ++step) {
        ProtocolConnection connection;
        faults = 0;
        bool threw = false;
        try {
            fail_after = step;
            require(!connection.observe(in, initial), "Initial SUP fault probe");
            fail_after = -1;
        } catch (const std::bad_alloc&) {
            fail_after = -1;
            threw = true;
            require(connection.state() == ConnectionState::protocol &&
                    !connection.support().selected_hash() &&
                    connection.support().peer_features().empty(),
                    "Initial SUP bad_alloc mutated connection");
        }
        if (!threw) { break; }
    }
    ProtocolConnection live;
    normal(live);
    const auto before = live.support().peer_features();
    const auto update = parse("HSUP ADTCP6 ADUDP4 ADUCMD ADZLIF");
    for (long step = 0; step < 32; ++step) {
        faults = 0;
        bool threw = false;
        try {
            fail_after = step;
            require(!live.observe(in, update), "Update SUP fault probe");
            fail_after = -1;
        } catch (const std::bad_alloc&) {
            fail_after = -1;
            threw = true;
            require(live.state() == ConnectionState::normal &&
                    live.support().peer_features() == before &&
                    live.support().selected_hash() == SessionHash::tiger192,
                    "Update SUP bad_alloc mutated connection");
            continue;
        }
        if (!threw) { break; }
    }
    // LoginHub isolates SUP receive and completion allocation faults to the offending peer.
    for (long step = 0; step < 48; ++step) {
        LoginHub hub;
        hub.connect(1, "127.0.0.1");
        hub.connect(2, "127.0.0.1");
        hub.receive(1, parse("HSUP ADBASE ADTIGR"));
        fail_after = step;
        hub.receive(2, initial);
        fail_after = -1;
        if (!hub.must_close(2) && !hub.output_for_write(2).empty()) {
            const auto sup = hub.output_for_write(2);
            fail_after = 0;
            (void)hub.consume(2, sup.size());
            fail_after = -1;
        }
        require(!hub.must_close(1) && hub.output_for_write(1) == "ISUP ADBASE ADTIGR\n",
                "SUP bad_alloc on one peer affected another peer");
        hub.disconnect(2, false);
        hub.disconnect(1, false);
        require(hub.queued_bytes() == 0, "SUP fault left queued bytes");
    }
    fail_after = -1;
}

void every_stream_split() {
    const std::string wire = "HSUP ADX123 RMX123 ADBASE ADTIGR\nHSUP ADTCP4\n";
    for (std::size_t split = 0; split <= wire.size(); ++split) {
        ProtocolConnection connection;
        StreamDecoder decoder;
        unsigned count = 0;
        const auto sink = [&](ParseResult result) {
            require(std::holds_alternative<Message>(result), "SUP stream must parse");
            if (count++ == 0) { require(!connection.observe(in, std::get<Message>(result)), "Initial stream SUP"); }
            else { require(connection.observe(in, std::get<Message>(result)) ==
                           ProtocolError{SupportError::invalid_sequence}, "Pipelined SUP replay"); }
        };
        decoder.feed(std::string_view(wire).substr(0, split), sink);
        decoder.feed(std::string_view(wire).substr(split), sink);
        require(count == 2 && !decoder.finish() && !connection.support().peer_supports("TCP4") &&
                connection.support().peer_features() == std::vector<std::string>({"BASE", "TIGR"}), "Split invariance");
    }
}

// Isolated ncdc fixture bridge driven by tests/ncdc_sup_test.cpp (C++20/OpenSSL);
// this is not a production Network adapter or an identity validation service.
void ncdc_transcript() {
    std::string initial;
    require(static_cast<bool>(std::getline(std::cin, initial)), "Missing client SUP");
    ProtocolConnection connection;
    accept(connection, in, initial);
    const auto hash = connection.support().selected_hash();
    require(hash == SessionHash::tiger192 && connection.support().peer_supports("BASE") &&
            connection.support().peer_supports("TIGR"), "ncdc SUP did not select Tiger");
    std::cout << *connection.support().initial_reply_line() << "ISID ABCD\n" << std::flush;
    std::string completion;
    require(static_cast<bool>(std::getline(std::cin, completion)) && completion == "SENT", "Missing send completion");
    const auto reply = *connection.support().initial_reply();
    require(!connection.check_outbound(reply) && !connection.observe(out, reply), "Committed ISUP");
    accept(connection, out, "ISID ABCD");
    std::string inf;
    require(static_cast<bool>(std::getline(std::cin, inf)), "Missing ncdc INF");
    const auto message = parse(inf);
    require(message.kind == Command::inf && message.type == MessageType::broadcast, "Expected ncdc BINF");
    require(!connection.observe(in, message), "ncdc INF rejected by state");
    for (const auto name : {"ID", "PD"}) {
        const auto field = std::find_if(message.parameters.begin(), message.parameters.end(), [name](const auto& token) {
            const auto parsed = parse_named_parameter(token);
            return parsed && parsed->name == name && parsed->value.size() == 39;
        });
        require(field != message.parameters.end(), "ncdc Tiger field shape");
    }
    require(connection.state() == ConnectionState::identify, "No implicit identity approval");
    connection.disconnect();
    std::cout << "IDENTIFY " << hash_feature(*hash) << ' ' << hash_bytes(*hash) << '\n' << std::flush;
}
} // namespace

int main(int argc, char** argv) {
    static_assert(!std::is_copy_constructible_v<ProtocolConnection>);
    static_assert(!std::is_move_constructible_v<ProtocolConnection>);
    try {
        if (argc == 2 && std::string_view(argv[1]) == "--ncdc-transcript") { ncdc_transcript(); return 0; }
        require(argc == 1, "Unexpected test arguments");
        negotiation_and_reply();
        failures_and_validation();
        updates_and_budgets();
        state_composition();
        every_stream_split();
        allocation_faults();
        std::cout << "PASS: SUP negotiation, Tiger selection, atomic updates, budgets and state integration\n";
    } catch (const std::exception& error) {
        fail_after = -1;
        std::cerr << "FAIL: " << error.what() << '\n';
        return 1;
    }
}
