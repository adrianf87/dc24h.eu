#include "dc24h/adc/state.hpp"

#include <array>
#include <iostream>
#include <stdexcept>
#include <string>
#include <type_traits>

namespace {
using namespace dc24h::adc;
constexpr auto in = Direction::from_client;
constexpr auto out = Direction::to_client;

void require(bool value, const char* reason) {
    if (!value) { throw std::runtime_error(reason); }
}
Message parse(std::string_view text) {
    auto result = parse_line(text);
    require(std::holds_alternative<Message>(result), "Test fixture must parse");
    return std::get<Message>(std::move(result));
}
void accept(ConnectionStateMachine& machine, Direction direction, std::string_view text) {
    const auto message = parse(text);
    const auto previous = machine.state();
    const std::string sid(machine.sid());
    require(!machine.check(direction, message) && !machine.check(direction, message), "Preflight rejected a valid frame");
    if (direction == out) {
        require(!machine.check_outbound(message), "Outbound preflight rejected a valid frame");
    }
    require(machine.state() == previous && machine.sid() == sid, "Preflight changed state/SID");
    require(!machine.observe(direction, message), "Expected accepted message");
}
void reject(ConnectionStateMachine& machine, Direction direction, std::string_view text,
            StateError error) {
    const auto previous = machine.state();
    const std::string sid(machine.sid());
    const auto message = parse(text);
    require(machine.check(direction, message) == error, "Unexpected preflight error");
    if (direction == out) { require(machine.check_outbound(message) == error, "Unexpected preflight error"); }
    require(machine.observe(direction, message) == error, "Unexpected rejection reason");
    require(machine.state() == previous && machine.sid() == sid, "Rejection changed state/SID");
}
void identify(ConnectionStateMachine& machine) {
    accept(machine, in, "HSUP ADBASE ADTIGR");
    require(!machine.approve_protocol(), "Validated negotiation must be approved");
    accept(machine, out, "ISUP ADBASE ADTIGR");
    require(machine.state() == ConnectionState::protocol, "ISUP alone must not advance");
    accept(machine, out, "ISID ABCD");
    require(machine.state() == ConnectionState::identify && machine.sid() == "ABCD", "SID transition");
}
void normal(ConnectionStateMachine& machine) {
    identify(machine);
    accept(machine, in, "BINF ABCD IDTEST PDprivate NIalice");
    require(!machine.approve_identity(IdentityMode::guest), "Guest approval");
    accept(machine, out, "BINF ABCD NIalice");
}

void complete_sync(ConnectionStateMachine& machine, std::string_view nickname) {
    require(machine.state() == ConnectionState::synchronizing, "Approval bypassed synchronization");
    accept(machine, out, "IINF CT32");
    accept(machine, out, "BINF EFGH NIother");
    for (const auto* wire : {"BINF ABCD DEearly", "BMSG ABCD early", "BSCH ABCD ANearly", "HSUP ADTCP4"}) {
        reject(machine, in, wire, StateError::invalid_state);
    }
    reject(machine, out, "IMSG early", StateError::invalid_state);
    accept(machine, out, "BINF ABCD NI" + std::string(nickname));
    require(machine.state() == ConnectionState::normal, "Own INF did not complete synchronization");
    accept(machine, in, "BMSG ABCD hello");
}

void guest_and_password() {
    ConnectionStateMachine guest;
    identify(guest);
    accept(guest, out, "IINF CT32 NIdc24h.eu");
    reject(guest, out, "BINF ABCD NIalice", StateError::invalid_sequence);
    require(guest.approve_identity(IdentityMode::guest) == StateError::invalid_sequence,
            "Cannot approve without INF");
    accept(guest, in, "BINF ABCD IDTEST PDprivate NIalice");
    require(guest.state() == ConnectionState::identify, "Parsed INF is not validation");
    reject(guest, in, "BINF ABCD NIreplay", StateError::invalid_sequence);
    reject(guest, in, "BMSG ABCD premature", StateError::invalid_state);
    require(!guest.approve_identity(IdentityMode::guest), "Guest approval");
    complete_sync(guest, "alice");
    accept(guest, in, "BINF ABCD DEupdated");
    require(guest.approve_identity(IdentityMode::guest) == StateError::invalid_state, "No approval replay");

    ConnectionStateMachine registered;
    identify(registered);
    accept(registered, in, "BINF ABCD NIregistered");
    require(!registered.approve_identity(IdentityMode::password_required), "Registered approval");
    require(registered.state() == ConnectionState::verify, "Registered must enter VERIFY");
    require(registered.approve_password() == StateError::invalid_sequence, "Cannot approve before PAS");
    reject(registered, in, "HPAS secret", StateError::invalid_sequence);
    accept(registered, out, "IGPA challenge");
    reject(registered, out, "IGPA replay", StateError::invalid_sequence);
    require(registered.approve_password() == StateError::invalid_sequence, "GPA is not PAS");
    accept(registered, in, "HPAS secret");
    require(registered.state() == ConnectionState::verify, "Parsed PAS is not authentication");
    reject(registered, in, "HPAS replay", StateError::invalid_sequence);
    reject(registered, in, "BMSG ABCD premature", StateError::invalid_state);
    require(!registered.approve_password(), "Validated password approval");
    complete_sync(registered, "registered");
}

void handshake_order() {
    ConnectionStateMachine machine;
    require(machine.state() == ConnectionState::protocol && machine.sid().empty(), "Initial state");
    require(machine.approve_protocol() == StateError::invalid_sequence, "No SUP to approve");
    reject(machine, out, "ISUP ADBASE", StateError::invalid_sequence);
    reject(machine, out, "ISID ABCD", StateError::invalid_sequence);
    reject(machine, in, "BINF ABCD NIalice", StateError::invalid_state);
    reject(machine, in, "HPAS private", StateError::invalid_state);
    reject(machine, in, "ISID ABCD", StateError::invalid_type);
    accept(machine, in, "HSUP ADBASE ADTIGR");
    reject(machine, in, "HSUP ADBASE", StateError::invalid_sequence);
    reject(machine, out, "ISUP ADBASE", StateError::invalid_sequence);
    require(!machine.approve_protocol(), "Negotiation approval");
    require(machine.approve_protocol() == StateError::invalid_sequence, "No approval replay");
    reject(machine, out, "ISID ABCD", StateError::invalid_sequence);
    accept(machine, out, "ISUP ADBASE ADTIGR");
    reject(machine, out, "ISUP ADBASE", StateError::invalid_sequence);
    accept(machine, out, "ISID ABCD");
    reject(machine, out, "ISID EFGH", StateError::invalid_state);
    reject(machine, in, "HSUP ADBASE", StateError::invalid_state);
    require(machine.approve_protocol() == StateError::invalid_state, "No backwards approval");
    auto forged = parse("BINF ABCD NIalice");
    forged.command = "MSG";
    require(machine.observe(in, forged) == StateError::invalid_message, "Kind/name mismatch");
    forged = parse("ISID EFGH");
    forged.parameters.clear();
    ConnectionStateMachine separate;
    accept(separate, in, "HSUP ADBASE");
    require(!separate.approve_protocol(), "Separate protocol approval");
    accept(separate, out, "ISUP ADBASE");
    require(separate.observe(out, forged) == StateError::invalid_message, "Missing SID guard");
    forged.parameters = {"bad"};
    require(separate.observe(out, forged) == StateError::invalid_message, "Invalid SID guard");
    accept(separate, out, "ISID EFGH");
    require(machine.sid() == "ABCD" && separate.sid() == "EFGH", "Per-connection isolation");
}

// Exercise the complete parser header alphabet against the hub command profile.
struct Fixture {
    std::string_view command, arguments, incoming_types, outgoing_types;
    unsigned states;
};
constexpr unsigned protocol = 1, identifying = 2, verifying = 4, syncing = 8, active = 16;
constexpr std::array fixtures{
    Fixture{"STA", "100 ok", "BDEFH", "BDEFI", protocol | identifying | verifying | syncing | active},
    Fixture{"SUP", "ADBASE", "H", "I", protocol | active},
    Fixture{"SID", "ABCD", "", "I", protocol},
    Fixture{"INF", "NIalice", "B", "BI", identifying | syncing | active},
    Fixture{"MSG", "text", "BDEFH", "BDEFI", active},
    Fixture{"SCH", "ANfile", "BDEF", "BDEF", active},
    Fixture{"RES", "FNfile", "BDEF", "BDEF", active},
    Fixture{"CTM", "ADC/1.0 1511 token", "BDEF", "BDEF", active},
    Fixture{"RCM", "ADC/1.0 token", "BDEF", "BDEF", active},
    Fixture{"GPA", "challenge", "", "I", verifying},
    Fixture{"PAS", "secret", "H", "", verifying},
    Fixture{"QUI", "EFGH", "", "I", identifying | verifying | syncing | active},
    Fixture{"GET", "file / 0 1", "", "", 0},
    Fixture{"GFI", "file /", "", "", 0},
    Fixture{"SND", "file / 0 1", "", "", 0},
    Fixture{"XYZ", "opaque", "", "", 0}
};
std::string wire_for(const Fixture& fixture, Direction direction, char type) {
    std::string wire(1, type);
    wire += fixture.command;
    if (std::string_view("BDEF").find(type) != std::string_view::npos) {
        wire += direction == in ? " ABCD" : " EFGH";
    }
    if (type == 'D' || type == 'E') { wire += direction == in ? " EFGH" : " ABCD"; }
    if (type == 'F') { wire += " +TCP4-UDP4"; }
    if (type == 'U') { wire += ' '; wire.append(39, 'A'); }
    wire += ' ';
    wire += fixture.arguments;
    return wire;
}

StateResult expected_error(const Fixture& fixture, unsigned phase, Direction direction, char type) {
    if (fixture.states == 0) { return StateError::unsupported_command; }
    const auto types = direction == in ? fixture.incoming_types : fixture.outgoing_types;
    if (types.find(type) == types.npos) { return StateError::invalid_type; }
    if ((fixture.states & phase) == 0 || (phase == syncing && fixture.command == "INF" && direction == in)) {
        return StateError::invalid_state;
    }
    if (fixture.command == "STA" && phase != active && std::string_view("BDEF").find(type) != types.npos) {
        if (phase == protocol && direction == in) { return StateError::wrong_source; }
        return StateError::invalid_type;
    }
    if (phase == identifying && fixture.command == "INF" && direction == out && type == 'B') {
        return StateError::invalid_sequence;
    }
    return std::nullopt;
}

void prepare_matrix_peer(ConnectionStateMachine& machine, unsigned phase, Direction direction, Command command) {
    if (phase != protocol) { identify(machine); }
    if (phase == verifying || phase == syncing || phase == active) {
        accept(machine, in, "BINF ABCD NIalice");
        require(!machine.approve_identity(phase == verifying ? IdentityMode::password_required :
                                         IdentityMode::guest), "Matrix approval");
    }
    if (phase == active) { accept(machine, out, "BINF ABCD NIalice"); }
    if (phase == protocol && direction == out && (command == Command::sup || command == Command::sid)) {
        accept(machine, in, "HSUP ADBASE");
        require(!machine.approve_protocol(), "Matrix protocol approval");
        if (command == Command::sid) { accept(machine, out, "ISUP ADBASE"); }
    }
    if (phase == verifying && direction == in && command == Command::pas) {
        accept(machine, out, "IGPA challenge");
    }
}

void command_matrix() {
    for (const unsigned phase : {protocol, identifying, verifying, syncing, active}) {
        for (const auto direction : {in, out}) {
            for (const auto& fixture : fixtures) {
                for (const char type : std::string_view("BCDEFHIU")) {
                    const auto wire = wire_for(fixture, direction, type);
                    const auto message = parse(wire);
                    ConnectionStateMachine machine;
                    prepare_matrix_peer(machine, phase, direction, message.kind);
                    const auto expected = expected_error(fixture, phase, direction, type);
                    const auto old_state = machine.state();
                    const std::string old_sid(machine.sid());
                    if (machine.check(direction, message) != expected ||
                        (direction == out && machine.check_outbound(message) != expected)) {
                        throw std::runtime_error("Matrix preflight mismatch for " + wire + ", phase " + std::to_string(phase));
                    }
                    require(machine.state() == old_state && machine.sid() == old_sid, "Matrix preflight mutated state");
                    if (machine.observe(direction, message) != expected) {
                        throw std::runtime_error("Matrix observation mismatch for " + wire + ", phase " + std::to_string(phase));
                    }
                    if (expected) {
                        require(machine.state() == old_state && machine.sid() == old_sid, "Matrix rejection mutated state");
                    }
                }
            }
        }
    }
}

void sources_and_transports() {
    ConnectionStateMachine machine;
    normal(machine);
    for (const char* text : {"BMSG EFGH spoof", "DMSG EFGH ABCD spoof", "EMSG EFGH ABCD spoof",
                             "FSCH EFGH +TCP4 ANfile", "BINF EFGH NIspoof"}) {
        reject(machine, in, text, StateError::wrong_source);
    }
    for (const char* text : {"BMSG ABCD hi", "DMSG ABCD EFGH hi", "EMSG ABCD EFGH hi",
                             "FSCH ABCD +TCP4 ANfile", "HSUP ADTCP4", "HSUP RMTCP4"}) {
        accept(machine, in, text);
    }
    for (const char* text : {"CMSG hi", "UMSG AAAA hi", "IMSG hi", "ISUP ADBASE", "IQUI ABCD"}) {
        reject(machine, in, text, StateError::invalid_type);
    }
    reject(machine, in, "HGET file / 0 8", StateError::unsupported_command);
    reject(machine, in, "HXYZ PDprivate", StateError::unsupported_command);
    // The syntax parser still preserves unknown extensions; policy does not execute them.
    require(parse("HXYZ PDprivate").kind == Command::unknown, "Opaque parser extensions preserved");
    accept(machine, out, "BMSG EFGH from_other_user");
    reject(machine, out, "DMSG ABCD EFGH wrong_recipient", StateError::wrong_target);
    reject(machine, out, "EMSG EFGH IJKL wrong_recipient", StateError::wrong_target);
    accept(machine, out, "DMSG EFGH ABCD direct");
    accept(machine, out, "EMSG EFGH ABCD target");
    accept(machine, out, "EMSG ABCD EFGH echo");
    accept(machine, in, "ESTA ABCD EFGH 241 Unsupported");
    accept(machine, out, "DSTA EFGH ABCD 241 Unsupported");
    require(machine.state() == ConnectionState::normal, "Forwarded fatal STA must not close observer");
}

void closure_and_keepalive() {
    for (unsigned phase = 0; phase != 5; ++phase) {
        ConnectionStateMachine machine;
        if (phase > 0) { identify(machine); }
        if (phase > 1) {
            accept(machine, in, "BINF ABCD NIalice");
            require(!machine.approve_identity(phase == 2 ? IdentityMode::password_required :
                                             IdentityMode::guest), "Closure approval");
        }
        if (phase == 4) { accept(machine, out, "BINF ABCD NIalice"); }
        const auto previous = machine.state();
        require(!machine.keepalive() && machine.state() == previous, "Keepalive changed phase");
        accept(machine, in, "HSTA 100 recoverable");
        accept(machine, out, "ISTA 000 success");
        require(machine.state() == previous, "Status must not promote login");
        if (phase > 0) {
            accept(machine, out, "IQUI EFGH");
            require(machine.state() == previous, "Other-user QUI closed this client");
            accept(machine, out, "ISTA 299 closing");
            require(machine.state() == ConnectionState::closing, "Fatal status skipped terminal IQUI");
            reject(machine, out, "IQUI EFGH", StateError::wrong_target);
            reject(machine, out, "ISTA 000 trailing", StateError::disconnected);
            accept(machine, out, "IQUI ABCD");
        } else { accept(machine, out, "ISTA 211 Hub\\sfull"); }
        require(machine.state() == ConnectionState::disconnected, "Terminal response");
        machine.disconnect();
        require(machine.keepalive() == StateError::disconnected, "Closed keepalive");
        require(machine.approve_protocol() == StateError::disconnected, "Closed protocol approval");
        require(machine.approve_identity(IdentityMode::guest) == StateError::disconnected, "Closed identity approval");
        require(machine.approve_password() == StateError::disconnected, "Closed password approval");
        for (const auto& fixture : fixtures) {
            reject(machine, in, wire_for(fixture, in, 'H'), StateError::disconnected);
            reject(machine, out, wire_for(fixture, out, 'I'), StateError::disconnected);
        }
    }
    ConnectionStateMachine failed_auth;
    identify(failed_auth);
    accept(failed_auth, in, "BINF ABCD NIalice");
    require(!failed_auth.approve_identity(IdentityMode::password_required), "Failed auth setup");
    accept(failed_auth, out, "IGPA challenge");
    accept(failed_auth, in, "HPAS wrong");
    failed_auth.disconnect(); // Authentication rejection never invokes approval.
    require(failed_auth.approve_password() == StateError::disconnected, "Failed auth remains closed");
    ConnectionStateMachine eof;
    eof.disconnect();
    require(eof.state() == ConnectionState::disconnected, "EOF before login");
}

void stream_order() {
    // A pipelined early INF cannot skip the server's SUP/SID send boundary.
    ConnectionStateMachine machine;
    StreamDecoder decoder;
    unsigned accepted = 0, rejected = 0, invalid = 0;
    const auto sink = [&](ParseResult result) {
        if (const auto* message = std::get_if<Message>(&result)) {
            if (machine.observe(in, *message)) { ++rejected; } else { ++accepted; }
        } else if (std::holds_alternative<ParseError>(result)) { ++invalid; }
        else { require(!machine.keepalive(), "Live stream keepalive"); }
    };
    decoder.feed("HSUP ADBASE ADTIGR\nBINF ABCD NIearly\nHPAS secret\n\nHMSG\n", sink);
    require(accepted == 1 && rejected == 2 && invalid == 1, "Pipelined login bypass");
    require(machine.state() == ConnectionState::protocol, "No implicit transition");
    require(!machine.approve_protocol(), "Stream protocol approval");
    accept(machine, out, "ISUP ADBASE ADTIGR");
    accept(machine, out, "ISID ABCD");
    const std::string frame = "BINF ABCD NIzażółć PDprivate\n";
    for (const char byte : frame) { decoder.feed(std::string_view(&byte, 1), sink); }
    require(accepted == 2 && machine.state() == ConnectionState::identify, "Fragmented INF needs approval");
    require(!machine.approve_identity(IdentityMode::guest), "Stream identity approval");
    accept(machine, out, "BINF ABCD NIzażółć");
    decoder.feed("BMSG EFGH spoof\nBMSG ABCD hello\n", sink);
    require(accepted == 3 && rejected == 3 && !decoder.finish(), "Stream source enforcement/recovery");
}
} // namespace

int main() {
    static_assert(!std::is_copy_constructible_v<ConnectionStateMachine>);
    static_assert(!std::is_move_constructible_v<ConnectionStateMachine>);
    try {
        guest_and_password();
        handshake_order();
        command_matrix();
        sources_and_transports();
        closure_and_keepalive();
        stream_order();
        std::cout << "PASS: hub state transitions, command matrix, approvals, sources, terminal and stream order\n";
    } catch (const std::exception& error) {
        std::cerr << "FAIL: " << error.what() << '\n';
        return 1;
    }
}
