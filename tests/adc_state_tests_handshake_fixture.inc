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
