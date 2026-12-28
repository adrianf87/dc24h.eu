#include "dc24h/adc/presence_flood.hpp"
#include "dc24h/adc/login.hpp"
#include "dc24h/adc/identity_hash.hpp"

#include <chrono>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
using namespace dc24h;
using namespace std::chrono_literals;
void require(bool value, const char* reason) { if (!value) { throw std::runtime_error(reason); } }
void buckets() {
    const auto start = adc::PresenceClock::time_point{};
    adc::PresenceGuard guard;
    for (std::uint32_t index = 0; index < adc::presence_update_burst; ++index) {
        require(guard.admit(start).allowed, "Initial burst missing");
    }
    require(guard.admit(start) == adc::PresenceDecision{false, true}, "First denial did not notify");
    require(guard.admit(start) == adc::PresenceDecision{false, false}, "Repeated denial was not silent");
    require(!guard.admit(start + 250ms - 1ns).allowed, "Fractional refill minted a token early");
    require(guard.admit(start + 250ms).allowed, "One second of rate did not return one update");
    const auto still = guard.admit(start + 250ms);
    require(still == adc::PresenceDecision{false, false}, "Success reset the notice window");
    adc::PresenceGuard recovered;
    for (std::uint32_t index = 0; index < adc::presence_update_burst; ++index) { require(recovered.admit(start).allowed, "Second burst missing"); }
    require(recovered.admit(start) == adc::PresenceDecision{false, true}, "Second guard did not empty");
    for (std::uint32_t index = 0; index < adc::presence_updates_per_second; ++index) {
        require(recovered.admit(start + 1s).allowed, "One second did not refill the configured rate");
    }
    const auto notice = recovered.admit(start + 1s);
    require(notice == adc::PresenceDecision{false, true}, "Notice did not return after one second");
    require(recovered.admit(start) == adc::PresenceDecision{false, false}, "Backwards clock minted credit or a notice");
    adc::PresenceGuard extremes;
    require(extremes.admit(adc::PresenceClock::time_point::min()).allowed, "Minimum clock rejected a full bucket");
    for (std::uint32_t index = 1; index < adc::presence_update_burst; ++index) {
        require(extremes.admit(adc::PresenceClock::time_point::min()).allowed, "Minimum clock burst truncated");
    }
    require(!extremes.admit(adc::PresenceClock::time_point::min()).allowed, "Minimum clock did not exhaust");
    require(extremes.admit(adc::PresenceClock::time_point::max()).allowed, "Maximum clock did not saturate the bucket");
}
adc::Message parse(std::string_view value) { return std::get<adc::Message>(adc::parse_line(value)); }
std::string drain(adc::LoginHub& hub, std::uint64_t owner) {
    std::string result;
    while (!hub.output(owner).empty() && !hub.must_close(owner)) {
        const std::string wire(hub.output(owner));
        result += wire;
        hub.consume(owner, wire.size());
    }
    return result;
}
std::string join(adc::LoginHub& hub, std::uint64_t owner) {
    hub.connect(owner, "127.0.0.1");
    hub.receive(owner, parse("HSUP ADBASE ADTIGR"));
    hub.consume(owner, hub.output(owner).size());
    const std::string sid(hub.output(owner).substr(5, 4));
    hub.consume(owner, hub.output(owner).size());
    adc::TigerDigest pid{};
    pid[0] = static_cast<std::uint8_t>(owner);
    hub.receive(owner, parse("BINF " + sid + " NIUser" + std::to_string(owner) + " ID" + adc::tiger_base32(*adc::tiger192(pid)) + " PD" + adc::tiger_base32(pid)));
    (void)drain(hub, owner);
    return sid;
}
void live_adapter() {
    adc::LoginLimits limits;
    limits.anti_flood = chat::FloodLimits{};
    adc::LoginHub hub(limits);
    const auto owner = join(hub, 1);
    const auto observer = join(hub, 2);
    (void)drain(hub, 1);
    const auto now = adc::PresenceClock::time_point{};
    for (int index = 0; index < 8; ++index) {
        const auto frame = "BINF " + owner + " SS" + std::to_string(index);
        hub.receive(1, parse(frame), now);
        require(drain(hub, 1) == frame + "\n" && drain(hub, 2) == frame + "\n", "Public presence delta lost");
    }
    hub.receive(1, parse("BINF " + owner + " SS8"), now);
    require(drain(hub, 1) == "ISTA 100 Presence\\supdate\\srate\\slimit\\sexceeded FCBINF\n" && hub.output(2).empty() && hub.ready(1),
        "Denied presence update was applied, relayed or closed the session");
    hub.receive(1, parse("BINF " + owner + " SS9"), now);
    require(hub.output(1).empty() && hub.output(2).empty(), "Repeated presence denial amplified output");
    hub.receive(1, parse("BMSG " + owner + " ValidAfterSyntax"), now);
    require(drain(hub, 1) == "BMSG " + owner + " ValidAfterSyntax\n" && drain(hub, 2) == "BMSG " + owner + " ValidAfterSyntax\n",
        "Chat budget was tied to the presence bucket");
    hub.receive(1, parse("BINF " + owner + " SS10"), now + 1s);
    require(drain(hub, 1) == "BINF " + owner + " SS10\n" && drain(hub, 2) == "BINF " + owner + " SS10\n", "Refill could not resume presence");
}

void command_gate_precedes_presence_limit() {
    adc::LoginHub hub;
    const auto owner = join(hub, 1);
    const auto now = adc::PresenceClock::time_point{};
    for (std::uint32_t index = 0; index < adc::presence_update_burst; ++index) {
        hub.receive(1, parse("BINF " + owner + " SS" + std::to_string(index)), now);
        (void)drain(hub, 1);
    }
    hub.receive(1, parse("HINF DEInvalidType"), now);
    require(hub.closing(1), "Invalid INF type must close the session even when the presence bucket is empty");
    const auto terminal = drain(hub, 1);
    require(terminal.starts_with("ISTA 243 "), "Invalid INF type must receive an INF status");
    require(terminal.find("\nIQUI " + owner + " ") != std::string::npos, "Invalid INF type must receive its own quit");
    require(hub.must_close(1), "Invalid INF type left a closing session with pending output");
}

void notice_respects_output_budget() {
    adc::LoginLimits limits;
    limits.output_per_client = 512;
    adc::LoginHub hub(limits);
    const auto sid = join(hub, 1);
    const auto now = adc::PresenceClock::time_point{};
    for (std::uint32_t index = 0; index < adc::presence_update_burst; ++index) {
        hub.receive(1, parse("BINF " + sid + " SS" + std::to_string(index)), now);
        (void)drain(hub, 1);
    }

    const auto prefix = "BMSG " + sid + " ";
    const auto chat = prefix + std::string(limits.output_per_client - prefix.size() - 1, 'x');
    hub.receive(1, parse(chat), now);
    require(hub.output(1).size() == limits.output_per_client, "Chat did not fill the output queue");
    hub.receive(1, parse("BINF " + sid + " SS8"), now);
    require(hub.ready(1) && !hub.closing(1) && !hub.must_close(1), "A dropped presence notice closed the session");
    require(drain(hub, 1) == chat + "\n", "Presence denial altered pending output");

    const auto update = "BINF " + sid + " SS9";
    hub.receive(1, parse(update), now + 250ms);
    require(drain(hub, 1) == update + "\n", "Presence did not resume after draining output");
}
}
int main() {
    try {
        buckets();
        live_adapter();
        command_gate_precedes_presence_limit();
        notice_respects_output_budget();
        std::cout << "PASS: presence burst, one notice per second, no disconnect, independent chat\n";
    } catch (const std::exception& error) {
        std::cerr << "FAIL: " << error.what() << '\n';
        return 1;
    }
}
