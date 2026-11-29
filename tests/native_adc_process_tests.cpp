// True C++ process integration coverage for the old adc_process_tests.py.
// Creates a real hub process and sends ADC frames over loopback TCP.
#include "native_hub_fixture.hpp"
#include <array>
#include <functional>
#include <iostream>
#include <regex>
#include <string>
#include <string_view>
#include <tuple>

namespace {
using native_hub::Process;
using native_hub::require;

void check_counters(const Process& hub, int frames, int unknown, int invalid, int keepalives) {
    std::smatch matched;
    const std::regex expression(
        R"(ADC stopped; frames=(\d+) unknown_commands=(\d+) invalid_frames=(\d+) keepalives=(\d+))");
    require(std::regex_search(hub.log(), matched, expression), "ADC parser shutdown counters missing");
    const auto actual = std::tuple(std::stoi(matched[1].str()), std::stoi(matched[2].str()),
                                   std::stoi(matched[3].str()), std::stoi(matched[4].str()));
    require(actual == std::tuple(frames, unknown, invalid, keepalives),
            "ADC parser counters do not match accepted/rejected frames");
}

void send_and_finish(Process& hub, std::string_view wire) {
    auto peer = hub.connect();
    peer.send(wire);
    peer.shutdown_write();
    (void)peer.drain();
}

void fragmented_and_coalesced_frames(const std::string& binary) {
    Process hub(binary);
    auto peer = hub.connect();
    for (char byte : std::string_view("HSUP ADBASE ADTIGR\n"))
        peer.send(std::string_view(&byte, 1));
    require(peer.read_line() == "ISUP ADBASE ADTIGR", "SUP server support list changed");
    require(peer.read_line().starts_with("ISID "), "SID assignment missing");
    peer.send("HZ99 extension\n\nBMSG ABC2 Cześć\\s😀\n");
    peer.shutdown_write();
    (void)peer.drain();
    hub.stop();
    check_counters(hub, 3, 1, 0, 1);
}

void invalid_frames_are_ignored(const std::string& binary) {
    Process hub(binary);
    send_and_finish(hub, std::string("BMSG BAD text\nHMSG invalid\\q\nHMSG ") +
                               std::string(1, char(0xff)) + "\nHSUP ADBASE\n");
    hub.stop();
    check_counters(hub, 1, 0, 3, 0);
}

void base_argument_and_extension_recovery(const std::string& binary) {
    Process hub(binary);
    send_and_finish(hub,
        "HSUP\nBINF ABC2 lowerPRIVATEFIELD\nCGET file /a 1e3 -1\n"
        "HSUP ADBASE\nBINF ABC2 NIJoanna DE NI\n"
        "DMSG ABC2 XYZ7 NIpositional PMABC2\nHZ99 lower a 1Xfuture\n\n");
    hub.stop();
    check_counters(hub, 4, 1, 3, 1);
    require(hub.log().find("PRIVATEFIELD") == std::string::npos,
            "Sensitive parser field leaked to diagnostic log");
}

void independent_buffers_and_partial_eof(const std::string& binary) {
    Process hub(binary);
    auto first = hub.connect(), second = hub.connect();
    first.send("HSUP AD");
    second.send("BASE\nHSUP ADBASE\n");
    first.send("BASE\nHMSG incomplete");
    for (auto* peer : {&first, &second}) {
        peer->shutdown_write();
        (void)peer->drain();
    }
    hub.stop();
    check_counters(hub, 2, 0, 2, 0);
}

void oversized_input_recovers_and_isolates(const std::string& binary) {
    Process hub(binary);
    auto attacker = hub.connect();
    attacker.send(std::string(20000, 'x'));
    send_and_finish(hub, "HSUP ADBASE\n");
    attacker.send("\nHSUP ADBASE\n");
    attacker.shutdown_write();
    (void)attacker.drain();
    hub.stop();
    check_counters(hub, 2, 0, 1, 0);
}

void sensitive_parameters_never_enter_logs(const std::string& binary) {
    Process hub(binary);
    send_and_finish(hub, "HPAS SECRETHASH\nBINF ABC2 PDPRIVATEID NIprivate\\nnick\n"
                         "HMSG INVALIDSECRET\\q\n");
    hub.stop(SIGINT);
    check_counters(hub, 2, 0, 1, 0);
    for (std::string_view secret : {"SECRETHASH", "PRIVATEID", "private", "INVALIDSECRET"})
        require(hub.log().find(secret) == std::string::npos,
                "Sensitive ADC authentication or payload value entered log");
}

struct Case { std::string_view name; void (*run)(const std::string&); };
constexpr Case cases[] = {
    {"test_fragmented_and_coalesced_frames", fragmented_and_coalesced_frames},
    {"test_invalid_frames_are_ignored_and_stream_recovers", invalid_frames_are_ignored},
    {"test_base_argument_syntax_and_extension_recovery", base_argument_and_extension_recovery},
    {"test_independent_client_buffers_and_partial_eof", independent_buffers_and_partial_eof},
    {"test_oversize_input_resynchronizes_without_affecting_other_clients", oversized_input_recovers_and_isolates},
    {"test_sensitive_parameters_never_enter_logs", sensitive_parameters_never_enter_logs},
};
static_assert(std::size(cases) == 6);
} // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "Usage: native_adc_process_tests BUILT_DC24H\n";
        return 2;
    }
    unsigned failures = 0;
    for (const auto& test : cases) {
        try {
            test.run(argv[1]);
            std::cout << "PASS adc.process." << test.name << '\n';
        } catch (const std::exception& error) {
            ++failures;
            std::cerr << "FAIL adc.process." << test.name << ": " << error.what() << '\n';
        }
    }
    std::cout << "Native ADC process: " << (std::size(cases) - failures)
              << '/' << std::size(cases) << " passed\n";
    return failures ? 1 : 0;
}
