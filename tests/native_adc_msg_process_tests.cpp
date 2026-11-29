// Real TCP/TLS integration for ADC MSG validity, privacy and routing rules.
// Replaces the former Python adc_msg_process_tests process fixture in full.
#include "native_adc_peer_fixture.hpp"
#include <array>
#include <iostream>
#include <string>
#include <string_view>

namespace {
using native_adc::Hub;
using native_adc::Peer;
using native_adc::TlsContext;
using native_hub::require;

void valid_frames_and_syntax_recovery(const std::string& binary) {
    Hub hub(binary);
    TlsContext tls(hub.certificate());
    for (bool encrypted : {false, true}) {
        Peer peer(hub.process(), tls, encrypted);
        peer.login(std::string("CodecUser") + (encrypted ? "1" : "0"), encrypted ? 2 : 1);
        const std::string text = "PrivateŻółw\\s😀\\nline\\\\path";
        const std::array<std::pair<std::string, std::string>, 5> messages{{
            {"BMSG " + peer.sid, ""},
            {"HMSG", " ME0"},
            {"DMSG " + peer.sid + " ZZZZ", " PM" + peer.sid},
            {"EMSG " + peer.sid + " ZZZZ", " PMDDDD ME1"},
            {"FMSG " + peer.sid + " +BASE-TCP4", " XXfuture XXagain"}
        }};
        for (const auto& [prefix, tail] : messages) {
            const std::string wire = prefix + " " + text + tail + "\n";
            // Fragment the actual UTF-8 and ADC escapes byte by byte.
            for (char byte : wire) peer.write(std::string_view(&byte, 1));
            const auto response = peer.line();
            if (prefix.starts_with("BMSG ")) {
                require(response == prefix + " " + text,
                        "Valid broadcast MSG was not relayed back to sender");
            } else if (prefix.starts_with("DMSG ")) {
                require(response.starts_with("ISTA 140 ") &&
                        response.find(" FCDMSG") != std::string::npos,
                        "Unknown direct MSG target did not return 140 DMSG");
            } else {
                require(response.starts_with("ISTA 125 ") &&
                        response.find(" FC" + prefix.substr(0, 4)) != std::string::npos,
                        "Unsupported MSG mode did not return 125 with command");
            }
        }
        const std::array<std::string, 4> malformed{{
            "BMSG " + peer.sid,
            "BMSG " + peer.sid + " Bad\\q",
            "BMSG " + peer.sid + " hi bad",
            std::string(16385, 'x')
        }};
        for (const auto& frame : malformed) {
            peer.send(frame);
            peer.send("BMSG " + peer.sid + " ValidAfterSyntax");
            require(peer.line() == "BMSG " + peer.sid + " ValidAfterSyntax",
                    "MSG parser did not recover after malformed frame");
        }
        peer.close();
    }
    hub.stop();
    require(hub.log().find("Private") == std::string::npos &&
            hub.log().find("ValidAfterSyntax") == std::string::npos,
            "Private MSG payload leaked to hub diagnostics");
}

void invalid_flags_source_and_readiness(const std::string& binary) {
    Hub hub(binary);
    TlsContext tls(hub.certificate());
    Peer watcher(hub.process(), tls, false);
    watcher.login("Watcher", 99);
    for (bool encrypted : {false, true}) {
        for (std::string_view suffix : {" PM", " PMabc0", " ME", " ME2", " ME0 ME1", " PMBBBB PMCCCC"}) {
            Peer peer(hub.process(), tls, encrypted);
            peer.login("Bad", 1);
            require(watcher.line().starts_with("BINF " + peer.sid),
                    "Observer missed ready identity before bad flags");
            peer.send("BMSG " + peer.sid + " PrivateBad" + std::string(suffix));
            require(peer.line().starts_with("ISTA 240 "),
                    "Invalid MSG flags did not reject client");
            require(peer.line().starts_with("IQUI " + peer.sid + " "),
                    "Invalid MSG flags did not close client session");
            require(peer.drain().empty(), "Invalid MSG client emitted post-terminal payload");
            require(watcher.line() == "IQUI " + peer.sid,
                    "Observer did not see one clean quit after bad MSG flags");
        }
        {
            Peer spoof(hub.process(), tls, encrypted);
            spoof.login("Bad", 1);
            (void)watcher.line();
            spoof.send("BMSG " + watcher.sid + " SpoofPrivate ME1");
            require(spoof.line().starts_with("ISTA 240 "), "Forged MSG source not rejected");
            (void)spoof.line();
            require(spoof.drain().empty(), "Forged MSG terminal stream not closed");
            require(watcher.line() == "IQUI " + spoof.sid,
                    "Observer missed spoofing client quit");
        }
        {
            Peer early(hub.process(), tls, encrypted);
            early.handshake();
            early.send("BMSG " + early.sid + " PrematurePrivate");
            require(early.line().starts_with("ISTA 244 "), "Prelogin MSG not rejected");
            (void)early.line();
            require(early.drain().empty(), "Premature MSG client did not close");
        }
    }
    watcher.send("BINF " + watcher.sid + " DEAlive");
    require(watcher.line() == "BINF " + watcher.sid + " DEAlive",
            "Failed MSG client poisoned ready observer");
    hub.stop();
    require(hub.log().find("Private") == std::string::npos,
            "Private MSG marker leaked to hub diagnostics");
}

struct Case { std::string_view name; void (*run)(const std::string&); };
constexpr Case cases[] = {
    {"test_valid_frames_and_syntax_recovery", valid_frames_and_syntax_recovery},
    {"test_invalid_flags_source_and_readiness", invalid_flags_source_and_readiness},
};
static_assert(std::size(cases) == 2);
} // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "Usage: native_adc_msg_process_tests BUILT_DC24H\n";
        return 2;
    }
    unsigned failed = 0;
    for (const auto& test : cases) {
        try {
            test.run(argv[1]);
            std::cout << "PASS adc.msg.process." << test.name << '\n';
        } catch (const std::exception& error) {
            ++failed;
            std::cerr << "FAIL adc.msg.process." << test.name << ": " << error.what() << '\n';
        }
    }
    std::cout << "Native ADC MSG cases: " << (std::size(cases) - failed)
              << '/' << std::size(cases) << " passed\n";
    return failed ? 1 : 0;
}
