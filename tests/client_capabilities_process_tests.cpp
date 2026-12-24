#include "adc_process_test_hub.hpp"

#include <iostream>

namespace {
using namespace process_test;
using Peers = std::array<std::unique_ptr<AdcPeer>, 3>;

void update(const Peers& peers, AdcPeer& source, std::string_view fields,
            std::optional<std::string_view> normalized = {}) {
    const auto header = "BINF " + source.sid + ' ';
    source.send(header + std::string(fields));
    const auto expected = header + std::string(normalized.value_or(fields));
    for (const auto& peer : peers) {
        expect_line(*peer, expected);
    }
}

void request(const Peers& peers, AdcPeer& origin, AdcPeer& recipient,
             bool active_source, bool active_target, unsigned& sequence) {
    for (const auto& [command, allowed] : {std::pair{"CTM", active_source},
                                           std::pair{"RCM", !active_source && active_target}}) {
        for (const char scope : {'D', 'E'}) {
            const auto serial = std::to_string(++sequence);
            const auto protocol = sequence % 2 ? "ADCS/1.0" : "ADC/1.0";
            const auto code = scope + std::string(command);
            const auto wire = code + ' ' + origin.sid + ' ' + recipient.sid + ' ' + protocol +
                              (code.ends_with("CTM") ? " 01515 " : " ") + "CapabilitiesPrivate" + serial;
            const auto fence = "BSTA " + origin.sid + " 000 CapabilityFence" + serial;
            origin.write(code.substr(0, 3));
            origin.write(wire.substr(3) + '\n' + fence + '\n');

            for (const auto& peer : peers) {
                if (allowed && (peer.get() == &recipient || (scope == 'E' && peer.get() == &origin))) {
                    expect_line(*peer, wire);
                } else if (!allowed && peer.get() == &origin) {
                    const auto status = peer->line();
                    require(status.starts_with("ISTA 1") && status.ends_with(" FC" + code),
                            "Expected a recoverable capability refusal");
                }
                expect_line(*peer, fence);
            }
        }
    }
}

void check_family(const std::string& binary, const std::string& openssl, bool ipv6) {
    AdcHub hub(binary, openssl, "dc24h-capabilities",
               {.ipv6 = ipv6, .api = true, .log_connections = true, .log_chat = true});
    const std::string suffix = ipv6 ? "6" : "4";
    const std::string address = ipv6 ? "::1" : "127.0.0.1";
    const std::string unspecified = ipv6 ? "::" : "0.0.0.0";
    Peers peers;
    for (unsigned index = 0; index < peers.size(); ++index) {
        auto& peer = peers[index];
        peer = hub.connect(index == 1);
        peer->handshake(true);
        const auto nick = "CapabilitiesUser" + std::to_string(index + 1);
        auto identity = peer->identity(nick, adc_identity(index + 1), ipv6);
        const auto address_field = " I" + suffix + unspecified;
        const auto offset = identity.find(address_field);
        require(offset != identity.npos, "Missing address field in fixture identity");
        identity.replace(offset, address_field.size(), " I" + suffix + address);
        peer->send(identity);
        peer->read_roster();
        peer->read_welcome(nick);
        for (unsigned earlier = 0; earlier < index; ++earlier) {
            expect_prefix(*peers[earlier], "BINF " + peer->sid + ' ');
        }
    }
    const auto& [source, target, bystander] = peers;
    const auto before = hub.status();
    unsigned sequence = 0;
    for (const bool active_source : {false, true}) {
        for (const bool active_target : {false, true}) {
            for (auto [peer, active] : {std::pair{source.get(), active_source}, std::pair{target.get(), active_target}}) {
                // UDP and ADCS declarations do not imply an incoming TCP listener.
                update(peers, *peer, "SUUDP" + suffix + ",ADCS" + (active ? ",TCP" + suffix : "") + " U" + suffix + "1515");
            }
            request(peers, *source, *target, active_source, active_target, sequence);
            request(peers, *target, *source, active_target, active_source, sequence);
        }
    }

    update(peers, *source, ipv6 ? "SUTCP4,ADC0,ADCS" : "SUTCP6,ADC0,ADCS");
    request(peers, *source, *target, false, true, sequence);
    update(peers, *target, "SU");
    request(peers, *source, *target, false, false, sequence);
    update(peers, *source, "SUTCP" + suffix);
    // Address cancellation publishes the declared UDP port as zero; restoring
    // the address republishes the last declared port in the same INF.
    update(peers, *source, "I" + suffix, "I" + suffix + " U" + suffix + "0");
    request(peers, *source, *target, false, false, sequence);
    update(peers, *source, "I" + suffix + unspecified, "I" + suffix + address + " U" + suffix + "1515");
    request(peers, *source, *target, true, false, sequence);

    const auto after = hub.status();
    require(before.at("chat") == after.at("chat") && before.at("search") == after.at("search"),
            "Transfer requests affected chat or search statistics");
    expect_transfer_statistics(after, {{"ctm_received", 24}, {"ctm_routed", 10}, {"ctm_rejected", 14},
        {"ctm_queued", 15}, {"rcm_received", 24}, {"rcm_routed", 6}, {"rcm_rejected", 18}, {"rcm_queued", 9}});
    expect_private_values_absent(after.dump(), {"CapabilitiesPrivate"});
    const auto chat = "BMSG " + bystander->sid + " CapabilityRecovery";
    bystander->send(chat);
    for (const auto& peer : peers) {
        expect_line(*peer, chat);
    }
    expect_private_values_absent(hub.stop(), {"CapabilitiesPrivate", hub.secret});
}
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 3, "Expected the hub and OpenSSL executables");
        ::signal(SIGPIPE, SIG_IGN);
        check_family(argv[1], argv[2], false);
        check_family(argv[1], argv[2], true);
        return 0;
    } catch (const nlohmann::json::exception&) {
        std::cerr << "Invalid fixture status fields\n";
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
    }
    return 1;
}
