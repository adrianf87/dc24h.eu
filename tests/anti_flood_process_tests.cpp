#include "adc_process_test_hub.hpp"

#include <algorithm>
#include <iostream>
#include <thread>

namespace {
using namespace process_test;
using Peers = std::array<std::unique_ptr<AdcPeer>, 3>;
using Frames = std::vector<std::string>;

AdcHubOptions policy(std::string_view settings) {
    return {.api = true, .log_connections = true,
            .extra_sections = "[security]\nmax_frames_per_second=10000\n[chat]\n" + std::string(settings)};
}

Peers login(AdcHub& hub, bool encrypted) {
    Peers peers;
    for (unsigned index = 0; index < peers.size(); ++index) {
        auto& peer = peers[index];
        peer = hub.connect((index == 0) == encrypted);
        peer->login("FloodUser" + std::to_string(index), index + 1);
        for (unsigned earlier = 0; earlier < index; ++earlier) {
            expect_prefix(*peers[earlier], "BINF " + peer->sid + ' ');
        }
    }
    return peers;
}

Frames through(AdcPeer& peer, const auto& fence, std::size_t limit) {
    Frames lines;
    for (auto line = peer.line(); !fence(line); line = peer.line()) {
        lines.push_back(std::move(line));
        require(lines.size() < limit, "ADC flood test did not reach its fence");
    }
    return lines;
}

void broadcast(const Peers& peers, const std::string& payload, unsigned sender = 0) {
    const auto frame = "BMSG " + peers[sender]->sid + ' ' + payload;
    peers[sender]->send(frame);
    for (const auto& peer : peers) {
        expect_line(*peer, frame);
    }
}

void test_message_quota(const std::string& binary, const std::string& openssl, bool encrypted) {
    AdcHub hub(binary, openssl, "dc24h-flood-count", policy("max_messages_per_second=1\nmessage_burst=3\n"));
    auto peers = login(hub, encrypted);
    auto& [source, target, observer] = peers;

    constexpr std::array kinds{"BMSG", "DMSG", "EMSG"};
    Frames frames;
    std::string burst;
    for (unsigned index = 0; index < 50; ++index) {
        const auto kind = index % kinds.size();
        const auto destination = kind == 0 ? "" : " " + target->sid;
        const auto flags = kind == 0 ? "" : " PM" + source->sid + (kind == 2 ? " ME1" : "");
        frames.push_back(kinds[kind] + (" " + source->sid) + destination + " FloodSecret" + std::to_string(index) + flags);
        burst += frames.back() + " XXFloodSecretMetadata\n";
    }
    const auto started = std::chrono::steady_clock::now();
    source->write(burst + "HMSG FloodFence\n");
    const auto responses = through(*source, [](const auto& line) {
        return line.starts_with("ISTA 125 ") && line.find(" FCHMSG") != line.npos;
    }, 100);
    const auto earned = std::chrono::ceil<std::chrono::seconds>(std::chrono::steady_clock::now() - started).count();

    const auto fence = "BMSG " + target->sid + " HealthyFence";
    target->send(fence);
    const auto accepted = through(*target, [&](const auto& line) { return line == fence; }, 200);
    const auto observed = through(*observer, [&](const auto& line) { return line == fence; }, 200);
    expect_line(*source, fence);
    require(accepted.size() >= 3 && std::equal(accepted.begin(), accepted.begin() + 3, frames.begin()),
            "The original message credit did not accept BMSG, DMSG and EMSG");
    require(accepted.size() < frames.size() && accepted.size() <= 3 + static_cast<std::size_t>(earned),
            "Combined ADC message quota accepted too many messages");

    Frames broadcasts, echoed, notices, non_status;
    for (const auto& frame : accepted) {
        require(std::find(frames.begin(), frames.end(), frame) != frames.end(), "Unexpected accepted message");
        if (frame.starts_with("BMSG ")) {
            broadcasts.push_back(frame);
        }
        if (!frame.starts_with("DMSG ")) {
            echoed.push_back(frame);
        }
    }
    for (const auto& line : responses) {
        (line.starts_with("ISTA ") ? notices : non_status).push_back(line);
    }
    require(observed == broadcasts && non_status == echoed, "ADC flood broke public or private routing");
    require(!notices.empty() && notices.size() <= 1 + static_cast<std::size_t>(earned), "Unexpected rate-limit notices");
    for (const auto& notice : notices) {
        require(notice.starts_with(R"(ISTA 100 Chat\smessage\srate\slimit\sexceeded FC)"), "Incorrect rate-limit notice");
        expect_private_values_absent(notice, {"FloodSecret"});
    }
    require(hub.status().at("users").at("online") == 3, "Flood disconnected clients");

    std::this_thread::sleep_for(1050ms);
    const auto recovery = "EMSG " + source->sid + ' ' + target->sid + " Recovered PM" + source->sid;
    source->send(recovery);
    expect_line(*source, recovery);
    expect_line(*target, recovery);
    broadcast(peers, "PrivateFence", 1);

    // Exhausted credit must still allow the hub to reject an invalid sender SID.
    source->send("BMSG " + observer->sid + " FloodSecretForged");
    const auto terminal = source->drain_until_closed();
    require(terminal.starts_with("ISTA 240 "), "Missing terminal response for invalid sender SID");
    expect_private_values_absent(terminal, {"FloodSecret"});
    expect_line(*target, "IQUI " + source->sid);
    expect_line(*observer, "IQUI " + source->sid);

    const auto previous_sid = source->sid;
    source = hub.connect(encrypted);
    source->login("FloodUser0", 1);
    require(source->sid != previous_sid, "Replacement client did not receive a new SID");
    expect_prefix(*target, "BINF " + source->sid + ' ');
    expect_prefix(*observer, "BINF " + source->sid + ' ');
    broadcast(peers, "FreshLifetime");
    expect_private_values_absent(hub.status().dump(), {"FloodSecret"});
    expect_private_values_absent(hub.stop(), {"FloodSecret"});
}

void test_byte_quota(const std::string& binary, const std::string& openssl, bool encrypted) {
    AdcHub hub(binary, openssl, "dc24h-flood-bytes",
               policy("max_messages_per_second=100\nmessage_burst=100\nmax_bytes_per_second=1024\nbyte_burst=16384\n"));
    const auto peers = login(hub, encrypted);
    const auto& [source, target, observer] = peers;
    const auto first = "DMSG " + source->sid + ' ' + target->sid + ' ' + std::string(16000, 'x');
    source->send(first);
    expect_line(*target, first);

    const auto rejected = "EMSG " + source->sid + ' ' + target->sid + ' ' + std::string(5120, 'y') + " PM" + source->sid;
    std::string burst;
    for (int index = 0; index < 10; ++index) {
        burst += rejected + '\n';
    }
    source->write(burst + "HMSG ByteFence\n");
    const auto notices = through(*source, [](const auto& line) { return line.starts_with("ISTA 125 "); }, 100);
    require(!notices.empty() && std::all_of(notices.begin(), notices.end(),
            [](const auto& line) { return line.starts_with("ISTA 100 "); }), "Incorrect byte quota notices");

    // The remaining credit fits 384 decoded spaces even though they take 768 wire bytes.
    std::string spaces;
    for (int index = 0; index < 384; ++index) {
        spaces += R"(\s)";
    }
    broadcast(peers, spaces);
    std::this_thread::sleep_for(1050ms);
    broadcast(peers, std::string(1024, 'z'));
    require(hub.status().at("users").at("online") == 3, "Byte quota disconnected clients");
    hub.stop();
}
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 3, "Expected hub and OpenSSL executables");
        ::signal(SIGPIPE, SIG_IGN);
        for (const bool encrypted : {false, true}) {
            test_message_quota(argv[1], argv[2], encrypted);
            test_byte_quota(argv[1], argv[2], encrypted);
        }
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
