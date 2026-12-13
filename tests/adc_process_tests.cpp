#include "adc_process_test_peer.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <sys/socket.h>

#include <iostream>
#include <regex>
#include <thread>
#include <utility>

namespace {
using namespace process_test;
using Clock = std::chrono::steady_clock;

class Hub {
public:
    explicit Hub(const std::string& binary) {
        const Fd input(::open("/dev/null", O_RDONLY | O_CLOEXEC));
        const Fd output(::open(output_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        const Fd log(::open(log_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        child_ = std::make_unique<Child>(
            std::vector<std::string>{binary, "--listen", "127.0.0.1:0"}, input.get(), output.get(), log.get());

        static const std::regex ready(R"(Network listening on 127\.0\.0\.1:([0-9]+)\n)");
        const auto deadline = Clock::now() + 5s;
        do {
            const auto logs = read_file(log_);
            require(!child_->poll(), "Hub exited during startup\n" + logs);
            std::smatch match;
            if (std::regex_search(logs, match, ready)) {
                const auto port = std::stoul(match[1].str());
                require(port > 0 && port <= 65535, "Invalid loopback listener port");
                port_ = static_cast<std::uint16_t>(port);
                return;
            }
            std::this_thread::sleep_for(10ms);
        } while (Clock::now() < deadline);
        throw std::runtime_error("Hub listener did not start\n" + read_file(log_));
    }

    AdcPeer peer() const {
        Fd socket(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
        require(socket.get() >= 0, "Cannot open loopback socket");
        const timeval timeout{3, 0};
        require(::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
                ::setsockopt(socket.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0,
                "Cannot set loopback socket timeouts");
        const int no_delay = 1;
        require(::setsockopt(socket.get(), IPPROTO_TCP, TCP_NODELAY, &no_delay, sizeof(no_delay)) == 0,
                "Cannot disable Nagle's algorithm for fragmented writes");
        sockaddr_in endpoint{};
        endpoint.sin_family = AF_INET;
        endpoint.sin_port = htons(port_);
        endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        require(::connect(socket.get(), reinterpret_cast<const sockaddr*>(&endpoint), sizeof(endpoint)) == 0,
                "Cannot connect to the hub listener");
        return AdcPeer(std::move(socket));
    }

    std::string stop(int signal_number = SIGTERM) {
        const auto started = Clock::now();
        child_->signal(signal_number, "ADC fixture hub");
        const auto status = child_->wait(3s, "ADC fixture hub shutdown");
        const auto logs = read_file(log_);
        require(status == 0, "Hub shutdown failed\n" + logs);
        require(Clock::now() - started < 2s, "Hub shutdown took two seconds or more");
        require(read_file(output_).empty(), "Hub wrote to stdout");
        constexpr std::string_view stopped = "Core stopped";
        const auto position = logs.find(stopped);
        require(position != logs.npos && logs.find(stopped, position + stopped.size()) == logs.npos,
                "Expected one core shutdown\n" + logs);
        require(logs.find("Network stopped; all TCP sockets closed") != logs.npos, "Missing network shutdown\n" + logs);
        return logs;
    }

private:
    const TestDirectory directory_{"dc24h-adc"};
    const fs::path output_ = directory_.path / "stdout.log";
    const fs::path log_ = directory_.path / "stderr.log";
    std::unique_ptr<Child> child_;
    std::uint16_t port_ = 0;
};

void finish(AdcPeer& peer) {
    require(::shutdown(peer.socket(), SHUT_WR) == 0, "Cannot half-close the ADC peer");
    peer.drain_until_closed();
}

void send_and_finish(const Hub& hub, std::string_view wire) {
    auto peer = hub.peer();
    peer.write(wire);
    finish(peer);
}

void expect_counters(std::string_view logs, unsigned frames, unsigned unknown, unsigned invalid, unsigned keepalives,
                     std::source_location where = std::source_location::current()) {
    const auto summary = "ADC stopped; frames=" + std::to_string(frames) +
                         " unknown_commands=" + std::to_string(unknown) +
                         " invalid_frames=" + std::to_string(invalid) +
                         " keepalives=" + std::to_string(keepalives) + '\n';
    require(logs.find(summary) != logs.npos, "Expected " + summary + std::string(logs), where);
}

void fragmented_and_coalesced_frames(const std::string& binary) {
    Hub hub(binary);
    auto peer = hub.peer();
    peer.handshake(true);
    // The parser counts each frame even when the login dispatcher rejects a command.
    peer.write("HZ99 extension\n\nBMSG ABC2 Cześć\\s😀\n");
    finish(peer);
    expect_counters(hub.stop(), 3, 1, 0, 1);
}

void invalid_frames_and_recovery(const std::string& binary) {
    Hub hub(binary);
    send_and_finish(hub, "BMSG BAD text\nHMSG invalid\\q\nHMSG \xff\nHSUP ADBASE\n");
    expect_counters(hub.stop(), 1, 0, 3, 0);
}

void base_argument_syntax_and_extension_recovery(const std::string& binary) {
    Hub hub(binary);
    send_and_finish(hub, "HSUP\nBINF ABC2 lowerPRIVATEFIELD\nCGET file /a 1e3 -1\n"
                        "HSUP ADBASE\nBINF ABC2 NIJoanna DE NI\n"
                        "DMSG ABC2 XYZ7 NIpositional PMABC2\nHZ99 lower a 1Xfuture\n\n");
    const auto logs = hub.stop();
    expect_counters(logs, 4, 1, 3, 1);
    require(logs.find("PRIVATEFIELD") == logs.npos, "Private field appeared in hub logs");
}

void independent_client_buffers_and_partial_eof(const std::string& binary) {
    Hub hub(binary);
    auto first = hub.peer();
    auto second = hub.peer();
    first.write("HSUP AD");
    second.write("BASE\nHSUP ADBASE\n");
    first.write("BASE\nHMSG incomplete");
    finish(first);
    finish(second);
    expect_counters(hub.stop(), 2, 0, 2, 0);
}

void oversize_input_resynchronization(const std::string& binary) {
    Hub hub(binary);
    auto oversized = hub.peer();
    oversized.write(std::string(20000, 'x'));
    send_and_finish(hub, "HSUP ADBASE\n");
    oversized.write("\nHSUP ADBASE\n");
    finish(oversized);
    expect_counters(hub.stop(), 2, 0, 1, 0);
}

void sensitive_parameters_stay_out_of_logs(const std::string& binary) {
    Hub hub(binary);
    send_and_finish(hub, "HPAS SECRETHASH\nBINF ABC2 PDPRIVATEID NIprivate\\nnick\nHMSG INVALIDSECRET\\q\n");
    const auto logs = hub.stop(SIGINT);
    expect_counters(logs, 2, 0, 1, 0);
    for (const auto* value : {"SECRETHASH", "PRIVATEID", "private", "INVALIDSECRET"}) {
        require(logs.find(value) == logs.npos, "Sensitive parameter appeared in hub logs");
    }
}
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 2, "Expected the hub executable");
        const auto binary = fs::absolute(argv[1]).string();
        fragmented_and_coalesced_frames(binary);
        invalid_frames_and_recovery(binary);
        base_argument_syntax_and_extension_recovery(binary);
        independent_client_buffers_and_partial_eof(binary);
        oversize_input_resynchronization(binary);
        sensitive_parameters_stay_out_of_logs(binary);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
