#include "adc_process_test_peer.hpp"
#include "ipv6_loopback_support.hpp"
#include "process_test_command.hpp"

#include <future>
#include <iostream>
#include <regex>

#include <netinet/in.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

namespace {
using namespace process_test;

class NetworkHub {
public:
    NetworkHub(Arguments args, std::size_t listeners = 1)
        : child_(std::move(args), streams_.in.get(), streams_.out.get(), streams_.err.get()) {
        const std::regex ready(R"(Network listening on (127\.0\.0\.1|\[::1\]):([0-9]+)\n)");
        wait_for([&] {
            require(running(), "Network fixture exited before starting listeners");
            const auto logs = streams_.errors();
            ports.clear();
            for (std::sregex_iterator it(logs.begin(), logs.end(), ready), end; it != end; ++it) {
                ports.push_back(static_cast<unsigned>(std::stoul((*it)[2].str())));
            }
            return ports.size() == listeners;
        }, 5s, "Network listeners did not start");
    }

    Fd connect(std::size_t index = 0) const { return connect_ipv4_loopback(ports.at(index)); }
    std::string log() const { return streams_.errors(); }
    bool running() { return !child_.poll(); }

    std::string stop(int sig = SIGTERM) {
        const auto start = std::chrono::steady_clock::now();
        child_.signal(sig, "network fixture");
        const auto result = streams_.wait(child_, 3s);
        result.expect(0);
        require(std::chrono::steady_clock::now() - start < 2s, "Network shutdown exceeded two seconds");
        require(result.out.empty(), "Hub wrote to stdout");
        require(count_text(result.err, "Core stopped") == 1, "Expected one core shutdown");
        contains(result.err, "Network stopped; all TCP sockets closed");
        return result.err;
    }

    std::vector<unsigned> ports;

private:
    const CommandStreams streams_;
    Child child_;
};

void half_close(const Fd& socket) {
    require(::shutdown(socket.get(), SHUT_WR) == 0, "Cannot half-close network socket");
}

void parallel_jobs(std::size_t count, std::size_t workers, const auto& job) {
    std::vector<std::future<void>> tasks;
    for (std::size_t worker = 0; worker < workers; ++worker) {
        tasks.push_back(std::async(std::launch::async, [&, worker] {
            for (auto index = worker; index < count; index += workers) {
                job(index);
            }
        }));
    }
    for (auto& task : tasks) {
        task.get();
    }
}

std::string repeat(std::string_view text, unsigned times) {
    std::string result;
    result.reserve(text.size() * times);
    while (times-- > 0) {
        result += text;
    }
    return result;
}

void many_connections(const Arguments& args) {
    NetworkHub hub(args);
    std::vector<std::unique_ptr<AdcPeer>> peers;
    for (unsigned index = 0; index < 48; ++index) {
        peers.push_back(std::make_unique<AdcPeer>(hub.connect()));
    }
    const auto payload = repeat("BMSG invalid-transport-test\n", 32);
    parallel_jobs(peers.size(), 8, [&](std::size_t i) { peers[i]->write(payload); });
    for (unsigned index = 0; index < 3; ++index) {
        require(!peers[index]->input_ready(50ms), "Hub echoed malformed input");
    }
    require(hub.running(), "Hub stopped during simultaneous writes");
    for (const auto& peer : peers) {
        require(::shutdown(peer->socket(), SHUT_WR) == 0, "Cannot half-close network socket");
    }
    for (const auto& peer : peers) {
        require(peer->drain_until_closed().empty(), "Unexpected reply to malformed input");
    }
    const auto log = hub.stop();
    contains(log, "accepted=48 rejected=0 received_bytes=" + std::to_string(payload.size() * peers.size()) + ' ');
    for (const auto& peer : peers) {
        peer->expect_eof();
    }
}

void listeners(const Arguments& args) {
    const auto two = append(args, {"--listen", "127.0.0.1:0"});
    {
        NetworkHub hub(two, 2);
        require(hub.ports[0] != hub.ports[1], "Listeners share a TCP port");
        AdcPeer first(hub.connect()), second(hub.connect(1));
        hub.stop(SIGINT);
        first.drain_until_closed();
        second.drain_until_closed();
    }
    if (cover_ipv6(ipv6_loopback_available(), ipv6_loopback_required(), std::cerr)) {
        NetworkHub hub({args.front(), "--listen", "[::1]:0"});
        sockaddr_in6 endpoint{};
        endpoint.sin6_family = AF_INET6;
        endpoint.sin6_port = htons(static_cast<std::uint16_t>(hub.ports[0]));
        endpoint.sin6_addr = in6addr_loopback;
        Fd socket(::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0));
        const timeval timeout{3, 0};
        require(socket.get() >= 0 &&
                ::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
                ::connect(socket.get(), reinterpret_cast<const sockaddr*>(&endpoint), sizeof(endpoint)) == 0,
                "Cannot connect to IPv6 fixture");
        hub.stop();
        AdcPeer(std::move(socket)).drain_until_closed();
    }
    {
        NetworkHub hub(two, 2);
        AdcPeer existing(hub.connect());
        auto burst = std::async(std::launch::async, [&] {
            parallel_jobs(48, 4, [&](std::size_t) { AdcPeer(hub.connect()).handshake(); });
        });
        existing.handshake();
        AdcPeer(hub.connect(1)).handshake();
        burst.get();
        hub.stop();
    }
}

void connection_limit(const Arguments& args) {
    NetworkHub hub(append(args, {"--max-connections", "1"}));
    auto first = std::make_unique<AdcPeer>(hub.connect());
    require(!first->input_ready(100ms), "First connection failed");
    require(AdcPeer(hub.connect()).drain_until_closed().empty(), "Unexpected excess connection data");
    first.reset();
    std::unique_ptr<AdcPeer> candidate;
    wait_for([&] {
        candidate = std::make_unique<AdcPeer>(hub.connect());
        if (!candidate->input_ready(100ms)) {
            return true;
        }
        require(candidate->drain_until_closed().empty(), "Unexpected data during connection slot reuse");
        return false;
    }, 3s, "Connection slot was not released");
    hub.stop();
    candidate->drain_until_closed();
}

void idle_timeout(const Arguments& args) {
    NetworkHub hub(append(args, {"--idle-timeout", "1"}));
    AdcPeer idle(hub.connect());
    const auto start = std::chrono::steady_clock::now();
    idle.drain_until_closed();
    require(std::chrono::steady_clock::now() - start >= 800ms, "Idle peer closed prematurely");
    AdcPeer next(hub.connect());
    hub.stop();
    next.drain_until_closed();
}

void resets_and_restart(const Arguments& args) {
    {
        NetworkHub hub(args);
        for (unsigned index = 0; index < 30; ++index) {
            const auto peer = hub.connect();
            const linger reset{1, 0};
            require(::setsockopt(peer.get(), SOL_SOCKET, SO_LINGER, &reset, sizeof(reset)) == 0, "Cannot reset peer");
        }
        auto half = hub.connect();
        send_all(half.get(), "not ADC\n");
        half_close(half);
        AdcPeer(std::move(half)).drain_until_closed();
        AdcPeer healthy(hub.connect());
        require(!healthy.input_ready(100ms), "Healthy peer closed after a reset");
        hub.stop();
        healthy.drain_until_closed();
    }
    for (unsigned generation = 0; generation < 2; ++generation) {
        NetworkHub hub(append(args, {"--max-connections", "24"}));
        std::vector<Fd> peers;
        for (unsigned index = 0; index < 16; ++index) {
            peers.push_back(hub.connect());
        }
        parallel_jobs(peers.size(), 8, [&](std::size_t i) {
            send_all(peers[i].get(), "HSUP ADBASE\nBINF AAAA NIpart");
        });
        for (auto& peer : peers) {
            half_close(peer);
            AdcPeer(std::move(peer)).drain_until_closed();
        }
        auto healthy = hub.connect();
        send_all(healthy.get(), "HSUP ADBASE\n");
        half_close(healthy);
        AdcPeer(std::move(healthy)).drain_until_closed();
        require(hub.running(), "Hub stopped after processing incomplete input");
        excludes(hub.stop(), "event=output_limit");
    }
}

void parser_corpus(const Arguments& args) {
    const std::vector<std::string> corpus{
        std::string(128, '\0'), "\xff\xfe\xfd\n", std::string("HSUP ADBASE\0INJECT\n", 19),
        "HSUP ADBASE\r\n", "HSUP ADBASE\nBINF AAAA NI\xff\n", "HSUP " + std::string(4096, 'A') + '\n',
        std::string(256, '\n'), "BMSG " + repeat(R"(\xFF)", 100) + '\n',
        std::string("\x16\x03\x01\x00\x02\x01\x00", 7), "HSUP ADBASE\n" + repeat("BMSG X\n", 80)
    };
    NetworkHub hub(append(args, {"--max-connections", "32"}));
    parallel_jobs(corpus.size() * 2, 6, [&](std::size_t i) {
        auto socket = hub.connect();
        AdcPeer peer(std::move(socket));
        try {
            peer.write_fragmented(corpus[i % corpus.size()], 37);
            ::shutdown(peer.socket(), SHUT_WR);
        } catch (const std::system_error& error) {
            require(error.code().value() == ECONNRESET || error.code().value() == EPIPE,
                    "Unexpected fixture write failure");
        }
        peer.drain_until_closed();
    });
    require(hub.running(), "Hub stopped after deterministic parser cases");
    auto healthy = hub.connect();
    send_all(healthy.get(), "HSUP ADBASE\n");
    half_close(healthy);
    AdcPeer(std::move(healthy)).drain_until_closed();
    excludes(hub.stop(), "INJECT");
}

void pressure(const Arguments& args) {
    {
        NetworkHub hub(args);
        const auto socket = hub.connect();
        std::jthread sender([&](std::stop_token stop) {
            const std::string payload(65536, 'x');
            try {
                while (!stop.stop_requested()) {
                    send_all(socket.get(), payload);
                }
            } catch (const std::system_error&) {
                // Shutdown may interrupt a pending write.
            }
        });
        std::this_thread::sleep_for(50ms);
        hub.stop();
    }
    {
        const auto limited = append({"/proc/self/exe", "--limit-descriptors"}, append(args, {"--idle-timeout", "1"}));
        NetworkHub hub(limited);
        std::vector<Fd> peers;
        for (unsigned index = 0; index < 64; ++index) {
            peers.push_back(hub.connect());
        }
        wait_for([&] { return hub.log().find("TCP accept resource limit") != std::string::npos; },
                 5s, "Hub did not report descriptor pressure");
        contains(hub.log(), "Open file descriptor limit [40]");
        require(hub.running(), "Hub exited under descriptor pressure");
        peers.clear();
        AdcPeer peer(hub.connect());
        peer.handshake();
        const auto start = std::chrono::steady_clock::now();
        contains(peer.drain_until_closed(), "ISTA 230 ");
        require(std::chrono::steady_clock::now() - start >= 800ms, "Recovered peer closed prematurely");
        hub.stop();
    }
}

void invalid_options(const std::string& binary) {
    const auto occupied = bind_ipv4_loopback();
    require(::listen(occupied.get(), 1) == 0, "Cannot occupy fixture port");
    const auto bind_failure = capture({binary, "--listen", "127.0.0.1:0",
                                       "--listen", "127.0.0.1:" + std::to_string(ipv4_socket_port(occupied))}, 3s);
    bind_failure.expect(1);
    contains(bind_failure.err, "bind TCP listener");
    excludes(bind_failure.err, "Network listening");
    contains(bind_failure.err, "Core stopped after Network failure");

    std::vector<Arguments> cases{
        {"--listen"}, {"--listen", "localhost:411"}, {"--listen", "::1:411"}, {"--listen", "[::1]:65536"},
        {"--listen", "127.0.0.1:-1"}, {"--listen", "127.0.0.1:"}, {"--max-connections", "0"},
        {"--max-connections", "65536"}, {"--max-connections", "1x"}, {"--idle-timeout", "00"},
        {"--idle-timeout", "1e3"}, {"--idle-timeout", "86401"}, {"--idle-timeout", "-1"},
        {"--idle-timeout", "99999999999999"}, {"--help", "--listen", "127.0.0.1:0"}, {}
    };
    for (unsigned index = 0; index < 17; ++index) {
        cases.back().insert(cases.back().end(), {"--listen", "127.0.0.1:0"});
    }
    for (const auto& options : cases) {
        const auto result = capture(append({binary}, options), 3s);
        result.expect(2);
        contains(result.err, "Invalid arguments");
        excludes(result.err, "Starting dc24h.eu");
    }
}
} // namespace

int main(int argc, char** argv) try {
    if (argc > 2 && std::string_view(argv[1]) == "--limit-descriptors") {
        const rlimit limit{40, 40};
        require(::setrlimit(RLIMIT_NOFILE, &limit) == 0, "Cannot limit fixture descriptors");
        ::execv(argv[2], argv + 2);
        return 127;
    }
    require(argc == 2, "Usage: network_process_tests HUB");
    const Arguments args{argv[1], "--listen", "127.0.0.1:0"};
    many_connections(args);
    listeners(args);
    connection_limit(args);
    idle_timeout(args);
    resets_and_restart(args);
    parser_corpus(args);
    pressure(args);
    invalid_options(args.front());
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
