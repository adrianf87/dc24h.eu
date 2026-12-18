#include "ncdc_test_support.hpp"
#include "process_test_command.hpp"

#include <iostream>
#include <regex>
#include <signal.h>
#include <unistd.h>

namespace {
using namespace process_test;

std::array<Fd, 2> pipe_pair() {
    int pair[2];
    require(::pipe2(pair, O_CLOEXEC) == 0, "Cannot open ncdc probe pipe");
    return {Fd(pair[0]), Fd(pair[1])};
}

void write_probe(const Fd& fd, std::string_view text) {
    while (!text.empty()) {
        const auto written = ::write(fd.get(), text.data(), text.size());
        if (written < 0 && errno == EINTR) {
            continue;
        }
        require(written > 0, "Cannot write to ncdc transcript probe");
        text.remove_prefix(static_cast<std::size_t>(written));
    }
}

std::string probe_reply(const Fd& fd, unsigned lines) {
    std::string result;
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    while (count_text(result, "\n") < lines) {
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
        require(remaining > 0ms, "ncdc transcript probe timed out");
        pollfd input{fd.get(), POLLIN, 0};
        const auto ready = ::poll(&input, 1, static_cast<int>(remaining.count()));
        if (ready < 0 && errno == EINTR) {
            continue;
        }
        require(ready == 1, "ncdc transcript probe timed out");
        std::array<char, 1024> chunk{};
        const auto size = ::read(fd.get(), chunk.data(), chunk.size());
        if (size < 0 && errno == EINTR) {
            continue;
        }
        require(size > 0 && result.size() + static_cast<std::size_t>(size) <= chunk.size(),
                "ncdc transcript probe reply missing or oversized");
        result.append(chunk.data(), static_cast<std::size_t>(size));
    }
    return result;
}

void exchange(const char* probe_path, const char* ncdc_path, const char* openssl,
              std::string_view mode, bool encrypted) {
    const TestDirectory directory("dc24h-ncdc-sup");
    const auto listener = listen_loopback();
    TlsContext context(nullptr, SSL_CTX_free);
    if (encrypted) {
        const auto cert = directory.path / "certificate.pem";
        const auto key = directory.path / "private.pem";
        create_loopback_certificate(openssl, cert, key, directory.path / "openssl.log");
        context = ncdc_tls_context(true, cert, key);
    }

    TerminalClient client(ncdc_path, directory.path / "session", 120);
    client.command("/set nick dc24hSupTest");
    client.command("/open sup_fixture " + ncdc_url(encrypted, ipv4_socket_port(listener)));
    NcdcPeerStream peer(accept_loopback(listener, 5s), context ? &context : nullptr, true);
    const auto initial = peer.line();
    require(initial.starts_with("HSUP "), "ncdc did not start with HSUP");

    auto [probe_input, send_input] = pipe_pair();
    auto [receive_output, probe_output] = pipe_pair();
    const CommandStreams streams;
    Child probe({probe_path, "--ncdc-transcript"}, probe_input.get(), probe_output.get(), streams.err.get());
    probe_input = Fd{};
    probe_output = Fd{};
    write_probe(send_input, initial + '\n');

    const bool uses_allocator = !mode.empty();
    std::string assigned = "ABCD";
    const auto reply = probe_reply(receive_output, uses_allocator ? 1 : 2);
    if (uses_allocator) {
        require(reply == "ISUP ADBASE ADTIGR\n", "Unexpected SUP reply from C++ module");
        peer.write(reply);
        write_probe(send_input, "SUP_SENT\n");
        const auto sid = probe_reply(receive_output, 1);
        require(std::regex_match(sid, std::regex("ISID [A-Z2-7]{4}\n")), "Invalid assigned SID");
        assigned = sid.substr(5, 4);
        require(assigned != "AAAA", "Module assigned the reserved SID");
        peer.write(sid + "IINF CT32 NIdc24h-SID-fixture\n");
    } else {
        require(reply == "ISUP ADBASE ADTIGR\nISID ABCD\n", "Unexpected SUP fixture reply");
        peer.write(reply + "IINF CT32 NIdc24h-SUP-fixture\n");
    }

    const auto inf = peer.line();
    require(client.running() && inf.starts_with("BINF " + assigned + ' '), "ncdc did not accept assigned SID");
    write_probe(send_input, uses_allocator ? "SID_SENT\n" : "SENT\n");
    write_probe(send_input, inf + '\n');
    send_input = Fd{};
    const auto transcript = probe_reply(receive_output, 1);
    require(probe.wait(5s, "ncdc transcript probe") == 0 && streams.errors().empty(), "C++ transcript probe failed");
    char extra;
    require(::read(receive_output.get(), &extra, 1) == 0, "Unexpected extra ncdc transcript output");
    const auto expected = mode == "--identity" ? "IDENTIFY TIGER_VERIFIED PID_DISCARDED\n" :
                          mode == "--inf" ? "IDENTIFY INF_VALIDATED PD_REMOVED\n" :
                          mode == "--sid" ? "IDENTIFY SID_RELEASED\n" : "IDENTIFY TIGR 24\n";
    require(transcript == expected, "Unexpected C++ transcript result");
}
} // namespace

int main(int argc, char** argv) try {
    require(argc == 4 || argc == 5, "Usage: ncdc_sup_test PROBE NCDC OPENSSL [--sid|--inf|--identity]");
    const std::string_view mode = argc == 5 ? argv[4] : "";
    require(mode.empty() || mode == "--sid" || mode == "--inf" || mode == "--identity", "Unknown ncdc probe mode");
    ::signal(SIGPIPE, SIG_IGN);
    exchange(argv[1], argv[2], argv[3], mode, false);
    exchange(argv[1], argv[2], argv[3], mode, true);
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
