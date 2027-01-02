#include "adc_process_test_peer.hpp"
#include "api_support.hpp"
#include "process_test_command.hpp"

#include <array>
#include <cerrno>
#include <csignal>
#include <iostream>
#include <poll.h>
#include <regex>
#include <sstream>
#include <sys/socket.h>
#include <unistd.h>

namespace {
using namespace process_test;
using Json = nlohmann::json;

struct Channel {
    explicit Channel(bool socket = false) {
        int fds[2];
        const int result = socket ? ::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds)
                                  : ::pipe2(fds, O_CLOEXEC);
        require(result == 0, "Cannot open child test channel");
        read = Fd(fds[0]);
        write = Fd(fds[1]);
    }

    void fill() const {
        const auto flags = ::fcntl(write.get(), F_GETFL);
        require(flags >= 0 && ::fcntl(write.get(), F_SETFL, flags | O_NONBLOCK) == 0,
                "Cannot fill child channel without blocking");
        const std::string padding(4096, 'x');
        ssize_t size;
        do {
            size = ::write(write.get(), padding.data(), padding.size());
        } while (size >= 0 || errno == EINTR);
        require(errno == EAGAIN || errno == EWOULDBLOCK, "Child channel did not fill as expected");
        require(::fcntl(write.get(), F_SETFL, flags) == 0, "Cannot restore child channel flags");
    }

    bool blocking() const {
        const auto flags = ::fcntl(write.get(), F_GETFL);
        return flags >= 0 && (flags & O_NONBLOCK) == 0;
    }

    Fd read;
    Fd write;
};

class Output {
public:
    int writer() const { return channel_.write.get(); }
    void close_writer() { channel_.write = Fd{}; }

    void until(const auto& predicate, std::string_view description) {
        const auto deadline = std::chrono::steady_clock::now() + 6s;
        while (!predicate(text_)) {
            const auto time = std::chrono::ceil<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
            require(time > 0ms, description);
            pollfd input{channel_.read.get(), POLLIN, 0};
            const auto ready = ::poll(&input, 1, static_cast<int>(time.count()));
            if (ready < 0 && errno == EINTR) {
                continue;
            }
            require(ready > 0 && next(), description);
        }
    }

    void marker(std::string_view marker, std::size_t repetitions = 1) {
        until([&](std::string_view text) { return count_text(text, marker) >= repetitions; },
              "Missing child output: " + std::string(marker));
    }

    unsigned listener(std::string_view transport) {
        const std::regex pattern(std::string(transport) + R"( listening on 127\.0\.0\.1:([0-9]+)\n)");
        std::smatch match;
        until([&](const std::string& text) { return std::regex_search(text, match, pattern); },
              "Missing loopback listener: " + std::string(transport));
        return static_cast<unsigned>(std::stoul(match[1].str()));
    }

    std::string finish() {
        while (next()) {}
        return std::move(text_);
    }

private:
    bool next() {
        std::array<char, 8192> buffer{};
        ssize_t size;
        do {
            size = ::read(channel_.read.get(), buffer.data(), buffer.size());
        } while (size < 0 && errno == EINTR);
        require(size >= 0, "Cannot read child channel");
        text_.append(buffer.data(), static_cast<std::size_t>(size));
        require(text_.size() < 1024 * 1024, "Child output exceeded its bound");
        return size > 0;
    }

    Channel channel_;
    std::string text_;
};

class HubChild {
public:
    HubChild(const char* binary, const fs::path& ini, std::string_view phase,
             int stderr_fd, Arguments environment)
        : child_({binary, "--config", ini.string()}, input_.read.get(), out.writer(),
                 stderr_fd < 0 ? err.writer() : stderr_fd,
                 append(std::move(environment), {"DC24H_TEST_PAUSE=" + std::string(phase)})) {
        input_.read = Fd{};
        out.close_writer();
        err.close_writer();
    }

    void signal(int number = SIGTERM) { child_.signal(number, "shutdown fixture hub"); }
    bool running() { return !child_.poll(); }

    void release() {
        require(::write(input_.write.get(), "x", 1) == 1, "Cannot release paused fixture");
        input_.write = Fd{};
    }

    void wait(int status, std::chrono::seconds timeout = 4s) {
        const auto actual = child_.wait(timeout, "shutdown fixture hub");
        require(actual == status, "Unexpected shutdown exit code " + std::to_string(actual) +
                                  "; expected " + std::to_string(status));
    }

    Output out;
    Output err;

private:
    Channel input_;
    Child child_;
};

struct Executables {
    const char* hub;
    const char* instrumented;
    const char* openssl;
};

struct Fixture {
    explicit Fixture(const Executables& executables) : binaries(executables) {
        write_private_file(ini, "[network]\nlisten=127.0.0.1:0\n");
    }

    void config(std::string_view settings) const {
        write_private_file(ini, read_file(ini) + std::string(settings));
    }

    fs::path tls() const {
        const auto cert = directory.path / "certificate.pem";
        const auto key = directory.path / "private.pem";
        create_loopback_certificate(binaries.openssl, cert, key, directory.path / "openssl.log");
        config("adcs_listen=127.0.0.1:0\n[tls]\ncertificate=" + cert.string() + "\nprivate_key=" + key.string() + '\n');
        return cert;
    }

    ApiCredentials api() const { return enable_api(ini, directory.path); }

    HubChild start(std::string_view phase = {}, int stderr_fd = -1, Arguments environment = {}) const {
        return HubChild(phase.empty() ? binaries.hub : binaries.instrumented, ini, phase, stderr_fd,
                        std::move(environment));
    }

    const Executables& binaries;
    const TestDirectory directory{"dc24h-stop"};
    fs::path ini = directory.path / "hub.ini";
};

#include "shutdown_process_tests_api_shutdown.inc"

void tls_load_interrupted(const Executables& binaries) {
    Fixture fixture(binaries);
    fixture.tls();
    const auto api = fixture.api();
    auto child = fixture.start("tls");
    child.out.marker("tls\n");
    require(fetch_status(api.endpoint, api.token).at("server").at("core_running") == false,
            "Core reported readiness while loading TLS");
    require(request_api(api.endpoint, "GET", "/api/v1/ready", api.token).status == 503,
            "API reported readiness while TLS was still loading");
    child.signal();
    child.err.marker("Received SIGTERM");
    child.release();
    child.wait(0);
    excludes(child.err.finish(), "listening on 127.0.0.1");
    require(!fs::exists(api.endpoint), "API left a socket after interrupted TLS startup");
}

void listener_failure(const Executables& binaries) {
    Fixture fixture(binaries);
    const auto occupied = bind_ipv4_loopback();
    require(::listen(occupied.get(), 1) == 0, "Cannot reserve occupied TCP port");
    fixture.config("listen=127.0.0.1:" + std::to_string(ipv4_socket_port(occupied)) + '\n');
    const auto api = fixture.api();
    auto child = fixture.start("bind_failure");
    child.out.marker("listener_cleanup\n");
    expect_write_gate(api);
    child.release();
    child.wait(1);
    excludes(child.err.finish(), "Core running");
    require(!fs::exists(api.endpoint), "API left a socket after a listener failure");
}

void shutdown_deadline(const Executables& binaries) {
    Fixture fixture(binaries);
    fixture.tls();
    auto child = fixture.start("tls");
    child.out.marker("tls\n");
    const auto start = std::chrono::steady_clock::now();
    child.signal();
    child.err.marker("Received SIGTERM");
    child.signal(SIGINT);
    child.wait(1, 17s);
    require(std::chrono::steady_clock::now() - start >= 11s, "Shutdown deadline fired early");
    contains(child.err.finish(), "Shutdown deadline exceeded in Network/TLS");
}

void full_log_output(const Executables& binaries) {
    for (const bool socket : {false, true}) {
        Fixture fixture(binaries);
        Channel channel(socket);
        channel.fill();
        const auto diagnostics = fixture.directory.path / (socket ? "socket.jsonl" : "pipe.jsonl");
        auto child = fixture.start({}, channel.write.get(), {"DC24H_CONNECTION_LOG=" + diagnostics.string()});
        wait_for([&] {
            require(child.running(), "Hub exited before readiness with blocked stderr");
            return fs::exists(diagnostics) && read_file(diagnostics).find("\"event\":\"hub_ready\"") != std::string::npos;
        }, 6s, "Hub did not reach readiness with blocked stderr");
        require(channel.blocking(), "Logger changed inherited stderr flags");
        child.signal();
        child.wait(0);
    }
}

void pending_adc_output(const Executables& binaries) {
    Fixture fixture(binaries);
    fixture.config("[security]\nclose_timeout=10\n");
    for (const std::string_view phase : {"adc_output", "adc_stalled"}) {
        auto child = fixture.start(phase);
        AdcPeer peer(connect_ipv4_loopback(child.err.listener("Network"), 4s));
        peer.send("HSUP ADBASE ADTIGR");
        child.out.marker("adc_output\n");
        child.signal();
        child.err.marker("Received SIGTERM");
        child.release();
        const bool stalled = phase == "adc_stalled";
        require(peer.drain_until_closed() == (stalled ? "" : "ISUP ADBASE ADTIGR\n"),
                "Unexpected pending reply during shutdown");
        child.wait(0);
        if (stalled) {
            contains(child.err.finish(), "Network drain deadline exceeded");
        }
    }
}

void tls_close_notify(const Executables& binaries) {
    Fixture fixture(binaries);
    const auto cert = fixture.tls();
    auto tls = trust_loopback_certificate(cert);
    fixture.config("[hub]\nname_file=hub-name.txt\n");
    const auto name = fixture.directory.path / "hub-name.txt";
    write_private_file(name, "Original\n");
    const auto api = fixture.api();
    auto child = fixture.start("drain");
    AdcPeer peer(connect_ipv4_loopback(child.err.listener("ADCS")), &tls);
    peer.handshake();
    child.signal();
    child.out.marker("drain\n");
    expect_write_gate(api);
    require(set_hub_name(api.endpoint, "invalid").status == 401, "API skipped authentication during shutdown");
    require(read_file(name) == "Original\n", "API modified the hub name during shutdown");
    child.release();
    peer.expect_eof();
    child.wait(0);
    require(!fs::exists(api.endpoint), "API left its socket after the drain");
}
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 4, "Expected the production hub, instrumented hub and OpenSSL path");
        ::signal(SIGPIPE, SIG_IGN);
        const Executables binaries{argv[1], argv[2], argv[3]};
        ini_directory_replacement(binaries);
        if constexpr (DC24H_ENABLE_DATABASE) { database_handshake(binaries); }
        api_bind(binaries);
        api_resource_errors(binaries);
        replacement_socket(binaries);
        listener_failure(binaries);
        full_log_output(binaries);
        pending_adc_output(binaries);
        if (std::string_view(binaries.openssl).empty()) {
            std::cout << "OpenSSL CLI unavailable, skipping TLS-dependent shutdown cases\n";
        } else {
            fatal_diagnostics(binaries);
            fatal_stderr(binaries);
            api_worker_recovery(binaries);
            tls_load_interrupted(binaries);
            shutdown_deadline(binaries);
            tls_close_notify(binaries);
        }
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
