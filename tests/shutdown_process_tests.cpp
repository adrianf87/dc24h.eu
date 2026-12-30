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

ApiResponse set_hub_name(const fs::path& endpoint, std::string_view token) {
    constexpr std::string_view body = "name=Changed";
    const auto request = api_request_head("POST", "/api/v1/hub/name", token) +
                         "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " +
                         std::to_string(body.size()) + "\r\n\r\n" + std::string(body);
    const auto socket = connect_api(endpoint);
    send_all(socket.get(), request);
    return parse_api_reply(read_api_reply(socket));
}

void expect_write_gate(const ApiCredentials& api) {
    require(request_api(api.endpoint, "GET", "/api/v1/ready", api.token).status == 503,
            "API still reported readiness during shutdown");
    const auto response = set_hub_name(api.endpoint, api.token);
    require(response.status == 503 && Json::parse(response.body) == Json{{"error", "shutting_down"}},
            "API failed to report the shutdown write gate");
}

void ini_directory_replacement(const Executables& binaries) {
    Fixture fixture(binaries);
    const auto original = fixture.directory.path / "source";
    fs::create_directory(original);
    const auto relocated = original / fixture.ini.filename();
    fs::rename(fixture.ini, relocated);
    fixture.ini = relocated;
    auto child = fixture.start("ini_directory");
    child.out.marker("ini_directory\n");
    fs::rename(original, fixture.directory.path / "moved");
    fs::create_directory(original);
    write_private_file(fixture.ini, "[logging]\nfile=unexpected.log\n");
    child.release();
    child.wait(2);
    contains(child.err.finish(), "Configuration path changed while reading");
    require(!fs::exists(original / "unexpected.log"), "Hub used the replacement configuration directory");
}

void fatal_diagnostics(const Executables& binaries) {
    Fixture fixture(binaries);
    fixture.tls();
    fixture.config("[logging]\nlevel=off\n[general]\nlanguage=pl\n");
    const auto diagnostics = fixture.directory.path / "fatal.jsonl";
    auto child = fixture.start("fatal", -1, {"DC24H_CONNECTION_LOG=" + diagnostics.string()});
    child.wait(1);
    const auto log = child.err.finish();
    std::istringstream lines(log);
    std::string first, extra;
    require(static_cast<bool>(std::getline(lines, first)) && !std::getline(lines, extra),
            "Expected one fatal diagnostic");
    contains(first, "Błąd huba: Nieoczekiwany błąd procesu");
    const auto records = read_file(diagnostics);
    std::istringstream json_lines(records);
    unsigned failed = 0;
    for (std::string line; std::getline(json_lines, line);) {
        if (Json::parse(line).at("event") == "hub_failed") {
            ++failed;
        }
    }
    require(failed == 1, "Expected one hub_failed event");
    for (const auto* output : {&log, &records}) {
        for (const auto* private_text : {"TEST_PRIVATE_FATAL", "UNTRUSTED_LINE", "\x1b"}) {
            excludes(*output, private_text);
        }
    }
}

void fatal_stderr(const Executables& binaries) {
    Fixture fixture(binaries);
    fixture.tls();
    fixture.config("[logging]\nlevel=off\n");
    for (const bool keep_reader : {true, false}) {
        Channel channel;
        if (keep_reader) {
            channel.fill();
        } else {
            channel.read = Fd{};
        }
        auto child = fixture.start("fatal", channel.write.get());
        child.wait(1);
        require(channel.blocking(), "Fatal handler changed stderr flags");
    }
    for (const std::string_view phase : {"fatal", "fatal_blocked_stderr"}) {
        const auto log = fixture.directory.path / "fatal.log";
        const Fd file(::open(log.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600));
        require(file.get() >= 0, "Cannot open fatal diagnostic file");
        auto child = fixture.start(phase, file.get());
        child.wait(1);
        if (phase == "fatal") {
            contains(read_file(log), "Hub failure: Unexpected process error");
        }
    }
}

void database_handshake(const Executables& binaries) {
    Fixture fixture(binaries);
    const auto endpoint = fixture.directory.path / "db.sock";
    const auto password = fixture.directory.path / "db.password";
    write_private_file(password, "fixture-only-password\n");
    fixture.config("[database]\nenabled=on\nsocket=" + endpoint.string() + "\npassword_file=" +
                   password.string() + "\ntimeout=60\n");
    const auto listener = listen_unix(endpoint);
    auto child = fixture.start();
    pollfd input{listener.get(), POLLIN, 0};
    require(::poll(&input, 1, 5000) > 0, "Hub did not reach the database greeting");
    const Fd peer(::accept4(listener.get(), nullptr, nullptr, SOCK_CLOEXEC));
    const timeval timeout{1, 0};
    require(peer.get() >= 0 && ::setsockopt(peer.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0,
            "Cannot accept the database fixture connection");
    child.signal();
    child.wait(0);
    char byte{};
    require(::recv(peer.get(), &byte, 1, 0) == 0, "Hub did not close the database connection");
    const auto log = child.err.finish();
    contains(log, "Received SIGTERM");
    excludes(log, "Core running");
}

void api_bind(const Executables& binaries) {
    Fixture fixture(binaries);
    const auto api = fixture.api();
    auto child = fixture.start("api");
    child.out.marker("api\n");
    require(fs::is_socket(api.endpoint), "API did not create its socket");
    child.signal();
    child.err.marker("Received SIGTERM");
    child.release();
    child.wait(0);
    require(!fs::exists(api.endpoint), "API left a socket after an interrupted bind");
    excludes(child.err.finish(), "Core running");
}

void api_resource_errors(const Executables& binaries) {
    Fixture fixture(binaries);
    const auto api = fixture.api();
    auto child = fixture.start("api_resources");
    child.err.listener("Network");
    const auto start = std::chrono::steady_clock::now();
    const auto counters = fetch_status(api.endpoint, api.token).at("api_security");
    require(std::chrono::steady_clock::now() - start >= 1400ms, "API resource retry did not back off");
    require(counters.at("accept_resource_pauses") == 4 && counters.at("worker_failures") == 0,
            "API did not recover from all four accept errors");
    child.signal();
    child.wait(0);
}

void api_worker_recovery(const Executables& binaries) {
    Fixture fixture(binaries);
    const auto cert = fixture.tls();
    const auto tls = trust_loopback_certificate(cert);
    const auto api = fixture.api();
    auto child = fixture.start("api_worker");
    const auto plain_port = child.err.listener("Network");
    const auto tls_port = child.err.listener("ADCS");
    for (const bool encrypted : {false, true}) {
        const auto failed = connect_api(api.endpoint);
        require(read_api_reply(failed).empty(), "Failed API worker sent a response");
        AdcPeer peer(connect_ipv4_loopback(encrypted ? tls_port : plain_port), encrypted ? &tls : nullptr);
        peer.handshake();
        child.err.marker("Local API worker recovered", encrypted ? 2 : 1);
    }
    const auto status = fetch_status(api.endpoint, api.token);
    require(status.at("server").at("core_running") == true, "Core stopped after API worker failures");
    const auto& counters = status.at("api_security");
    require(counters.at("worker_failures") == 2 && counters.at("worker_restarts") == 2,
            "API worker recovery counters were incorrect");
    child.signal();
    child.wait(0);
}

void replacement_socket(const Executables& binaries) {
    Fixture fixture(binaries);
    const auto api = fixture.api();
    auto child = fixture.start("api_replacement");
    child.err.listener("Network");
    child.signal();
    child.out.marker("api_replacement\n");
    fs::rename(api.endpoint, fixture.directory.path / "original.sock");
    write_private_file(api.endpoint, "replacement");
    child.release();
    child.wait(0);
    require(read_file(api.endpoint) == "replacement", "API cleanup changed the replacement file");
}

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
