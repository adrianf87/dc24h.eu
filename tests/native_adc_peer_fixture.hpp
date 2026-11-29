#pragma once
// Native ADC/ADCS process fixture. No test-side Python or Python runtime.
#include "native_hub_fixture.hpp"
#include "dc24h/adc/identity_hash.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <memory>
#include <openssl/ssl.h>
#include <regex>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <thread>
#include <vector>

namespace native_adc {
namespace fs = std::filesystem;
using native_hub::Process;
using native_hub::Socket;
using native_hub::require;

class Directory {
    fs::path path_;
public:
    Directory() {
        auto name = (fs::temp_directory_path() / "dc24h-native-adc-XXXXXX").string();
        require(::mkdtemp(name.data()) != nullptr, "Could not create isolated TLS fixture");
        path_ = name;
    }
    Directory(const Directory&) = delete;
    Directory& operator=(const Directory&) = delete;
    ~Directory() { std::error_code ec; fs::remove_all(path_, ec); }
    const fs::path& path() const { return path_; }
};

inline void create_credentials(const fs::path& directory) {
    const auto cert = (directory / "certificate.pem").string();
    const auto key = (directory / "private.pem").string();
    std::array<std::string, 20> arguments{
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-days", "1", "-subj", "/CN=localhost",
        "-addext", "basicConstraints=critical,CA:FALSE",
        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1",
        "-addext", "keyUsage=digitalSignature,keyEncipherment",
        "-addext", "extendedKeyUsage=serverAuth",
        "-keyout", key
    };
    std::vector<std::string> command(arguments.begin(), arguments.end());
    command.insert(command.end(), {"-out", cert});
    const auto pid = ::fork();
    require(pid >= 0, "Could not start openssl credential generation");
    if (pid == 0) {
        const int null = ::open("/dev/null", O_WRONLY);
        if (null >= 0) {
            ::dup2(null, STDOUT_FILENO);
            ::dup2(null, STDERR_FILENO);
            ::close(null);
        }
        std::vector<char*> pointers;
        for (auto& item : command) pointers.push_back(item.data());
        pointers.push_back(nullptr);
        ::execvp("openssl", pointers.data());
        _exit(127);
    }
    const auto deadline = native_hub::clock::now() + std::chrono::seconds(15);
    int status = 0;
    while (native_hub::clock::now() < deadline) {
        if (::waitpid(pid, &status, WNOHANG) == pid) {
            require(WIFEXITED(status) && WEXITSTATUS(status) == 0,
                    "Disposable TLS credential generation failed");
            return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    ::kill(pid, SIGKILL);
    (void)::waitpid(pid, &status, 0);
    throw std::runtime_error("Disposable TLS credential generation timed out");
}

class Hub {
    Directory directory_;
    std::unique_ptr<Process> process_;
public:
    explicit Hub(const std::string& binary, std::string network_options = {},
                 std::string security_options = {}) {
        create_credentials(directory_.path());
        const auto config = directory_.path() / "hub.ini";
        std::ofstream stream(config);
        stream << "[network]\nlisten=127.0.0.1:0\nadcs_listen=127.0.0.1:0\n"
               << network_options
               << "[tls]\ncertificate=certificate.pem\nprivate_key=private.pem\n";
        if (!security_options.empty()) stream << "[security]\n" << security_options;
        stream.close();
        require(stream.good(), "Could not create isolated ADC/TLS config");
        process_ = std::make_unique<Process>(binary,
            std::vector<std::string>{"--config", config.string(), "--log-connections", "on"});
    }
    Process& process() { return *process_; }
    fs::path certificate() const { return certificate_path(); }
    fs::path certificate_path() const { return directory_.path() / "certificate.pem"; }
    void stop() { process_->stop(); }
    const std::string& log() const { return process_->log(); }
};

class TlsContext {
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> context_{nullptr, SSL_CTX_free};
public:
    explicit TlsContext(const fs::path& cert) {
        context_.reset(SSL_CTX_new(TLS_client_method()));
        require(static_cast<bool>(context_), "Could not allocate TLS 1.2+ test context");
        require(SSL_CTX_set_min_proto_version(context_.get(), TLS1_2_VERSION) == 1,
                "TLS test must reject old protocol versions");
        SSL_CTX_set_options(context_.get(), SSL_OP_IGNORE_UNEXPECTED_EOF);
        SSL_CTX_set_verify(context_.get(), SSL_VERIFY_PEER, nullptr);
        require(SSL_CTX_load_verify_locations(context_.get(), cert.c_str(), nullptr) == 1,
                "Could not load disposable TLS certificate");
    }
    SSL_CTX* get() const { return context_.get(); }
};

inline std::pair<std::string, std::string> pair(unsigned seed) {
    dc24h::adc::TigerDigest pid{};
    for (std::size_t index = 0; index < pid.size(); ++index)
        pid[index] = static_cast<std::uint8_t>((index + seed) % 256);
    const auto cid = dc24h::adc::tiger192(pid);
    require(cid.has_value(), "Tiger provider unavailable for ADC identity");
    return {dc24h::adc::tiger_base32(pid), dc24h::adc::tiger_base32(*cid)};
}

class Peer {
    Socket socket_;
    std::unique_ptr<SSL, decltype(&SSL_free)> tls_{nullptr, SSL_free};
    std::string pending_;
public:
    std::string sid;
    Peer(Process& hub, TlsContext& context, bool encrypted)
        : socket_(encrypted ? hub.connect_port(hub.tls_port()) : hub.connect()) {
        if (encrypted) {
            tls_.reset(SSL_new(context.get()));
            require(static_cast<bool>(tls_), "Could not allocate TLS test peer");
            require(SSL_set_fd(tls_.get(), socket_.native_handle()) == 1,
                    "Could not bind TLS peer to socket");
            require(SSL_set_tlsext_host_name(tls_.get(), "localhost") == 1,
                    "Could not set TLS SNI");
            require(SSL_set1_host(tls_.get(), "localhost") == 1, "Could not enforce TLS hostname");
            require(SSL_connect(tls_.get()) == 1, "TLS connection to isolated ADCS refused");
            require(SSL_get_verify_result(tls_.get()) == X509_V_OK,
                    "Isolated ADCS certificate failed trust verification");
        }
    }
    Peer(const Peer&) = delete;
    Peer& operator=(const Peer&) = delete;
    void close() { socket_.close(); }
    bool pending_empty() const { return pending_.empty(); }
    void write(std::string_view bytes) {
        if (!tls_) { socket_.send(bytes); return; }
        while (!bytes.empty()) {
            const int written = SSL_write(tls_.get(), bytes.data(), static_cast<int>(bytes.size()));
            require(written > 0, "Failed to write ADCS application frame");
            bytes.remove_prefix(static_cast<std::size_t>(written));
        }
    }
    void send(std::string_view frame) { write(frame); write("\n"); }
    int read(char* buffer, std::size_t length) {
        if (!tls_) {
            const auto result = ::recv(socket_.native_handle(), buffer, length, 0);
            if (result < 0 && errno == ECONNRESET) return 0;
            require(result >= 0, "Failed to receive ADC application data");
            return static_cast<int>(result);
        }
        const auto count = SSL_read(tls_.get(), buffer, static_cast<int>(length));
        if (count > 0) return count;
        const auto error = SSL_get_error(tls_.get(), count);
        if (error == SSL_ERROR_ZERO_RETURN ||
            (error == SSL_ERROR_SYSCALL && errno == 0)) return 0;
        throw std::runtime_error("Failed to receive verified ADCS application data");
    }
    std::string line() {
        while (true) {
            const auto end = pending_.find('\n');
            if (end != std::string::npos) {
                auto result = pending_.substr(0, end);
                pending_.erase(0, end + 1);
                return result;
            }
            char buffer[4096];
            const auto got = read(buffer, sizeof(buffer));
            require(got > 0, "Hub closed before expected ADC application reply");
            pending_.append(buffer, static_cast<std::size_t>(got));
            require(pending_.size() <= 256 * 1024, "Unbounded ADC reply buffer");
        }
    }
    std::string drain() {
        std::string output = std::move(pending_);
        pending_.clear();
        char buffer[4096];
        while (true) {
            const auto got = read(buffer, sizeof(buffer));
            if (!got) break;
            output.append(buffer, static_cast<std::size_t>(got));
            require(output.size() <= 1024 * 1024, "Unbounded ADC terminal reply");
        }
        return output;
    }
    void handshake(bool fragmented = false) {
        constexpr std::string_view sup = "HSUP ADBASE ADTIGR\n";
        if (fragmented) {
            for (char byte : sup) write(std::string_view(&byte, 1));
        } else write(sup);
        require(line() == "ISUP ADBASE ADTIGR", "ADC server support handshake mismatch");
        const auto response = line();
        require(std::regex_match(response, std::regex(R"(ISID [A-Z2-7]{4})")),
                "ADC session identity was not assigned");
        sid = response.substr(5);
    }
    std::string identity(std::string_view nickname, unsigned seed) const {
        const auto [pid, cid] = pair(seed);
        return "BINF " + sid + " NI" + std::string(nickname) + " ID" + cid + " PD" + pid +
               " I40.0.0.0 DEHello\\sworld XXPrivateUnknown";
    }
    void login(std::string_view nickname, unsigned seed) {
        handshake();
        send(identity(nickname, seed));
        auto reply = line();
        require(reply.starts_with("IINF "), "Hub did not announce ADC identity");
        std::size_t attempts = 0;
        while (!reply.starts_with("BINF " + sid + " ")) {
            require(reply.find(" PD") == std::string::npos && reply.find(" XX") == std::string::npos,
                    "Private PID or unknown field exposed by hub");
            require(++attempts < 100, "Hub never announced ready ADC session");
            reply = line();
        }
        require(reply.find(" PD") == std::string::npos && reply.find(" XX") == std::string::npos,
                "Private PID or unknown field exposed by hub");
        require(line() == "IMSG Welcome\\sto\\sdc24h.eu.\\sGuest\\saccess\\sis\\senabled.",
                "Unexpected guest welcome after ADC login");
    }
};
} // namespace native_adc
