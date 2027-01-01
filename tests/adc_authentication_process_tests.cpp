#include "process_test_support.hpp"

#include "dc24h/accounts/management.hpp"

#include <gcrypt.h>
#include <nlohmann/json.hpp>
#include <openssl/ssl.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#ifdef DC24H_TEST_NCDC
#include <poll.h>
#include "ncdc_terminal_client.hpp"
#include <sqlite3.h>
#endif

#include <algorithm>
#include <array>
#include <cerrno>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <functional>
#include <initializer_list>
#include <iostream>
#include <map>
#include <regex>
#include <set>
#include <thread>
#include <tuple>
#include <utility>

namespace {

using namespace process_test;
using Json = nlohmann::json;
using Form = std::map<std::string, std::string>;

const std::string password = "ADC wire password 42!";
const std::string owner_password = "Account ownership password 42!";
const std::string welcome = R"(IMSG Authentication\sready.)";

// Avoid putting untrusted protocol replies, credentials or private paths in test output.
template<class Actual, class Expected>
void expect_equal(const Actual& actual, const Expected& expected,
                  std::source_location where = std::source_location::current()) {
    require(actual == expected, "Unexpected value", where);
}

using TigerDigest = std::array<std::uint8_t, 24>;
constexpr std::string_view base32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

std::string encode_base32(const TigerDigest& bytes) {
    std::string output;
    std::uint32_t bits = 0;
    unsigned available = 0;
    for (const auto byte : bytes) {
        bits = (bits << 8U) | byte;
        available += 8;
        while (available >= 5) {
            available -= 5;
            output += base32[(bits >> available) & 31U];
        }
    }
    output += base32[(bits << (5U - available)) & 31U];
    return output;
}

TigerDigest decode_nonce(std::string_view nonce) {
    require(nonce.size() == 39, "Invalid GPA nonce length");
    TigerDigest bytes{};
    std::uint32_t bits = 0;
    unsigned available = 0;
    std::size_t index = 0;
    for (const auto ch : nonce) {
        const auto digit = base32.find(ch);
        require(digit != base32.npos, "Invalid GPA base32 digit");
        bits = (bits << 5U) | static_cast<std::uint32_t>(digit);
        available += 5;
        if (available >= 8) {
            available -= 8;
            bytes[index++] = static_cast<std::uint8_t>(bits >> available);
        }
    }
    require((bits & 7U) == 0, "Invalid GPA base32 padding bits");
    return bytes;
}

TigerDigest tiger(const auto& bytes) {
    require(gcry_check_version(nullptr) != nullptr && gcry_md_test_algo(GCRY_MD_TIGER1) == 0,
            "Tiger unavailable in the test client");
    TigerDigest digest{};
    // Keep wire expectations independent of the hub's PID/CID and PAS implementation.
    gcry_md_hash_buffer(GCRY_MD_TIGER1, digest.data(), bytes.data(), bytes.size());
    return digest;
}

Fd socket_fd(int family) {
    return Fd(::socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0));
}

sockaddr_in ipv4(unsigned port, const char* address = "127.0.0.1") {
    sockaddr_in endpoint{};
    endpoint.sin_family = AF_INET;
    endpoint.sin_port = htons(static_cast<uint16_t>(port));
    require(::inet_pton(AF_INET, address, &endpoint.sin_addr) == 1, "Invalid loopback address");
    return endpoint;
}

sockaddr_un unix_address(const fs::path& path) {
    sockaddr_un endpoint{};
    endpoint.sun_family = AF_UNIX;
    require(path.native().size() < sizeof(endpoint.sun_path), "Unix fixture socket path too long");
    std::memcpy(endpoint.sun_path, path.c_str(), path.native().size() + 1);
    return endpoint;
}

bool timed_out() { return errno == EAGAIN || errno == EWOULDBLOCK; }

std::string form_encode(std::string_view input) {
    constexpr std::string_view hex = "0123456789ABCDEF";
    std::string encoded;
    for (const unsigned char ch : input) {
        if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
            ch == '-' || ch == '_' || ch == '.') {
            encoded += static_cast<char>(ch);
        } else {
            encoded += '%';
            encoded += hex[ch >> 4U];
            encoded += hex[ch & 0xFU];
        }
    }
    return encoded;
}

void includes(std::string_view text, std::string_view part,
              std::source_location where = std::source_location::current()) {
    require(text.find(part) != text.npos, "Missing expected text", where);
}

void starts(std::string_view text, std::string_view prefix,
            std::source_location where = std::source_location::current()) {
    require(text.starts_with(prefix), "Unexpected prefix", where);
}

void excludes(std::string_view text, std::initializer_list<std::string_view> parts,
              std::source_location where = std::source_location::current()) {
    for (const auto part : parts) {
        require(text.find(part) == text.npos, "Found forbidden text", where);
    }
}

std::vector<std::string> split(std::string_view text, std::string_view delimiter) {
    std::vector<std::string> result;
    for (auto position = text.find(delimiter); position != text.npos; position = text.find(delimiter)) {
        result.emplace_back(text.substr(0, position));
        text.remove_prefix(position + delimiter.size());
    }
    result.emplace_back(text);
    return result;
}

std::string replaced(std::string text, std::string_view from, std::string_view to) {
    for (auto offset = text.find(from); offset != text.npos; offset = text.find(from, offset + to.size())) {
        text.replace(offset, from.size(), to);
    }
    return text;
}

std::size_t count(std::string_view text, std::string_view part) {
    std::size_t occurrences = 0;
    for (auto offset = text.find(part); offset != text.npos; offset = text.find(part, offset + part.size())) {
        ++occurrences;
    }
    return occurrences;
}

std::pair<std::string, std::string> identity_pair(unsigned seed) {
    TigerDigest pid{};
    for (std::size_t i = 0; i < pid.size(); ++i) {
        pid[i] = static_cast<std::uint8_t>(seed + i);
    }
    return {encode_base32(pid), encode_base32(tiger(pid))};
}

std::string response(std::string_view nonce, std::string_view secret = password) {
    const auto salt = decode_nonce(nonce);
    std::vector<std::uint8_t> value(secret.begin(), secret.end());
    value.insert(value.end(), salt.begin(), salt.end());
    return encode_base32(tiger(value));
}

struct Options {
    std::string hub;
    std::string core_fixture;
    std::string openssl;
    std::string ncdc;
    fs::path source;
    std::string owner_cli;
};

class Socket {
public:
    explicit Socket(Fd descriptor);
    static Socket tcp(unsigned port, const char* source);
    static Socket local(const fs::path& path);
    static Socket listen_local(const fs::path& path);
    static Socket occupy_tcp();

    Socket accept() const;
    unsigned port() const;
    int fd() const { return descriptor_.get(); }
    void close() { descriptor_ = Fd(); }
    void timeout(std::chrono::milliseconds duration) const;
    void send(std::string_view text) const;
    std::optional<std::string> receive() const;
    std::string read_all() const;

private:
    Fd descriptor_;
};

struct Config {
    Config(const Options& options, std::string_view database, const fs::path& key,
           bool require_tls = true, std::string_view policy = {}, unsigned login_timeout = 2);
    void append(std::string_view text) const;
    void enable_api();
    Json api(std::string_view path = "/api/v1/status", const Form& form = {}, int status = 200,
             std::source_location where = std::source_location::current()) const;

    const TestDirectory directory;
    const fs::path ini;
    const fs::path cert;
    const fs::path api_socket;
    std::string token;
};

class Hub {
public:
    Hub(const Options& options, const Config& config, bool log_connections = false,
        const std::vector<std::string>& environment = {}, bool pause_restart = false);
    std::string log() const;
    void wait_for(const std::function<bool()>& condition);
    unsigned port(bool secure) const;
    void next_generation();
    void stop();
    pid_t pid() const { return child_->pid(); }
    void stop_while_restarting();

private:
    const TestDirectory directory_;
    const fs::path log_file_;
    const fs::path output_file_;
    Fd pause_input_;
    std::unique_ptr<Child> child_;
    std::size_t log_start_ = 0;
};

class Peer {
public:
    Peer(const Hub& hub, const Config& config, bool secure = true, const char* source = nullptr);
    void send(const std::string& wire);
    std::string line();
    std::optional<std::string> try_line();
    void handshake();
    std::string identity(const std::string& nick, unsigned seed) const;
    std::string identify(const std::string& nick = "RegisteredADC", unsigned seed = 7);
    std::string challenge(const std::string& nick = "RegisteredADC", unsigned seed = 7);
    void answer(std::string_view nonce, std::string_view secret = password);
    std::string authenticate(const std::string& nick = "RegisteredADC", unsigned seed = 7,
                             std::string_view secret = password);
    std::vector<std::string> login(const std::string& nick, unsigned seed, const std::string& greeting = welcome,
                                   std::optional<unsigned> share = {});
    std::string finish();
    void refused(std::string first, std::string_view status = "ISTA 223 ");
    void refused();
    void terminal(bool close_notify = false, std::source_location where = std::source_location::current());
    void silence(std::chrono::milliseconds duration);
    void close();
    void timeout(std::chrono::milliseconds duration) const { socket_.timeout(duration); }
    std::string bot_reply();
    std::string bot_reply(const std::string& wire) const;
    void chat(const std::string& message);
    std::string command(const std::string& message);

    std::string sid;
    std::string bot_sid;

private:
    std::vector<std::string> roster();
    std::optional<std::string> receive();
    Socket socket_;
    TlsContext tls_context_{nullptr, SSL_CTX_free};
    TlsSession tls_{nullptr, SSL_free};
    std::string pending_;
};

Socket::Socket(Fd descriptor) : descriptor_(std::move(descriptor)) {
    require(fd() >= 0, "Cannot open fixture socket");
    timeout(3s);
}

Socket Socket::tcp(unsigned port, const char* source) {
    Socket socket(socket_fd(AF_INET));
    if (source != nullptr) {
        const auto address = ipv4(0, source);
        require(::bind(socket.fd(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0,
                "Cannot bind fixture source IP");
    }
    const auto address = ipv4(port);
    require(::connect(socket.fd(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0,
            "Cannot connect to fixture TCP listener");
    return socket;
}

Socket Socket::local(const fs::path& path) {
    Socket socket(socket_fd(AF_UNIX));
    const auto address = unix_address(path);
    require(::connect(socket.fd(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0,
            "Cannot connect to fixture Unix socket");
    return socket;
}

Socket Socket::listen_local(const fs::path& path) {
    Socket socket(socket_fd(AF_UNIX));
    const auto address = unix_address(path);
    require(::bind(socket.fd(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0 &&
            ::listen(socket.fd(), 1) == 0, "Cannot open fixture Unix listener");
    return socket;
}

Socket Socket::occupy_tcp() {
    Socket socket(socket_fd(AF_INET));
    const auto address = ipv4(0);
    require(::bind(socket.fd(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0 &&
            ::listen(socket.fd(), 1) == 0, "Cannot reserve fixture TCP port");
    return socket;
}

Socket Socket::accept() const {
    return Socket(Fd(::accept4(fd(), nullptr, nullptr, SOCK_CLOEXEC)));
}

unsigned Socket::port() const {
    sockaddr_in address{};
    socklen_t size = sizeof(address);
    require(::getsockname(fd(), reinterpret_cast<sockaddr*>(&address), &size) == 0, "Cannot read fixture TCP port");
    return ntohs(address.sin_port);
}

void Socket::timeout(std::chrono::milliseconds duration) const {
    const timeval value{duration.count() / 1000, (duration.count() % 1000) * 1000};
    require(::setsockopt(fd(), SOL_SOCKET, SO_RCVTIMEO, &value, sizeof(value)) == 0 &&
            ::setsockopt(fd(), SOL_SOCKET, SO_SNDTIMEO, &value, sizeof(value)) == 0,
            "Cannot configure fixture socket timeout");
}

void Socket::send(std::string_view text) const {
    while (!text.empty()) {
        const auto sent = ::send(fd(), text.data(), text.size(), MSG_NOSIGNAL);
        if (sent < 0 && errno == EINTR) {
            continue;
        }
        require(sent > 0, "Fixture socket write failed");
        text.remove_prefix(static_cast<std::size_t>(sent));
    }
}

std::optional<std::string> Socket::receive() const {
    std::array<char, 4096> buffer{};
    ssize_t size;
    do {
        size = ::recv(fd(), buffer.data(), buffer.size(), 0);
    } while (size < 0 && errno == EINTR);
    if (size < 0 && timed_out()) {
        return std::nullopt;
    }
    require(size >= 0, "Fixture socket read failed");
    return std::string(buffer.data(), static_cast<std::size_t>(size));
}

std::string Socket::read_all() const {
    std::string result;
    for (;;) {
        const auto chunk = receive();
        require(chunk.has_value(), "Fixture socket read timed out");
        if (chunk->empty()) {
            return result;
        }
        result += *chunk;
        require(result.size() <= 1024 * 1024, "Fixture HTTP reply exceeded its bound");
    }
}

Config::Config(const Options& options, std::string_view database, const fs::path& key,
               bool require_tls, std::string_view policy, unsigned login_timeout)
    : directory("dc24h-adc"), ini(directory.path / "hub.ini"),
      cert(directory.path / "certificate.pem"), api_socket(directory.path / "admin.sock") {
    const auto private_key = directory.path / "private.pem";
    create_loopback_certificate(options.openssl, cert, private_key, directory.path / "openssl.log");
    write_private_file(ini, "[network]\nlisten=127.0.0.1:0\nadcs_listen=127.0.0.1:0\n"
                       "[tls]\ncertificate=" + cert.string() + "\nprivate_key=" + private_key.string() + "\n" +
                       std::string(database) + "[authentication]\nenabled=on\nkey_file=" + key.string() +
                       "\nrequire_tls=" + (require_tls ? "on" : "off") +
                       "\n[security]\nlogin_timeout=" + std::to_string(login_timeout) + "\nmax_accepts_per_minute=1000\n"
                       "[chat]\nwelcome_message=Authentication ready.\n" + std::string(policy));
}

void Config::append(std::string_view text) const {
    std::ofstream output(ini, std::ios::app);
    output << text;
    output.close();
    require(output.good(), "Cannot update fixture INI");
}

void Config::enable_api() {
    token = random_token();
    write_private_file(directory.path / "admin.token", token + "\n");
    append("\n[api]\nenabled=on\nsocket=admin.sock\ntoken_file=admin.token\n");
}

Json Config::api(std::string_view path, const Form& form, int status, std::source_location where) const {
    const auto started = std::chrono::steady_clock::now();
    const auto peer = Socket::local(api_socket);
    peer.timeout(4s);
    std::string request = std::string(form.empty() ? "GET " : "POST ") + std::string(path) +
                          " HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer " + token + "\r\n";
    if (form.empty()) {
        peer.send(request + "\r\n");
    } else {
        std::string body;
        for (const auto& [key, value] : form) {
            if (!body.empty()) {
                body += '&';
            }
            body += form_encode(key) + '=' + form_encode(value);
        }
        peer.send(request + "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " +
                  std::to_string(body.size()) + "\r\n\r\n" + body);
    }
    const auto reply = peer.read_all();
    // Several steps use the same endpoint. Identify the caller without dumping the reply or submitted data.
    if (!reply.starts_with("HTTP/1.1 " + std::to_string(status) + " ")) {
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started);
        const auto code = reply.starts_with("HTTP/1.1 ") ? reply.substr(9, 3) : std::string{};
        const bool numeric = code.size() == 3 && code.find_first_not_of("0123456789") == code.npos;
        require(false, "Expected HTTP " + std::to_string(status) + " for " + std::string(path) + ", got " +
            (numeric ? code : "invalid status") + " after " + std::to_string(elapsed.count()) + " ms", where);
    }
    const auto body = reply.find("\r\n\r\n");
    require(body != reply.npos, "Incomplete fixture HTTP response", where);
    return Json::parse(reply.substr(body + 4), nullptr, false);
}

Hub::Hub(const Options& options, const Config& config, bool log_connections,
         const std::vector<std::string>& environment, bool pause_restart)
    : directory_("dc24h-hub"), log_file_(directory_.path / "hub.log"), output_file_(directory_.path / "hub.out") {
    const Fd out(::open(output_file_.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0600));
    const Fd err(::open(log_file_.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0600));
    Fd input;
    if (pause_restart) {
        std::array<int, 2> descriptors{};
        require(::pipe2(descriptors.data(), O_CLOEXEC) == 0, "Cannot create restart control pipe");
        input = Fd(descriptors[0]);
        pause_input_ = Fd(descriptors[1]);
    } else {
        input = Fd(::open("/dev/null", O_RDONLY | O_CLOEXEC));
    }
    std::vector<std::string> arguments{pause_restart ? options.core_fixture : options.hub,
                                       "--config", config.ini.string()};
    if (log_connections) {
        arguments.insert(arguments.end(), {"--log-connections", "on"});
    }
    child_ = std::make_unique<Child>(std::move(arguments), input.get(), out.get(), err.get(), environment);
    wait_for([&] { return count(log(), "Network listening on ") == 1 && count(log(), "ADCS listening on ") == 1 &&
                          (config.token.empty() || fs::is_socket(config.api_socket)); });
}

std::string Hub::log() const { return read_file(log_file_).substr(log_start_); }

void Hub::wait_for(const std::function<bool()>& condition) {
    const auto deadline = std::chrono::steady_clock::now() + 8s;
    while (!condition()) {
        require(!child_->poll(), "Fixture hub exited before the expected event");
        require(std::chrono::steady_clock::now() < deadline, "Fixture hub did not reach the expected event");
        std::this_thread::sleep_for(15ms);
    }
}

unsigned Hub::port(bool secure) const {
    const std::regex pattern(secure ? R"(ADCS listening on 127\.0\.0\.1:([0-9]+))"
                                    : R"(Network listening on 127\.0\.0\.1:([0-9]+))");
    const auto current = log();
    std::smatch match;
    require(std::regex_search(current, match, pattern), "No matching fixture TCP listener");
    return static_cast<unsigned>(std::stoul(match[1].str()));
}

void Hub::next_generation() {
    log_start_ = fs::file_size(log_file_);
}

void Hub::stop() {
    const auto start = std::chrono::steady_clock::now();
    child_->signal(SIGTERM, "fixture hub");
    expect_equal(child_->wait(3s, "Fixture hub shutdown"), 0);
    require(std::chrono::steady_clock::now() - start < 2s, "Fixture hub shutdown exceeded its bound");
    expect_equal(read_file(output_file_), "");
    expect_equal(count(log(), "Core stopped"), 1U);
    includes(log(), "Network stopped; all TCP sockets closed");
}

void Hub::stop_while_restarting() {
    wait_for([&] { return !read_file(output_file_).empty(); });
    expect_equal(read_file(output_file_), "restart\n");
    child_->signal(SIGTERM, "restarting fixture hub");
    wait_for([&] { return log().find("Received SIGTERM") != std::string::npos; });
    require(::write(pause_input_.get(), "x", 1) == 1, "Cannot release fixture restart gate");
    pause_input_ = Fd();
    expect_equal(child_->wait(5s, "Restart cancellation"), 0);
    expect_equal(count(log(), "Starting dc24h.eu"), 1U);
}

Peer::Peer(const Hub& hub, const Config& config, bool secure, const char* source)
    : socket_(Socket::tcp(hub.port(secure), source)) {
    if (secure) {
        tls_context_ = trust_loopback_certificate(config.cert);
        tls_ = connect_loopback_tls(tls_context_, socket_.fd());
    }
}

void Peer::send(const std::string& wire) {
    const auto frame = wire + '\n';
    if (!tls_) {
        socket_.send(frame);
        return;
    }
    std::size_t written = 0;
    require(SSL_write_ex(tls_.get(), frame.data(), frame.size(), &written) == 1 && written == frame.size(),
            "Fixture TLS write failed");
}

std::optional<std::string> Peer::receive() {
    if (!tls_) {
        return socket_.receive();
    }
    std::array<char, 4096> buffer{};
    const int size = SSL_read(tls_.get(), buffer.data(), static_cast<int>(buffer.size()));
    if (size > 0) {
        return std::string(buffer.data(), static_cast<std::size_t>(size));
    }
    const int error = SSL_get_error(tls_.get(), size);
    if (error == SSL_ERROR_ZERO_RETURN) {
        return std::string{};
    }
    if (error == SSL_ERROR_WANT_READ || (error == SSL_ERROR_SYSCALL && timed_out())) {
        return std::nullopt;
    }
    require(false, "Fixture TLS read failed");
    return std::nullopt;
}

std::string Peer::line() {
    auto frame = try_line();
    require(frame.has_value(), "Hub timed out before sending a complete ADC reply");
    return std::move(*frame);
}

std::optional<std::string> Peer::try_line() {
    for (auto end = pending_.find('\n'); ; end = pending_.find('\n')) {
        if (end != pending_.npos) {
            auto result = pending_.substr(0, end);
            pending_.erase(0, end + 1);
            return result;
        }
        const auto chunk = receive();
        if (!chunk) {
            return std::nullopt;
        }
        require(!chunk->empty(), "Hub closed before sending a complete ADC reply");
        pending_ += *chunk;
        require(pending_.size() <= 256 * 1024, "ADC reply exceeded its bound");
    }
}

void Peer::handshake() {
    send("HSUP ADBASE ADTIGR");
    expect_equal(line(), "ISUP ADBASE ADTIGR");
    const auto reply = line();
    require(std::regex_match(reply, std::regex(R"(ISID [A-Z2-7]{4})")), "Invalid fixture SID");
    sid = reply.substr(5);
}

std::string Peer::identity(const std::string& nick, unsigned seed) const {
    const auto [pid, cid] = identity_pair(seed);
    return "BINF " + sid + " NI" + nick + " ID" + cid + " PD" + pid + R"( I40.0.0.0 DEHello\sworld XXPrivateUnknown)";
}

std::string Peer::identify(const std::string& nick, unsigned seed) {
    handshake();
    send(identity(nick, seed));
    return line();
}

std::string Peer::challenge(const std::string& nick, unsigned seed) {
    const auto reply = identify(nick, seed);
    starts(reply, "IGPA ");
    return reply.substr(5);
}

void Peer::answer(std::string_view nonce, std::string_view secret) {
    send("HPAS " + response(nonce, secret));
}

std::string Peer::authenticate(const std::string& nick, unsigned seed, std::string_view secret) {
    answer(challenge(nick, seed), secret);
    return finish();
}

std::vector<std::string> Peer::roster() {
    std::vector<std::string> frames{line()};
    starts(frames.front(), "IINF ");
    while (!frames.back().starts_with("BINF " + sid + " ")) {
        frames.push_back(line());
        require(frames.size() < 100, "ADC roster exceeded its bound");
    }
    require(frames.size() >= 3, "Missing bot in ADC roster");
    const auto fields = split(frames[frames.size() - 2], " ");
    require(fields.size() > 2 && fields.front() == "BINF" &&
            std::ranges::find(fields, "CT23") != fields.end(), "Invalid bot in ADC roster");
    bot_sid = fields[1];
    require(bot_sid != sid, "Bot and peer share a SID");
    return frames;
}

std::vector<std::string> Peer::login(const std::string& nick, unsigned seed, const std::string& greeting,
                                     std::optional<unsigned> share) {
    handshake();
    send(identity(nick, seed) + (share ? " SS" + std::to_string(*share) : ""));
    auto frames = roster();
    if (!greeting.empty()) {
        frames.push_back(line());
        expect_equal(frames.back(), greeting);
    }
    for (const auto& frame : frames) {
        excludes(frame, {" PD", " XX"});
    }
    return frames;
}

std::string Peer::finish() {
    auto info = roster().back();
    expect_equal(line(), welcome);
    return info;
}

void Peer::refused(std::string first, std::string_view status) {
    starts(first, status);
    starts(line(), "IQUI " + sid + " ");
    terminal(true);
}

void Peer::refused() { refused(line()); }

void Peer::terminal(bool close_notify, std::source_location where) {
    require(pending_.empty(), "Unexpected buffered ADC data before transport close", where);
    if (tls_ && !close_notify) {
        // The hub may close the transport during a controlled shutdown.
        SSL_set_options(tls_.get(), SSL_OP_IGNORE_UNEXPECTED_EOF);
    }
    const auto reply = receive();
    require(reply.has_value(), "Timed out waiting for ADC transport close", where);
    require(reply->empty(), "Unexpected ADC data before transport close", where);
    if (tls_ && close_notify) {
        expect_equal(SSL_shutdown(tls_.get()), 1);
        close();
    }
}

void Peer::silence(std::chrono::milliseconds duration) {
    expect_equal(pending_, "");
    timeout(duration);
    require(!receive().has_value(), "Unexpected ADC traffic");
    timeout(3s);
}

void Peer::close() {
    tls_.reset();
    socket_.close();
}

std::string Peer::bot_reply() { return bot_reply(line()); }

std::string Peer::bot_reply(const std::string& wire) const {
    const auto prefix = "DMSG " + bot_sid + " " + sid + " ";
    const auto suffix = " PM" + bot_sid;
    require(wire.starts_with(prefix) && wire.ends_with(suffix) && wire.size() >= prefix.size() + suffix.size(),
            "Invalid private reply from the hub bot");
    return wire.substr(prefix.size(), wire.size() - prefix.size() - suffix.size());
}

void Peer::chat(const std::string& message) {
    send("BMSG " + sid + " " + replaced(message, " ", R"(\s)"));
}

std::string Peer::command(const std::string& message) {
    chat(message);
    return message.starts_with('!') ? bot_reply() : line();
}

enum class NcdcScenario { login, kick, mute };

#ifdef DC24H_TEST_NCDC
void seed_identity(const fs::path& folder) {
    sqlite3* raw = nullptr;
    const auto status = sqlite3_open_v2((folder / "db.sqlite3").c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr);
    const std::unique_ptr<sqlite3, decltype(&sqlite3_close)> database(raw, sqlite3_close);
    require(status == SQLITE_OK, "Cannot open disposable ncdc SQLite database");
    const auto [pid, cid] = identity_pair(7);
    const auto sql = "BEGIN; UPDATE vars SET value=CASE name WHEN 'pid' THEN '" + pid + "' WHEN 'cid' THEN '" +
                     cid + "' ELSE 'RegisteredADC' END WHERE hub=0 AND name IN ('pid','cid','nick'); COMMIT;";
    require(sqlite3_exec(database.get(), sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK &&
            sqlite3_changes(database.get()) == 3, "Cannot seed disposable ncdc identity");
}

void wait_chat(TerminalClient& client, Peer& observer, std::string_view marker, std::string_view forbidden = {}) {
    // Read without blocking terminal draining. The observer may also receive roster changes.
    observer.timeout(50ms);
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    for (;;) {
        require(std::chrono::steady_clock::now() < deadline, "Authenticated ncdc chat missing");
        client.poll();
        if (auto message = observer.try_line()) {
            if (!forbidden.empty()) {
                excludes(*message, {forbidden});
            }
            if (message->find(marker) != message->npos) {
                break;
            }
        }
    }
    observer.timeout(3s);
}

void exercise_ncdc(const Options& options, std::string_view database, const fs::path& key, NcdcScenario scenario) {
    for (const bool secure : {true, false}) {
        Config config(options, database, key, secure);
        Hub hub(options, config, true);
        const auto session = config.directory.path / "ncdc";
        {
            TerminalClient initialized(options.ncdc, session);
            initialized.quit();
        }
        seed_identity(session);
        TerminalClient client(options.ncdc, session);
        Peer observer(hub, config, false);
        observer.login("NcdcObserver", 101);

        const auto scheme = secure ? "adcs" : "adc";
        auto start = client.mark();
        client.command(std::string("/open authenticated ") + scheme + "://127.0.0.1:" +
                       std::to_string(hub.port(secure)) + "/");
        client.wait_text("password", start);
        start = client.mark();
        client.command("/password Wrong ADC password!");
        client.wait_text("authentication failed", start);
        start = client.mark();
        client.command("/reconnect");
        client.wait_text("password", start);
        client.command("/password " + password);
        client.wait([&] { return count(hub.log(), "event=login_ready") == 2; });
        client.wait_text("authentication ready.");
        starts(observer.line(), "BINF ");
        client.command("NcdcAuthenticatedChat");
        wait_chat(client, observer, "NcdcAuthenticatedChat");

        if (scenario == NcdcScenario::kick) {
            Peer moderator(hub, config, secure);
            moderator.authenticate("ModeratorADC", 12);
            start = client.mark();
            moderator.chat("+kick RegisteredADC NcdcKickNotice");
            client.wait_text("ncdckicknotice", start);
            client.wait([&] { return hub.log().find("event=kicked") != std::string::npos; });
        }
        if (scenario == NcdcScenario::mute) {
            Peer moderator(hub, config, secure);
            moderator.authenticate("ModeratorADC", 12);
            start = client.mark();
            starts(moderator.command("+mute RegisteredADC"), R"(ISTA 000 User\smuted)");
            client.command("NcdcMutedMessage");
            client.wait_text("chat is muted", start);
            start = client.mark();
            starts(moderator.command("+unmute RegisteredADC"), R"(ISTA 000 User\sunmuted)");
            client.command("NcdcUnmutedMessage");
            client.wait_text("ncdcunmutedmessage", start);
            wait_chat(client, observer, "NcdcUnmutedMessage", "NcdcMutedMessage");
        }
        client.quit();
        hub.stop();
        excludes(hub.log(), {password, "HPAS", "IGPA", "NcdcAuthenticatedChat"});
    }
}

#endif

struct Suite {
    const Options& options;
    const MariaDb& database;
    fs::path key;
};

const std::string wrong_password = "Wrong ADC password!";
constexpr std::string_view hublist_api = "/api/v1/hublist";
constexpr std::string_view profile_api = "/api/v1/hub/profile";
constexpr std::string_view webadmin_required = R"(WebAdmin\srequires\san\sauthenticated\sOwner)";
constexpr std::string_view owner_required = R"(This\scommand\srequires\san\sauthenticated\sOwner)";
constexpr std::string_view invalid_value = R"(Invalid\sWebAdmin\svalue)";

void has_field(const auto& fields, const auto& field,
               std::source_location where = std::source_location::current()) {
    require(std::ranges::find(fields, field) != fields.end(), "Missing expected field", where);
}

void absent_field(const auto& fields, const auto& field,
                  std::source_location where = std::source_location::current()) {
    require(std::ranges::find(fields, field) == fields.end(), "Found forbidden field", where);
}

void joined(Peer& observer, const Peer& peer,
            std::source_location where = std::source_location::current()) {
    starts(observer.line(), "BINF " + peer.sid + " ", where);
}

void raw_challenges(const Suite& suite) {
    const Config config(suite.options, suite.database.config(), suite.key);
    Hub hub(suite.options, config, true);
    Peer observer(hub, config, false);
    observer.login("GuestObserver", 99);
    std::string previous;
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        Peer peer(hub, config);
        const auto nonce = peer.challenge();
        if (attempt == 0) {
            peer.answer(nonce, wrong_password);
            peer.refused();
        } else if (attempt == 1) {
            peer.send("HPAS " + previous);
            peer.refused();
        } else {
            peer.answer(nonce);
            peer.finish();
            joined(observer, peer);
            const auto chat = "BMSG " + peer.sid + " AuthenticatedChat";
            peer.send(chat);
            expect_equal(peer.line(), chat);
            expect_equal(observer.line(), chat);
            peer.send("BINF " + peer.sid + " NIRenamedAccount");
            peer.refused();
            expect_equal(observer.line(), "IQUI " + peer.sid);
        }
        // A correct response for one challenge must fail on the next connection.
        previous = response(nonce);
    }
    for (const auto& [nick, seed, secure] : {std::tuple{"DisabledADC", 8U, true},
                                             {"MissingADC", 9U, true}, {"RegisteredADC", 7U, false}}) {
        Peer peer(hub, config, secure);
        peer.refused(peer.identify(nick, seed));
    }
    hub.stop();
    expect_equal(count(hub.log(), "event=login_ready"), 2U);
    excludes(hub.log(), {password, "HPAS", "IGPA", "AuthenticatedChat", "DC24HADC1", "$dc24h-scrypt$"});
}

void shared_owner(const Suite& suite) {
    const Config config(suite.options, suite.database.config(), suite.key);
    Hub hub(suite.options, config, true);
    for (const auto seed : {101U, 102U}) {
        Peer peer(hub, config);
        peer.authenticate("SessionOwner", seed, password);
        peer.send("BINF " + peer.sid + " NIRenamed");
        peer.refused();
    }
    Peer wrong(hub, config);
    wrong.answer(wrong.challenge("SessionOwner", 103), "Wrong owner password!");
    wrong.refused();
    Peer plain(hub, config, false);
    plain.refused(plain.identify("SessionOwner", 104));
    hub.stop();
}

void verified_identity(const Suite& suite) {
    constexpr auto sql = "SELECT account_id,nickname,cid,created_at FROM dc24h.dc24h_account_identities ORDER BY account_id;";
    const auto before = suite.database.sql(sql);
    const auto [pid, cid] = identity_pair(105);
    const auto [other_pid, other_cid] = identity_pair(106);

    const Config config(suite.options, suite.database.config(), suite.key);
    {
        Hub hub(suite.options, config, true);
        for (const bool secure : {false, true}) {
            for (const auto* nick : {"UnregisteredGuest", "RegisteredADC", "SessionRegistered", "DisabledADC",
                                     "VipADC", "ModeratorADC", "OperatorADC", "AdministratorADC",
                                     "OwnerADC", "SessionOwner"}) {
                Peer peer(hub, config, secure);
                peer.handshake();
                peer.send("BINF " + peer.sid + " NI" + nick + " ID" + other_cid + " PD" + pid + " I40.0.0.0");
                peer.refused(peer.line(), "ISTA 227 ");
            }
        }
        hub.stop();
        excludes(hub.log(), {pid, cid, other_pid, other_cid});
    }

    // Invalid identities should not consume the positive cases' attempt budgets.
    Hub hub(suite.options, config, true);
    for (const auto* nick : {"RegisteredADC", "SessionRegistered"}) {
        Peer wrong(hub, config);
        wrong.answer(wrong.challenge(nick, 107), wrong_password);
        wrong.refused();
        for (const auto seed : {105U, 106U}) {
            Peer peer(hub, config);
            peer.authenticate(nick, seed);
            peer.send("BINF " + peer.sid + " NIRenamed");
            peer.refused();
        }
    }
    hub.stop();
    expect_equal(suite.database.sql(sql), before);
    excludes(hub.log(), {pid, cid, other_pid, other_cid});
}

fs::path set_profile(const Config& config, std::string_view name, std::string_view description = "Direct Connect") {
    const auto profile = config.directory.path / "profile.ini";
    write_private_file(profile, "name=" + std::string(name) + "\ndescription=" + std::string(description) + "\ntopic=\n");
    config.append("\n[hub]\nprofile_file=profile.ini\n");
    return profile;
}

fs::path set_hublist(const Config& config) {
    const auto hublist = config.directory.path / "hublist.ini";
    write_private_file(hublist, "[hublist]\nenabled=off\n");
    config.append("\n[hublist]\nsettings_file=hublist.ini\n");
    return hublist;
}

void user_limits(const Suite& suite) {
    Config config(suite.options, suite.database.config(), suite.key, true,
                        "[users]\nmax_users=3\nmax_users_0=1\nmax_users_6=1\n");
    set_profile(config, "Limits Hub");
    config.enable_api();
    Hub hub(suite.options, config);
    Peer guest(hub, config, false);
    guest.login("LimitGuest", 81);
    constexpr auto role_limit = R"(ISTA 211 Hub\suser\slimit\sfor\sthis\srole\sreached)";
    constexpr auto global_limit = R"(ISTA 211 Hub\suser\slimit\sreached)";
    const auto refused = [](Peer& peer, const std::string& reply, const char* expected) {
        expect_equal(reply, expected);
        const auto fields = split(peer.line(), " ");
        require(fields.size() >= 2 && fields[0] == "IQUI" && fields[1] == peer.sid);
        peer.terminal();
    };

    Peer another_guest(hub, config);
    refused(another_guest, another_guest.identify("AnotherGuest", 82), role_limit);
    Peer owner(hub, config);
    const auto owner_info = owner.authenticate("OwnerADC", 16);
    expect_equal(guest.line(), owner_info);
    Peer another_owner(hub, config);
    another_owner.answer(another_owner.challenge("SessionOwner", 101), password);
    refused(another_owner, another_owner.line(), role_limit);

    Peer administrator(hub, config);
    const auto pending = administrator.challenge("AdministratorADC", 13);
    Peer vip(hub, config);
    const auto vip_info = vip.authenticate("VipADC", 14);
    for (auto* peer : {&guest, &owner}) {
        expect_equal(peer->line(), vip_info);
    }
    administrator.answer(pending);
    refused(administrator, administrator.line(), global_limit);
    owner.close();
    for (auto* peer : {&guest, &vip}) {
        expect_equal(peer->line(), "IQUI " + owner.sid);
    }
    Peer replacement(hub, config);
    const auto replacement_info = replacement.authenticate("SessionOwner", 101, password);
    for (auto* peer : {&guest, &vip}) {
        expect_equal(peer->line(), replacement_info);
    }
    expect_equal(replacement.command("!webadmin get users.max_users"), "users.max_users=3");
    expect_equal(replacement.command("!webadmin get users.max_users_0"), "users.max_users_0=1");
    expect_equal(replacement.command("!webadmin set users.max_users 0"), invalid_value);
    expect_equal(replacement.command("!webadmin set users.max_users 4"), R"(Saved\susers.max_users)");
    Peer still_blocked(hub, config);
    refused(still_blocked, still_blocked.identify("AnotherGuest", 82), role_limit);
    expect_equal(replacement.command("!webadmin set users.max_users_0 2"), R"(Saved\susers.max_users_0)");
    Peer newcomer(hub, config);
    newcomer.login("AnotherGuest", 82);
    for (auto* peer : {&guest, &vip, &replacement}) {
        joined(*peer, newcomer);
    }
    expect_equal(replacement.command("!webadmin set users.max_users 2"), R"(Saved\susers.max_users)");
    includes(newcomer.command("!hubinfo"), R"(Users:\s4\s/\s2)");
    Peer blocked(hub, config, false);
    refused(blocked, blocked.identify("GlobalLimit", 83), global_limit);
    expect_equal(replacement.command("!webadmin set users.max_users default"), R"(Saved\susers.max_users)");
    expect_equal(replacement.command("!webadmin get users.max_users"), "users.max_users=3");
    expect_equal(replacement.command("!webadmin set users.max_users_0  default"), R"(Saved\susers.max_users_0)");
    expect_equal(replacement.command("!webadmin get users.max_users_0"), "users.max_users_0=1");
    const auto denials = config.api().at("user_capacity").at("denials");
    expect_equal(denials.at("global").at("total"), "2");
    expect_equal(denials.at("roles").at("guest").at("total"), "2");
    expect_equal(denials.at("roles").at("owner").at("total"), "1");
    expect_equal(denials.at("roles").at("administrator").at("total"), "0");
    expect_equal(denials.at("role_changes").at("total"), "0");
    hub.stop();
}

void pinger(const Suite& suite) {
    Config config(suite.options, suite.database.config(), suite.key, true,
                        "[hub]\nname=Pinger Hub\n[users]\nmax_sessions=2\nmax_users=1\nmin_share=1024\n"
                        "[hublist.identity]\naddress=adcs://hub.example.test:1512\nowner=Test Owner\n", 8);
    config.enable_api();
    Hub hub(suite.options, config, true);
    Peer member(hub, config);
    member.login("ListedGuest", 81, welcome, 1024);
    Peer ordinary(hub, config);
    includes(ordinary.identify("OwnerADC", 16), "ISTA 211 ");
    ordinary.close();
    const auto sessions_in_use = [&] { return config.api().at("user_capacity").at("sessions").at("reserved"); };
    hub.wait_for([&] { return sessions_in_use() == 1; });
    Peer refused(hub, config);
    refused.answer(refused.challenge("PingerADC", 19), "Wrong fixture password!");
    refused.refused();
    hub.wait_for([&] { return sessions_in_use() == 1; });
    Peer pinger_peer(hub, config);
    pinger_peer.answer(pinger_peer.challenge("PingerADC", 19));
    const auto info = pinger_peer.line();
    starts(info, "IINF ");
    const auto fields = split(info, " ");
    for (const auto* field : {R"(NIPinger\sHub)", "HHadcs://hub.example.test:1512", R"(OWTest\sOwner)",
                              "UC1", "MC1", "SS1024", "MS1024", "APdc24h.eu"}) {
        has_field(fields, field);
    }
    pinger_peer.terminal();
    includes(member.command("!hubinfo"), R"(Users:\s1\s/\s1)");
    hub.wait_for([&] { return sessions_in_use() == 1; });
    Peer occupied(hub, config, false);
    occupied.handshake();
    hub.wait_for([&] { return sessions_in_use() == 2; });
    const auto blocked_pinger = Socket::tcp(hub.port(true), nullptr);
    expect_equal(blocked_pinger.read_all(), "");
    hub.wait_for([&] { return config.api().at("user_capacity").at("denials").at("sessions").at("total") == "1"; });
    const auto denials = config.api().at("user_capacity").at("denials");
    expect_equal(denials.at("global").at("total"), "1");
    require(std::ranges::all_of(denials.at("roles"), [](const auto& role) { return role.at("total") == "0"; }),
        "Pinger or a password refusal was counted as a role denial");
    hub.stop();
}

void roster_roles(const Suite& suite) {
    const Config config(suite.options, suite.database.config(), suite.key);
    Hub hub(suite.options, config, true);
    Peer guest(hub, config);
    const auto guest_frames = guest.login("RosterGuest", 81);
    const auto guest_fields = split(guest_frames.at(guest_frames.size() - 2), " ");
    require(std::ranges::none_of(guest_fields, [](const auto& field) { return field.starts_with("CT"); }));
    has_field(guest_fields, R"(DEHello\sworld)");

    const std::string lock = "🔒";
    std::vector<std::unique_ptr<Peer>> accounts;
    std::vector<Peer*> observers{&guest};
    std::map<std::string, std::string> types;
    for (const auto& [nick, seed, flags] : {std::tuple{"RegisteredADC", 7U, "2"}, {"VipADC", 14U, "2"},
                                             {"ModeratorADC", 12U, "6"}, {"OperatorADC", 15U, "6"},
                                             {"AdministratorADC", 13U, "14"}, {"OwnerADC", 16U, "22"}}) {
        auto peer = std::make_unique<Peer>(hub, config);
        const auto info = peer->authenticate(nick, seed);
        const auto fields = split(info, " ");
        has_field(fields, std::string("NI") + nick);
        const auto type = std::string("CT") + flags;
        has_field(fields, type);
        expect_equal(std::ranges::count_if(fields, [](const auto& field) { return field.starts_with("CT"); }), 1);
        has_field(fields, "DE" + (std::string_view(flags) == "2" ? lock + R"(\s)" : "") + R"(Hello\sworld)");
        for (auto* earlier : observers) {
            expect_equal(earlier->line(), info);
        }
        types.emplace(peer->sid, type);
        observers.push_back(peer.get());
        accounts.push_back(std::move(peer));
    }
    auto& registered = *accounts.front();
    const auto prefix = "BINF " + registered.sid + " ";
    for (const auto& [update, expected] : {std::pair{R"(CT1 DENew\sdescription)", "CT3 DE" + lock + R"(\sNew\sdescription)"},
                                           {"CT DE", "CT2 DE" + lock}}) {
        registered.send(prefix + update);
        for (auto* observer : observers) {
            expect_equal(observer->line(), prefix + expected);
        }
    }

    Peer newcomer(hub, config);
    const auto frames = newcomer.login("RosterNewcomer", 82);
    std::map<std::string, std::vector<std::string>> profiles;
    for (const auto& frame : frames) {
        if (frame.starts_with("BINF ")) {
            const auto fields = split(frame, " ");
            profiles.emplace(fields.at(1), fields);
        }
    }
    for (const auto& [sid, type] : types) {
        has_field(profiles.at(sid), type);
    }
    has_field(profiles.at(registered.sid), "DE" + lock);
    hub.stop();
}

void public_role_policy(const Suite& suite) {
    Config config(suite.options, suite.database.config(), suite.key, false, "[roles]\nvip_permissions=users.kick,audit.read\n");
    config.enable_api();
    Hub hub(suite.options, config, true);
    for (const auto& [nick, seed, secure] : {std::tuple{"VipADC", 14U, false},
                                             {"OperatorADC", 15U, true}, {"OwnerADC", 16U, true}}) {
        Peer peer(hub, config, secure);
        peer.authenticate(nick, seed);
    }
    const auto roles = config.api().at("configuration").at("roles");
    std::vector<std::string> keys;
    std::map<std::string, Json> permissions;
    for (const auto& role : roles.at("catalog")) {
        const auto key = role.at("key").get<std::string>();
        keys.push_back(key);
        permissions.emplace(key, role.at("permissions"));
    }
    expect_equal(keys, std::vector<std::string>{"guest", "registered", "vip", "moderator", "operator", "administrator", "owner"});
    has_field(permissions.at("vip"), "users.kick");
    absent_field(permissions.at("operator"), "accounts.manage");
    has_field(permissions.at("owner"), "roles.manage");
    std::set<std::string> implemented;
    for (const auto& operation : roles.at("operations")) {
        expect_equal(operation.at("implemented"), true);
        implemented.insert(operation.at("key").get<std::string>());
    }
    for (const auto* operation : {"roles.manage", "users.ban", "users.mute", "audit.read", "configuration.manage", "hub.manage"}) {
        has_field(implemented, operation);
    }
    hub.stop();
}

std::string pick_prefix(const std::vector<std::string>& replies, std::string_view prefix) {
    const auto match = std::ranges::find_if(replies, [&](const auto& reply) { return reply.starts_with(prefix); });
    require(match != replies.end(), "Missing expected reply");
    return *match;
}

void direct(Peer& peer, const std::string& command, const std::string& wire = "EMSG", std::string flags = {}) {
    if (flags.empty()) {
        flags = " PM" + peer.sid;
    }
    peer.send(wire + " " + peer.sid + " " + peer.bot_sid + " " + replaced(command, " ", R"(\s)") + flags);
}

std::string decode_form_field(std::string_view field) {
    std::string decoded;
    for (std::size_t i = 0; i < field.size(); ++i) {
        const char ch = field[i];
        if (ch == '%') {
            require(field.size() - i >= 3, "Incomplete escaped form byte");
            unsigned byte = 0;
            const auto* end = field.data() + i + 3;
            const auto parsed = std::from_chars(end - 2, end, byte, 16);
            require(parsed.ec == std::errc{} && parsed.ptr == end, "Invalid escaped form byte");
            decoded += static_cast<char>(byte);
            i += 2;
        } else {
            decoded += ch == '+' ? ' ' : ch;
        }
    }
    return decoded;
}

void reply_to_host_settings(const Socket& listener, const Config& config, std::initializer_list<std::string> fields,
                            const Json& response_body) {
    const auto peer = listener.accept();
    std::string request;
    std::size_t end = request.npos;
    std::size_t length = 0;
    for (;;) {
        const auto chunk = peer.receive();
        require(chunk && !chunk->empty(), "Incomplete host settings request");
        request += *chunk;
        require(request.size() <= 16 * 1024, "Host settings request exceeded its bound");
        if (end == request.npos) {
            end = request.find("\r\n\r\n");
            if (end == request.npos) {
                continue;
            }
            const auto headers = split(request.substr(0, end), "\r\n");
            expect_equal(headers.front(), "POST /api/v1/internal/webadmin HTTP/1.1");
            has_field(headers, "Authorization: Bearer " + config.token);
            length = std::stoul(pick_prefix(headers, "Content-Length: ").substr(16));
            end += 4;
        }
        if (request.size() >= end + length) {
            break;
        }
    }
    expect_equal(request.size(), end + length);
    auto form = split(request.substr(end), "&");
    std::ranges::transform(form, form.begin(), decode_form_field);
    for (const auto& field : fields) {
        has_field(form, field);
    }
    const auto body = response_body.dump();
    peer.send("HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body);
}

void owner_webadmin(const Suite& suite) {
    // Audited mutations do synchronous SQL I/O on the disposable VM disk.
    // Give that fixture its own budget while keeping the ADC login deadline.
    Config config(suite.options, suite.database.config() +
        "connect_timeout=5\nread_timeout=5\nwrite_timeout=5\n", suite.key, true, "message_burst=64\n");
    set_profile(config, "Polska", "Direct Connect Polska");
    set_hublist(config);
    config.enable_api();
    const auto account_socket = config.directory.path / "account.sock";
    Hub hub(suite.options, config, false,
            {"DC24H_WEBADMIN_AUTH_SOCKET=" + account_socket.string(),
             "DC24H_WEBADMIN_AUTH_TOKEN_FILE=" + (config.directory.path / "admin.token").string()});
    Peer guest(hub, config);
    guest.login("WebAdminGuest", 81);
    Peer administrator(hub, config);
    const auto admin_info = administrator.authenticate("AdministratorADC", 13);
    expect_equal(guest.line(), admin_info);
    Peer owner(hub, config);
    const auto owner_info = owner.authenticate("OwnerADC", 16);
    for (auto* peer : {&guest, &administrator}) {
        expect_equal(peer->line(), owner_info);
    }

    // Audited settings changes write durable files and SQL off the reactor.
    owner.timeout(8s);
    direct(guest, "!hubinfo");
    includes(guest.bot_reply(), R"(Hub:\sPolska)");
    for (const auto* message : {"Plain chat", "+kick WebAdminGuest", "!unknown"}) {
        direct(owner, message);
        includes(owner.bot_reply(), R"(The\sbot\saccepts\sonly\shub\scommands)");
    }
    direct(administrator, "!webadmin get config", "DMSG");
    expect_equal(administrator.bot_reply(), webadmin_required);
    for (auto* peer : {&guest, &administrator}) {
        for (const auto* message : {"!webadmin get config", "!webadmin set hublist.registration_interval 42"}) {
            expect_equal(peer->command(message), webadmin_required);
        }
        expect_equal(peer->command("!hublist add 1"), owner_required);
    }

    direct(owner, "!webadmin get config", "EMSG", " PM" + owner.bot_sid + " ME0");
    const auto listed = owner.bot_reply();
    starts(listed, R"(\nhub.name=)");
    includes(listed, R"(!webadmin\sset\s<key>\s<value>)");
    auto fields = split(listed, R"(\n)");
    require(fields.size() >= 6);
    fields.erase(fields.begin());
    fields.resize(fields.size() - 2);
    expect_equal(std::vector<std::string>(fields.begin(), fields.begin() + 3),
                 std::vector<std::string>{"hub.name=Polska", R"(hub.description=Direct\sConnect\sPolska)", "hub.topic="});
    has_field(fields, "bot.nickname=dc24h.eu");
    has_field(fields, R"(bot.description=Hub\scommand\sbot)");
    std::set<std::string> keys;
    for (const auto& field : fields) {
        keys.insert(field.substr(0, field.find('=')));
    }
    std::set<std::string> expected_keys{"hub.name", "hub.description", "hub.topic", "hub.language", "hub.send_user_info",
                                        "bot.nickname", "bot.description", "hublist.enabled", "hublist.ping_enabled",
                                        "hublist.register_on_startup", "hublist.registration_interval", "hublist.max_entries",
                                        "hublist.address", "hublist.website", "hublist.network", "hublist.owner",
                                        "hublist.targets", "hublist.published", "users.max_users"};
    for (const std::string bound : {"users.min_share", "users.max_share"}) {
        for (const auto* suffix : {"", ".guest", ".registered", ".vip", ".moderator", ".operator", ".administrator", ".owner"}) {
            expected_keys.insert(bound + suffix);
        }
    }
    for (unsigned rank = 0; rank < 7; ++rank) {
        expected_keys.insert("users.max_users_" + std::to_string(rank));
    }
    expect_equal(keys, expected_keys);
    expect_equal(owner.command("!webadmin"), listed);
    includes(owner.command("!webadmin get config extra"), R"(Use\s!webadmin)");
    expect_equal(owner.command("!webadmin get hub.send_user_info"), "hub.send_user_info=0");
    const auto invalid_reply = owner.command("!webadmin set hub.send_user_info 2");
    require(invalid_reply != R"(WebAdmin\ssettings\sunavailable)", "Owner WebAdmin settings backend was unavailable");
    require(invalid_reply == invalid_value, "Owner WebAdmin did not reject a non-binary send_user_info value");
    expect_equal(config.api(profile_api).at("send_user_info"), 0);
    for (const int value : {1, 0}) {
        expect_equal(owner.command("!webadmin set hub.send_user_info " + std::to_string(value)), R"(Saved\shub.send_user_info)");
        expect_equal(config.api(profile_api).at("send_user_info"), value);
    }

    expect_equal(config.api(hublist_api).at("registration_interval"), 21600);
    for (const auto& [message, expected] : {
             std::pair{"set hublist.registration_interval 31536001", "Invalid\\sWebAdmin\\svalue"},
             {"set hublist.registration_interval 3600", R"(Saved\shublist.registration_interval)"},
             {"get hublist.registration_interval", "hublist.registration_interval=3600"},
             {"set hublist.published website network", R"(Saved\shublist.published)"},
             {"set hublist.published", R"(Saved\shublist.published)"}}) {
        expect_equal(owner.command(std::string("!webadmin ") + message), expected);
    }
    const auto saved = config.api(hublist_api);
    expect_equal(saved.at("registration_interval"), 3600);
    expect_equal(saved.at("published"), Json::array());
    expect_equal(saved.at("enabled"), false);
    const std::vector<std::string> host_values{"certificates.hub=custom",
        "certificates.webadmin=letsencrypt /etc/letsencrypt/live/hub.example.test",
        "tls.renewal=off", "webadmin.session_idle_timeout=1800"};
    {
        const auto upstream = Socket::listen_local(account_socket);
        owner.chat("!webadmin get config");
        reply_to_host_settings(upstream, config, {"operation=get", "key="}, Json{{"settings", host_values}});
        auto updated = split(owner.bot_reply(), R"(\n)");
        require(updated.size() >= host_values.size() + 3);
        updated.erase(updated.begin());
        updated.resize(updated.size() - 2);
        has_field(updated, "hublist.registration_interval=3600");
        has_field(updated, "hublist.published=");
        std::vector<std::string> escaped;
        for (const auto& value : host_values) {
            escaped.push_back(replaced(value, " ", R"(\s)"));
        }
        expect_equal(std::vector<std::string>(updated.end() - static_cast<std::ptrdiff_t>(escaped.size()), updated.end()),
                     escaped);
        direct(owner, "!webadmin set webadmin.session_idle_timeout 900");
        reply_to_host_settings(upstream, config, {"operation=set", "key=webadmin.session_idle_timeout", "value=900"},
                               Json{{"saved", true}});
        expect_equal(owner.bot_reply(), R"(Saved\swebadmin.session_idle_timeout)");
    }

    const auto help = owner.command("!help api");
    for (const auto* key : {"certificates.hub", "certificates.webadmin", "tls.renewal", "hublist.entries",
                            "webadmin.session_idle_timeout"}) {
        keys.insert(key);
    }
    for (const auto& key : keys) {
        includes(help, key + "=");
    }
    includes(owner.command("!help hublist.network="), R"(hublist.network=\sPublic\snetwork\sname)");
    includes(owner.command("!help api hublist.website="), R"(hublist.website=\sPublic\swebsite\sURL)");
    includes(owner.command("!help hublist"), R"(!hublist\s[list)");

    for (const auto* message : {"!hublist add 1", "!hublist add 1 address hublist.example.test", "!hublist add 1 port 2501"}) {
        expect_equal(owner.command(message), R"(Saved\shublist\sentry\s1)");
    }
    includes(owner.command("!hublist"), R"(1:\saddress=hublist.example.test\sport=2501)");
    expect_equal(config.api(hublist_api).at("targets"), Json::array({"adc://hublist.example.test:2501"}));
    includes(owner.command("!hublist del 1 port 2502"), R"(entry\sdiffers)");
    expect_equal(owner.command("!hublist del 1 address hublist.example.test"), R"(Saved\shublist\sentry\s1)");
    expect_equal(config.api(hublist_api).at("entries").at(0), (Json{{"address", ""}, {"port", 2501}, {"target", nullptr}}));
    expect_equal(owner.command("!hublist del 1 port 2501"), R"(Saved\shublist\sentry\s1)");
    expect_equal(owner.command("!hublist del 1"), R"(Deleted\shublist\sentry\s1)");
    expect_equal(owner.command("!hublist add 5 address adcs://registry.example.test"), R"(Saved\shublist\sentry\s5)");
    includes(owner.command("!hublist add 6"), R"(Invalid\shublist\sentry)");
    includes(owner.command("!help api hublist.max_entries="), R"(hublist.max_entries=\sMaximum)");
    expect_equal(owner.command("!hublist set max_entries 12"), R"(Saved\shublist.max_entries=12)");
    includes(owner.command("!hublist list"), R"(12:\sempty)");
    expect_equal(owner.command("!hublist add 12"), R"(Saved\shublist\sentry\s12)");
    includes(owner.command("!hublist set max_entries 7"), R"(Remove\shublist\sentries)");
    expect_equal(config.api(hublist_api).at("max_entries"), 12);
    expect_equal(owner.command("!hublist del 12"), R"(Deleted\shublist\sentry\s12)");
    expect_equal(owner.command("!hublist set max_entries 7"), R"(Saved\shublist.max_entries=7)");
    expect_equal(owner.command("!webadmin get hublist.max_entries"), "hublist.max_entries=7");

    const auto chat = "BMSG " + owner.sid + " !webadministrator";
    owner.send(chat);
    for (auto* peer : {&guest, &administrator, &owner}) {
        expect_equal(peer->line(), chat);
    }
    for (const auto& [key, value, inf] : {std::tuple{"bot.nickname", "PanelBot", "NIPanelBot"},
                                           {"bot.description", "Pomoc huba", R"(DEPomoc\shuba)"}}) {
        owner.chat(std::string("!webadmin set ") + key + " " + value);
        const auto update = "BINF " + owner.bot_sid + " " + inf;
        const std::vector<std::string> replies{owner.line(), owner.line()};
        has_field(replies, update);
        expect_equal(owner.bot_reply(pick_prefix(replies, "DMSG ")), std::string(R"(Saved\s)") + key);
        expect_equal(guest.line(), update);
        expect_equal(administrator.line(), update);
    }
    expect_equal(owner.command("!webadmin get bot.nickname"), "bot.nickname=PanelBot");

    owner.chat("!webadmin set hub.name Polska Północ");
    const std::vector<std::string> replies{owner.line(), owner.line()};
    expect_equal(owner.bot_reply(pick_prefix(replies, "DMSG ")), R"(Saved\shub.name)");
    includes(pick_prefix(replies, "IINF "), R"( NIPolska\sPółnoc )");
    for (auto* peer : {&guest, &administrator}) {
        includes(peer->line(), R"( NIPolska\sPółnoc )");
    }
    hub.stop();

    Hub restarted(suite.options, config);
    const auto settings = config.api(hublist_api);
    expect_equal(settings.at("registration_interval"), 3600);
    expect_equal(settings.at("entries"), Json::array({nullptr, nullptr, nullptr, nullptr,
        Json{{"address", "adcs://registry.example.test"}, {"port", nullptr}, {"target", nullptr}}, nullptr, nullptr}));
    expect_equal(settings.at("max_entries"), 7);
    expect_equal(config.api(profile_api),
                 (Json{{"name", "Polska Północ"}, {"description", "Direct Connect Polska"}, {"topic", ""},
                       {"bot_nickname", "PanelBot"}, {"bot_description", "Pomoc huba"}, {"send_user_info", 0}, {"editable", true}}));
    restarted.stop();
}

void hub_language(const Suite& suite) {
    Config config(suite.options, suite.database.config(), suite.key);
    const auto profile = set_profile(config, "Language Hub");
    config.append("language_directory=catalogs\n");
    config.enable_api();

    const auto web = [&](const std::string& operation, int status = 200, char session = 'a',
                         const std::string& code = "") {
        Form form{{"operation", "hub.language." + operation}, {"session_digest", std::string(64, session)}};
        if (!code.empty()) {
            form.emplace("code", code);
        }
        return config.api("/api/v1/stage4/hub/language", form, status);
    };

    {
        Hub hub(suite.options, config);
        Peer owner(hub, config);
        owner.authenticate("OwnerADC", 16);
        includes(owner.command("!hubinfo"), R"(Description:\sDirect\sConnect)");
        expect_equal(owner.command("!webadmin get język"), "hub.language=us");
        expect_equal(web("get"), (Json{{"code", "us"}, {"available", Json::array({"us"})}, {"editable", true}}));
        web("set", 403, 'b', "pl");
        web("set", 400, 'a', "pl");
        web("set", 400, 'a', "../pl");

        const auto catalogs = config.directory.path / "catalogs";
        fs::create_directories(catalogs / "de");
        fs::copy(suite.options.source / "languages" / "pl", catalogs / "pl", fs::copy_options::recursive);
        write_private_file(catalogs / "de" / "messages.tsv", "Description\tBeschreibung\n");
        expect_equal(web("get").at("available"), Json::array({"us", "de", "pl"}));
        expect_equal(owner.command("!webadmin set język us pl"), R"(Zapisano\shub.language=pl)");
        includes(owner.command("!hubinfo"), R"(Opis:\sDirect\sConnect)");
        includes(owner.command("!help"), "polecenia");
        includes(read_file(profile), "language=pl\n");
        expect_equal(web("get").at("code"), "pl");
        includes(owner.command("!webadmin set język us de"), "zmieniło");
        hub.stop();
    }

    Hub restarted(suite.options, config);
    Peer owner(restarted, config);
    owner.authenticate("OwnerADC", 16);
    includes(owner.command("!hubinfo"), R"(Opis:\sDirect\sConnect)");
    expect_equal(web("set", 200, 'a', "de").at("code"), "de");
    includes(owner.command("!hubinfo"), R"(Beschreibung:\sDirect\sConnect)");
    expect_equal(owner.command("!webadmin get język"), "hub.language=de");
    expect_equal(owner.command("!webadmin set język us"), R"(Saved\shub.language=us)");
    includes(read_file(profile), "language=us\n");
    restarted.stop();
}

void share_limits(const Suite& suite) {
    const Config config(suite.options, suite.database.config(), suite.key);
    set_profile(config, "Share Hub");
    Hub hub(suite.options, config);
    const auto connect = [&](const std::string& nick, unsigned seed, std::optional<unsigned> share, bool account = false) {
        auto peer = std::make_unique<Peer>(hub, config, account);
        peer->handshake();
        peer->send(peer->identity(nick, seed) + (share ? " SS" + std::to_string(*share) : ""));
        if (account) {
            const auto challenge = peer->line();
            starts(challenge, "IGPA ");
            peer->answer(challenge.substr(5));
        }
        return peer;
    };
    const auto refused = [](Peer& peer, const std::string& reason) {
        expect_equal(peer.line(), R"(ISTA 225 Share\ssize\s)" + reason + R"(\sbytes FCBINF)");
        starts(peer.line(), "IQUI " + peer.sid + " ");
    };
    const auto owner = connect("OwnerADC", 16, 0, true);
    owner->finish();
    for (const auto& [key, value] : {std::pair{"users.min_share", "1 KiB"}, {"users.max_share", "8KiB"},
                                    {"users.min_share.guest", "512"}, {"users.max_share.guest", "4KiB"},
                                    {"users.min_share.administrator", "3KiB"}, {"users.max_share.administrator", "16KiB"},
                                    {"users.max_share.owner", "6KiB"}}) {
        expect_equal(owner->command(std::string("!webadmin set ") + key + " " + value), std::string(R"(Saved\s)") + key);
    }
    expect_equal(owner->command("!webadmin set users.min_share 10KiB"), invalid_value);
    expect_equal(owner->command("!webadmin set users.max_share 8EiB"), invalid_value);
    expect_equal(owner->command("!webadmin get users.min_share"), "users.min_share=1024");
    refused(*connect("NoShare", 81, {}), R"(is\sbelow\sthe\sminimum\sof\s1024)");
    refused(*connect("LowShare", 82, 1023), R"(is\sbelow\sthe\sminimum\sof\s1024)");
    refused(*connect("HighShare", 83, 4097), R"(exceeds\sthe\smaximum\sof\s4096)");
    refused(*connect("AdministratorADC", 13, 3071, true), R"(is\sbelow\sthe\sminimum\sof\s3072)");
    refused(*connect("AdministratorADC", 13, 8193, true), R"(exceeds\sthe\smaximum\sof\s8192)");
    const auto guest = connect("AllowedShare", 84, 4096);
    const auto guest_info = guest->finish();
    expect_equal(owner->line(), guest_info);
    guest->send("BINF " + guest->sid + " SS");
    refused(*guest, R"(is\sbelow\sthe\sminimum\sof\s1024)");
    expect_equal(owner->line(), "IQUI " + guest->sid);

    const auto administrator = connect("AdministratorADC", 13, 8192, true);
    const auto administrator_info = administrator->finish();
    expect_equal(owner->line(), administrator_info);
    const auto update = "BINF " + owner->sid + " SS6144";
    owner->send(update);
    expect_equal(owner->line(), update);
    expect_equal(administrator->line(), update);
    owner->send("BINF " + owner->sid + " SS6145");
    refused(*owner, R"(exceeds\sthe\smaximum\sof\s6144)");
    expect_equal(administrator->line(), "IQUI " + owner->sid);
    hub.stop();
}

void owner_reload(const Suite& suite) {
    Config config(suite.options, suite.database.config(), suite.key);
    const auto profile = set_profile(config, "Original");
    const auto hublist = set_hublist(config);
    config.enable_api();
    Hub hub(suite.options, config);
    Peer guest(hub, config);
    guest.login("CommandsGuest", 81);
    const auto guest_help = guest.command("!help");
    includes(guest_help, R"(!help\s[command])");
    includes(guest_help, "!hubinfo");
    excludes(guest_help, {"!webadmin", "!restart", "!reload", "!sysinfo", "+kick"});
    includes(guest.command("!hubinfo"), R"(Hub:\sOriginal)");
    for (const auto* action : {"!restart", "!reload", "!sysinfo"}) {
        includes(guest.command(action), owner_required);
    }

    Peer administrator(hub, config);
    const auto admin_info = administrator.authenticate("AdministratorADC", 13);
    expect_equal(guest.line(), admin_info);
    includes(administrator.command("!restart"), owner_required);
    excludes(administrator.command("!help"), {"!webadmin"});

    Peer owner(hub, config);
    const auto owner_info = owner.authenticate("OwnerADC", 16);
    for (auto* peer : {&guest, &administrator}) {
        expect_equal(peer->line(), owner_info);
    }
    const auto owner_help = owner.command("!help");
    for (const auto* action : {"!hubinfo", "!restart", "!reload", "!sysinfo", "!webadmin", "!banlist",
                               "+kick", "+mute", "+unmute", "+ban", "+tempban", "+unban"}) {
        includes(owner_help, action);
    }
    const auto details = owner.command("!help webadmin");
    includes(details, R"(hub's\smain\schat)");
    includes(details, R"(!webadmin\sget\sconfig)");
    includes(details, R"(!webadmin\sset\shublist.registration_interval\s3600)");
    const auto host = owner.command("!sysinfo");
    includes(host, R"(System:\sLinux)");
    includes(host, R"(Architecture:\s)");

    const auto original_status = config.api();
    const auto& original_chat = original_status.at("chat_configuration");
    expect_equal(original_chat.at("public_enabled"), true);
    expect_equal(original_chat.at("motd_enabled"), false);
    write_private_file(profile, "name=Reloaded\ndescription=Direct Connect\ntopic=\n");
    write_private_file(config.directory.path / "motd.txt", "Reloaded MOTD\n");
    write_private_file(config.ini, replaced(read_file(config.ini), "welcome_message=Authentication ready.",
                                            "welcome_message=New welcome.\nmotd_file=motd.txt\npublic_enabled=off"));
    write_private_file(hublist, "[hublist]\nregistration_interval=31536001\n");
    includes(owner.command("!reload"), R"(Configuration\sreload\srefused)");
    expect_equal(config.api().at("server").at("hub_name"), "Original");
    expect_equal(config.api().at("chat_configuration"), original_chat);

    write_private_file(hublist, "[hublist]\nregistration_interval=3600\n");
    owner.chat("!reload");
    const std::vector<std::string> replies{owner.line(), owner.line()};
    expect_equal(owner.bot_reply(pick_prefix(replies, "DMSG ")), R"(Hub\sconfiguration\sreloaded)");
    includes(pick_prefix(replies, "IINF "), "NIReloaded");
    for (auto* peer : {&guest, &administrator}) {
        includes(peer->line(), "NIReloaded");
    }
    expect_equal(config.api(hublist_api).at("registration_interval"), 3600);
    includes(guest.command("Regular chat"), R"(ISTA 125 Chat\soperation\sis\sdisabled)");
    auto active_chat = original_chat;
    active_chat["public_enabled"] = false;
    active_chat["motd_enabled"] = true;
    hub.wait_for([&] { return config.api().at("chat_configuration") == active_chat; });
    expect_equal(config.api().at("server").at("instance_id"), original_status.at("server").at("instance_id"));
    excludes(config.api().dump(), {"New welcome.", "Reloaded MOTD"});
    includes(guest.command("!hubinfo"), R"(Hub:\sReloaded)");
    Peer newcomer(hub, config);
    newcomer.login("ReloadNewcomer", 82, R"(IMSG New\swelcome.)");
    starts(newcomer.line(), R"(IMSG Reloaded\sMOTD)");
    hub.stop();
}

constexpr auto restarting = R"(Hub\srestarting.\sReconnect\sin\sa\smoment.)";

void owner_restart(const Suite& suite) {
    Config config(suite.options, suite.database.config(), suite.key);
    config.enable_api();
    const auto original = read_file(config.ini);
    Hub hub(suite.options, config);
    const auto pid = hub.pid();
    const auto restart = [&](Peer& owner) {
        const auto instance_id = config.api().at("server").at("instance_id");
        hub.next_generation();
        expect_equal(owner.command("!restart"), restarting);
        owner.terminal();
        hub.wait_for([&] { return hub.log().find("ADCS listening on ") != std::string::npos &&
                                  fs::is_socket(config.api_socket); });
        expect_equal(hub.pid(), pid);
        require(config.api().at("server").at("instance_id") != instance_id,
                "Hub reused the instance ID after an in-process restart");
    };

    {
        Peer owner(hub, config);
        owner.authenticate("OwnerADC", 16);
        const auto occupied = Socket::occupy_tcp();
        write_private_file(config.ini, replaced(original, "adcs_listen=127.0.0.1:0",
                                                "adcs_listen=127.0.0.1:" + std::to_string(occupied.port())));
        restart(owner);
        includes(hub.log(), "Hub restart failed. Restoring previous startup settings.");
    }
    Peer owner(hub, config);
    owner.authenticate("OwnerADC", 168);
    write_private_file(config.ini, original + "\n[users]\nmax_users=23\n");
    restart(owner);
    Peer rejoined(hub, config);
    rejoined.authenticate("OwnerADC", 169);
    includes(rejoined.command("!hubinfo"), R"(Users:\s1\s/\s23)");
    hub.next_generation();
    hub.stop();
}

void owner_restart_with_blocked_audit(const Suite& suite) {
    const auto database = replaced(suite.database.config(), "\ntimeout=2\n", "\ntimeout=60\n");
    Config config(suite.options, database, suite.key);
    config.enable_api();
    Hub hub(suite.options, config);
    Peer owner(hub, config);
    owner.authenticate("OwnerADC", 16);

    dc24h::database::Options lock_options;
    lock_options.enabled = true;
    lock_options.socket = suite.database.socket;
    lock_options.password_file = suite.database.password_file;
    dc24h::database::Connection lock(lock_options);
    expect_equal(lock.scalar("SELECT GET_LOCK('dc24h_restart_audit_fixture',0)").value_or(""), "1");
    suite.database.sql("USE dc24h; CREATE TRIGGER hold_failed_restart_audit BEFORE UPDATE ON dc24h_audit_events "
        "FOR EACH ROW SET @restart_fixture = IF(OLD.action='hub.restart' AND NEW.outcome='failed',"
        "GET_LOCK('dc24h_restart_audit_fixture',20),NULL);");

    const auto occupied = Socket::occupy_tcp();
    write_private_file(config.ini, replaced(read_file(config.ini), "adcs_listen=127.0.0.1:0",
                                            "adcs_listen=127.0.0.1:" + std::to_string(occupied.port())));
    hub.next_generation();
    expect_equal(owner.command("!restart"), restarting);
    owner.terminal();
    hub.wait_for([&] { return hub.log().find("ADCS listening on ") != std::string::npos; });
    includes(hub.log(), "Hub restart audit outcome unavailable");
    includes(hub.log(), "Hub restart failed. Restoring previous startup settings.");
    Peer restored(hub, config);
    restored.authenticate("OwnerADC", 17);
    expect_equal(lock.scalar("SELECT RELEASE_LOCK('dc24h_restart_audit_fixture')").value_or(""), "1");
    suite.database.sql("DROP TRIGGER dc24h.hold_failed_restart_audit");
    hub.next_generation();
    hub.stop();
}

void sigterm_restart(const Suite& suite) {
    Config config(suite.options, suite.database.config(), suite.key);
    config.enable_api();
    Hub hub(suite.options, config, false, {"DC24H_TEST_PAUSE=restart"}, true);
    Peer owner(hub, config);
    owner.authenticate("OwnerADC", 16);
    expect_equal(owner.command("!restart"), restarting);
    hub.stop_while_restarting();
    require(!fs::exists(config.api_socket), "Hub left its Unix socket behind");
}

void live_mute(const Suite& suite) {
    for (const bool secure : {false, true}) {
        Config config(suite.options, suite.database.config(), suite.key, false);
        config.enable_api();
        Hub hub(suite.options, config, true);
        Peer target(hub, config, secure);
        target.authenticate();
        Peer witness(hub, config, !secure);
        witness.login("MuteWitness", 98);
        joined(target, witness);
        Peer actor(hub, config, secure);
        actor.authenticate("ModeratorADC", 12);
        for (auto* peer : {&target, &witness}) {
            joined(*peer, actor);
        }
        const auto change = [&](const std::string& command, const std::string& notice) {
            actor.chat(command);
            expect_equal(target.line(), "ISTA 000 " + notice);
            starts(actor.line(), R"(ISTA 000 User\s)");
        };
        change("+mute RegisteredADC public", R"(Public\schat\smuted)");
        target.send("BMSG " + target.sid + " SuppressedPublic ME1");
        expect_equal(target.line(), R"(ISTA 125 Public\schat\sis\smuted FCBMSG)");
        const auto envelope = "EMSG " + target.sid + " " + witness.sid + " ";
        const auto private_message = envelope + "AllowedPrivate PM" + target.sid;
        target.send(private_message);
        expect_equal(witness.line(), private_message);
        expect_equal(target.line(), private_message);
        change("+mute RegisteredADC private", R"(Private\schat\smuted)");
        target.send(envelope + "SuppressedPrivate PM" + target.sid + " ME1");
        expect_equal(target.line(), R"(ISTA 125 Private\schat\sis\smuted FCEMSG)");
        const auto incoming = "BMSG " + witness.sid + " IncomingAllowed";
        witness.send(incoming);
        for (auto* peer : {&target, &actor, &witness}) {
            expect_equal(peer->line(), incoming);
        }

        change("+unmute RegisteredADC public", R"(Public\schat\sunmuted)");
        const auto restored = "BMSG " + target.sid + " RestoredPublic";
        target.send(restored);
        for (auto* peer : {&target, &actor, &witness}) {
            expect_equal(peer->line(), restored);
        }
        const auto direct_message = "DMSG " + target.sid + " " + witness.sid + " ";
        target.send(direct_message + "StillPrivateBlocked");
        expect_equal(target.line(), R"(ISTA 125 Private\schat\sis\smuted FCDMSG)");
        change("+unmute RegisteredADC", R"(Public\sand\sprivate\schat\sunmuted)");
        target.send(direct_message + "RestoredPrivate");
        expect_equal(witness.line(), direct_message + "RestoredPrivate");
        expect_equal(config.api().at("mute"), (Json{{"attempts", "4"}, {"applied", "2"}, {"cleared", "2"},
            {"refused", "0"}, {"errors", "0"}, {"notice_failures", "0"}, {"public_blocked", "1"}, {"private_blocked", "2"}}));
        hub.stop();
        excludes(hub.log(), {"+mute", "+unmute", "SuppressedPublic", "SuppressedPrivate", password, "HPAS", "IGPA"});
    }
}

void stage4_kick_after_stale_instance(const Suite& suite) {
    Config config(suite.options, suite.database.config(), suite.key, false);
    config.enable_api();
    Hub hub(suite.options, config);
    Peer target(hub, config);
    target.login("Stage4KickTarget", 104);
    Json directory;
    hub.wait_for([&] {
        directory = config.api("/api/v1/users");
        return directory.at("users").size() == 1;
    });
    const auto instance = directory.at("moderation_instance").get<std::string>();
    auto stale = instance;
    stale.at(0) = stale.at(0) == '0' ? '1' : '0';
    constexpr std::string_view path = "/api/v1/stage4/kick";
    Form kick{{"session_digest", std::string(64, 'a')}, {"instance", stale}, {"confirm", "KICK"},
        {"target_session", directory.at("users").at(0).at("session").get<std::string>()}, {"reason", "Stage IV test"}};
    expect_equal(config.api(path, kick, 409).at("error"), "stale_session");
    kick["instance"] = instance;
    expect_equal(config.api(path, kick), (Json{{"kicked", true}}));
    expect_equal(target.line(), R"(ISTA 230 Stage\sIV\stest)");
    expect_equal(target.line(), "IQUI " + target.sid + R"( TL0 MSStage\sIV\stest)");
    target.terminal();
    hub.stop();
}

void stage4_delayed_kick(const Suite& suite) {
    // The audit trigger deliberately delays a write. Allow time for the rest
    // of that transaction under instrumented builds.
    const auto database = replaced(suite.database.config(), "\ntimeout=2\n", "\ntimeout=5\n");
    Config config(suite.options, database, suite.key, false);
    config.enable_api();
    Hub hub(suite.options, config);
    Peer target(hub, config);
    target.login("DelayedKickTarget", 103);
    Json directory;
    hub.wait_for([&] {
        directory = config.api("/api/v1/users");
        return directory.at("users").size() == 1;
    });

    constexpr std::string_view path = "/api/v1/stage4/kick";
    const std::string session(64, 'a');
    const std::string requested = "5b78013a-5ec0-4860-822d-dd4765b4ac40";
    const std::string rejected = "d48ed22a-4db4-4f4a-820d-bf1a41774f01";
    const std::string retried = "0ea4667c-3a4d-441d-b6a1-376b43896f65";
    const std::string executed = "9ecd05dd-42f3-4791-af57-497712bb67ad";
    Form draft{{"operation", "kicks.delay"}, {"session_digest", session},
        {"instance", directory.at("moderation_instance").get<std::string>()},
        {"target_session", directory.at("users").at(0).at("session").get<std::string>()},
        {"operation_id", requested}, {"reason", "Scheduled test"}, {"confirm", "KICK"},
        {"category", "other"}, {"staff_note", ""}};
    suite.database.sql("USE dc24h; CREATE TRIGGER slow_delayed_kick_audit BEFORE INSERT ON dc24h_live_kick_details "
        "FOR EACH ROW DO SLEEP(IF(NEW.operation_id='" + requested + "',1.2,0));");
    const auto scheduled = config.api(path, draft);
    suite.database.sql("DROP TRIGGER dc24h.slow_delayed_kick_audit;");
    const auto audit_started_at = std::stoll(suite.database.sql(
        "SELECT a.occurred_at FROM dc24h.dc24h_live_kick_audit a JOIN dc24h.dc24h_live_kick_details d ON d.kick_id=a.id "
        "WHERE d.operation_id='" + requested + "'"));
    require(scheduled.at("due_at").get<std::int64_t>() >= audit_started_at + 21,
        "The delayed kick deadline did not account for time spent saving the audit");
    expect_equal(config.api(path, draft), scheduled);

    draft["operation_id"] = rejected;
    expect_equal(config.api(path, draft, 429).at("error"), "rate_limited");
    expect_equal(config.api(path, draft, 429).at("error"), "rate_limited");

    const Form cancel{{"operation", "kicks.cancel"}, {"session_digest", session},
        {"id", scheduled.at("id").get<std::string>()}};
    expect_equal(config.api(path, cancel).at("changed"), true);
    expect_equal(config.api(path, cancel).at("changed"), true);
    draft["operation_id"] = requested;
    expect_equal(config.api(path, draft, 409).at("error"), "stale");
    expect_equal(suite.database.sql("SELECT result FROM dc24h.dc24h_live_kick_details WHERE operation_id='" +
        requested + "'"), "canceled");
    expect_equal(config.api("/api/v1/users").at("users").at(0).at("session"),
        directory.at("users").at(0).at("session"));

    draft["operation_id"] = retried;
    const auto pending = config.api(path, draft);
    auto retry_cancel = cancel;
    retry_cancel["id"] = pending.at("id").get<std::string>();
    suite.database.sql("CREATE TRIGGER dc24h.delayed_kick_cancel_failure BEFORE UPDATE ON dc24h.dc24h_live_kick_details "
        "FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Fixture settlement unavailable';");
    expect_equal(config.api(path, retry_cancel, 503).at("error"), "outcome_unknown");
    expect_equal(config.api(path, draft, 503).at("error"), "outcome_unknown");
    suite.database.sql("DROP TRIGGER dc24h.delayed_kick_cancel_failure;");
    hub.wait_for([&] {
        return suite.database.sql("SELECT result FROM dc24h.dc24h_live_kick_details WHERE kick_id=" +
            retry_cancel.at("id")) == "canceled";
    });
    expect_equal(config.api(path, retry_cancel).at("changed"), true);

    // Make the session check temporarily unavailable while keeping audit tables writable.
    draft["operation_id"] = "94d651ac-2cb1-41c5-9851-dd06308bc0b2";
    const auto audit_failure_started = std::chrono::steady_clock::now();
    const auto failed = config.api(path, draft);
    suite.database.sql("RENAME TABLE dc24h.dc24h_sessions TO dc24h.unavailable_kick_sessions;");
    const auto failed_id = failed.at("id").get<std::string>();
    std::this_thread::sleep_until(audit_failure_started + 20s);
    hub.wait_for([&] {
        return suite.database.sql("SELECT COUNT(*) FROM dc24h.dc24h_live_kick_audit a "
            "JOIN dc24h.dc24h_live_kick_details d ON d.kick_id=a.id "
            "WHERE a.outcome='failed' AND d.result='unavailable' AND a.id=" + failed_id) == "1";
    });
    suite.database.sql("RENAME TABLE dc24h.unavailable_kick_sessions TO dc24h.dc24h_sessions;");
    expect_equal(config.api(path, draft, 503).at("error"), "unavailable");
    expect_equal(config.api("/api/v1/users").at("users").at(0).at("session"),
        directory.at("users").at(0).at("session"));

    draft["operation_id"] = executed;
    const auto submitted_at = std::chrono::steady_clock::now();
    const auto execution = config.api(path, draft);
    target.timeout(26s);
    expect_equal(target.line(), R"(ISTA 230 Scheduled\stest)");
    require(std::chrono::steady_clock::now() >= submitted_at + 20s, "A delayed kick closed the target early");
    expect_equal(target.line(), "IQUI " + target.sid + R"( TL0 MSScheduled\stest)");
    target.terminal();
    hub.wait_for([&] {
        return suite.database.sql("SELECT result FROM dc24h.dc24h_live_kick_details WHERE kick_id=" +
            execution.at("id").get<std::string>()) == "closing";
    });
    expect_equal(config.api(path, draft, 409).at("error"), "already_closing");
    hub.stop();
}

void live_kick(const Suite& suite) {
    for (const bool secure : {false, true}) {
        Config config(suite.options, suite.database.config(), suite.key, false);
        config.enable_api();
        Hub hub(suite.options, config, true);
        Peer target(hub, config, secure);
        target.authenticate();
        Peer witness(hub, config, !secure);
        witness.login("KickWitness", 98);
        joined(target, witness);
        Peer actor(hub, config, secure);
        actor.authenticate("ModeratorADC", 12);
        for (auto* peer : {&target, &witness}) {
            joined(*peer, actor);
        }

        starts(target.command("+kick ModeratorADC"), R"(ISTA 125 Kick\sdenied)");
        target.send("DSCH " + target.sid + " " + witness.sid + " ANKickQuery TOKickToken");
        starts(witness.line(), "DSCH ");
        expect_equal(config.api().at("search").at("statistics").at("tracked_searches"), 1);
        actor.chat("+kick RegisteredADC PrivateKickReason");
        expect_equal(target.line(), "ISTA 230 PrivateKickReason");
        expect_equal(target.line(), "IQUI " + target.sid + " ID" + actor.sid + " TL0 MSPrivateKickReason");
        target.terminal();
        expect_equal(witness.line(), "IQUI " + target.sid);
        const std::set messages{actor.line(), actor.line(), actor.line()};
        require(messages.size() == 3 && messages.contains(R"(ISTA 000 Kick\squeued;\sawaiting\saudit FCBMSG)") &&
                messages.contains("IQUI " + target.sid), "Missing kick confirmation or roster update");
        constexpr std::string_view receipt_prefix = R"(ISTA 000 User\skicked;\saudit\ssaved;\sID\s)";
        const auto receipt = std::ranges::find_if(messages, [=](const auto& line) { return line.starts_with(receipt_prefix); });
        require(receipt != messages.end(), "Missing durable kick receipt");
        const auto kick_id = split(receipt->substr(receipt_prefix.size()), " ").front();
        require(!kick_id.empty() && kick_id.find_first_not_of("0123456789") == kick_id.npos);
        starts(actor.command("!modstatus kick " + kick_id), "Kick\\s" + kick_id + R"(\s|\sclosing\sstarted)");
        const auto status = config.api();
        expect_equal(status.at("kick").at("succeeded"), "1");
        expect_equal(status.at("kick").at("refused"), "1");
        expect_equal(status.at("search").at("statistics").at("tracked_searches"), 0);
        Peer again(hub, config, secure);
        again.authenticate();
        joined(witness, again);
        hub.stop();
        includes(hub.log(), "event=kicked");
        excludes(hub.log(), {"PrivateKickReason", "+kick", password, "HPAS", "IGPA"});
    }
}

void live_ban(const Suite& suite) {
    for (const bool secure : {false, true}) {
        const Config config(suite.options, suite.database.config(), suite.key, false);
        Hub hub(suite.options, config, true);
        Peer actor(hub, config, secure);
        actor.authenticate("OperatorADC", 15);
        for (const bool temporary : {false, true}) {
            const std::string nick = temporary ? "CommandTemp" : "CommandGuest";
            const std::string command = temporary ? "+tempban" : "+ban";
            Peer target(hub, config, secure);
            target.timeout(8s);
            actor.timeout(8s);
            target.login(nick, temporary ? 102U : 101U);
            joined(actor, target);
            starts(target.command("+ban OperatorADC"), R"(ISTA 125 Ban\sdenied)");
            actor.chat(command + " " + nick + (temporary ? " 60" : "") + " CommandBanTest");
            starts(actor.line(), R"(ISTA 000 Moderation\squeued)");
            starts(target.line(), temporary ? "ISTA 232 " : "ISTA 231 ");
            starts(target.line(), "IQUI " + target.sid);
            target.terminal();
            const std::vector<std::string> replies{actor.line(), actor.line()};
            const auto saved = pick_prefix(replies, R"(ISTA 000 Ban\ssaved;\sID\s)");
            has_field(replies, "IQUI " + target.sid);
            const auto ban_id = split(split(saved, R"(\s)").back(), " ").front();
            require(!ban_id.empty() && ban_id.find_first_not_of("0123456789") == ban_id.npos);
            const auto created_at = std::stoll(suite.database.sql(
                "SELECT created_at FROM dc24h.dc24h_bans WHERE id=" + ban_id));
            // Let the successful revocation fixture tolerate a small backward step of the wall clock.
            hub.wait_for([&] {
                const auto now = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
                return now.time_since_epoch().count() >= created_at + 3;
            });
            actor.chat("+unban " + ban_id);
            starts(actor.line(), R"(ISTA 000 Moderation\squeued)");
            starts(actor.line(), R"(ISTA 000 Ban\srevoked;\sID\s)" + ban_id);
            // Policy refresh is independent of the SQL acknowledgement.
            std::this_thread::sleep_for(2500ms);
        }
        hub.stop();
        excludes(hub.log(), {"CommandBanTest"});
    }
}

void live_kick_duty(const Suite& suite) {
    constexpr auto moderator = "(SELECT account_id FROM dc24h_account_identities WHERE nickname='ModeratorADC')";
    suite.database.sql("USE dc24h; INSERT INTO dc24h_moderation_duties"
        "(account_id,starts_at,ends_at,max_seconds,channels,scope) VALUES (" + std::string(moderator) +
        ",UNIX_TIMESTAMP()-10,UNIX_TIMESTAMP()+3600,0,'webadmin','kick');");
    for (const bool allowed : {false, true}) {
        if (allowed) {
            suite.database.sql("USE dc24h; UPDATE dc24h_moderation_duties SET channels='adc' WHERE account_id=" +
                std::string(moderator) + ";");
        }
        const Config config(suite.options, suite.database.config(), suite.key, false);
        Hub hub(suite.options, config);
        Peer target(hub, config);
        target.login("DutyTarget", 174);
        Peer actor(hub, config);
        actor.authenticate("ModeratorADC", 12);
        joined(target, actor);
        actor.chat("+warn DutyTarget DutyWarning");
        if (allowed) {
            expect_equal(actor.bot_reply(), R"(Private\swarning\squeued)");
            expect_equal(target.bot_reply(), "DutyWarning");
        } else {
            constexpr auto refusal = R"(Moderation\sduty\sdoes\snot\spermit\sthis\saction)";
            expect_equal(actor.bot_reply(), refusal);
            expect_equal(actor.command("!kickwatch DutyTarget DutyWarning"), refusal);
            expect_equal(actor.command("!kicklater DutyTarget DutyWarning"), refusal);
            target.silence(200ms);
        }
        hub.stop();
    }
    suite.database.sql("USE dc24h; DELETE FROM dc24h_moderation_duties WHERE account_id=" + std::string(moderator));
}

void live_ban_refusals(const Suite& suite) {
    const Config config(suite.options, suite.database.config(), suite.key, false);
    Hub hub(suite.options, config);
    Peer actor(hub, config);
    actor.authenticate("OperatorADC", 15);

    suite.database.sql("INSERT INTO dc24h.dc24h_moderation_settings(id,require_approval) VALUES (1,1) "
        "ON DUPLICATE KEY UPDATE require_approval=1");
    actor.chat("+ban ip:198.51.100.91 ApprovalTest");
    starts(actor.line(), R"(ISTA 000 Moderation\squeued)");
    starts(actor.line(), R"(ISTA 100 Ban\srequires\sa\ssecond\sapproval)");
    suite.database.sql("UPDATE dc24h.dc24h_moderation_settings SET require_approval=0 WHERE id=1");

    const auto active = std::stoul(suite.database.sql("SELECT COUNT(*) FROM dc24h.dc24h_bans "
        "WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at>UNIX_TIMESTAMP())"));
    require(active < 4096, "The fixture ban catalog was already full");
    const std::string digits = "(SELECT 0 AS n UNION ALL SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4 "
        "UNION ALL SELECT 5 UNION ALL SELECT 6 UNION ALL SELECT 7 UNION ALL SELECT 8 UNION ALL SELECT 9)";
    suite.database.sql("USE dc24h; INSERT INTO dc24h_bans(kind,subject,reason,created_at,created_by) "
        "SELECT 'ip','198.51.100.90','ModerationCapacityTest',UNIX_TIMESTAMP(),"
        "(SELECT account_id FROM dc24h_account_identities WHERE nickname='OperatorADC') FROM " +
        digits + " a CROSS JOIN " + digits + " b CROSS JOIN " + digits + " c CROSS JOIN " + digits +
        " d LIMIT " + std::to_string(4096 - active));
    actor.chat("+ban ip:198.51.100.92 CapacityTest");
    starts(actor.line(), R"(ISTA 000 Moderation\squeued)");
    starts(actor.line(), R"(ISTA 100 Active\sban\scatalog\sis\sfull)");
    expect_equal(suite.database.sql("SELECT COUNT(*) FROM dc24h.dc24h_bans WHERE reason IN "
        "('ApprovalTest','CapacityTest')"), "0");
    suite.database.sql("DELETE FROM dc24h.dc24h_bans WHERE reason='ModerationCapacityTest'");
    hub.stop();
}

void ban_list(const Suite& suite) {
    constexpr auto owner = "(SELECT account_id FROM dc24h_account_identities WHERE nickname='OwnerADC')";
    const std::string reason = "PagedBanListTest " + std::string(56, ' ') + "Łącze ADC";
    std::string insert = "USE dc24h; INSERT INTO dc24h_bans(kind,subject,reason,created_at,expires_at,created_by,"
                         "revoked_at,revoked_by,revision) VALUES ";
    const std::array expiries{"NULL", "UNIX_TIMESTAMP()+3600", "2", "NULL"};
    const std::array states{"permanent", "temporary", "expired", "revoked"};
    std::vector<std::string> subjects;
    for (unsigned index = 0; index < 20; ++index) {
        const auto subject = "198.51.100." + std::to_string(index + 1);
        subjects.push_back(subject);
        if (index != 0) {
            insert += ',';
        }
        insert += "('ip','" + subject + "','" + reason + "',1," + expiries[index % 4] + "," + owner +
                  (index % 4 == 3 ? std::string(",3,") + owner + ",2)" : ",NULL,NULL,1)");
    }
    suite.database.sql(insert);
    for (const std::size_t output_limit : {1024, 256 * 1024}) {
        const Config config(suite.options, suite.database.config(), suite.key, true,
            "[network]\noutput_per_client_bytes=" + std::to_string(output_limit) + "\n");
        Hub hub(suite.options, config, true);
        Peer guest(hub, config);
        guest.login("BanListGuest", 171);
        Peer actor(hub, config);
        const auto info = actor.authenticate("OperatorADC", 15);
        expect_equal(guest.line(), info);
        expect_equal(guest.command("!banlist"), R"(Ban\slist\srequires\sthe\susers.ban\spermission)");
        auto page = actor.command("!banlist");
        std::string listing = page;
        const auto wire_reason = replaced(reason, " ", R"(\s)");
        unsigned pages = 1;
        while (page.find(R"(End\sof\sban\slist.)") == page.npos) {
            require(pages < 10, "Ban list exceeded its page bound");
            page = actor.bot_reply();
            listing += R"(\n)" + page;
            ++pages;
        }
        require(pages > 1, "Ban list was not paginated");
        const auto rows = split(listing, R"(\n)");
        for (std::size_t i = 0; i < subjects.size(); ++i) {
            const auto field = "ip:" + subjects[i] + R"(\s()" + states[i % 4];
            expect_equal(std::ranges::count_if(rows, [&](const auto& row) {
                return row.find(field) != row.npos && row.find(wire_reason) != row.npos;
            }), 1);
        }
        guest.silence(200ms);
        hub.stop();
        excludes(hub.log(), {reason});
    }
    suite.database.sql("DELETE FROM dc24h.dc24h_bans WHERE reason LIKE 'PagedBanListTest %';");
}

void publish_tcp4(const std::vector<Peer*>& peers) {
    for (auto* source : peers) {
        const auto update = "BINF " + source->sid + " SUTCP4";
        source->send(update);
        for (auto* peer : peers) {
            expect_equal(peer->line(), update);
        }
    }
}

void role_grants(const Suite& suite) {
    for (const bool secure : {false, true}) {
        {
            const Config config(suite.options, suite.database.config(), suite.key, false,
                                "[search]\nguest_queries=off\nguest_results=off\n"
                                "[transfers]\nguest_initiate=off\nguest_receive=off\n");
            Hub hub(suite.options, config, true);
            Peer guest(hub, config, secure);
            guest.login("RoleGuest", 99);
            Peer registered(hub, config, secure);
            registered.authenticate();
            joined(guest, registered);
            Peer moderator(hub, config, secure);
            moderator.authenticate("ModeratorADC", 12);
            for (auto* peer : {&guest, &registered}) {
                joined(*peer, moderator);
            }
            publish_tcp4({&guest, &registered, &moderator});
            guest.send("HSUP ADOPER");
            guest.send("DSCH " + guest.sid + " " + moderator.sid + " ANRoleGuest");
            starts(guest.line(), R"(ISTA 125 Search\soperation\snot\spermitted)");
            const auto query = "DSCH " + registered.sid + " " + moderator.sid + " ANRolePrivate TORoleToken";
            registered.send(query);
            expect_equal(moderator.line(), query);
            const auto result = "DRES " + moderator.sid + " " + registered.sid + " FN/file SI0 TR" +
                                std::string(39, 'A') + " TORoleToken";
            moderator.send(result);
            expect_equal(registered.line(), result);
            const auto transfer = "DCTM " + registered.sid + " " + moderator.sid + " ADC/1.0 1511 RolePrivateTransfer";
            registered.send(transfer);
            expect_equal(moderator.line(), transfer);
            guest.send("DCTM " + guest.sid + " " + moderator.sid + " ADC/1.0 1511 RolePrivateDenied");
            starts(guest.line(), R"(ISTA 125 Connection\soperation\snot\spermitted)");
            guest.send("BINF " + guest.sid + " CT4");
            starts(guest.line(), "ISTA 2");
            hub.stop();
            excludes(hub.log(), {password, "HPAS", "IGPA", "RolePrivate"});
        }
        const Config config(suite.options, suite.database.config(), suite.key, false,
                            "[search]\nqueries_enabled=off\n[transfers]\nctm_enabled=off\n");
        Hub blocked(suite.options, config, true);
        Peer admin(blocked, config, secure);
        admin.authenticate("AdministratorADC", 13);
        Peer target(blocked, config, secure);
        target.authenticate();
        joined(admin, target);
        publish_tcp4({&admin, &target});
        admin.send("DSCH " + admin.sid + " " + target.sid + " ANDisabled");
        starts(admin.line(), R"(ISTA 125 Search\soperation\sis\sdisabled)");
        admin.send("DCTM " + admin.sid + " " + target.sid + " ADC/1.0 1511 Disabled");
        starts(admin.line(), R"(ISTA 125 Connection\soperation\sis\sdisabled)");
        blocked.stop();
    }
}

void attempt_limits(const Suite& suite) {
    for (const bool by_ip : {true, false}) {
        const int ip_limit = by_ip ? 2 : 100;
        const int account_limit = by_ip ? 100 : 2;
        Config config(suite.options, suite.database.config(), suite.key, false,
                      "[authentication]\nattempts_per_ip=" + std::to_string(ip_limit) +
                      "\nattempts_per_account=" + std::to_string(account_limit) +
                      "\nattempt_window_seconds=60\nattempts_per_second=100000\n");
        config.enable_api();
        Hub hub(suite.options, config, true);
        const auto configured = config.api().at("configuration");
        const auto& authentication = configured.at("authentication");
        expect_equal(authentication.at("enabled"), true);
        expect_equal(authentication.at("require_tls"), false);
        expect_equal(configured.at("database").at("enabled"), true);
        expect_equal(authentication.at("attempt_window_seconds"), 60);
        expect_equal(authentication.at("attempts_per_ip"), ip_limit);
        expect_equal(authentication.at("attempts_per_account"), account_limit);
        excludes(configured.dump(), {suite.key.string()});
        const std::array sources{"127.0.0.1", "127.0.0.2", "127.0.0.3"};
        for (unsigned index = 0; index < sources.size(); ++index) {
            Peer peer(hub, config, index != 0, sources[by_ip ? 0 : index]);
            const auto first = peer.identify();
            if (index < 2) {
                starts(first, "IGPA ");
                peer.answer(first.substr(5), wrong_password);
                peer.refused();
            } else {
                peer.refused(first);
            }
        }
        Peer allowed(hub, config, true, sources[by_ip ? 1 : 2]);
        allowed.authenticate(by_ip ? "RegisteredADC" : "ModeratorADC", by_ip ? 7 : 12);
        expect_equal(config.api().at("network").at("security_closed"), 1);
        hub.stop();
        includes(hub.log(), "event=authentication_limit");
        expect_equal(count(hub.log(), "event=login_ready"), 1U);
        excludes(hub.log(), {password, "HPAS", "IGPA", "RegisteredADC", "ModeratorADC", "127.0.0.2", "127.0.0.3"});
    }

    const Config config(suite.options, suite.database.config(), suite.key, false,
                        "[authentication]\nattempts_per_ip=1\nattempts_per_account=1\n"
                        "attempt_window_seconds=1\nattempts_per_second=100000\n");
    Hub hub(suite.options, config, true);
    Peer wrong(hub, config, false, "127.0.0.1");
    const auto challenge = wrong.challenge();
    wrong.answer(challenge, wrong_password);
    wrong.refused();
    std::this_thread::sleep_for(1100ms);
    Peer recovered(hub, config, true, "127.0.0.1");
    const auto fresh = recovered.challenge();
    require(fresh != challenge);
    recovered.answer(fresh);
    recovered.finish();
    hub.stop();
}

int check_config(const Options& options, const fs::path& ini, const fs::path& log) {
    Child check({options.hub, "--config", ini.string(), "--check-config"}, log);
    return check.wait(3s, "Fixture configuration check");
}

void attempt_bounds(const Suite& suite) {
    const TestDirectory directory("dc24h-auth-limits");
    const auto ini = directory.path / "hub.ini";
    const auto log = directory.path / "check.log";
    for (const auto* setting : {"attempts_per_ip=0", "attempts_per_ip=100001", "attempts_per_account=0",
            "attempts_per_account=100001", "attempts_per_second=0", "attempts_per_second=100001",
            "attempt_window_seconds=0", "attempt_window_seconds=3601", "max_tracked_attempt_ips=0",
            "max_tracked_attempt_ips=65537", "max_tracked_attempt_accounts=0", "max_tracked_attempt_accounts=65537",
            "attempts_per_ip=-1", "attempts_per_account=no", "attempts_per_ip=2\nattempts_per_ip=3"}) {
        write_private_file(ini, std::string("[authentication]\n") + setting + "\n");
        require(check_config(suite.options, ini, log) == 2, setting);
    }
    write_private_file(ini, "[authentication]\nattempts_per_ip=100000\nattempts_per_account=100000\n"
                       "attempts_per_second=100000\nattempt_window_seconds=3600\n"
                       "max_tracked_attempt_ips=65536\nmax_tracked_attempt_accounts=65536\n");
    expect_equal(check_config(suite.options, ini, log), 0);
}

void fresh_login(const Suite& suite) {
    const Config config(suite.options, suite.database.config(), suite.key, false);
    Hub hub(suite.options, config, true);
    Peer observer(hub, config, false);
    observer.login("SessionObserver", 110);
    std::string previous;
    for (const bool secure : {false, true}) {
        for (unsigned attempt = 0; attempt < 2; ++attempt) {
            Peer peer(hub, config, secure);
            const auto nonce = peer.challenge();
            require(nonce != previous);
            observer.silence(50ms);
            peer.answer(nonce);
            peer.finish();
            joined(observer, peer);
            const auto chat = "BMSG " + peer.sid + " FreshSession";
            peer.send(chat);
            expect_equal(peer.line(), chat);
            expect_equal(observer.line(), chat);
            peer.close();
            expect_equal(observer.line(), "IQUI " + peer.sid);
            previous = nonce;
        }
    }
    hub.stop();
    expect_equal(count(hub.log(), "event=login_ready"), 5U);
    excludes(hub.log(), {password, "HPAS", "IGPA", "FreshSession"});
}

void revocation(const Suite& suite) {
    // All updates target the mapped fixture account in this runner's disposable MariaDB.
    const std::string joined_account = " FROM dc24h.dc24h_accounts AS a JOIN dc24h.dc24h_account_identities AS i "
                                       "ON i.account_id=a.id WHERE i.nickname='RegisteredADC';";
    const auto update = [&](const std::string& status) {
        return "UPDATE dc24h.dc24h_accounts AS a JOIN dc24h.dc24h_account_identities AS i ON i.account_id=a.id "
               "SET a.status='" + status + "', a.revision=a.revision+1 WHERE i.nickname='RegisteredADC' "
               "AND a.status<>'" + status + "'; SELECT ROW_COUNT(); ";
    };
    const auto select_status = "SELECT a.status" + joined_account;
    const Config config(suite.options, suite.database.config(), suite.key, false);
    std::string first;
    {
        Hub hub(suite.options, config, true);
        Peer authenticated(hub, config);
        first = authenticated.challenge();
        authenticated.answer(first);
        authenticated.finish();
        expect_equal(suite.database.sql("START TRANSACTION; " + update("disabled") + "ROLLBACK; " + select_status),
                     "1\nactive");
        const auto marker = "BMSG " + authenticated.sid + " RollbackStillActive";
        authenticated.send(marker);
        expect_equal(authenticated.line(), marker);

        expect_equal(suite.database.sql(update("disabled") + select_status), "1\ndisabled");
        hub.stop();
        authenticated.terminal();
        excludes(hub.log(), {password, "HPAS", "IGPA"});
    }
    {
        Hub revoked(suite.options, config, true);
        for (const bool secure : {false, true}) {
            Peer peer(revoked, config, secure);
            peer.refused(peer.identify());
        }
        revoked.stop();
        excludes(revoked.log(), {password, "HPAS", "IGPA"});
    }
    expect_equal(suite.database.sql(update("active") + select_status), "1\nactive");
    Hub recovered(suite.options, config, true);
    Peer peer(recovered, config);
    const auto fresh = peer.challenge();
    require(fresh != first);
    peer.answer(fresh);
    peer.finish();
    recovered.stop();
    excludes(recovered.log(), {password, "HPAS", "IGPA"});
}

void live_ip_exception_expiry(const Suite& suite) {
    Config config(suite.options, suite.database.config(), suite.key, true, {}, 8);
    config.enable_api();
    Hub hub(suite.options, config, true);
    const auto initial = config.api().at("ban_refresh").at("applied");

    suite.database.sql(
        "USE dc24h; START TRANSACTION; "
        "INSERT INTO dc24h_bans(kind,subject,reason,created_at,created_by) "
        "SELECT 'ip','127.0.0.1','Exception expiry fixture',UNIX_TIMESTAMP(),id FROM dc24h_accounts "
        "WHERE name='RoleOwnerAccount'; "
        "SET @ban=LAST_INSERT_ID(); "
        "INSERT INTO dc24h_ban_ip_exceptions(ban_id,account_id,created_by,reason,ends_at) "
        "SELECT @ban,i.account_id,a.id,'Exception expiry fixture',"
        "UNIX_TIMESTAMP()+CASE i.nickname WHEN 'RegisteredADC' THEN 12 ELSE 60 END "
        "FROM dc24h_account_identities i JOIN dc24h_accounts a ON a.name='RoleOwnerAccount' "
        "WHERE i.nickname IN ('RegisteredADC','ModeratorADC'); COMMIT;");
    hub.wait_for([&] { return config.api().at("ban_refresh").at("applied") != initial; });

    Peer target(hub, config);
    target.authenticate();
    Peer witness(hub, config);
    witness.authenticate("ModeratorADC", 12);
    joined(target, witness);
    suite.database.sql("RENAME TABLE dc24h.dc24h_ban_ip_exceptions TO dc24h.dc24h_ip_exceptions_fixture");
    hub.wait_for([&] { return config.api().at("ban_refresh").at("degraded") == true; });

    target.timeout(20s);
    target.refused(target.line(), R"(ISTA 231 Access\sblocked)");
    expect_equal(witness.line(), "IQUI " + target.sid);
    const auto marker = "BMSG " + witness.sid + " OtherExceptionStillActive";
    witness.send(marker);
    expect_equal(witness.line(), marker);
    const auto status = config.api();
    require(status.at("ban_refresh").at("degraded") == true &&
        status.at("database").at("account_refresh").at("healthy") == true,
        "Expected cached ban enforcement while SQL account policy remained available");

    hub.stop();
    suite.database.sql("RENAME TABLE dc24h.dc24h_ip_exceptions_fixture TO dc24h.dc24h_ban_ip_exceptions; "
        "DELETE FROM dc24h.dc24h_bans WHERE reason='Exception expiry fixture';");
}

void live_accounts(const Suite& suite) {
    using namespace dc24h::accounts;
    constexpr auto nickname = "LiveRegisteredADC";
    constexpr unsigned seed = 193;
    constexpr auto new_account_password = "Updated account password 73!";
    constexpr auto new_adc_password = "Updated ADC password 74!";
    Config config(suite.options, suite.database.config(), suite.key, true, "[users]\nmax_users_1=1\nmax_users_4=1\n", 8);
    config.enable_api();
    Hub hub(suite.options, config, true);

    dc24h::database::Options options;
    options.enabled = true;
    options.socket = suite.database.socket;
    options.password_file = suite.database.password_file;
    dc24h::database::Connection database(options);
    AccountManagementService management(database);
    const auto owner = AccountRepository(database).find_by_name(*AccountName::create("RoleOwnerAccount"));
    require(owner.has_value());
    // Account mutations use fixture timestamps after the seeded accounts (42).
    // Real time still drives enrollment, polling and the session deadlines.
    Timestamp mutation_time = 100;
    const auto next_mutation_time = [&] { return mutation_time++; };
    const auto enrollment_ini = config.directory.path / "enrollment.ini";
    write_private_file(enrollment_ini, suite.database.config());
    const auto enroll = [&](std::string_view proof, std::string_view adc_password) {
        const auto proof_file = config.directory.path / "account-password";
        const auto password_file = config.directory.path / "adc-password";
        write_private_file(proof_file, std::string(proof) + '\n');
        write_private_file(password_file, std::string(adc_password) + '\n');
        run_command({suite.options.owner_cli, "--config", enrollment_ini.string(), "--hub-enroll-account", nickname,
                     "--adc-key-file", suite.key.string(), "--password-file", proof_file.string(),
                     "--adc-password-file", password_file.string()},
                    config.directory.path / "enrollment.log", "Live ADC password enrollment");
    };

    Peer witness(hub, config, false);
    witness.login("AccountObserver", 192);
    Peer former_guest(hub, config, false);
    former_guest.login(nickname, seed);
    joined(witness, former_guest);
    auto account = management.create_account(*owner, owner_password, nickname, owner_password, next_mutation_time());
    former_guest.terminal();
    expect_equal(witness.line(), "IQUI " + former_guest.sid);
    Peer disabled(hub, config);
    disabled.refused(disabled.identify(nickname, seed));

    account = management.activate_account(*owner, owner_password, account, next_mutation_time());
    enroll(owner_password, password);
    const auto login_with_current_policy = [&](const std::string& login, unsigned identity,
                                                std::string_view proof, std::string_view public_role) {
        std::unique_ptr<Peer> peer;
        const auto deadline = std::chrono::steady_clock::now() + 5s;
        do {
            peer = std::make_unique<Peer>(hub, config);
            const auto response = peer->identify(login, identity);
            if (response.starts_with("IGPA ")) {
                peer->answer(response.substr(5), proof);
                if (public_role.empty()) { peer->refused(); }
                else { has_field(split(peer->finish(), " "), public_role); }
                return peer;
            }
            peer->refused(response);
            std::this_thread::sleep_for(250ms);
        } while (std::chrono::steady_clock::now() < deadline);
        throw std::runtime_error("Live ADC credential did not become available");
    };

    auto target = login_with_current_policy(nickname, seed, password, "CT2");
    joined(witness, *target);
    const auto published = [&](const Peer& peer, std::string_view role) {
        std::string session;
        hub.wait_for([&] {
            const auto directory = config.api("/api/v1/users");
            for (const auto& entry : directory.at("users")) {
                if (entry.at("sid") == peer.sid && entry.at("role") == role) {
                    session = entry.at("session").get<std::string>();
                    return true;
                }
            }
            return false;
        });
        return session;
    };
    const auto session = published(*target, "registered");
    account = management.change_role(*owner, owner_password, account, Role::operator_, next_mutation_time());
    const auto promoted = "BINF " + target->sid + R"( CT6 DEHello\sworld)";
    expect_equal(witness.line(), promoted);
    expect_equal(target->line(), promoted);
    expect_equal(published(*target, "operator"), session);

    account = management.change_role(*owner, owner_password, account, Role::registered, next_mutation_time());
    const auto demoted = "BINF " + target->sid + R"( CT2 DE🔒\sHello\sworld)";
    expect_equal(witness.line(), demoted);
    expect_equal(target->line(), demoted);
    expect_equal(published(*target, "registered"), session);
    expect_equal(target->command("!banlist"), R"(Ban\slist\srequires\sthe\susers.ban\spermission)");

    target->close();
    expect_equal(witness.line(), "IQUI " + target->sid);
    Peer pending(hub, config);
    (void)pending.challenge(nickname, seed);
    target = login_with_current_policy(nickname, seed, password, "CT2");
    joined(witness, *target);
    account = management.change_password(account, owner_password, new_account_password, next_mutation_time());
    target->terminal();
    pending.terminal();
    expect_equal(witness.line(), "IQUI " + target->sid);
    Peer revoked(hub, config);
    revoked.refused(revoked.identify(nickname, seed));

    enroll(new_account_password, new_adc_password);
    (void)login_with_current_policy(nickname, seed, password, {});
    auto updated = login_with_current_policy(nickname, seed, new_adc_password, "CT2");
    joined(witness, *updated);
    (void)management.disable_account(*owner, owner_password, account, next_mutation_time());
    updated->terminal();
    expect_equal(witness.line(), "IQUI " + updated->sid);

    Peer operator_peer(hub, config);
    const auto operator_info = operator_peer.authenticate("OperatorADC", 15);
    expect_equal(witness.line(), operator_info);
    Peer moving(hub, config);
    const auto moving_info = moving.authenticate("RegisteredADC", 7);
    expect_equal(witness.line(), moving_info);
    expect_equal(operator_peer.line(), moving_info);
    const auto operator_session = published(operator_peer, "operator");
    const auto registered_session = published(moving, "registered");

    // Both rows become visible in one database snapshot.
    const auto swapped = database.execute_prepared(
        "UPDATE dc24h_accounts SET role=CASE name WHEN 'RoleOperatorAccount' THEN 'registered' ELSE 'operator' END,"
        "updated_at=?,revision=revision+1 WHERE name IN ('RoleOperatorAccount','AuthAccountOne')", {next_mutation_time()});
    expect_equal(swapped.affected_rows, 2U);
    const std::set exchanged{"BINF " + operator_peer.sid + R"( CT2 DE🔒\sHello\sworld)",
        "BINF " + moving.sid + R"( CT6 DEHello\sworld)"};
    for (auto* peer : {&operator_peer, &moving, &witness}) {
        expect_equal((std::set{peer->line(), peer->line()}), exchanged);
    }
    expect_equal(published(operator_peer, "registered"), operator_session);
    expect_equal(published(moving, "operator"), registered_session);
    expect_equal(operator_peer.command("!banlist"), R"(Ban\slist\srequires\sthe\susers.ban\spermission)");
    expect_equal(moving.command("!banlist"), R"(Ban\slist\sis\sempty.)");
    const auto exchanged_capacity = config.api().at("user_capacity");
    expect_equal(exchanged_capacity.at("roles").at("registered").at("reserved"), 1);
    expect_equal(exchanged_capacity.at("roles").at("operator").at("reserved"), 1);
    expect_equal(exchanged_capacity.at("denials").at("role_changes").at("total"), "0");

    Peer newcomer(hub, config, false);
    const auto roster = newcomer.login("RoleRosterObserver", 194);
    const auto expect_public_role = [&](const Peer& peer, std::string_view type, std::string_view description) {
        const auto prefix = "BINF " + peer.sid + ' ';
        const auto frame = std::ranges::find_if(roster, [&](const auto& line) { return line.starts_with(prefix); });
        require(frame != roster.end(), "Missing user in the roster after the role exchange");
        const auto fields = split(*frame, " ");
        has_field(fields, type);
        has_field(fields, description);
    };
    expect_public_role(operator_peer, "CT2", R"(DE🔒\sHello\sworld)");
    expect_public_role(moving, "CT6", R"(DEHello\sworld)");
    for (auto* peer : {&operator_peer, &moving, &witness}) { joined(*peer, newcomer); }
    newcomer.close();
    for (auto* peer : {&operator_peer, &moving, &witness}) { expect_equal(peer->line(), "IQUI " + newcomer.sid); }

    const auto former_operator = AccountRepository(database).find_by_name(*AccountName::create("RoleOperatorAccount"));
    require(former_operator.has_value());
    (void)management.change_role(*owner, owner_password, *former_operator, Role::operator_, next_mutation_time());
    operator_peer.terminal();
    expect_equal(witness.line(), "IQUI " + operator_peer.sid);
    expect_equal(moving.line(), "IQUI " + operator_peer.sid);
    const auto denied = config.api().at("user_capacity").at("denials");
    expect_equal(denied.at("role_changes").at("total"), "1");
    expect_equal(denied.at("roles").at("operator").at("total"), "0");

    const auto wait_account_refresh = [&](bool healthy) {
        Json observed;
        hub.wait_for([&] {
            auto status = config.api().at("database");
            if (!status.contains("account_refresh") || status.at("account_refresh").at("healthy") != healthy) {
                return false;
            }
            observed = std::move(status);
            return true;
        });
        return observed;
    };
    const auto before_failure = wait_account_refresh(true).at("account_refresh");
    require(before_failure.at("last_success_unix_ms") == before_failure.at("checked_unix_ms"),
        "Successful account poll lacks its timestamp");
    suite.database.sql("RENAME TABLE dc24h.dc24h_account_adc_credentials TO dc24h.dc24h_adc_credentials_fixture");
    const auto failed = wait_account_refresh(false);
    require(failed.at("reachable") == true && failed.at("ban_scheduler").at("healthy") == true,
        "An account lookup error affected database or ban scheduler health");
    const auto& refresh = failed.at("account_refresh");
    require(refresh.at("checked_unix_ms").is_number_integer() && refresh.at("last_success_unix_ms").is_number_integer(),
        "Failed account poll lacks its check or the previous success");
    moving.terminal();
    expect_equal(witness.line(), "IQUI " + moving.sid);
    Peer suspended(hub, config);
    suspended.refused(suspended.identify());

    suite.database.sql("RENAME TABLE dc24h.dc24h_adc_credentials_fixture TO dc24h.dc24h_account_adc_credentials");
    const auto recovered = wait_account_refresh(true).at("account_refresh");
    require(recovered.at("last_success_unix_ms") == recovered.at("checked_unix_ms"),
        "Account recovery lacks a successful check time");
    auto restored = login_with_current_policy("RegisteredADC", 7, password, "CT6");
    joined(witness, *restored);

    hub.stop();
    expect_equal(count(hub.log(), "ADCS listening on "), 1U);
    expect_equal(count(hub.log(), "ADC account policy refresh unavailable"), 1U);
    expect_equal(count(hub.log(), "ADC account policy refresh recovered"), 1U);
    excludes(hub.log(), {password, new_account_password, new_adc_password, "HPAS", "IGPA"});
}

void wrong_key(const Suite& suite) {
    {
        const Config config(suite.options, suite.database.config(), suite.key.string() + ".wrong");
        const auto log = config.directory.path / "startup.log";
        Child invalid({suite.options.hub, "--config", config.ini.string()}, log);
        require(invalid.wait(5s, "Hub startup with wrong key") != 0);
        excludes(read_file(log), {"Network listening on", suite.key.string()});
    }
    const Config config(suite.options, suite.database.config(), suite.key);
    const auto original = read_file(config.ini);
    const auto log = config.directory.path / "check.log";
    expect_equal(check_config(suite.options, config.ini, log), 0);
    const auto malformed = config.directory.path / "malformed.key";
    const auto base = suite.database.directory.path / "hub.ini";
    write_private_file(malformed, std::string(64, 'z'));
    for (const auto& path : {config.directory.path / "missing.key", base, malformed}) {
        write_private_file(config.ini, replaced(original, suite.key.string(), path.string()));
        expect_equal(check_config(suite.options, config.ini, log), 2);
        excludes(read_file(log), {path.string()});
    }
    write_private_file(config.ini, original);
    const auto invalid = config.directory.path / "invalid.ini";
    for (const auto* settings : {"[authentication]\nenabled=on\n",
                                "[authentication]\nenabled=on\nkey_file=missing.key\nrequire_tls=off\n"}) {
        write_private_file(invalid, std::string("[network]\nlisten=127.0.0.1:0\n") + settings);
        expect_equal(check_config(suite.options, invalid, log), 2);
    }
}

std::string session_migration(const Options& options, std::string_view filename) {
    return replaced(read_file(options.source / "database" / "stage4" / filename), "\n@@\n", ";\n");
}

void seed_web_sessions(const Suite& suite) {
    const auto schema = read_file(suite.options.source / "database/stage4/0001_tables.sql");
    std::string sql = "USE dc24h;\n";
    unsigned tables = 0;
    for (const auto& statement : split(schema, "\n@@\n")) {
        if (statement.starts_with("CREATE TABLE IF NOT EXISTS stage4_emails ") ||
            statement.starts_with("CREATE TABLE IF NOT EXISTS stage4_sessions ")) {
            sql += statement + ";\n";
            ++tables;
        }
    }
    expect_equal(tables, 2U);
    suite.database.sql(sql + R"SQL(
        RENAME TABLE stage4_emails TO dc24h_emails, stage4_sessions TO dc24h_sessions;
        -- Seed an existing session with room for wall-clock adjustments during setup.
        SET @now_ms = UNIX_TIMESTAMP() * 1000 - 30000;
        INSERT INTO dc24h_emails(account_id,email,verified_at)
            SELECT id, CONCAT('fixture-', id, '@example.test'), @now_ms
            FROM dc24h_accounts WHERE name IN ('RoleOwnerAccount','RoleVipAccount');
        INSERT INTO dc24h_sessions(token,account_id,revision,issued_at,seen_at,expires_at)
            SELECT UNHEX(REPEAT(IF(name='RoleOwnerAccount','a','b'),64)), id, revision, @now_ms, @now_ms,
                   @now_ms + IF(name='RoleOwnerAccount',86400000,1800000)
            FROM dc24h_accounts WHERE name IN ('RoleOwnerAccount','RoleVipAccount');
    )SQL");
    suite.database.sql("USE dc24h;\n" + session_migration(suite.options, "0008_webadmin_session_idle_timeout.sql"));
    const std::string idle = "SELECT session_idle_seconds FROM dc24h.dc24h_webadmin_settings";
    expect_equal(suite.database.sql(idle), "1800");
    suite.database.sql("UPDATE dc24h.dc24h_webadmin_settings SET session_idle_seconds=86400;");
    const auto migration = "USE dc24h;\n" + session_migration(suite.options, "0010_webadmin_session_idle_limit.sql");
    suite.database.sql(migration);
    suite.database.sql(migration);
    expect_equal(suite.database.sql(idle), "43200");
    expect_equal(suite.database.sql("SELECT expires_at-seen_at FROM dc24h.dc24h_sessions ORDER BY token"),
                 "43200000\n1800000");
}

void check_audit(const Suite& suite) {
    require(std::stoul(suite.database.sql("SELECT COUNT(*) FROM dc24h.dc24h_live_kick_audit "
                                         "WHERE outcome='succeeded'")) >= 2,
            "Live kick history missing after hub shutdown");
    require(std::stoul(suite.database.sql("SELECT COUNT(*) FROM dc24h.dc24h_bans WHERE reason='CommandBanTest' "
                                         "AND revoked_at IS NOT NULL")) >= 2, "ADC ban/unban history missing");
    for (const auto* outcome : {"succeeded", "failed"}) {
        const unsigned minimum = std::string_view(outcome) == "failed" ? 2 : 1;
        require(std::stoul(suite.database.sql("SELECT COUNT(*) FROM dc24h.dc24h_audit_events WHERE action='hub.restart' "
                                             "AND target_kind='service' AND outcome='" + std::string(outcome) + "'")) >= minimum,
                std::string("Hub restart audit missing outcome ") + outcome);
    }
}

void ncdc(const Suite& suite, NcdcScenario scenario) {
#ifdef DC24H_TEST_NCDC
    exercise_ncdc(suite.options, suite.database.config(), suite.key, scenario);
#else
    (void)suite;
    (void)scenario;
    std::cout << "SKIP (ncdc or SQLite development library unavailable)\n";
#endif
}

std::string fixture_database_password(const MariaDb& database) {
    auto value = read_file(database.password_file);
    require(value.size() == 65 && value.find_first_not_of("0123456789abcdef") == 64 && value.back() == '\n',
            "Invalid fixture database credential");
    value.pop_back();
    return value;
}

void run_adc(const Suite& suite, const std::string& seeder, bool live_only) {
    const auto db_password = fixture_database_password(suite.database);
    suite.database.sql("CREATE USER 'adc_runtime'@'localhost' IDENTIFIED BY '" + db_password + "';" R"SQL(
        GRANT SELECT,INSERT,UPDATE ON dc24h.dc24h_bans TO 'adc_runtime'@'localhost';
        GRANT SELECT,INSERT,UPDATE ON dc24h.dc24h_audit_events TO 'adc_runtime'@'localhost';
        GRANT SELECT,INSERT,UPDATE (outcome) ON dc24h.dc24h_live_kick_audit TO 'adc_runtime'@'localhost';
        GRANT SELECT,INSERT,UPDATE (result,resolved_at) ON dc24h.dc24h_live_kick_details TO 'adc_runtime'@'localhost';
        GRANT SELECT ON dc24h.dc24h_account_restrictions TO 'adc_runtime'@'localhost';
        GRANT SELECT ON dc24h.dc24h_ban_ip_exceptions TO 'adc_runtime'@'localhost';
        GRANT SELECT ON dc24h.dc24h_moderation_duties TO 'adc_runtime'@'localhost';
        GRANT SELECT ON dc24h.dc24h_moderation_settings TO 'adc_runtime'@'localhost';
        GRANT SELECT ON dc24h.dc24h_ban_plans TO 'adc_runtime'@'localhost';
        GRANT SELECT ON dc24h.dc24h_moderation_mail_preferences TO 'adc_runtime'@'localhost';
        GRANT SELECT, INSERT ON dc24h.dc24h_moderation_mail TO 'adc_runtime'@'localhost';
        GRANT SELECT ON dc24h.dc24h_schema_migrations TO 'adc_runtime'@'localhost';
        GRANT SELECT ON dc24h.dc24h_accounts TO 'adc_runtime'@'localhost';
        GRANT SELECT ON dc24h.dc24h_account_identities TO 'adc_runtime'@'localhost';
        GRANT SELECT ON dc24h.dc24h_account_adc_credentials TO 'adc_runtime'@'localhost';
    )SQL");
    const auto log = suite.database.directory.path / "seed.log";
    run_command({seeder, suite.database.socket.string(), suite.database.password_file.string(), suite.key.string()},
                log, "ADC credential fixture seeding", 45s);
    excludes(read_file(log), {password, owner_password, db_password, "Access denied"});
    if (live_only) {
        live_ip_exception_expiry(suite);
        live_accounts(suite);
        return;
    }
    seed_web_sessions(suite);
    // Keep case names in CTest output without logging wire data or the terminal transcript.
    for (const auto& [name, test] : {std::pair{"Stage IV direct kick after a stale instance", &stage4_kick_after_stale_instance},
              {"Stage IV delayed kick", stage4_delayed_kick},
              {"raw challenges", raw_challenges},
              {"shared Owner", shared_owner}, {"verified PID/CID", verified_identity},
              {"role and global user limits", user_limits}, {"pinger", pinger}, {"roster roles", roster_roles},
              {"public role policy", public_role_policy}, {"Owner WebAdmin commands", owner_webadmin},
              {"hub language", hub_language}, {"share limits", share_limits}, {"Owner reload", owner_reload},
              {"Owner restart and listener conflict", owner_restart}, {"SIGTERM during restart", sigterm_restart},
              {"Owner restart recovery during an audit lock", owner_restart_with_blocked_audit},
              {"live mute", live_mute}, {"live kick", live_kick}, {"live kick duty", live_kick_duty}, {"live ban", live_ban},
              {"live ban refusals", live_ban_refusals}, {"ban list", ban_list},
              {"role permissions and global switches", role_grants}, {"authentication attempt limits", attempt_limits},
              {"attempt configuration bounds", attempt_bounds}, {"fresh login after disconnect", fresh_login},
              {"revocation and restart", revocation}, {"wrong key and config validation", wrong_key}}) {
        std::cout << name << std::endl;
        test(suite);
    }
    for (const auto& [name, scenario] : {std::pair{"ncdc password rejection and login", NcdcScenario::login},
                                         {"ncdc kick", NcdcScenario::kick}, {"ncdc mute", NcdcScenario::mute}}) {
        std::cout << name << std::endl;
        ncdc(suite, scenario);
    }
    check_audit(suite);
}

void run_management(const Suite& suite, const std::string& seeder) {
    const auto db_password = fixture_database_password(suite.database);
    suite.database.sql("CREATE USER 'management_limited'@'localhost' IDENTIFIED BY '" + db_password + "';" R"SQL(
        GRANT SELECT ON dc24h.* TO 'management_limited'@'localhost';
        GRANT UPDATE ON dc24h.dc24h_accounts TO 'management_limited'@'localhost';
        GRANT INSERT,UPDATE ON dc24h.dc24h_account_credentials TO 'management_limited'@'localhost';
    )SQL");
    const auto log = suite.database.directory.path / "seed.log";
    run_command({seeder, suite.database.socket.string(), suite.database.password_file.string(), suite.key.string()},
                log, "Account management fixture", 150s);
    excludes(read_file(log), {"Management original password", "Management replacement password", "Management reset password",
                              "$dc24h-scrypt$", db_password, "Access denied", suite.database.directory.path.string()});
    ncdc(suite, NcdcScenario::login);
}

} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 13, "Expected test binaries, fixture tools, source directory and mode");
        ::signal(SIGPIPE, SIG_IGN);
        const Options options{argv[1], argv[2], argv[3], argv[4], argv[5], argv[12]};
        const MariaDbTools tools{argv[6], argv[7], argv[8], argv[9]};
        const std::string_view mode = argv[11];
        require(mode == "adc" || mode == "live" || mode == "management", "Unknown process test mode");
        MariaDb database(tools);
        const auto base = database.directory.path / "hub.ini";
        write_private_file(base, "[network]\nlisten=127.0.0.1:0\n" + database.config());
        run_command({options.hub, "--config", base.string(), "--migrate-database"},
                    database.directory.path / "migrate.log", "Hub database migration");
        const auto key = database.directory.path / "adc.key";
        write_private_file(key, replaced(std::string(32, 'x'), "x", mode == "adc" ? "01" : "02") + "\n");
        const Suite suite{options, database, key};
        if (mode != "management") {
            run_adc(suite, argv[10], mode == "live");
        } else {
            run_management(suite, argv[10]);
        }
        database.stop();
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
