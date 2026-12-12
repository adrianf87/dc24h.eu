#include "adc_authentication_process_fixture.hpp"

#include <gcrypt.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <regex>
#include <thread>

namespace adc_process_test {
namespace {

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

} // namespace

void includes(std::string_view text, std::string_view part, std::source_location where) {
    require(text.find(part) != text.npos, "Missing expected text", where);
}

void starts(std::string_view text, std::string_view prefix, std::source_location where) {
    require(text.starts_with(prefix), "Unexpected prefix", where);
}

void excludes(std::string_view text, std::initializer_list<std::string_view> parts, std::source_location where) {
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

std::string response(std::string_view nonce, std::string_view secret) {
    const auto salt = decode_nonce(nonce);
    std::vector<std::uint8_t> value(secret.begin(), secret.end());
    value.insert(value.end(), salt.begin(), salt.end());
    return encode_base32(tiger(value));
}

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
               bool require_tls, std::string_view policy)
    : directory("dc24h-adc"), ini(directory.path / "hub.ini"),
      cert(directory.path / "certificate.pem"), api_socket(directory.path / "admin.sock") {
    const auto private_key = directory.path / "private.pem";
    run_command({options.openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                 "-subj", "/CN=localhost", "-addext", "basicConstraints=critical,CA:FALSE",
                 "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1",
                 "-addext", "keyUsage=digitalSignature,keyEncipherment", "-addext", "extendedKeyUsage=serverAuth",
                 "-keyout", private_key.string(), "-out", cert.string()},
                directory.path / "openssl.log", "TLS fixture certificate", 15s);
    write_private_file(ini, "[network]\nlisten=127.0.0.1:0\nadcs_listen=127.0.0.1:0\n"
                       "[tls]\ncertificate=" + cert.string() + "\nprivate_key=" + private_key.string() + "\n" +
                       std::string(database) + "[authentication]\nenabled=on\nkey_file=" + key.string() +
                       "\nrequire_tls=" + (require_tls ? "on" : "off") +
                       "\n[security]\nlogin_timeout=2\nmax_accepts_per_minute=1000\n"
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

Json Config::api(std::string_view path, const Form& form, int status) const {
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
    starts(reply, "HTTP/1.1 " + std::to_string(status) + " ");
    const auto body = reply.find("\r\n\r\n");
    require(body != reply.npos, "Incomplete fixture HTTP response");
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
        tls_context_.reset(SSL_CTX_new(TLS_client_method()));
        require(tls_context_ && SSL_CTX_set_min_proto_version(tls_context_.get(), TLS1_2_VERSION) == 1 &&
                SSL_CTX_load_verify_locations(tls_context_.get(), config.cert.c_str(), nullptr) == 1,
                "Cannot trust TLS fixture certificate");
        SSL_CTX_set_verify(tls_context_.get(), SSL_VERIFY_PEER, nullptr);
        tls_.reset(SSL_new(tls_context_.get()));
        require(tls_ && SSL_set_fd(tls_.get(), socket_.fd()) == 1 &&
                SSL_set_tlsext_host_name(tls_.get(), "localhost") == 1 &&
                SSL_set1_host(tls_.get(), "localhost") == 1 && SSL_connect(tls_.get()) == 1,
                "Fixture TLS handshake failed");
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

void Peer::terminal(bool close_notify) {
    expect_equal(pending_, "");
    if (tls_ && !close_notify) {
        // The hub may close the transport during a controlled shutdown.
        SSL_set_options(tls_.get(), SSL_OP_IGNORE_UNEXPECTED_EOF);
    }
    expect_equal(receive(), std::optional(std::string{}));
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

} // namespace adc_process_test
