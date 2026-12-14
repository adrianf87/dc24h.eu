#include "beta_test_support.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <future>
#include <openssl/evp.h>
#include <poll.h>
#include <sys/socket.h>
#include <system_error>
#include <thread>
#include <unistd.h>

using namespace beta_test;

namespace {
constexpr std::string_view username = "smtp-fixture";
constexpr std::string_view password = "fixture password with spaces 42";
constexpr std::string_view mail = "From: admin@dc24h.eu\nTo: recipient@example.test\nSubject: Local fixture\n\nSynthetic message\n";

class SmtpStream {
public:
    explicit SmtpStream(int socket) : socket_(socket) {}

    bool upgrade(const TlsContext& context) {
        tls_.reset(SSL_new(context.get()));
        return tls_ && SSL_set_fd(tls_.get(), socket_) == 1 && SSL_accept(tls_.get()) == 1;
    }

    std::string receive() {
        std::string line;
        char byte = '\0';
        while (line.size() < 4096) {
            const auto count = tls_ ? SSL_read(tls_.get(), &byte, 1) : ::recv(socket_, &byte, 1, 0);
            if (count != 1) {
                throw std::system_error(EIO, std::generic_category(), "SMTP fixture receive");
            }
            if (byte == '\n') {
                require(!line.empty() && line.back() == '\r', "Invalid SMTP line ending");
                line.pop_back();
                return line;
            }
            line += byte;
        }
        throw std::runtime_error("SMTP fixture line exceeded its bound");
    }

    void send(std::string_view text) {
        const auto line = std::string(text) + "\r\n";
        if (!tls_) {
            send_all(socket_, line);
        } else if (SSL_write(tls_.get(), line.data(), static_cast<int>(line.size())) != static_cast<int>(line.size())) {
            throw std::system_error(EIO, std::generic_category(), "SMTP fixture send");
        }
    }

private:
    int socket_;
    TlsSession tls_{nullptr, SSL_free};
};

struct Scenario {
    bool starttls = false;
    bool slow = false;
    std::string_view host = "localhost";
    std::string_view secret = password;
    int recipient_status = 250;
};

class SmtpFile {
public:
    SmtpFile(const std::string& prefix, std::string_view content) : path_("/tmp/" + prefix + "-XXXXXX") {
        const Fd file(::mkostemp(path_.data(), O_CLOEXEC));
        require(file.get() >= 0, "Cannot create isolated SMTP fixture file");
        try {
            write_all(file.get(), content);
        } catch (...) {
            ::unlink(path_.c_str());
            throw;
        }
    }

    ~SmtpFile() { ::unlink(path_.c_str()); }
    SmtpFile(const SmtpFile&) = delete;
    SmtpFile& operator=(const SmtpFile&) = delete;

    const std::string& path() const { return path_; }

private:
    std::string path_;
};

std::string plain_auth_token() {
    std::string bytes(1, '\0');
    bytes += username;
    bytes += '\0';
    bytes += password;
    std::array<unsigned char, 128> encoded{};
    const auto count = EVP_EncodeBlock(encoded.data(), reinterpret_cast<const unsigned char*>(bytes.data()),
                                       static_cast<int>(bytes.size()));
    require(count > 0, "Cannot encode SMTP fixture credentials");
    return {reinterpret_cast<const char*>(encoded.data()), static_cast<std::size_t>(count)};
}

bool serve_smtp(const Fd& listener, const TlsContext& context, const Scenario& scenario) {
    pollfd ready{listener.get(), POLLIN, 0};
    require(::poll(&ready, 1, 4000) == 1 && (ready.revents & POLLIN), "SMTP loopback fixture did not receive a connection");
    const Fd client(::accept4(listener.get(), nullptr, nullptr, SOCK_CLOEXEC));
    const timeval window{3, 0};
    require(client.get() >= 0 && ::setsockopt(client.get(), SOL_SOCKET, SO_RCVTIMEO, &window, sizeof(window)) == 0 &&
            ::setsockopt(client.get(), SOL_SOCKET, SO_SNDTIMEO, &window, sizeof(window)) == 0, "Cannot accept SMTP fixture client");
    if (scenario.slow) {
        std::this_thread::sleep_for(1300ms);
        return false;
    }
    SmtpStream stream(client.get());
    try {
        if (scenario.starttls) {
            stream.send("220 synthetic SMTP fixture");
            require(stream.receive().starts_with("EHLO "), "SMTP client omitted EHLO");
            stream.send("250-fixture");
            stream.send("250 STARTTLS");
            require(stream.receive() == "STARTTLS", "SMTP client did not request STARTTLS");
            stream.send("220 Ready");
        }
        if (!stream.upgrade(context)) {
            return false;
        }
        if (!scenario.starttls) {
            stream.send("220 synthetic SMTP fixture");
        }
        require(stream.receive().starts_with("EHLO "), "SMTP client omitted TLS EHLO");
        stream.send("250-fixture");
        stream.send("250 AUTH PLAIN");
        const auto auth = stream.receive();
        require(auth == "AUTH PLAIN" || auth.starts_with("AUTH PLAIN "), "SMTP client omitted PLAIN authentication");
        std::string token;
        if (auth == "AUTH PLAIN") {
            stream.send("334 ");
            token = stream.receive();
        } else {
            token = auth.substr(11);
        }
        if (token != plain_auth_token()) {
            stream.send("535 Authentication refused");
            return false;
        }
        stream.send("235 Authentication successful");
        const auto upper = [](std::string text) {
            std::transform(text.begin(), text.end(), text.begin(), [](unsigned char ch) {
                return static_cast<char>(std::toupper(ch));
            });
            return text;
        };
        require(upper(stream.receive()).starts_with("MAIL FROM:<ADMIN@DC24H.EU>"), "Unexpected SMTP sender");
        stream.send("250 Sender accepted");
        require(upper(stream.receive()).starts_with("RCPT TO:<RECIPIENT@EXAMPLE.TEST>"), "Unexpected SMTP recipient");
        if (scenario.recipient_status != 250) {
            stream.send(std::to_string(scenario.recipient_status) + " Recipient refused");
            return false;
        }
        stream.send("250 Recipient accepted");
        require(stream.receive() == "DATA", "SMTP client omitted DATA");
        stream.send("354 End message with a dot");
        bool body_seen = false;
        for (int line = 0; line < 21; ++line) {
            const auto text = stream.receive();
            if (text == ".") {
                stream.send("250 Queued");
                if (stream.receive() == "QUIT") {
                    stream.send("221 Goodbye");
                }
                return body_seen;
            }
            body_seen |= text == "Synthetic message";
        }
        throw std::runtime_error("SMTP message terminator missing");
    } catch (const std::system_error&) {
        return false;
    }
}

std::pair<int, bool> exercise(const std::string& msmtp, const SmtpFile& ca, const fs::path& input,
                              const TlsContext& context, const Scenario& scenario) {
    const auto listener = bind_ipv4_loopback();
    require(::listen(listener.get(), 1) == 0, "Cannot listen for loopback SMTP");
    const SmtpFile config("stage4-smtp-conf", "defaults\nauth plain\ntls on\ntls_certcheck on\ntls_trust_file " +
        ca.path() + "\ntls_starttls " + (scenario.starttls ? "on" : "off") + "\ntimeout 1\naccount default\nhost " +
        std::string(scenario.host) + "\nport " + std::to_string(ipv4_socket_port(listener)) +
        "\nfrom admin@dc24h.eu\nuser " + std::string(username) + "\npassword \"" + std::string(scenario.secret) + "\"\n");
    std::promise<bool> served;
    auto delivery = served.get_future();
    std::jthread peer([&] {
        try {
            served.set_value(serve_smtp(listener, context, scenario));
        } catch (...) {
            served.set_exception(std::current_exception());
        }
    });
    const auto client = command({msmtp, "--file=" + config.path(), "-t"}, 5s, {}, input);
    return {client.status, delivery.get()};
}
} // namespace

int main(int argc, char** argv) {
    std::signal(SIGPIPE, SIG_IGN);
    return test_main([&] {
        require(argc == 3, "Pass OpenSSL and msmtp fixture executables");
        TestDirectory directory("stage4-msmtp");
        const auto certificate = directory.path / "certificate.pem";
        const auto key = directory.path / "private.pem";
        const auto input = directory.path / "message";
        create_loopback_certificate(argv[1], certificate, key, directory.path / "openssl.log", "DNS:localhost");
        write_private_file(input, mail);
        const SmtpFile ca("stage4-smtp-ca", read_file(certificate));
        TlsContext context(SSL_CTX_new(TLS_server_method()), SSL_CTX_free);
        require(context && SSL_CTX_set_min_proto_version(context.get(), TLS1_2_VERSION) == 1 &&
                SSL_CTX_use_certificate_chain_file(context.get(), certificate.c_str()) == 1 &&
                SSL_CTX_use_PrivateKey_file(context.get(), key.c_str(), SSL_FILETYPE_PEM) == 1,
                "Cannot configure SMTP fixture TLS");
        const auto run = [&](const Scenario& scenario) { return exercise(argv[2], ca, input, context, scenario); };
        require(run({}) == std::pair{0, true}, "Implicit TLS delivery failed");
        require(run({.starttls = true}) == std::pair{0, true}, "STARTTLS delivery failed");
        for (const auto& scenario : {Scenario{.secret = "incorrect fixture password"}, Scenario{.host = "127.0.0.1"},
                Scenario{.starttls = true, .slow = true}, Scenario{.recipient_status = 450}, Scenario{.recipient_status = 550}}) {
            const auto [status, delivered] = run(scenario);
            require(status != 0 && !delivered, "SMTP client accepted a refused fixture delivery");
        }
        std::cout << "Seven isolated msmtp TLS scenarios passed\n";
    });
}
