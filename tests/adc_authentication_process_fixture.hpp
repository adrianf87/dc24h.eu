#pragma once

#include "process_test_support.hpp"

#include <openssl/ssl.h>
#include <nlohmann/json.hpp>

#include <functional>
#include <initializer_list>
#include <map>
#include <utility>

namespace adc_process_test {

using namespace process_test;
using Json = nlohmann::json;
using Form = std::map<std::string, std::string>;

inline const std::string password = "ADC wire password 42!";
inline const std::string owner_password = "Account ownership password 42!";
inline const std::string welcome = R"(IMSG Authentication\sready.)";

// Avoid putting untrusted protocol replies, credentials or private paths in test output.
template<class Actual, class Expected>
void expect_equal(const Actual& actual, const Expected& expected,
           std::source_location where = std::source_location::current()) {
    require(actual == expected, "Unexpected value", where);
}
void includes(std::string_view text, std::string_view part,
              std::source_location where = std::source_location::current());
void starts(std::string_view text, std::string_view prefix,
            std::source_location where = std::source_location::current());
void excludes(std::string_view text, std::initializer_list<std::string_view> parts,
              std::source_location where = std::source_location::current());
std::vector<std::string> split(std::string_view text, std::string_view delimiter);
std::string replaced(std::string text, std::string_view from, std::string_view to);
std::size_t count(std::string_view text, std::string_view part);
std::pair<std::string, std::string> identity_pair(unsigned seed);
std::string response(std::string_view nonce, std::string_view secret = password);

struct Options {
    std::string hub;
    std::string core_fixture;
    std::string openssl;
    std::string ncdc;
    fs::path source;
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
           bool require_tls = true, std::string_view policy = {});
    void append(std::string_view text) const;
    void enable_api();
    Json api(std::string_view path = "/api/v1/status", const Form& form = {}, int status = 200) const;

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
    void terminal(bool close_notify = false);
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
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> tls_context_{nullptr, SSL_CTX_free};
    std::unique_ptr<SSL, decltype(&SSL_free)> tls_{nullptr, SSL_free};
    std::string pending_;
};

enum class NcdcScenario { login, kick, mute };
void exercise_ncdc(const Options& options, std::string_view database, const fs::path& key, NcdcScenario scenario);

} // namespace adc_process_test
