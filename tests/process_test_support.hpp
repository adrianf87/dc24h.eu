#pragma once

#include <openssl/ssl.h>

#include <chrono>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <source_location>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <sys/types.h>

namespace process_test {

namespace fs = std::filesystem;
using namespace std::chrono_literals;

inline void require(bool condition, std::string_view message = "Assertion failed",
                    std::source_location where = std::source_location::current()) {
    if (!condition) {
        throw std::runtime_error(std::string(where.file_name()) + ":" +
                                 std::to_string(where.line()) + ": " + std::string(message));
    }
}

class Fd {
public:
    explicit Fd(int value = -1) noexcept : value_(value) {}
    ~Fd();
    Fd(Fd&& other) noexcept;
    Fd& operator=(Fd&& other) noexcept;
    int get() const noexcept { return value_; }

private:
    int value_;
};

class TestDirectory {
public:
    explicit TestDirectory(std::string_view prefix);
    ~TestDirectory();
    TestDirectory(const TestDirectory&) = delete;
    TestDirectory& operator=(const TestDirectory&) = delete;

    fs::path path;
};

class ChildTimeout : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class Child {
public:
    Child(std::vector<std::string> arguments, const fs::path& output);
    Child(std::vector<std::string> arguments, int input, int output, int error,
          const std::vector<std::string>& environment = {}, bool new_session = false,
          const fs::path& cwd = {});
    ~Child();
    Child(const Child&) = delete;
    Child& operator=(const Child&) = delete;

    pid_t pid() const { return pid_; }
    std::optional<int> poll();
    void signal(int number, std::string_view description) const;
    int wait(std::chrono::milliseconds timeout, std::string_view description);
    void stop(std::string_view description);

private:
    void start(std::vector<std::string> arguments, int input, int output, int error,
               const std::vector<std::string>& environment, bool new_session, const fs::path& cwd);
    pid_t pid_ = -1;
    std::optional<int> status_;
};

void run_command(std::vector<std::string> arguments, const fs::path& log,
                 std::string_view description, std::chrono::seconds timeout = 30s);
std::string read_file(const fs::path& path);
void write_private_file(const fs::path& path, std::string_view content);
long rss_kib(pid_t pid);
std::string random_token();
std::string os_release_value(std::string_view key);
Fd bind_ipv4_loopback();
Fd listen_unix(const fs::path& path);
unsigned ipv4_socket_port(const Fd& socket);
Fd connect_ipv4_loopback(unsigned port, std::chrono::seconds timeout = 3s,
                         const char* source = nullptr);
unsigned wait_hub_listener(Child& child, const fs::path& log, std::string_view message);
void send_all(int socket, std::string_view bytes);

inline constexpr std::string_view loopback_subject_alt_names = "DNS:localhost,IP:127.0.0.1,IP:::1";
void backdate_tls_fixture_certificate(const fs::path& cert, const fs::path& signing_key);
void create_loopback_certificate(const std::string& openssl, const fs::path& cert,
                                 const fs::path& key, const fs::path& log,
                                 std::string_view subject_alt_names = loopback_subject_alt_names,
                                 std::string_view common_name = "localhost");
using TlsContext = std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)>;
using TlsSession = std::unique_ptr<SSL, decltype(&SSL_free)>;
TlsContext trust_loopback_certificate(const fs::path& cert);
TlsSession connect_loopback_tls(const TlsContext& context, int socket, const char* hostname = "localhost");

struct MariaDbTools {
    std::string install;
    std::string daemon;
    std::string client;
    std::string admin;
};

void await_mariadb_readiness(const std::function<bool()>& running, const std::function<bool()>& probe);

class MariaDb {
public:
    enum class Initialization { immediate, deferred };
    explicit MariaDb(MariaDbTools tools, Initialization initialization = Initialization::immediate);
    void initialize();
    ~MariaDb();
    std::string sql(const std::string& statement) const;
    void start(unsigned tcp_port = 0);
    void stop();
    bool running() const { return database_ && !database_->poll(); }
    std::string config() const;

    const TestDirectory directory;
    const fs::path socket;
    const fs::path password_file;

private:
    const MariaDbTools tools_;
    const fs::path log_;
    std::unique_ptr<Child> database_;
};

} // namespace process_test
