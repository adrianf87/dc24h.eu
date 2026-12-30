#include "process_test_support.hpp"

#include <openssl/pem.h>
#include <openssl/rand.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <pwd.h>
#include <signal.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <charconv>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <sstream>
#include <system_error>
#include <thread>
#include <utility>

namespace process_test {

Fd::~Fd() {
    if (value_ >= 0) {
        ::close(value_);
    }
}

Fd::Fd(Fd&& other) noexcept : value_(std::exchange(other.value_, -1)) {}

Fd& Fd::operator=(Fd&& other) noexcept {
    Fd incoming(std::move(other));
    std::swap(value_, incoming.value_);
    return *this;
}

TestDirectory::TestDirectory(std::string_view prefix) {
    auto pattern = (fs::temp_directory_path() / (std::string(prefix) + "-XXXXXX")).string();
    const char* created = ::mkdtemp(pattern.data());
    require(created != nullptr, "Cannot create private test directory");
    path = created;
}

TestDirectory::~TestDirectory() {
    std::error_code ignored;
    fs::remove_all(path, ignored);
}

Child::Child(std::vector<std::string> arguments, const fs::path& output) {
    const Fd log(::open(output.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600));
    const Fd input(::open("/dev/null", O_RDONLY | O_CLOEXEC));
    start(std::move(arguments), input.get(), log.get(), log.get(), {}, false, {});
}

Child::Child(std::vector<std::string> arguments, int input, int output, int error,
             const std::vector<std::string>& environment, bool new_session, const fs::path& cwd) {
    start(std::move(arguments), input, output, error, environment, new_session, cwd);
}

void Child::start(std::vector<std::string> arguments, int input, int output, int error,
                  const std::vector<std::string>& environment, bool new_session, const fs::path& cwd) {
    require(input >= 0 && output >= 0 && error >= 0, "Cannot open child process streams");
    std::vector<char*> argv;
    for (auto& argument : arguments) {
        argv.push_back(argument.data());
    }
    argv.push_back(nullptr);

    pid_ = ::fork();
    require(pid_ >= 0, "Cannot fork test process");
    if (pid_ == 0) {
        ::signal(SIGPIPE, SIG_DFL);
        if ((!cwd.empty() && ::chdir(cwd.c_str()) != 0) ||
            (new_session && ::setsid() < 0) || ::dup2(input, STDIN_FILENO) < 0 ||
            ::dup2(output, STDOUT_FILENO) < 0 || ::dup2(error, STDERR_FILENO) < 0) {
            ::_exit(126);
        }
        for (const auto& setting : environment) {
            const auto equals = setting.find('=');
            if (::setenv(setting.substr(0, equals).c_str(), setting.c_str() + equals + 1, 1) != 0) {
                ::_exit(126);
            }
        }
        ::execv(argv.front(), argv.data());
        ::_exit(127);
    }
}

Child::~Child() {
    if (pid_ > 0) {
        ::kill(pid_, SIGKILL);
        while (::waitpid(pid_, nullptr, 0) < 0 && errno == EINTR) {}
    }
}

std::optional<int> Child::poll() {
    if (status_) {
        return status_;
    }
    int status = 0;
    pid_t result;
    do {
        result = ::waitpid(pid_, &status, WNOHANG);
    } while (result < 0 && errno == EINTR);
    require(result >= 0, "Cannot wait for test process");
    if (result != 0) {
        pid_ = -1;
        status_ = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
    }
    return status_;
}

void Child::signal(int number, std::string_view description) const {
    require(pid_ > 0 && ::kill(pid_, number) == 0, "Cannot signal " + std::string(description));
}

int Child::wait(std::chrono::milliseconds timeout, std::string_view description) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    do {
        if (const auto status = poll()) {
            return *status;
        }
        std::this_thread::sleep_for(20ms);
    } while (std::chrono::steady_clock::now() < deadline);
    throw ChildTimeout(std::string(description) + " timed out");
}

void Child::stop(std::string_view description) {
    signal(SIGTERM, description);
    require(wait(15s, description) == 0, std::string(description) + " shutdown failed");
}

void run_command(std::vector<std::string> arguments, const fs::path& log,
                 std::string_view description, std::chrono::seconds timeout) {
    Child child(std::move(arguments), log);
    const int status = child.wait(timeout, description);
    require(status == 0, std::string(description) + " failed (exit status " + std::to_string(status) + ")");
}

std::string read_file(const fs::path& path) {
    std::ifstream input(path, std::ios::binary);
    require(input.is_open(), "Cannot read test file " + path.filename().string());
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

std::string os_release_value(std::string_view key) {
    std::ifstream input(fs::exists("/etc/os-release") ? "/etc/os-release" : "/usr/lib/os-release");
    const auto prefix = std::string(key) + '=';
    for (std::string line; std::getline(input, line);) {
        if (line.starts_with(prefix)) {
            auto value = line.substr(prefix.size());
            if (value.size() >= 2 && (value.front() == '"' || value.front() == '\'') &&
                value.front() == value.back()) {
                return value.substr(1, value.size() - 2);
            }
            return value;
        }
    }
    return {};
}

Fd bind_ipv4_loopback() {
    Fd socket(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    require(socket.get() >= 0 &&
            ::bind(socket.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0,
            "Cannot reserve IPv4 loopback port");
    return socket;
}

Fd listen_unix(const fs::path& path) {
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    require(path.native().size() < sizeof(address.sun_path), "Fixture Unix socket path is too long");
    std::memcpy(address.sun_path, path.c_str(), path.native().size() + 1);
    Fd socket(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
    require(socket.get() >= 0 &&
            ::bind(socket.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0 &&
            ::listen(socket.get(), 1) == 0, "Cannot listen on fixture Unix socket");
    return socket;
}

unsigned ipv4_socket_port(const Fd& socket) {
    sockaddr_in address{};
    socklen_t length = sizeof(address);
    require(::getsockname(socket.get(), reinterpret_cast<sockaddr*>(&address), &length) == 0 &&
            address.sin_family == AF_INET, "Cannot read IPv4 loopback port");
    return ntohs(address.sin_port);
}

Fd connect_ipv4_loopback(unsigned port, std::chrono::seconds timeout, const char* source) {
    Fd socket(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    const timeval window{timeout.count(), 0};
    require(socket.get() >= 0 &&
            ::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO, &window, sizeof(window)) == 0 &&
            ::setsockopt(socket.get(), SOL_SOCKET, SO_SNDTIMEO, &window, sizeof(window)) == 0,
            "Cannot configure fixture TCP client");
    sockaddr_in address{};
    address.sin_family = AF_INET;
    if (source != nullptr) {
        require(::inet_pton(AF_INET, source, &address.sin_addr) == 1 &&
                ::bind(socket.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0,
                "Cannot bind fixture TCP source");
    }
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(static_cast<std::uint16_t>(port));
    require(::connect(socket.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0,
            "Cannot connect to IPv4 fixture listener");
    return socket;
}

unsigned wait_hub_listener(Child& child, const fs::path& log, std::string_view message) {
    const auto deadline = std::chrono::steady_clock::now() + 10s;
    do {
        require(!child.poll(), "Fixture hub exited during startup");
        const auto output = read_file(log);
        const auto start = output.find(message);
        if (start != output.npos) {
            const auto first = start + message.size();
            const auto end = output.find('\n', first);
            unsigned port = 0;
            if (end != output.npos) {
                const auto parsed = std::from_chars(output.data() + first, output.data() + end, port);
                require(parsed.ec == std::errc{} && parsed.ptr == output.data() + end &&
                        port > 0 && port <= 65535, "Invalid fixture listener port");
                return port;
            }
        }
        std::this_thread::sleep_for(10ms);
    } while (std::chrono::steady_clock::now() < deadline);
    throw std::runtime_error("Fixture listener did not start");
}

void send_all(int socket, std::string_view bytes) {
    while (!bytes.empty()) {
        const auto sent = ::send(socket, bytes.data(), bytes.size(), MSG_NOSIGNAL);
        if (sent < 0 && errno == EINTR) {
            continue;
        }
        if (sent < 0) {
            throw std::system_error(errno, std::generic_category(), "Write fixture socket");
        }
        require(sent > 0, "Empty fixture socket write");
        bytes.remove_prefix(static_cast<std::size_t>(sent));
    }
}

long rss_kib(pid_t pid) {
    std::ifstream status("/proc/" + std::to_string(pid) + "/status");
    require(status.is_open(), "Cannot read fixture /proc status");
    for (std::string row; std::getline(status, row);) {
        if (row.starts_with("VmRSS:")) {
            std::istringstream value(row.substr(6));
            long kib = 0;
            std::string unit;
            require((value >> kib >> unit) && unit == "kB", "Invalid fixture VmRSS");
            return kib;
        }
    }
    throw std::runtime_error("Fixture /proc status has no VmRSS");
}

void write_private_file(const fs::path& path, std::string_view content) {
    std::ofstream output(path, std::ios::binary);
    output << content;
    output.close();
    require(output.good(), "Cannot write " + path.filename().string());
    fs::permissions(path, fs::perms::owner_read | fs::perms::owner_write);
}

std::string random_token() {
    std::array<unsigned char, 32> bytes{};
    require(RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) == 1, "Cannot generate API token");
    constexpr std::string_view digits = "0123456789abcdef";
    std::string result;
    for (const auto byte : bytes) {
        result += digits[byte >> 4U];
        result += digits[byte & 0xFU];
    }
    return result;
}

void create_loopback_certificate(const std::string& openssl, const fs::path& cert,
                                 const fs::path& key, const fs::path& log, std::string_view subject_alt_names,
                                 std::string_view common_name) {
    run_command({openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                 "-subj", "/CN=" + std::string(common_name), "-addext", "basicConstraints=critical,CA:FALSE",
                 "-addext", "subjectAltName=" + std::string(subject_alt_names),
                 "-addext", "keyUsage=digitalSignature,keyEncipherment", "-addext", "extendedKeyUsage=serverAuth",
                 "-keyout", key.string(), "-out", cert.string()}, log, "TLS fixture certificate", 15s);
    backdate_tls_fixture_certificate(cert, key);
}

void backdate_tls_fixture_certificate(const fs::path& cert, const fs::path& signing_key) {
    // Let disposable fixtures tolerate a small backward step of the wall clock.
    using FileBio = std::unique_ptr<BIO, decltype(&BIO_free)>;
    const FileBio cert_input(BIO_new_file(cert.c_str(), "r"), BIO_free);
    const FileBio key_input(BIO_new_file(signing_key.c_str(), "r"), BIO_free);
    require(cert_input && key_input, "Cannot open the generated TLS fixture files");
    const std::unique_ptr<X509, decltype(&X509_free)> certificate(
        PEM_read_bio_X509(cert_input.get(), nullptr, nullptr, nullptr), X509_free);
    const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> signer(
        PEM_read_bio_PrivateKey(key_input.get(), nullptr, nullptr, nullptr), EVP_PKEY_free);
    constexpr long skew_seconds = 5 * 60;
    require(certificate && signer &&
            X509_gmtime_adj(X509_getm_notBefore(certificate.get()), -skew_seconds) &&
            X509_sign(certificate.get(), signer.get(), EVP_sha256()) > 0,
            "Cannot backdate and sign the TLS fixture certificate");
    const FileBio output(BIO_new_file(cert.c_str(), "w"), BIO_free);
    require(output && PEM_write_bio_X509(output.get(), certificate.get()) == 1 && BIO_flush(output.get()) == 1,
            "Cannot write the TLS fixture certificate");
}

TlsContext trust_loopback_certificate(const fs::path& cert) {
    TlsContext context(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
    require(context && SSL_CTX_set_min_proto_version(context.get(), TLS1_2_VERSION) == 1 &&
            SSL_CTX_load_verify_locations(context.get(), cert.c_str(), nullptr) == 1,
            "Cannot trust TLS fixture certificate");
    SSL_CTX_set_verify(context.get(), SSL_VERIFY_PEER, nullptr);
    return context;
}

TlsSession connect_loopback_tls(const TlsContext& context, int socket, const char* hostname) {
    TlsSession session(SSL_new(context.get()), SSL_free);
    require(session && SSL_set_fd(session.get(), socket) == 1 &&
            SSL_set_tlsext_host_name(session.get(), hostname) == 1 &&
            SSL_set1_host(session.get(), hostname) == 1 && SSL_connect(session.get()) == 1,
            "Fixture TLS handshake failed");
    return session;
}

MariaDb::MariaDb(MariaDbTools tools, Initialization initialization)
    : directory("dc24h-db"), socket(directory.path / "db.sock"),
      password_file(directory.path / "db.password"), tools_(std::move(tools)),
      log_(directory.path / "db-command.log") {
    if (initialization == Initialization::immediate) {
        initialize();
    }
}

void MariaDb::initialize() {
    const auto& folder = directory.path;
    const auto sql_tmp = folder / "sql-tmp";
    fs::create_directory(sql_tmp);
    fs::permissions(sql_tmp, fs::perms::owner_all);
    const auto* user = ::getpwuid(::geteuid());
    require(user != nullptr, "Cannot identify MariaDB fixture user");
    const auto run_as = std::string("--user=") + user->pw_name;
    const auto datadir = "--datadir=" + (folder / "data").string();
    const auto tmpdir = "--tmpdir=" + sql_tmp.string();
    run_command({tools_.install, "--no-defaults", datadir, tmpdir, "--auth-root-authentication-method=normal",
                 "--skip-test-db", run_as}, log_, "MariaDB fixture initialization");
    start();
    const auto password = random_token();
    (void)sql("CREATE DATABASE dc24h CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
              "CREATE USER 'dc24h'@'localhost' IDENTIFIED BY '" + password + "';"
              "GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, DROP ON dc24h.* TO 'dc24h'@'localhost';");
    write_private_file(password_file, password + "\n");
}

void MariaDb::start(unsigned tcp_port) {
    require(!database_, "MariaDB fixture is already running");
    const auto& folder = directory.path;
    const auto* user = ::getpwuid(::geteuid());
    require(user != nullptr, "Cannot identify MariaDB fixture user");
    const auto run_as = std::string("--user=") + user->pw_name;
    const auto datadir = "--datadir=" + (folder / "data").string();
    const auto tmpdir = "--tmpdir=" + (folder / "sql-tmp").string();
    const auto socket_arg = "--socket=" + socket.string();
    std::vector<std::string> arguments{tools_.daemon, "--no-defaults", run_as, datadir, socket_arg, tmpdir,
        "--pid-file=" + (folder / "db.pid").string(), "--log-error=" + (folder / "database.log").string(),
        "--skip-name-resolve", "--skip-ssl", "--innodb-buffer-pool-size=32M", "--innodb-log-file-size=8M"};
    if (tcp_port == 0) {
        arguments.emplace_back("--skip-networking");
    } else {
        arguments.insert(arguments.end(), {"--skip-networking=0", "--bind-address=127.0.0.1",
                                           "--port=" + std::to_string(tcp_port)});
    }
    database_ = std::make_unique<Child>(std::move(arguments), folder / "database-process.log");

    await_mariadb_readiness([&] { return !database_->poll(); }, [&] {
        if (!fs::is_socket(socket)) {
            return false;
        }
        Child ping({tools_.admin, "--no-defaults", "--skip-ssl", "--protocol=socket", socket_arg,
                    "--user=root", "--connect-timeout=2", "ping"}, log_);
        return ping.wait(3s, "MariaDB ping") == 0;
    });
}

void await_mariadb_readiness(const std::function<bool()>& running, const std::function<bool()>& probe) {
    const auto deadline = std::chrono::steady_clock::now() + 20s;
    do {
        require(running(), "Disposable MariaDB exited during startup");
        try {
            if (probe()) {
                return;
            }
        } catch (const ChildTimeout&) {
            // Retry a bounded readiness probe while the disposable daemon is still running.
        }
        std::this_thread::sleep_for(50ms);
    } while (std::chrono::steady_clock::now() < deadline);
    throw ChildTimeout("Disposable MariaDB startup timed out");
}

MariaDb::~MariaDb() = default;

std::string MariaDb::sql(const std::string& statement) const {
    require(fs::is_socket(socket), "Disposable MariaDB socket unavailable");
    run_command({tools_.client, "--no-defaults", "--skip-ssl", "--protocol=socket",
                 "--socket=" + socket.string(), "--user=root", "--batch", "--skip-column-names",
                 "--execute=" + statement}, log_, "Disposable SQL command", 8s);
    auto result = read_file(log_);
    if (!result.empty() && result.back() == '\n') {
        result.pop_back();
    }
    return result;
}

std::string MariaDb::config() const {
    return "[database]\nenabled=on\nsocket=" + socket.string() + "\nuser=dc24h\npassword_file=" +
           password_file.string() + "\ntimeout=2\n";
}

void MariaDb::stop() {
    if (database_) {
        database_->stop("Disposable MariaDB");
        database_.reset();
    }
}

} // namespace process_test
