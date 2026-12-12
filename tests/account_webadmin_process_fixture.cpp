#include "account_webadmin_process_fixture.hpp"

#include <openssl/rand.h>

#include <fcntl.h>
#include <pwd.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <regex>
#include <system_error>
#include <thread>
#include <vector>

namespace webadmin_test {

std::string read_file(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    require(input.is_open(), "Cannot read test file " + path.filename().string());
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

namespace {
using namespace std::chrono_literals;
namespace fs = std::filesystem;

class TestDirectory {
public:
    TestDirectory() {
        char pattern[] = "/tmp/dc24h-webadmin-XXXXXX";
        const char* created = ::mkdtemp(pattern);
        require(created != nullptr, "Cannot create private test directory");
        path = created;
    }
    ~TestDirectory() {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }
    TestDirectory(const TestDirectory&) = delete;
    TestDirectory& operator=(const TestDirectory&) = delete;
    fs::path path;
};

class Child {
public:
    Child(std::vector<std::string> arguments, const fs::path& output) {
        std::vector<char*> argv;
        for (auto& argument : arguments) {
            argv.push_back(argument.data());
        }
        argv.push_back(nullptr);

        pid_ = ::fork();
        require(pid_ >= 0, "Cannot fork test process");
        if (pid_ == 0) {
            const int log = ::open(output.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
            const int input = ::open("/dev/null", O_RDONLY);
            if (log < 0 || input < 0 || ::dup2(log, STDOUT_FILENO) < 0 ||
                ::dup2(log, STDERR_FILENO) < 0 || ::dup2(input, STDIN_FILENO) < 0) {
                ::_exit(126);
            }
            if (log > STDERR_FILENO) {
                ::close(log);
            }
            if (input > STDERR_FILENO) {
                ::close(input);
            }
            ::execv(argv.front(), argv.data());
            ::_exit(127);
        }
    }

    ~Child() {
        if (pid_ > 0) {
            ::kill(pid_, SIGKILL);
            while (::waitpid(pid_, nullptr, 0) < 0 && errno == EINTR) {}
        }
    }
    Child(const Child&) = delete;
    Child& operator=(const Child&) = delete;

    std::optional<int> poll() {
        int status = 0;
        pid_t result;
        do {
            result = ::waitpid(pid_, &status, WNOHANG);
        } while (result < 0 && errno == EINTR);
        require(result >= 0, "Cannot wait for test process");
        if (result == 0) {
            return std::nullopt;
        }
        pid_ = -1;
        return status;
    }

    int wait(std::chrono::seconds timeout, std::string_view description) {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        do {
            if (const auto status = poll()) {
                return *status;
            }
            std::this_thread::sleep_for(20ms);
        } while (std::chrono::steady_clock::now() < deadline);
        throw std::runtime_error(std::string(description) + " timed out");
    }

    void stop(std::string_view description) {
        require(pid_ > 0 && ::kill(pid_, SIGTERM) == 0, "Cannot stop " + std::string(description));
        require(wait(15s, description) == 0, std::string(description) + " shutdown failed");
    }

private:
    pid_t pid_;
};

void run_command(std::vector<std::string> arguments, const fs::path& log,
                 std::string_view description, std::chrono::seconds timeout = 30s) {
    Child child(std::move(arguments), log);
    const int status = child.wait(timeout, description);
    require(status == 0, std::string(description) + " failed (wait status " + std::to_string(status) + ")");
}

void write_private_file(const fs::path& path, std::string_view content) {
    // All files are created inside the 0700 test directory.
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

void run(char** args) {
    const TestDirectory directory;
    const auto& folder = directory.path;
    const auto db_socket = folder / "db.sock";
    const auto sql_tmp = folder / "sql-tmp";
    fs::create_directory(sql_tmp);
    fs::permissions(sql_tmp, fs::perms::owner_all);
    const auto tool_log = folder / "command.log";
    const auto hub_log = folder / "maintenance.log";
    const auto* user = ::getpwuid(::geteuid());
    require(user != nullptr, "Cannot identify MariaDB fixture user");
    const auto run_as = std::string("--user=") + user->pw_name;
    const auto datadir = "--datadir=" + (folder / "data").string();
    const auto tmpdir = "--tmpdir=" + sql_tmp.string();
    const auto socket_arg = "--socket=" + db_socket.string();

    run_command({args[4], "--no-defaults", datadir, tmpdir, "--auth-root-authentication-method=normal",
                 "--skip-test-db", run_as}, tool_log, "MariaDB fixture initialization");
    Child database({args[5], "--no-defaults", run_as, datadir, socket_arg, tmpdir,
                    "--pid-file=" + (folder / "db.pid").string(),
                    "--log-error=" + (folder / "database.log").string(),
                    "--skip-networking", "--skip-name-resolve", "--skip-ssl",
                    "--innodb-buffer-pool-size=32M", "--innodb-log-file-size=8M"},
                   folder / "database-process.log");
    const auto database_deadline = std::chrono::steady_clock::now() + 20s;
    for (;;) {
        require(!database.poll(), "Disposable MariaDB exited during startup");
        if (fs::exists(db_socket)) {
            Child ping({args[7], "--no-defaults", "--skip-ssl", "--protocol=socket", socket_arg,
                        "--user=root", "--connect-timeout=2", "ping"}, tool_log);
            if (ping.wait(3s, "MariaDB ping") == 0) {
                break;
            }
        }
        require(std::chrono::steady_clock::now() < database_deadline, "Disposable MariaDB startup timed out");
        std::this_thread::sleep_for(50ms);
    }

    run_command({args[6], "--no-defaults", "--skip-ssl", "--protocol=socket", socket_arg, "--user=root",
                 "--execute=CREATE DATABASE dc24h CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
                 "CREATE USER 'dc24h'@'localhost' IDENTIFIED BY 'disposable-db-fixture';"
                 "GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, DROP ON dc24h.* TO 'dc24h'@'localhost';"},
                tool_log, "MariaDB schema and test user creation");

    Fixture fixture{folder / "hub.ini", folder / "admin.sock", random_token(), {}, {}};
    const auto password_file = folder / "db.password";
    write_private_file(password_file, "disposable-db-fixture\n");
    write_private_file(folder / "admin.token", fixture.token + "\n");
    write_private_file(fixture.config,
                       "[general]\nlanguage=us\n[network]\nlisten=127.0.0.1:0\n"
                       "[database]\nenabled=on\nsocket=" + db_socket.string() +
                       "\nuser=dc24h\npassword_file=db.password\ntimeout=2\n"
                       "[api]\nenabled=on\nsocket=" + fixture.socket.string() + "\ntoken_file=admin.token\n");
    run_command({args[1], "--config", fixture.config.string(), "--migrate-database"}, tool_log, "Hub database migration");
    run_command({args[3], db_socket.string(), password_file.string()}, tool_log, "Account fixture seeding", 90s);
    const auto seeded = read_file(tool_log);
    const std::regex fixture_ids(R"(actor=([0-9]+) target=([0-9]+))");
    std::smatch ids;
    require(std::regex_search(seeded, ids, fixture_ids), "Missing seeded account IDs");
    fixture.actor = ids[1].str();
    fixture.target = ids[2].str();

    Child hub({args[2], "--config", fixture.config.string()}, hub_log);
    const auto hub_deadline = std::chrono::steady_clock::now() + 10s;
    for (;;) {
        require(!hub.poll(), "Maintenance process exited during startup");
        if (fs::exists(hub_log) && read_file(hub_log).find("Account maintenance API ready") != std::string::npos) {
            break;
        }
        require(std::chrono::steady_clock::now() < hub_deadline, "Maintenance API startup timed out");
        std::this_thread::sleep_for(20ms);
    }
    exercise(fixture);
    hub.stop("Maintenance API");
    require(!fs::exists(fixture.socket), "Maintenance API left its Unix socket behind");
    const auto logs = read_file(hub_log);
    require(logs.find("Network listening") == std::string::npos && logs.find("ADCS listening") == std::string::npos,
            "Maintenance process opened ADC or ADCS listeners");
    for (const std::string_view secret :
         std::array<std::string_view, 5>{fixture.token, operator_password, created_password, replacement_password, final_password}) {
        require(logs.find(secret) == std::string::npos, "Maintenance logs exposed a credential");
    }
    database.stop("Disposable MariaDB");
}
} // namespace
} // namespace webadmin_test

int main(int argc, char** argv) {
    try {
        webadmin_test::require(argc == 8, "Expected three test binaries and four MariaDB tools");
        webadmin_test::run(argv);
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
