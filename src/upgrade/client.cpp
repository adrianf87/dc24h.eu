#include "client.hpp"

#include "dc24h/storage/file.hpp"

#include <array>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <fcntl.h>
#include <memory>
#include <regex>
#include <sstream>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

namespace dc24h::upgrade {
void run_command(Strings args, int input, int output, int error, const char* failure,
                 const InterruptionCheck& check) {
    require(input >= 0 && output >= 0 && error >= 0, "Cannot open upgrade command streams");
    if (check) {
        check();
    }
    std::vector<char*> argv;
    for (auto& arg : args) {
        argv.push_back(arg.data());
    }
    argv.push_back(nullptr);
    const auto parent = ::getpid();
    const auto pid = ::fork();
    require(pid >= 0, "Cannot launch upgrade command");
    if (pid == 0) {
        // Route terminal interrupts to the installer and terminate the child if its owner exits.
        if (::setpgid(0, 0) != 0 || ::prctl(PR_SET_PDEATHSIG, SIGKILL, 0L, 0L, 0L) != 0 ||
            ::getppid() != parent ||
            ::dup2(input, STDIN_FILENO) < 0 || ::dup2(output, STDOUT_FILENO) < 0 || ::dup2(error, STDERR_FILENO) < 0) {
            ::_exit(126);
        }
        ::execv(argv.front(), argv.data());
        ::_exit(127);
    }
    (void)::setpgid(pid, pid);
    int status = 0;
    for (;;) {
        const auto waited = ::waitpid(pid, &status, check ? WNOHANG : 0);
        if (waited == pid) {
            break;
        }
        require(waited == 0 || (waited < 0 && errno == EINTR), failure);
        if (check) {
            try {
                check();
            } catch (...) {
                (void)::kill(-pid, SIGKILL);
                (void)::kill(pid, SIGKILL);
                while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
                throw;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    }
    if (check) {
        check();
    }
    require(WIFEXITED(status) && WEXITSTATUS(status) == 0, failure);
}

namespace {
using storage::FileDescriptor;

class TemporaryStream {
public:
    TemporaryStream() : file_(::tmpfile()) {
        require(file_ && ::fcntl(fd(), F_SETFD, FD_CLOEXEC) == 0, "Cannot open private database command stream");
    }

    int fd() const { return ::fileno(file_.get()); }

    void write(std::string_view text) {
        require(std::fwrite(text.data(), 1, text.size(), file_.get()) == text.size() &&
                std::fflush(file_.get()) == 0, "Cannot write upgrade SQL");
        rewind();
    }

    std::string read() {
        rewind();
        std::string result;
        std::array<char, 8192> buffer{};
        while (const auto count = std::fread(buffer.data(), 1, buffer.size(), file_.get())) {
            result.append(buffer.data(), count);
        }
        require(std::ferror(file_.get()) == 0, "Cannot read MariaDB query result");
        return result;
    }

private:
    void rewind() {
        require(std::fseek(file_.get(), 0, SEEK_SET) == 0, "Cannot rewind upgrade stream");
    }

    struct Close {
        void operator()(std::FILE* file) const { (void)std::fclose(file); }
    };
    std::unique_ptr<std::FILE, Close> file_;
};

Strings append(Strings args, const Strings& extra) {
    args.insert(args.end(), extra.begin(), extra.end());
    return args;
}

bool disabled(const Json& value) {
    return value == "OFF" || value == "DISABLED" || value == "0" || value == 0;
}

bool enabled(const Json& value) {
    return value == "1" || value == 1;
}

class Client : public Database {
public:
    Client(std::string socket, InterruptionCheck check)
        : socket_(std::move(socket)), check_(std::move(check)) {
        static const std::regex local(R"(/run/(?:[a-zA-Z0-9_-]+/)+[a-zA-Z0-9_.-]+\.sock)");
        require(std::regex_match(socket_, local), "Use an absolute local MariaDB socket under /run");
        require(fs::is_socket(canonical_path(socket_)), "MariaDB socket is not a socket");
    }

    Client(const fs::path& options, std::string socket, const std::string& host, const std::string& port,
           InterruptionCheck check)
        : socket_(std::move(socket)), connection_{"--defaults-file=" + options.string()}, check_(std::move(check)) {
        struct stat info{};
        require(options.is_absolute() && ::lstat(options.c_str(), &info) == 0 &&
                S_ISREG(info.st_mode) && info.st_uid == ::geteuid() &&
                (info.st_mode & 0777U) == 0600U && info.st_nlink == 1,
                "Unsafe MariaDB client option file");
        if (socket_.empty()) {
            static const std::regex host_syntax("[A-Za-z0-9][A-Za-z0-9.-]{0,252}");
            static const std::regex port_syntax("[0-9]{1,5}");
            require(std::regex_match(host, host_syntax) && std::regex_match(port, port_syntax) &&
                    std::stoi(port) > 0 && std::stoi(port) <= 65535, "Invalid MariaDB endpoint");
            connection_ = append(std::move(connection_), {"--protocol=tcp", "--host=" + host, "--port=" + port});
        } else {
            static const std::regex local(R"(/run/(?:[A-Za-z0-9_-]+/)+[A-Za-z0-9_.-]+\.sock)");
            require(std::regex_match(socket_, local), "Invalid MariaDB socket path");
            connection_ = append(std::move(connection_), {"--protocol=socket", "--socket=" + socket_});
        }
    }

    Strings sql(const std::string& statement, const std::string& name = {}) override {
        auto args = append(sql_command(), {"--skip-column-names", "--raw"});
        use_database(args, name);
        TemporaryStream input;
        input.write(statement);
        TemporaryStream output;
        run_command(std::move(args), input.fd(), output.fd(), null_.get(), "MariaDB query failed", check_);
        std::istringstream lines(output.read());
        Strings result;
        for (std::string line; std::getline(lines, line);) {
            if (line.ends_with('\r')) {
                line.pop_back();
            }
            result.push_back(std::move(line));
        }
        return result;
    }

    Json rows(const std::string& statement, const std::string& name = {}) override {
        Json parsed = Json::array();
        for (const auto& line : sql(statement, name)) {
            parsed.push_back(Json::parse(line));
        }
        return parsed;
    }

    Json info() override {
        const auto result = rows("SELECT JSON_OBJECT('datadir',@@datadir,'socket',@@socket,"
            "'network',IF(@@skip_networking,1,0),'events',CAST(@@event_scheduler AS CHAR),"
            "'binlog',IF(@@log_bin,1,0),'version',@@version,"
            "'charset',@@GLOBAL.character_set_server,'collation',@@GLOBAL.collation_server);");
        require(result.size() == 1, "MariaDB endpoint identity missing");
        const auto reported = result.at(0).at("socket").get<std::string>();
        struct stat expected_socket{}, reported_socket{};
        require(::stat(socket_.c_str(), &expected_socket) == 0 && S_ISSOCK(expected_socket.st_mode) &&
                ::stat(reported.c_str(), &reported_socket) == 0 && S_ISSOCK(reported_socket.st_mode) &&
                dc24h::storage::identity(expected_socket) == dc24h::storage::identity(reported_socket),
                "MariaDB endpoint identity mismatch");
        return result.at(0);
    }

    std::set<std::string> schemas() override {
        const auto result = sql("SELECT SCHEMA_NAME FROM information_schema.SCHEMATA;");
        return {result.begin(), result.end()};
    }

    void idle() override {
        require(sql("SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE ID<>CONNECTION_ID();") == Strings{"0"},
                "MariaDB has other clients; quiesce all writers first");
        const auto state = info();
        require(disabled(state.at("events")), "Disable the MariaDB event scheduler during upgrade");
        require(enabled(state.at("network")) && (state.at("binlog") == 0 || state.at("binlog") == "0"),
                "Disable network access and binary logging for offline upgrade");
        require(sql("SHOW ALL SLAVES STATUS;").empty(), "Replication is not supported by this upgrade");
        const auto wsrep = sql("SHOW VARIABLES LIKE 'wsrep_on';");
        require(wsrep.empty() || wsrep == Strings{"wsrep_on\tOFF"}, "Galera is not supported by this upgrade");
    }

    void drop(const std::string& name) override {
        sql("DROP DATABASE " + identifier(name) + ';');
    }

    void create(const std::string& name) override {
        sql("CREATE DATABASE " + identifier(name) + " CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;");
    }

    Json tables(const std::string& name) override {
        return rows("SELECT JSON_OBJECT('name',TABLE_NAME,'type',TABLE_TYPE,'engine',ENGINE,'next',AUTO_INCREMENT) "
                    "FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() ORDER BY TABLE_NAME;", name);
    }

    void restore(const fs::path& path, const std::string& checksum, const std::string& name = {}) override {
        require(digest(path) == checksum, "SQL backup checksum mismatch");
        auto args = append(sql_command(), {"--binary-mode"});
        use_database(args, name);
        const FileDescriptor src(::open(path.c_str(), O_RDONLY | O_CLOEXEC));
        run_command(std::move(args), src.get(), null_.get(), null_.get(), "MariaDB restore failed");
    }

    std::string dump(const std::string& name, const fs::path& path, std::string_view kind = "full") override {
        (void)identifier(name);
        auto args = append(command("/usr/bin/mariadb-dump"), {"--single-transaction", "--skip-lock-tables",
            "--hex-blob", "--order-by-primary", "--skip-comments", "--skip-dump-date"});
        if (kind == "full") {
            args = append(std::move(args), {"--routines", "--events", "--triggers", "--databases"});
        } else if (kind == "schema") {
            args = append(std::move(args), {"--no-data", "--routines", "--events", "--triggers"});
        } else if (kind == "tables") {
            args = append(std::move(args), {"--no-tablespaces", "--skip-routines", "--skip-events",
                "--skip-triggers", "--skip-add-locks"});
        } else {
            require(kind == "data", "Unknown MariaDB dump kind");
            args = append(std::move(args), {"--no-create-info", "--skip-triggers", "--skip-add-locks",
                "--skip-disable-keys", "--skip-extended-insert", "--complete-insert"});
        }
        args.push_back(name);
        const FileDescriptor output(::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        run_command(std::move(args), null_.get(), output.get(), null_.get(), "MariaDB dump failed", check_);
        require(::fsync(output.get()) == 0 && fs::file_size(path) > 0, "Incomplete SQL dump");
        return digest(path);
    }

private:
    Strings sql_command() const {
        // Session settings and the outcome of an unacknowledged write cannot be carried across connections.
        return append(command("/usr/bin/mariadb"), {"--connect-timeout=5", "--skip-reconnect",
            "--local-infile=0", "--batch",
            "--init-command=SET SESSION lock_wait_timeout=30, SESSION innodb_lock_wait_timeout=30"});
    }

    Strings command(const std::string& program) const {
        if (!connection_.empty()) {
            return append({program}, connection_);
        }
        return {program, "--no-defaults", "--protocol=socket", "--socket=" + socket_, "--user=root"};
    }

    static void use_database(Strings& args, const std::string& name) {
        if (!name.empty()) {
            (void)identifier(name);
            args.push_back("--database=" + name);
        }
    }

    const std::string socket_;
    Strings connection_;
    const InterruptionCheck check_;
    const FileDescriptor null_{::open("/dev/null", O_RDWR | O_CLOEXEC)};
};

} // namespace

std::unique_ptr<Database> local_client(std::string socket, InterruptionCheck check) {
    return std::make_unique<Client>(std::move(socket), std::move(check));
}

std::unique_ptr<Database> schema_client(const fs::path& options, std::string socket,
                                        std::string host, std::string port, InterruptionCheck check) {
    return std::make_unique<Client>(options, std::move(socket), host, port, std::move(check));
}

} // namespace dc24h::upgrade
