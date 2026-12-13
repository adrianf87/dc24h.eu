#include "upgrade.hpp"

#include "dc24h/storage/file.hpp"

#include <array>
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <iostream>
#include <memory>
#include <regex>
#include <sstream>
#include <sys/wait.h>
#include <unistd.h>

namespace {
using namespace dc24h::upgrade;
using dc24h::storage::FileDescriptor;

void run(Strings args, int input, int output, int error, const char* failure) {
    require(input >= 0 && output >= 0 && error >= 0, "Cannot open upgrade command streams");
    std::vector<char*> argv;
    for (auto& arg : args) {
        argv.push_back(arg.data());
    }
    argv.push_back(nullptr);
    const auto pid = ::fork();
    require(pid >= 0, "Cannot launch upgrade command");
    if (pid == 0) {
        if (::dup2(input, STDIN_FILENO) < 0 || ::dup2(output, STDOUT_FILENO) < 0 || ::dup2(error, STDERR_FILENO) < 0) {
            ::_exit(126);
        }
        ::execv(argv.front(), argv.data());
        ::_exit(127);
    }
    int status = 0;
    pid_t waited = -1;
    do {
        waited = ::waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    require(waited == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0, failure);
}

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
    explicit Client(std::string socket) : socket_(std::move(socket)) {
        static const std::regex local(R"(/run/(?:[a-zA-Z0-9_-]+/)+[a-zA-Z0-9_.-]+\.sock)");
        require(std::regex_match(socket_, local), "Use an absolute local MariaDB socket under /run");
        require(fs::is_socket(canonical_path(socket_)), "MariaDB socket is not a socket");
    }

    Strings sql(const std::string& statement, const std::string& name = {}) override {
        auto args = append(command("/usr/bin/mariadb"), {"--connect-timeout=5", "--local-infile=0",
            "--batch", "--skip-column-names", "--raw"});
        use_database(args, name);
        TemporaryStream input;
        input.write(statement);
        TemporaryStream output;
        run(std::move(args), input.fd(), output.fd(), null_.get(), "MariaDB query failed");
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
            "'binlog',IF(@@log_bin,1,0),'version',@@version);");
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
        auto args = append(command("/usr/bin/mariadb"), {"--connect-timeout=5", "--local-infile=0", "--binary-mode", "--batch"});
        use_database(args, name);
        const FileDescriptor src(::open(path.c_str(), O_RDONLY | O_CLOEXEC));
        run(std::move(args), src.get(), null_.get(), null_.get(), "MariaDB restore failed");
    }

    std::string dump(const std::string& name, const fs::path& path, std::string_view kind = "full") override {
        (void)identifier(name);
        auto args = append(command("/usr/bin/mariadb-dump"), {"--single-transaction", "--skip-lock-tables",
            "--hex-blob", "--order-by-primary", "--skip-comments", "--skip-dump-date"});
        if (kind == "full") {
            args = append(std::move(args), {"--routines", "--events", "--triggers", "--databases"});
        } else if (kind == "schema") {
            args = append(std::move(args), {"--no-data", "--routines", "--events", "--triggers"});
        } else {
            require(kind == "data", "Unknown MariaDB dump kind");
            args = append(std::move(args), {"--no-create-info", "--skip-triggers", "--skip-add-locks",
                "--skip-disable-keys", "--skip-extended-insert", "--complete-insert"});
        }
        args.push_back(name);
        const FileDescriptor output(::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        run(std::move(args), null_.get(), output.get(), null_.get(), "MariaDB dump failed");
        require(::fsync(output.get()) == 0 && fs::file_size(path) > 0, "Incomplete SQL dump");
        return digest(path);
    }

private:
    Strings command(const std::string& program) const {
        return {program, "--no-defaults", "--protocol=socket", "--socket=" + socket_, "--user=root"};
    }

    static void use_database(Strings& args, const std::string& name) {
        if (!name.empty()) {
            (void)identifier(name);
            args.push_back("--database=" + name);
        }
    }

    const std::string socket_;
    const FileDescriptor null_{::open("/dev/null", O_RDWR | O_CLOEXEC)};
};

Json execute(std::string_view operation, const Json& request) {
    if (operation == "plan") {
        return plan_files(request.at("old"), request.at("new").get<std::set<std::string>>(), request.at("units").get<Strings>());
    }
    if (operation == "journal") {
        journal(request.at("folder").get<std::string>(), request.at("phase").get<std::string>(), request.at("fields"));
        return nullptr;
    }
    if (operation == "check-publish") {
        for (const auto& path : request.at("paths")) {
            check_publish_path(path.get<std::string>());
        }
        return nullptr;
    }
    const FileDescriptor null(::open("/dev/null", O_RDWR | O_CLOEXEC));
    if (operation == "remove-units") {
        require(::geteuid() == 0, "Managed unit retirement requires root");
        const auto units = request.at("units").get<Strings>();
        for (const auto& unit : units) {
            const fs::path file(unit);
            require(file.parent_path() == "/etc/systemd/system" && file.extension() == ".service",
                    "Expected installed systemd service path");
        }
        remove_managed_units(units, request.at("indexed"), request.at("target_units").get<Strings>(),
            verify_managed_file, [&](const Strings& retired) {
                run(append({"/usr/bin/systemctl", "disable", "--"}, retired), null.get(), STDERR_FILENO,
                    STDERR_FILENO, "Could not disable retired units");
            });
        return nullptr;
    }
    require(operation == "assert-scratch" || operation == "rebuild", "Unknown upgrade engine operation");
    require(::geteuid() == 0, "Database upgrade requires root");
    const auto name = request.at("name").get<std::string>();
    (void)identifier(name);
    require(name != "mysql" && name != "information_schema" && name != "performance_schema" && name != "sys",
            "Refusing system database");
    Client source(request.at("source_socket").get<std::string>());
    Client scratch(request.at("scratch_socket").get<std::string>());
    if (operation == "assert-scratch") {
        assert_scratch(source, scratch, name, request.at("empty").get<bool>());
        return nullptr;
    }

    source.idle();
    const auto migrate = [&] {
        assert_scratch(source, scratch, name, false);
        auto args = request.at("migrate").get<Strings>();
        require(!args.empty() && fs::path(args.front()).is_absolute(), "An absolute migration command is required");
        args.push_back(source.info().at("datadir").get<std::string>());
        run(std::move(args), null.get(), STDERR_FILENO, STDERR_FILENO, "Database migration command failed");
    };
    const auto rebuilt = rebuild_database(source, scratch, name, request.at("folder").get<std::string>(), migrate,
        request.at("original").get<std::string>(), request.at("original_hash").get<std::string>());
    return Json::array({rebuilt.prepared.string(), rebuilt.prepared_hash, rebuilt.data_hash});
}
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 2, "Usage: dc24h-upgrade-core OPERATION < REQUEST.json");
        Json request;
        std::cin >> request;
        // An installer invocation already uses a private umask. Keep direct usage private as well.
        ::umask(0077);
        std::cout << execute(argv[1], request).dump() << '\n';
        return 0;
    } catch (const Error& error) {
        std::cerr << error.what() << '\n';
    } catch (const std::exception&) {
        std::cerr << "Invalid or inaccessible upgrade engine input\n";
    }
    return 1;
}
