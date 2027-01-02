#include "adc_process_test_peer.hpp"
#include "api_support.hpp"
#include "beta_test_support.hpp"
#include "database_fault_proxy.hpp"
#include "owner_cli_database_fixture.hpp"
#include "process_test_command.hpp"

#ifdef DC24H_DATABASE_NCDC
#include "adc_process_test_hub.hpp"
#include "ncdc_terminal_client.hpp"
#endif

#include <openssl/evp.h>

#include <cmath>
#include <csignal>
#include <sstream>
#include <thread>
#include <unistd.h>

namespace {
using namespace beta_test;
constexpr auto loopback = "Network listening on 127.0.0.1:";
constexpr auto permissions_private = fs::perms::owner_read | fs::perms::owner_write;
constexpr auto permissions_public = permissions_private | fs::perms::group_read | fs::perms::others_read;
constexpr auto registration_password = "Registration test password 42!";

#ifdef DC24H_DATABASE_NCDC
void test_database_ncdc(const std::string& hub, const std::string& ncdc, const std::string& openssl,
                        const std::string& database_config) {
    for (const bool encrypted : {false, true}) {
        AdcHub server(hub, openssl, "dc24h-db-ncdc", {.plain = !encrypted, .api = true,
            .log_connections = true, .log_chat = true,
            .extra_sections = "[chat]\nwelcome_message=Welcome to dc24h.eu. Configured ncdc chat.\n"
                "[users]\nmax_sessions=3\nmax_users=2\n[security]\nmax_connections_per_ip=8\n" + database_config});
        require(server.status().at("database").at("enabled") == true);
        auto observer = server.connect(encrypted);
        observer->login("ListObserver", 99,
                        {.welcome = R"(IMSG Welcome\sto\sdc24h.eu.\sConfigured\sncdc\schat.)"});
        const TestDirectory directory("dc24h-db-ncdc-client");
        TerminalClient terminal(ncdc, directory.path / "session");
        terminal.command("/set nick dc24hŻółw");
        terminal.command(std::string("/open dc24h_login ") + (encrypted ? "adcs" : "adc") +
            "://127.0.0.1:" + std::to_string(encrypted ? server.tls_port() : server.plain_port()) + '/');
        terminal.wait_text("configured ncdc chat.");
        const auto initial = observer->line();
        require(initial.starts_with("BINF ") && initial.size() > 10);
        const auto initial_sid = initial.substr(5, 4);
        terminal.command("dc24hLoginProbe");
        terminal.wait_text("dc24hloginprobe");
        expect_line(*observer, "BMSG " + initial_sid + " dc24hLoginProbe");

        terminal.command("/nick dc24hŁoś");
        const auto mark = terminal.mark();
        terminal.command("/reconnect");
        terminal.wait_text("configured ncdc chat.", mark);
        expect_line(*observer, "IQUI " + initial_sid);
        const auto replacement = observer->line();
        require(replacement.starts_with("BINF ") && replacement.size() > 10);
        const auto next_sid = replacement.substr(5, 4);
        require(next_sid != initial_sid, "ncdc reconnect reused the old session");
        contains(replacement, "NIdc24hŁoś");
        const auto stats = server.status();
        require(stats.at("users") == Json{{"online", 2}, {"peak_online", 2}, {"successful_logins", 3}});
        terminal.quit();
        expect_line(*observer, "IQUI " + next_sid);
        const auto log = server.stop();
        contains(log, "Users stopped; online=0 peak_online=2 successful_logins=3");
        excludes(log, "event=login_rejected");
        expect_private_values_absent(log, {"dc24hŻółw", "dc24hŁoś", "dc24hLoginProbe", server.secret});
    }
}
#endif

struct Options {
    Options(int argc, char** argv) {
        require(argc >= 8 && argc % 2 == 0, "Usage: database_process_tests SOURCE HUB TEST INSTALL DAEMON CLIENT ADMIN [option path]");
        source = fs::canonical(argv[1]);
        hub = fs::canonical(argv[2]);
        test = fs::canonical(argv[3]);
        tools = {argv[4], argv[5], argv[6], argv[7]};
        for (int i = 8; i < argc; i += 2) {
            require(suites.emplace(argv[i], fs::canonical(argv[i + 1])).second, "Duplicate database process argument");
        }
    }

    std::string get(std::string_view flag) const {
        const auto it = suites.find(flag);
        return it == suites.end() ? std::string{} : it->second;
    }

    fs::path source;
    std::string hub, test;
    MariaDbTools tools;
    std::map<std::string, std::string, std::less<>> suites;
};

class InteractiveCommand {
public:
    explicit InteractiveCommand(Arguments args) {
        int input[2];
        require(::pipe2(input, O_CLOEXEC) == 0, "Cannot open input pipe");
        const Fd input_reader(input[0]);
        input_ = Fd(input[1]);
        int output[2];
        require(::pipe2(output, O_CLOEXEC) == 0, "Cannot open output pipe");
        output_ = Fd(output[0]);
        const Fd output_writer(output[1]);
        child_ = std::make_unique<Child>(std::move(args), input_reader.get(), output_writer.get(), streams_.err.get());
    }

    void send(std::string_view line) const { write_all(input_.get(), line); }
    void expect(std::string_view line, std::chrono::seconds timeout) const {
        require(trim(read_line(output_.get(), timeout)) == line, "Unexpected interactive database response");
    }
    Child& child() const { return *child_; }
    std::string errors() const { return streams_.errors(); }

private:
    CommandStreams streams_;
    Fd input_, output_;
    std::unique_ptr<Child> child_;
};

std::string bytes_from_hex(std::string_view value) {
    require(value.size() % 2 == 0, "Invalid hex length");
    const auto digit = [](char ch) -> unsigned {
        if (ch >= '0' && ch <= '9') { return static_cast<unsigned>(ch - '0'); }
        if (ch >= 'A' && ch <= 'F') { return static_cast<unsigned>(ch - 'A') + 10U; }
        require(ch >= 'a' && ch <= 'f', "Invalid hex digit");
        return static_cast<unsigned>(ch - 'a') + 10U;
    };
    std::string bytes;
    for (std::size_t offset = 0; offset < value.size(); offset += 2) {
        bytes += static_cast<char>((digit(value[offset]) << 4U) | digit(value[offset + 1]));
    }
    return bytes;
}

std::string hex_literal(std::string_view bytes) {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string result = "0x";
    for (const unsigned char byte : bytes) {
        result += digits[byte >> 4U];
        result += digits[byte & 15U];
    }
    return result;
}

class Suite {
public:
    explicit Suite(const Options& options)
        : opts(options), db(opts.tools), folder(db.directory.path), path(folder / "hub.ini"),
          password(db.password_file), native_hash(db.sql("SELECT CONCAT('*',UPPER(SHA1(UNHEX(SHA1(" +
              hex_literal(secret) + ")))));")) {
        require(native_hash.size() == 41 && native_hash.front() == '*', "Missing fixture password hash");
        sql("ALTER USER 'dc24h'@'localhost' IDENTIFIED BY PASSWORD '" + native_hash + "';"
            "CREATE USER 'dc24h'@'127.0.0.1' IDENTIFIED BY PASSWORD '" + native_hash + "';"
            "GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, DROP ON dc24h.* TO 'dc24h'@'127.0.0.1';");
        write_private_file(password, secret + '\n');
        config();
    }

    void run() {
        const auto resilience = opts.get("--resilience-test");
        if (!resilience.empty()) {
            check_timeouts(resilience);
        }
        check_fresh_database();
        if (!resilience.empty()) {
            run_fixture(resilience);
            no_secrets(database_fault_case(resilience, folder, db.socket, password, DatabaseFault::write));
            no_secrets(database_fault_case(resilience, folder, db.socket, password, DatabaseFault::commit_ack));
            require(sql("SELECT value FROM dc24h.dc24h_ack_fixture WHERE id=1") == "1",
                    "Acknowledged COMMIT was lost or replayed");
            sql("DROP TABLE dc24h.dc24h_ack_fixture; DROP TABLE dc24h.dc24h_resilience_fixture;");
        }
        run_fixture(opts.test);
        require(sql("SELECT checksum FROM dc24h.dc24h_schema_migrations WHERE version=1") ==
                file_sha256(opts.source / "database/migrations/0001_schema_migrations.sql"),
                "Migration checksum differs from SQL source");
        const auto no_op = cli({"--migrate-database"});
        no_op.expect(0);
        contains(no_op.out, "applied=0");
        contains(cli({"--database-status"}).out, "version=15 latest=15 pending=0 dirty=no");
        backup_restore();
        specialized_suites();
        readonly_and_legacy();

        const auto core = opts.get("--core-test");
        if (!core.empty()) {
            config("read_timeout=60\n");
        }
#ifdef DC24H_DATABASE_NCDC
        if (const auto ncdc = opts.get("--ncdc"); !ncdc.empty()) {
            const auto configuration = read_file(path);
            test_database_ncdc(opts.hub, ncdc, opts.get("--openssl"), configuration.substr(configuration.find("[database]")));
        }
#endif
        live_hub(resilience, !core.empty());
        bad_credentials_and_options();
        std::cout << "Disposable MariaDB: connections, prepared values, migrations, configuration and privacy OK\n";
    }

private:
    std::string sql(const std::string& query) const { return db.sql(query); }

    void config(std::string_view extra = {}, const std::string& user = "dc24h", const std::string& file = {},
                unsigned timeout = 2) const {
        write_private_file(path, "[network]\nlisten=127.0.0.1:0\n[database]\nenabled=on\nsocket=" +
            db.socket.string() + "\nuser=" + user + "\npassword_file=" +
            (file.empty() ? password.string() : file) + "\ntimeout=" + std::to_string(timeout) + '\n' + std::string(extra));
    }

#include "database_process_tests_backup_restore.inc"

    static double elapsed_ms(std::chrono::steady_clock::time_point start) {
        const auto ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count();
        return std::round(ms * 1000) / 1000;
    }

#include "database_process_tests_registration_and_live_hub.inc"

    void bad_credentials_and_options() const {
        for (const auto* action : {"--check-database", "--migrate-database", "--database-status"}) {
            const auto log = folder / "unused.log";
            cli({"--log-file", log.string(), action}).expect(0);
            require(!fs::exists(log), "Database action created a log file");
        }
        const auto polish = cli({"--language", "pl", "--check-database"});
        polish.expect(0);
        contains(polish.out, "Połączenie z bazą");
        const auto status = cli({"--language", "pl", "--database-status"});
        status.expect(0);
        contains(status.out, "Wersja schematu bazy danych=15");

        const auto connection_refused = [&] {
            const auto result = cli({"--check-database"});
            result.expect(1);
            no_secrets(result);
        };
        config({}, "missing_private_user");
        connection_refused();
        config("name=missing_private_database\n");
        connection_refused();
        config();
        write_private_file(password, "wrong-secret\n");
        connection_refused();
        const auto startup = cli({});
        startup.expect(1);
        excludes(startup.err, "Network listening on");
        no_secrets(startup);
        write_private_file(password, secret + '\n');
        fs::permissions(password, permissions_public);
        connection_refused();
        cli({"--check-config"}).expect(0);
        fs::permissions(password, permissions_private);

        const auto alias = folder / "password-alias";
        fs::create_hard_link(password, alias);
        for (const auto& target : {password, alias}) {
            cli({"--log-file", target.string(), "--check-config"}).expect(2);
        }
        fs::remove(alias);
        require(read_file(password) == secret + '\n');
        for (const auto* action : {"--check-config", "--check-database", "--database-status"}) {
            cli({action, "--migrate-database"}).expect(2);
        }
        const auto conflict = folder / "conflict.bk";
        cli({"--backup-database", conflict.string(), "--migrate-database"}).expect(2);
        cli({"--restore-database", conflict.string(), "--database-status"}).expect(2);
        require(!fs::exists(conflict));
        for (const auto* action : {"--check-config", "--check-database", "--migrate-database", "--help", "--version"}) {
            cli({"--database-status", action}).expect(2);
        }
        for (const std::string setting : {"port=0", "port=65536", "timeout=0", "timeout=61", "password=SECRET",
                                         "enabled=on", "name=bad-name", "host=localhost", "tls_ca=server.pem"}) {
            config(setting + '\n');
            cli({"--check-config"}).expect(2);
        }

        write_private_file(path, "[database]\nenabled=off\nsocket=missing-db.sock\npassword_file=missing-password\n");
        cli({"--check-config"}).expect(0);
        for (const auto* action : {"--check-database", "--migrate-database", "--database-status"}) {
            cli({action}).expect(2);
        }
        const auto disabled = folder / "disabled.bk";
        cli({"--backup-database", disabled.string()}).expect(2);
        cli({"--restore-database", disabled.string()}).expect(2);
        require(!fs::exists(disabled));
        config({}, "dc24h", "missing-private-password");
        connection_refused();
        cli({"--check-config"}).expect(0);
    }

    const Options& opts;
    MariaDb db;
    const fs::path folder, path, password;
    const std::string secret = "db-test-secret'\\-42";
    const std::string native_hash;
};
} // namespace

int main(int argc, char** argv) {
    return beta_test::test_main([&] {
        ::signal(SIGPIPE, SIG_IGN);
        const Options options(argc, argv);
        Suite(options).run();
    });
}
