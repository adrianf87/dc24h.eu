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

    CapturedCommand cli(const Arguments& args) const {
        return capture(append({opts.hub, "--config", path.string()}, args), 30s);
    }

    void no_secrets(const CapturedCommand& result) const {
        for (const std::string& marker : {secret, std::string("wrong-secret"), std::string("Access denied"), folder.string(),
                                        std::string("missing_private_user"), std::string("missing_private_database")}) {
            excludes(result.err, marker);
        }
        excludes(result.out, secret);
    }

    CapturedCommand run_fixture(const std::string& executable, const Arguments& args = {}) const {
        const auto result = capture(append({executable, db.socket.string(), password.string()}, args), 30s);
        no_secrets(result);
        if (result.status != 0) {
            const auto fixture = fs::path(executable).filename().string();
            auto message = fixture + " exited with status " + std::to_string(result.status);
            const auto diagnostic = trim(result.err);
            constexpr std::string_view marker = "Ban assertion at line ";
            if (fixture == "bans_tests" && diagnostic.starts_with(marker)) {
                const auto line = std::string_view(diagnostic).substr(marker.size());
                if (!line.empty() && line.find_first_not_of("0123456789") == line.npos) {
                    message += " (" + diagnostic + ")";
                }
            }
            require(false, message);
        }
        return result;
    }

    void check_timeouts(const std::string& resilience) const {
        sql("GRANT CREATE TEMPORARY TABLES ON dc24h.* TO 'dc24h'@'localhost';");
        no_secrets(database_fault_case(resilience, folder, db.socket, password, DatabaseFault::handshake));
        no_secrets(database_fault_case(resilience, folder, db.socket, password, DatabaseFault::handshake,
            {"without-socket"}));
        no_secrets(database_fault_case(resilience, folder, db.socket, password, DatabaseFault::session_setup));
        for (const std::string key : {"connect_timeout", "read_timeout", "write_timeout"}) {
            for (const auto* value : {"1", "60"}) {
                config(key + '=' + value + '\n');
                cli({"--check-config"}).expect(0);
            }
            for (const auto* value : {"0", "61", "-1", "x", ""}) {
                config(key + '=' + value + '\n');
                cli({"--check-config"}).expect(2);
            }
            config(key + "=1\n" + key + "=2\n");
            cli({"--check-config"}).expect(2);
        }
        config();
    }

    void check_fresh_database() const {
        for (const auto* action : {"--check-config", "--check-database", "--database-status"}) {
            const auto checked = cli({action});
            checked.expect(0);
            no_secrets(checked);
        }
        contains(cli({"--database-status"}).out, "version=0 latest=15 pending=15 dirty=no");
        const auto early = folder / "early.bk";
        const auto refused = cli({"--backup-database", early.string()});
        refused.expect(1);
        no_secrets(refused);
        require(!fs::exists(early), "Unfinished schema left a backup file");
        require(sql("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='dc24h'") == "0",
                "Check command modified schema");
    }

    void erase_backup_user() const {
        sql("DELETE FROM dc24h.dc24h_live_kick_audit; DELETE FROM dc24h.dc24h_audit_events;"
            "DELETE FROM dc24h.dc24h_account_credentials; DELETE FROM dc24h.dc24h_accounts;");
    }

    void verify_backup_file(const fs::path& snapshot, const fs::path& link, const std::string& payload) const {
        const auto verify = Arguments{opts.hub, "--verify-database-backup", snapshot.string()};
        const auto verified = capture(verify, 30s);
        verified.expect(0);
        require(verified.out == "Database backup verified schema=15 bytes=" + std::to_string(payload.size()) +
                " rows=4\n", "Unexpected offline verification report");
        no_secrets(verified);
        const auto polish = capture(append(verify, {"--language", "pl"}), 30s);
        polish.expect(0);
        contains(polish.out, "Zweryfikowano kopię bazy danych, schemat=15");
        require(read_file(snapshot) == payload);

        int output[2];
        require(::pipe2(output, O_CLOEXEC) == 0, "Cannot open verification output pipe");
        const Fd writer(output[1]);
        ::close(output[0]);
        const CommandStreams streams;
        Child closed_output(verify, streams.in.get(), writer.get(), streams.err.get());
        streams.wait(closed_output, 30s).expect(1);

        capture(append(verify, {"--database-status"}), 30s).expect(2);
        capture(append(verify, {"--verify-database-backup", snapshot.string()}), 30s).expect(2);
        capture({opts.hub, "--verify-database-backup", link.string()}, 30s).expect(1);
        const auto incomplete = folder / "incomplete-backup.bk";
        write_private_file(incomplete, payload.substr(0, payload.size() - 1));
        const auto rejected = capture({opts.hub, "--verify-database-backup", incomplete.string()}, 30s);
        rejected.expect(1);
        no_secrets(rejected);
        excludes(rejected.err, "backup-user");
        fs::remove(incomplete);
    }

    void backup_restore() const {
        sql("INSERT INTO dc24h.dc24h_accounts (id,name,role,status,created_at,updated_at,revision) "
            "VALUES (7,'backup-user','registered','active',1,1,1);"
            "INSERT INTO dc24h.dc24h_account_credentials (account_id,verifier,created_at) VALUES (7,UNHEX('00FF61'),1);"
            "INSERT INTO dc24h.dc24h_audit_events (occurred_at,action,actor_id,target_kind,target_id,outcome) "
            "VALUES (1,'accounts.create',7,'account',7,'succeeded');"
            "INSERT INTO dc24h.dc24h_live_kick_audit (occurred_at,actor_id,target_id,outcome) VALUES (2,7,9,'started');");
        const auto snapshot = folder / "cli-backup.bk";
        const auto link = folder / "cli-backup.link";
        const auto backup = Arguments{"--backup-database", snapshot.string()};
        const auto restore = Arguments{"--restore-database", snapshot.string()};
        const auto backup_started = std::chrono::steady_clock::now();
        const auto saved = cli(backup);
        const auto backup_ms = elapsed_ms(backup_started);
        saved.expect(0);
        require(saved.out.starts_with("Database backup written bytes="));
        no_secrets(saved);
        excludes(saved.out, folder.string());
        require(fs::status(snapshot).permissions() == permissions_private, "Backup file is not owner-only");
        const auto payload = read_file(snapshot);
        excludes(payload, secret);
        contains(payload, "backup-user");
        contains(payload, std::string_view("\x00\xff" "a", 3));
        const auto again = cli(backup);
        again.expect(1);
        no_secrets(again);
        require(read_file(snapshot) == payload);
        fs::create_symlink(snapshot, link);
        cli({"--backup-database", link.string()}).expect(1);
        require(read_file(snapshot) == payload);
        verify_backup_file(snapshot, link, payload);

        erase_backup_user();
        const std::string count = "SELECT COUNT(*) FROM dc24h.dc24h_accounts";
        fs::permissions(snapshot, permissions_private | fs::perms::group_read);
        capture({opts.hub, "--verify-database-backup", snapshot.string()}, 30s).expect(1);
        const auto exposed = cli(restore);
        exposed.expect(1);
        no_secrets(exposed);
        require(sql(count) == "0");
        fs::permissions(snapshot, permissions_private);
        const auto restore_started = std::chrono::steady_clock::now();
        const auto loaded = cli(append({"--language", "pl"}, restore));
        const auto restore_ms = elapsed_ms(restore_started);
        loaded.expect(0);
        contains(loaded.out, "wiersze=");
        excludes(loaded.out + loaded.err, folder.string());
        require(sql("SELECT HEX(verifier) FROM dc24h.dc24h_account_credentials WHERE account_id=7") == "00FF61",
                "Restored credential bytes differ");
        require(sql("SELECT outcome FROM dc24h.dc24h_live_kick_audit WHERE actor_id=7 AND target_id=9") == "started");
        require(sql("SELECT action FROM dc24h.dc24h_audit_events WHERE actor_id=7") == "accounts.create");
        const auto report = environment("DC24H_VM_REPORT_DIR");
        if (!report.empty() && opts.suites.empty()) {
            save(fs::path(report) / "disposable-db-cli-restore.json",
                 {{"schema", 1}, {"evidence", "ubuntu-ci-disposable-cli-backup-restore-only"},
                  {"backup_elapsed_ms", backup_ms}, {"restore_elapsed_ms", restore_ms}, {"verified_schema_version", 15},
                  {"credential_bytes_revalidated", true}, {"matched_gateway_restored", false},
                  {"rpo_rto_measured", false}, {"capacity_claim", false}});
        }
        cli(restore).expect(1);
        require(sql(count) == "1");
        erase_backup_user();
        require(sql(count) == "0", "Backup test left an account");
        const auto proxy_config = folder / "restore-commit.ini";
        write_private_file(proxy_config, "[database]\nenabled=on\nsocket=" + (folder / "commit_ack.sock").string() +
                           "\nuser=dc24h\npassword_file=" + password.string() + "\ntimeout=2\n");
        const auto lost = database_fault_command(
            {opts.hub, "--config", proxy_config.string(), "--restore-database", snapshot.string()},
            folder, db.socket, DatabaseFault::commit_ack);
        lost.expect(3);
        contains(lost.err, "Database write outcome unknown; inspect storage before retrying");
        no_secrets(lost);
        require(sql(count) == "1", "Lost restore COMMIT did not leave the committed rows");
        erase_backup_user();
        require(sql(count) == "0", "Lost restore COMMIT test left an account");
        sql("ALTER TABLE dc24h.dc24h_accounts AUTO_INCREMENT=1");
        fs::remove(link);
        fs::remove(snapshot);
    }

    static double elapsed_ms(std::chrono::steady_clock::time_point start) {
        const auto ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count();
        return std::round(ms * 1000) / 1000;
    }

    std::string create_user(const std::string& name) const {
        return "CREATE USER '" + name + "'@'localhost' IDENTIFIED BY PASSWORD '" + native_hash + "';";
    }

    void check_registration(const std::string& executable) const {
        sql(create_user("registration_limited") + "GRANT SELECT ON dc24h.* TO 'registration_limited'@'localhost';"
            "GRANT INSERT ON dc24h.dc24h_accounts TO 'registration_limited'@'localhost';");
        const auto result = run_fixture(executable);
        excludes(result.out + result.err, registration_password);
        excludes(result.out + result.err, "$dc24h-scrypt$");
        std::istringstream input(sql("SELECT HEX(c.verifier) FROM dc24h.dc24h_account_credentials c "
            "JOIN dc24h.dc24h_accounts a ON a.id=c.account_id "
            "WHERE a.name IN ('RegisteredOne','RegisteredTwo') ORDER BY a.name"));
        std::string first, second, extra;
        require(std::getline(input, first) && std::getline(input, second) && !std::getline(input, extra) &&
                first != second, "Independent salts missing");
        for (const auto& text : {first, second}) {
            const auto verifier = bytes_from_hex(text);
            constexpr std::string_view prefix = "$dc24h-scrypt$v=1,ln=17,r=8,p=1$";
            require(verifier.starts_with(prefix) && verifier.size() == prefix.size() + 129 &&
                    verifier[prefix.size() + 64] == '$', "Unexpected credential format");
            const auto salt = bytes_from_hex(std::string_view(verifier).substr(prefix.size(), 64));
            const auto stored = bytes_from_hex(std::string_view(verifier).substr(prefix.size() + 65));
            std::string key(32, '\0');
            require(EVP_PBE_scrypt(registration_password, std::string_view(registration_password).size(),
                        reinterpret_cast<const unsigned char*>(salt.data()), salt.size(), 131072, 8, 1,
                        256 * 1024 * 1024, reinterpret_cast<unsigned char*>(key.data()), key.size()) == 1 &&
                    key == stored, "Independent password derivation differs");
        }
    }

    void specialized_suites() const {
        if (const auto owner = opts.get("--owner-cli-test"); !owner.empty()) {
            exercise_owner_cli(owner, path, db, opts.source);
        }
        if (const auto migration = opts.get("--migration-test"); !migration.empty()) {
            run_fixture(migration);
        }
        if (const auto registration = opts.get("--registration-test"); !registration.empty()) {
            check_registration(registration);
        }
        if (const auto bans = opts.get("--bans-test"); !bans.empty()) {
            run_fixture(bans);
            const auto actor = sql("SELECT id FROM dc24h.dc24h_accounts WHERE name='BanOwner'");
            no_secrets(database_fault_case(bans, folder, db.socket, password, DatabaseFault::commit_ack, {actor}));
            require(sql("SELECT COUNT(*) FROM dc24h.dc24h_bans WHERE subject='192.0.2.99' AND revision=1") == "1",
                    "Ban COMMIT was replayed or not committed");
            sql("UPDATE dc24h.dc24h_bans SET revoked_at=UNIX_TIMESTAMP(),revoked_by=" + actor +
                ",revision=revision+1 WHERE revoked_at IS NULL");
        }
        if (const auto admin = opts.get("--admin-core-test"); !admin.empty()) {
            sql(create_user("management_limited") +
                "GRANT SELECT ON dc24h.* TO 'management_limited'@'localhost';"
                "GRANT UPDATE ON dc24h.dc24h_accounts TO 'management_limited'@'localhost';"
                "GRANT INSERT,UPDATE ON dc24h.dc24h_account_credentials TO 'management_limited'@'localhost';");
            run_fixture(admin);
            const auto actor = sql("SELECT id FROM dc24h.dc24h_accounts WHERE name='CoreSuccessor'");
            no_secrets(database_fault_case(admin, folder, db.socket, password, DatabaseFault::commit_ack, {actor}));
            require(sql("SELECT COUNT(*) FROM dc24h.dc24h_accounts WHERE name='CoreUnknownWrite' AND revision=1") == "1",
                    "Admin Core lost COMMIT was replayed or not committed");
            require(sql("SELECT COUNT(*) FROM dc24h.dc24h_account_credentials c JOIN dc24h.dc24h_accounts a "
                        "ON a.id=c.account_id WHERE a.name='CoreUnknownWrite'") == "1", "Admin Core commit was not atomic");
        }
        if (const auto passwords = opts.get("--password-test"); !passwords.empty()) {
            sql(create_user("password_limited") + create_user("password_no_credentials") +
                "GRANT SELECT ON dc24h.dc24h_schema_migrations TO 'password_limited'@'localhost';"
                "GRANT SELECT ON dc24h.dc24h_accounts TO 'password_limited'@'localhost';"
                "GRANT SELECT ON dc24h.dc24h_account_credentials TO 'password_limited'@'localhost';"
                "GRANT SELECT ON dc24h.dc24h_schema_migrations TO 'password_no_credentials'@'localhost';"
                "GRANT SELECT ON dc24h.dc24h_accounts TO 'password_no_credentials'@'localhost';");
            const auto result = run_fixture(passwords);
            excludes(result.out + result.err, registration_password);
            excludes(result.out + result.err, "$dc24h-scrypt$");
        }
        for (const auto* option : {"--identity-test", "--account-test"}) {
            if (const auto executable = opts.get(option); !executable.empty()) {
                run_fixture(executable);
            }
        }
        if (const auto core = opts.get("--core-test"); !core.empty()) {
            sql("DELIMITER //\nCREATE PROCEDURE dc24h.dc24h_core_multiple_results() BEGIN SELECT 1; SELECT 2; END//\n"
                "DELIMITER ;\nGRANT EXECUTE ON PROCEDURE dc24h.dc24h_core_multiple_results TO 'dc24h'@'localhost';");
            run_fixture(core);
        }
    }

    void readonly_and_legacy() const {
        sql(create_user("runtime") + "GRANT SELECT ON dc24h.* TO 'runtime'@'localhost';");
        config({}, "runtime");
        cli({"--check-database"}).expect(0);
        for (const auto* option : {"--core-test", "--account-test"}) {
            if (const auto executable = opts.get(option); !executable.empty()) {
                run_fixture(executable, {"--readonly"});
            }
        }
        const auto no_op = cli({"--migrate-database"});
        no_op.expect(0);
        contains(no_op.out, "applied=0");
        cli({"--database-status"}).expect(0);
        for (const auto* option : {"--registration-test", "--identity-test", "--password-test"}) {
            if (const auto executable = opts.get(option); !executable.empty()) {
                run_fixture(executable, {"--readonly"});
            }
        }
        sql("DROP TABLE dc24h.dc24h_moderation_mail,dc24h.dc24h_moderation_mail_preferences,dc24h.dc24h_moderation_case_events,dc24h.dc24h_moderation_cases,dc24h.dc24h_moderation_redirects,dc24h.dc24h_moderation_duties,dc24h.dc24h_moderation_settings,dc24h.dc24h_ban_ip_exceptions,dc24h.dc24h_account_restrictions,dc24h.dc24h_ban_reviews,dc24h.dc24h_ban_plans,dc24h.dc24h_ban_replacements,dc24h.dc24h_ban_requests,dc24h.dc24h_live_kick_details;"
            "DROP TABLE dc24h.dc24h_live_kick_audit;"
            "DROP TABLE dc24h.dc24h_audit_events;"
            "DROP TABLE dc24h.dc24h_bans;"
            "DROP TABLE dc24h.dc24h_account_adc_credentials;"
            "DROP TABLE dc24h.dc24h_account_identities;"
            "DROP TABLE dc24h.dc24h_account_credentials;"
            "DROP TABLE dc24h.dc24h_accounts;"
            "DELETE FROM dc24h.dc24h_schema_migrations WHERE version>=2;"
            "ALTER TABLE dc24h.dc24h_schema_migrations DROP COLUMN state;");
        const auto refused = cli({"--migrate-database"});
        refused.expect(1);
        no_secrets(refused);
        contains(cli({"--database-status"}).out, "version=1 latest=15 pending=14 dirty=no");
        // All 14 durable migrations share one deadline, including DDL and
        // migration journal writes on runners with busy disks.
        config({}, "dc24h", {}, 20);
        const auto upgraded = cli({"--migrate-database"});
        no_secrets(upgraded);
        upgraded.expect(0);
        contains(upgraded.out, "applied=14");
        const auto status = cli({"--database-status"});
        status.expect(0);
        contains(status.out, "version=15 latest=15 pending=0 dirty=no");
        config();
    }

    void wait_reachable(const ApiCredentials& api, bool expected) const {
        const auto deadline = std::chrono::steady_clock::now() + 8s;
        for (;;) {
            const auto state = fetch_status(api.endpoint, api.token).at("database");
            if (state.contains("reachable") && state.at("reachable") == expected) {
                require(state.at("enabled") == true, "API database configuration changed");
                const auto& checked = state.at("checked_unix_ms");
                require(checked.is_number_integer() && checked.get<std::int64_t>() > 0,
                    "API did not timestamp the database check");
                return;
            }
            require(std::chrono::steady_clock::now() < deadline, "API did not report database reachability");
            std::this_thread::sleep_for(50ms);
        }
    }

    Json wait_scheduler(const ApiCredentials& api, bool healthy) const {
        const auto deadline = std::chrono::steady_clock::now() + 8s;
        for (;;) {
            auto status = fetch_status(api.endpoint, api.token);
            const auto& database = status.at("database");
            if (database.contains("ban_scheduler") && database.at("ban_scheduler").at("healthy") == healthy) {
                return status;
            }
            require(std::chrono::steady_clock::now() < deadline, "API did not report the ban scheduler status");
            std::this_thread::sleep_for(50ms);
        }
    }

    void scheduler_contention(const ApiCredentials& api) const {
        (void)wait_scheduler(api, true);
        InteractiveCommand locker({opts.tools.client, "--no-defaults", "--skip-ssl", "--protocol=socket",
            "--socket=" + db.socket.string(), "--user=root", "--batch", "--skip-column-names", "--unbuffered"});
        locker.send("USE dc24h; SELECT GET_LOCK(CONCAT('dc24h:plans:',LEFT(SHA2(DATABASE(),256),40)),0);\n");
        locker.expect("1", 5s);

        sql("INSERT INTO dc24h.dc24h_accounts (id,name,role,status,created_at,updated_at,revision) "
            "VALUES (900000,'scheduler-fixture','registered','active',1,1,1);"
            "INSERT INTO dc24h.dc24h_ban_plans (actor_id,operation_id,kind,subject,reason,issued_at,"
            "proposal_until,starts_at,ends_at,requires_approval) "
            "VALUES (900000,'9dca5c46-ac2c-4cce-b55f-b158f2f287d1','account','900000','Fixture',1,2,1,2,0);");

        const auto status = [&] { return fetch_status(api.endpoint, api.token); };
        const auto deadline = std::chrono::steady_clock::now() + 8s;
        Json blocked;
        for (;;) {
            blocked = status();
            const auto& database = blocked.at("database");
            if (database.contains("ban_scheduler_blocked_since_unix_ms")) { break; }
            require(std::chrono::steady_clock::now() < deadline, "API did not report the busy ban scheduler");
            std::this_thread::sleep_for(50ms);
        }
        const auto first = blocked.at("database");
        require(first.at("reachable") == true && first.at("ban_scheduler").at("healthy") == true &&
                first.at("ban_scheduler_blocked_since_unix_ms").is_number_integer() &&
                first.at("ban_scheduler_blocked_for_ms").is_number_unsigned() &&
                blocked.at("ban_refresh").at("degraded") == false,
            "Workflow contention changed the outcome of unrelated database workers");
        for (;;) {
            const auto next = status().at("database");
            if (next.at("checked_unix_ms") != first.at("checked_unix_ms")) {
                require(next.at("ban_scheduler_blocked_since_unix_ms") == first.at("ban_scheduler_blocked_since_unix_ms") &&
                        next.at("ban_scheduler_blocked_for_ms") > first.at("ban_scheduler_blocked_for_ms") &&
                        next.at("ban_scheduler") == first.at("ban_scheduler"),
                    "A second deferral changed the first blocked time or the last completed result");
                break;
            }
            require(std::chrono::steady_clock::now() < deadline, "Ban scheduler did not recheck the held lock");
            std::this_thread::sleep_for(50ms);
        }

        locker.send("SELECT RELEASE_LOCK(CONCAT('dc24h:plans:',LEFT(SHA2(DATABASE(),256),40)));\n");
        locker.expect("1", 5s);
        for (;;) {
            const auto database = status().at("database");
            if (!database.contains("ban_scheduler_blocked_since_unix_ms")) {
                require(!database.contains("ban_scheduler_blocked_for_ms") && database.at("ban_scheduler").at("healthy") == true,
                    "Ban scheduler did not recover after lock release");
                break;
            }
            require(std::chrono::steady_clock::now() < deadline, "API did not report that contention cleared");
            std::this_thread::sleep_for(50ms);
        }
        require(sql("SELECT state FROM dc24h.dc24h_ban_plans WHERE actor_id=900000") == "missed",
            "The pending plan did not settle on the first successful poll");
        sql("DELETE FROM dc24h.dc24h_ban_plans WHERE actor_id=900000; DELETE FROM dc24h.dc24h_accounts WHERE id=900000;");
    }

    void scheduler_failure(const ApiCredentials& api) const {
        const auto initial = wait_scheduler(api, true).at("database");
        require(!initial.contains("account_refresh"), "Account refresh reported when ADC authentication was disabled");
        require(initial.at("ban_scheduler").at("last_success_unix_ms").is_number_integer(),
            "Successful scheduler poll lacks its timestamp");

        // Only the scheduler table is unavailable. The active ban policy still loads.
        sql("RENAME TABLE dc24h.dc24h_ban_plans TO dc24h.dc24h_ban_plans_fixture");
        const auto failed = wait_scheduler(api, false);
        const auto& database = failed.at("database");
        const auto& scheduler = database.at("ban_scheduler");
        require(scheduler.at("checked_unix_ms").is_number_integer() && scheduler.at("last_success_unix_ms").is_number_integer(),
            "Failed scheduler poll lacks its check or the previous success");
        require(database.at("reachable") == true && failed.at("ban_refresh").at("degraded") == false,
            "Scheduler failure was reported as an outage or a stale active ban policy");

        sql("RENAME TABLE dc24h.dc24h_ban_plans_fixture TO dc24h.dc24h_ban_plans");
        const auto recovered = wait_scheduler(api, true).at("database").at("ban_scheduler");
        require(recovered.at("last_success_unix_ms") == recovered.at("checked_unix_ms"),
            "Scheduler recovery lacks a successful check time");
    }

    void outage(const std::string& resilience, const ApiCredentials& api, unsigned port) {
        InteractiveCommand recovery({resilience, db.socket.string(), password.string(), "restart"});
        recovery.expect("ready", 15s);
        wait_reachable(api, true);
        db.stop();
        recovery.send("down\n");
        recovery.expect("down", 15s);
        wait_reachable(api, false);
        require(fetch_status(api.endpoint, api.token).at("server").at("core_running") == true,
                "Database outage stopped hub API");
        {
            AdcPeer peer(connect_ipv4_loopback(port));
            peer.handshake();
        }
        const auto unavailable = cli({"--check-database"});
        unavailable.expect(1);
        no_secrets(unavailable);
        const auto tcp_port = ipv4_socket_port(bind_ipv4_loopback());
        db.start(tcp_port);
        recovery.send("up\n");
        recovery.expect("recovered", 15s);
        require(recovery.child().wait(5s, "Database recovery") == 0, "Database recovery failed");
        no_secrets({0, {}, recovery.errors()});
        cli({"--check-database"}).expect(0);
        wait_reachable(api, true);
        const auto tcp = folder / "tcp.ini";
        for (const std::string host : {"127.0.0.1", "localhost"}) {
            write_private_file(tcp, "[database]\nenabled=on\nsocket=\nhost=" + host +
                "\nport=" + std::to_string(tcp_port) + "\npassword_file=" + password.string() + "\ntimeout=2\n");
            const auto checked = capture({opts.hub, "--config", tcp.string(), "--check-database"});
            checked.expect(0);
            no_secrets(checked);
        }
    }

    void stop_with_locked_bans(Child& hub, const ApiCredentials& api) const {
        InteractiveCommand locker({opts.tools.client, "--no-defaults", "--skip-ssl", "--protocol=socket",
            "--socket=" + db.socket.string(), "--user=root", "--batch", "--skip-column-names", "--unbuffered"});
        locker.send("LOCK TABLES dc24h.dc24h_bans WRITE; SELECT 'locked';\n");
        locker.expect("locked", 5s);
        const auto deadline = std::chrono::steady_clock::now() + 8s;
        while (sql("SELECT COUNT(*) FROM information_schema.processlist WHERE USER='dc24h' "
                   "AND STATE LIKE 'Waiting%' AND INFO LIKE '%FROM dc24h_bans%'") == "0") {
            require(std::chrono::steady_clock::now() < deadline, "Ban refresh did not wait for the table lock");
            std::this_thread::sleep_for(50ms);
        }
        const auto initial = fetch_status(api.endpoint, api.token);
        for (;;) {
            std::this_thread::sleep_for(50ms);
            const auto next = fetch_status(api.endpoint, api.token);
            require(next.at("database") == initial.at("database"), "API refreshed a pending SQL observation");
            if (next.at("observation") != initial.at("observation")) { break; }
            require(std::chrono::steady_clock::now() < deadline, "Hub reactor did not publish during blocked SQL");
        }
        hub.signal(SIGTERM, "Hub with blocked ban refresh");
        require(hub.wait(4s, "Hub with blocked ban refresh") == 0, "Blocked database prevented clean hub shutdown");
        locker.child().signal(SIGTERM, "MariaDB fixture table locker");
        locker.child().wait(4s, "MariaDB fixture table locker");
    }

    void live_hub(const std::string& resilience, bool core) {
        const auto api = enable_api(path, folder);
        const CommandStreams output;
        Child hub({opts.hub, "--config", path.string()}, output.in.get(), output.out.get(), output.err.get());
        const auto port = wait_hub_listener(hub, output.error_path(), loopback);
        const auto startup = output.errors();
        require(startup.find("Database connected") < startup.find(loopback), "Database connection must precede listener");
        wait_reachable(api, true);
        const auto policy = cli({"--show-configuration"});
        policy.expect(0);
        require(fetch_status(api.endpoint, api.token).at("configuration") == Json::parse(policy.out),
                "Serving and CLI effective policy differ");
        if (!resilience.empty()) {
            scheduler_contention(api);
            scheduler_failure(api);
            outage(resilience, api, port);
        }
        if (core) {
            stop_with_locked_bans(hub, api);
        } else {
            hub.signal(SIGTERM, "Database-enabled hub");
        }
        const auto result = output.wait(hub, 5s);
        result.expect(0);
        if (!resilience.empty()) {
            contains(result.err, "Database connection unavailable");
            contains(result.err, "Database connection recovered");
            contains(result.err, "Ban scheduler unavailable");
            contains(result.err, "Ban scheduler recovered");
        }
        excludes(result.out + result.err, secret);
        require(!fs::exists(api.endpoint), "API socket leaked after database shutdown");
    }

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
