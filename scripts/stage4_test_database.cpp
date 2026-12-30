#include "beta_test_support.hpp"
#include "dc24h/storage/private_input.hpp"

#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <grp.h>
#include <regex>
#include <set>
#include <sys/file.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

namespace {
using namespace beta_test;
using Strings = std::vector<std::string>;

const fs::path bootstrap = "/etc/dc24h/stage4-webadmin-bootstrap-ci.env";
const fs::path state = "/etc/dc24h/stage4-test";
const fs::path link_path = "/etc/dc24h/stage4-webadmin-bootstrap-ci-link.env";
const fs::path invalid = "/etc/dc24h/stage4-webadmin-bootstrap-ci-invalid.env";
constexpr auto database = "dc24h_stage4_test";
constexpr auto admin_email = "owner-fixture@example.test";
constexpr auto init_program = "/usr/local/sbin/dc24h-stage4-init";

struct ScratchDirectory {
    fs::path path;
    explicit ScratchDirectory(const fs::path& prefix) {
        // The Stage IV bootstrap accepts lowercase path components for MariaDB sockets.
        for (int attempt = 0; attempt < 4; ++attempt) {
            path = prefix.string() + '-' + random_token().substr(0, 16);
            if (::mkdir(path.c_str(), 0700) == 0) {
                return;
            }
            require(errno == EEXIST, "Cannot create isolated fixture directory");
        }
        require(false, "Cannot allocate a unique Stage IV fixture directory");
    }
    ~ScratchDirectory() {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }
    ScratchDirectory(const ScratchDirectory&) = delete;
    ScratchDirectory& operator=(const ScratchDirectory&) = delete;
};

bool present(const fs::path& path) {
    return fs::symlink_status(path).type() != fs::file_type::not_found;
}

bool identical(const fs::path& left, const fs::path& right) {
    std::set<fs::path> expected, observed;
    for (const auto& entry : fs::recursive_directory_iterator(left)) {
        const auto relative = entry.path().lexically_relative(left);
        const auto other = right / relative;
        const auto kind = entry.symlink_status().type();
        if (kind != fs::symlink_status(other).type() ||
            (kind == fs::file_type::regular && read_file(entry.path()) != read_file(other)) ||
            (kind != fs::file_type::regular && kind != fs::file_type::directory)) {
            return false;
        }
        expected.insert(relative);
    }
    for (const auto& entry : fs::recursive_directory_iterator(right)) {
        observed.insert(entry.path().lexically_relative(right));
    }
    return expected == observed;
}

void new_private_file(const fs::path& path, std::string_view contents) {
    const dc24h::storage::FileDescriptor file(::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
    require(static_cast<bool>(file), "Cannot create private Stage IV fixture file");
    try {
        dc24h::storage::write_new_file(file, contents);
    } catch (...) {
        (void)::unlink(path.c_str());
        throw;
    }
}

std::string replace_field(const std::string& config, std::string_view field, std::string_view value) {
    const std::string prefix = std::string(field) + '=';
    const std::regex setting("^" + prefix + ".*$", std::regex::multiline);
    std::smatch match;
    require(std::regex_search(config, match, setting), "Missing Stage IV fixture template field");
    return match.prefix().str() + prefix + std::string(value) + match.suffix().str();
}

void stop(std::unique_ptr<Child>& process) noexcept {
    try {
        if (process && !process->poll()) {
            process->stop("Stage IV fixture process");
        }
    } catch (const std::exception&) {
        // Child still kills and reaps a process that failed to stop.
    }
    process.reset();
}

class Fixture {
public:
    Fixture(const fs::path& source, std::string port)
        : source_(source), port_(std::move(port)),
          confined_(environment("GITHUB_ACTIONS") == "true" && environment("RUNNER_ENVIRONMENT") == "github-hosted" &&
                    os_release_value("ID") == "ubuntu" && os_release_value("VERSION_ID") == "26.04"),
          scratch_(scratch_prefix()), api_("/run/stage4-auth-fixture"),
          socket_(confined_ ? fs::path("/run/mysqld") / (scratch_.path.filename().string() + ".sock")
                           : scratch_.path / "mysqld.sock") {}

    ~Fixture() {
        stop(authority_);
        stop(server_);
        std::error_code ignored;
        if (confined_) {
            fs::remove(socket_, ignored);
        }
        if (owns_config_) {
            fs::remove_all(state, ignored);
            for (const auto& path : {bootstrap, link_path, invalid}) {
                fs::remove(path, ignored);
            }
        }
    }

    void exercise() {
        for (const auto& path : {bootstrap, state, link_path, invalid}) {
            require(!present(path), "Stage IV disposable configuration already exists");
        }
        const auto request = api_.path / "metadata-request.json";
        new_private_file(request, Json::array({source_.string()}).dump());
        const auto metadata = Json::parse(checked({"/opt/dc24h/bin/dc24h-install-support", "release-metadata"}, 30s, {}, request));
        const auto release = metadata.at("db_schema_version").get<std::string>();
        provision_database();
        const auto password = random_token().substr(0, 48);
        auto config = read_file(source_ / "config/stage4-webadmin-bootstrap.env.example");
        const std::vector<std::pair<std::string, std::string>> fields{
            {"MARIADB_SOCKET", socket_}, {"WEBADMIN_PUBLIC_PORT", port_}, {"ADMIN_EMAIL", "OWNER-FIXTURE@EXAMPLE.TEST"},
            {"ADMIN_INITIAL_PASSWORD", password}, {"MARIADB_APP_PASSWORD", random_token().substr(0, 48)},
            {"SMTP_HOST", "localhost"}, {"SMTP_USERNAME", "fixture@dc24h.eu"}, {"SMTP_PASSWORD", random_token().substr(0, 48)}};
        for (const auto& [name, value] : fields) {
            config = replace_field(config, name, value);
        }
        new_private_file(bootstrap, config);
        owns_config_ = true;
        check_invalid_config(config);
        initialize();
        query("REVOKE SELECT ON dc24h_stage4_test.dc24h_account_identities FROM 'dc24h_stage4_auth'@'localhost'");
        initialize();
        check_legacy_schema(release, config);
        check_live_authority(password);
        check_restore();
    }

private:
    fs::path scratch_prefix() const {
        if (!confined_) {
            return "/run/stage4-fixture";
        }
        const fs::path root("/var/lib/mariadb");
        require(fs::is_directory(fs::symlink_status(root)), "Ubuntu 26.04 MariaDB confined directory missing or unsafe");
        return root / "stage4-fixture";
    }

    Strings database_command(const std::string& program) const {
        const auto executable = tool(program);
        require(!executable.empty(), "Missing MariaDB fixture program");
        Strings arguments;
        if (confined_) {
            const auto setpriv = tool("setpriv");
            require(!setpriv.empty(), "Missing setpriv fixture program");
            arguments = {setpriv, "--reuid=mysql", "--regid=mysql", "--init-groups"};
        }
        arguments.insert(arguments.end(), {executable, "--no-defaults"});
        if (!confined_) {
            arguments.emplace_back("--user=mysql");
        }
        arguments.push_back("--datadir=" + (scratch_.path / "db").string());
        return arguments;
    }

    void provision_database() {
        if (confined_) {
            require(!fs::is_symlink("/run/mysqld"), "Unsafe MariaDB runtime directory");
            if (!fs::exists("/run/mysqld")) {
                checked({"install", "-d", "-m", "0755", "-o", "mysql", "-g", "mysql", "/run/mysqld"});
            }
        }
        const auto* mysql_group = ::getgrnam("mysql");
        require(mysql_group && ::chown(scratch_.path.c_str(), static_cast<uid_t>(-1), mysql_group->gr_gid) == 0 &&
                ::chmod(scratch_.path.c_str(), 0775) == 0, "Cannot prepare isolated MariaDB directories");
        checked({"install", "-d", "-m", "0700", "-o", "mysql", "-g", "mysql", scratch_.path / "db"});
        if (!fs::exists("/etc/dc24h")) {
            checked({"install", "-d", "-m", "0700", "/etc/dc24h"});
        }
        auto arguments = database_command("mariadb-install-db");
        arguments.emplace_back("--skip-test-db");
        const auto log = api_.path / "db-bootstrap.log";
        Child initialize_db(std::move(arguments), log);
        if (initialize_db.wait(90s, "Initialize disposable MariaDB") != 0) {
            const auto details = read_file(log);
            std::cerr << details.substr(0, 2500) << '\n';
            require(false, "Disposable MariaDB initialization failed");
        }
        start_database();
    }

    void start_database() {
        auto args = database_command("mariadbd");
        args.insert(args.end(), {"--skip-networking", "--socket=" + socket_.string(),
            "--pid-file=" + (scratch_.path / "db/mariadb.pid").string(),
            "--log-error=" + (scratch_.path / "db/mariadb.log").string()});
        server_ = std::make_unique<Child>(std::move(args), api_.path / "mariadb.log");
        await_mariadb_readiness([&] { return !server_->poll(); }, [&] {
            return fs::is_socket(socket_) &&
                command({"mariadb-admin", "--no-defaults", "-S", socket_, "-u", "root", "ping"}, 2s).status == 0;
        });
    }

    std::string sql(const std::string& statement, const fs::path& input = {}) const {
        Strings args{"mariadb", "--no-defaults", "-S", socket_, "-u", "root", "-N", "-B"};
        if (!statement.empty()) {
            args.insert(args.end(), {"-e", statement});
        }
        return trim(checked(std::move(args), 30s, {}, input));
    }

    std::string query(const std::string& statement) const {
        return sql("USE dc24h_stage4_test;\n" + statement);
    }

    void expect(std::string_view actual, std::string_view expected, std::string_view message,
                std::source_location where = std::source_location::current()) const {
        require(actual == expected, message, where);
    }

    CommandResult initialize_result(const fs::path& file) const {
        const auto log = api_.path / "init.log";
        Child process({init_program, "--config", file}, log);
        return {process.wait(90s, "Stage IV bootstrap fixture"), read_file(log)};
    }

    void initialize() const {
        require(initialize_result(bootstrap).status == 0, "Stage IV bootstrap fixture failed");
    }

    void check_invalid_config(const std::string& config) const {
        fs::create_symlink(bootstrap, link_path);
        require(initialize_result(link_path).status != 0, "Bootstrap accepted a symlink");
        fs::remove(link_path);
        require(::chmod(bootstrap.c_str(), 0644) == 0, "Cannot prepare permission refusal fixture");
        require(initialize_result(bootstrap).status != 0, "Bootstrap accepted unsafe permissions");
        require(::chmod(bootstrap.c_str(), 0600) == 0, "Cannot restore fixture permissions");
        const auto rejected = [&](const char* name, const std::string& value, const char* message) {
            new_private_file(invalid, replace_field(config, name, value));
            const auto result = initialize_result(invalid);
            fs::remove(invalid);
            require(result.status != 0 && result.output.find(message) != std::string::npos && !present(state), message);
        };
        rejected("WEBADMIN_PUBLIC_PORT", port_ == "7178" ? "7278" : "7178",
                 "Stage IV Apache site does not match the selected Origin");
        rejected("WEBADMIN_PUBLIC_PORT", "443", "Invalid bootstrap field WEBADMIN_PUBLIC_PORT");
        rejected("WEBADMIN_HOST", "foreign.invalid", "Invalid bootstrap field WEBADMIN_HOST");
        rejected("WEBADMIN_HTTPS", "false", "Invalid bootstrap field WEBADMIN_HTTPS");
        rejected("ADMIN_EMAIL", "invalid address", "Invalid bootstrap field ADMIN_EMAIL");
        std::cout << "PASS invalid Apache endpoint and Owner mailbox refused before provisioning\n";
    }

    void check_legacy_schema(const std::string& release, const std::string& config) const {
        query(R"sql(
            RENAME TABLE dc24h_emails TO stage4_emails, dc24h_challenges TO stage4_challenges,
                dc24h_registrations TO stage4_registrations, dc24h_attempts TO stage4_attempts,
                dc24h_sessions TO stage4_sessions, dc24h_audit TO stage4_audit, dc24h_recovery TO stage4_recovery,
                dc24h_webadmin_schema_migrations TO stage4_schema_migrations;
            DROP TABLE IF EXISTS dc24h_installed_files, dc24h_installed_releases, dc24h_schema_versions,
                dc24h_webadmin_settings, dc24h_password_resets;
            DELETE FROM stage4_schema_migrations WHERE version>=4;
            GRANT SELECT ON dc24h_stage4_test.stage4_emails TO 'dc24h_stage4'@'localhost';
            GRANT SELECT ON dc24h_stage4_test.stage4_sessions TO 'dc24h_stage4_auth'@'localhost';
        )sql");
        expect(query("SELECT COUNT(*) FROM stage4_emails WHERE initial_owner=1"), "1", "Missing legacy Owner");
        initialize();
        expect(query("SELECT COUNT(*) FROM dc24h_webadmin_schema_migrations"), "11", "Unexpected schema level");
        expect(query("SELECT schema_version FROM dc24h_schema_versions WHERE is_current=TRUE"), release,
               "Unexpected schema release label");
        expect(query("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='dc24h_stage4_test' "
                     "AND TABLE_NAME LIKE 'stage4_%'"), "0", "Legacy tables remain");
        expect(query("SELECT COUNT(*) FROM mysql.tables_priv WHERE Db='dc24h_stage4_test' "
                     "AND Table_name LIKE 'stage4_%'"), "0", "Legacy table grants remain");
        expect(query("SELECT COUNT(*) FROM dc24h_emails WHERE initial_owner=1"), "1", "Owner was lost during migration");
        query("DELETE FROM dc24h_webadmin_schema_migrations WHERE version>=4");
        initialize();
        expect(query("SELECT COUNT(*) FROM dc24h_webadmin_schema_migrations"), "11", "Interrupted migration retry failed");
        std::cout << "PASS legacy Stage IV table upgrade, grants and interrupted migration retry (disposable)\n";

        new_private_file(invalid, replace_field(config, "ADMIN_EMAIL", "other-fixture@example.test"));
        const auto changed = initialize_result(invalid);
        fs::remove(invalid);
        require(changed.status != 0 && changed.output.find("Existing Owner requires an audited operator migration") !=
                changed.output.npos, "Bootstrap accepted a change to an existing Owner mailbox");
        expect(query("SELECT email FROM dc24h_emails WHERE initial_owner=1"), admin_email, "Owner mailbox changed");
        expect(query("SELECT COUNT(*) FROM dc24h_accounts WHERE role='owner'"), "1", "Unexpected native Owner count");
        expect(query("SELECT COUNT(*) FROM dc24h_account_credentials WHERE verifier LIKE '%.invalid' "
                     "OR OCTET_LENGTH(verifier)<100"), "0", "Invalid native account verifier");
    }

    void check_live_authority(const std::string& password) {
        const auto socket = api_.path / "auth.sock";
        auto config = read_file(state / "auth.ini");
        constexpr std::string_view standard = "/run/dc24h-stage4-auth/api.sock";
        const auto position = config.find(standard);
        require(position != config.npos, "Missing Stage IV authority socket configuration");
        config.replace(position, standard.size(), socket.string());
        const auto ini = api_.path / "auth.ini";
        new_private_file(ini, config);
        authority_ = std::make_unique<Child>(Strings{"/opt/dc24h/bin/dc24h-account-admin", "--config", ini,
                                                      "--stage4-serving"}, api_.path / "native.log");
        for (int attempt = 0; attempt < 50 && !fs::is_socket(socket); ++attempt) {
            require(!authority_->poll(), "Stage IV native account authority exited during startup");
            std::this_thread::sleep_for(200ms);
        }
        require(fs::is_socket(socket), "Stage IV native account socket unavailable");
        const auto node = tool("node");
        require(!node.empty(), "Node is unavailable to the Stage IV fixture");
        const auto input = dc24h::storage::private_input(password);
        // Run node:test in this process so it reads the inherited standard input.
        Child browser({node, "--import", "tsx", "tests/stage4-mariadb.integration.ts"},
                      input.get(), STDOUT_FILENO, STDERR_FILENO,
                      {"STAGE4_FIXTURE_API_DIR=" + api_.path.string(), "STAGE4_FIXTURE_PORT=" + port_,
                       std::string("STAGE4_FIXTURE_ADMIN_EMAIL=") + admin_email}, false, source_ / "webadmin");
        require(browser.wait(3min, "Stage IV MariaDB and account authority integration") == 0, "Stage IV Node fixture failed");
    }

    void check_restore() {
        const auto backup_sql = api_.path / "backup.sql";
        checked({"mariadb-dump", "--no-defaults", "-S", socket_, "-u", "root", "--single-transaction",
                 "--routines", "--databases", database}, 45s, {}, {}, backup_sql);
        const auto state_backup = api_.path / "state-backup";
        checked({"cp", "-a", "--", state, state_backup});
        server_->stop("Stage IV MariaDB restart");
        server_.reset();
        start_database();
        constexpr auto verified = "SELECT COUNT(*) FROM dc24h_emails WHERE verified_at IS NOT NULL";
        expect(query(verified), "2", "Verified accounts were lost on database restart");
        query("UPDATE dc24h_webadmin_schema_migrations SET checksum=REPEAT('0',64) WHERE version=1");
        const auto mismatch = initialize_result(bootstrap);
        require(mismatch.status != 0 && mismatch.output.find("Stage IV schema failed") != mismatch.output.npos,
                "Bootstrap accepted a changed migration checksum");
        expect(query(verified), "2", "Migration checksum refusal removed account data");
        std::cout << "PASS migration checksum mismatch refused without removing account data (disposable)\n";

        sql("DROP DATABASE dc24h_stage4_test");
        sql("", backup_sql);
        checked({"cp", "-a", "--", state, api_.path / "state-replaced"});
        fs::remove_all(state);
        checked({"cp", "-a", "--", state_backup, state});
        require(identical(state_backup, state), "Restored Stage IV configuration differs from backup");
        expect(query(verified), "2", "SQL restore lost verified users");
        expect(query("SELECT COUNT(*) FROM dc24h_webadmin_schema_migrations"), "11", "Restored schema level differs");
        initialize();
        query("DELETE FROM dc24h_sessions; DELETE FROM dc24h_challenges");
        expect(query("SELECT (SELECT COUNT(*) FROM dc24h_sessions) + (SELECT COUNT(*) FROM dc24h_challenges)"),
               "0", "Authentication state was not invalidated after restore");
        std::cout << "PASS MariaDB restart, matched SQL/configuration restore and session invalidation (disposable)\n";
    }

    fs::path source_;
    std::string port_;
    bool confined_;
    ScratchDirectory scratch_, api_;
    fs::path socket_;
    bool owns_config_ = false;
    std::unique_ptr<Child> server_, authority_;
};
} // namespace

int main(int argc, char** argv) {
    const std::string_view port = argc == 2 ? argv[1] : "";
    if ((port != "7178" && port != "7278") || ::geteuid() != 0) {
        std::cerr << "Usage: stage4_test_database PUBLIC_PORT (7178 or 7278; run from the source checkout)\n";
        return port == "--help" ? 0 : 2;
    }
    ::umask(0077);
    return test_main([&] {
        const Fd lock(::open("/run/dc24h-stage4-database-fixture.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600));
        require(lock.get() >= 0 && ::flock(lock.get(), LOCK_EX | LOCK_NB) == 0, "Another Stage IV database fixture is active");
        Fixture fixture(fs::current_path(), std::string(port));
        fixture.exercise();
    });
}
