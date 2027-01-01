#include "database_fault_proxy.hpp"
#include "owner_cli_database_fixture.hpp"
#include "process_test_command.hpp"

#include <regex>

namespace process_test {
namespace {

std::string owner_id(std::string_view output) {
    std::match_results<std::string_view::const_iterator> match;
    require(std::regex_search(output.begin(), output.end(), match, std::regex(R"(owner_id=(\d+) owner_revision=1)")),
            "Missing newly created owner ID");
    return match[1].str();
}

constexpr auto private_mode = fs::perms::owner_read | fs::perms::owner_write;
constexpr auto public_mode = private_mode | fs::perms::group_read | fs::perms::others_read;

class OwnerFixture {
public:
    OwnerFixture(const std::string& binary, const fs::path& config, const MariaDb& db)
        : database(db), base{binary, "--config", config.string()} {
        write_private_file(proof, "Owner CLI private password 42!\n");
        write_private_file(wrong, "Wrong CLI private password 42!\n");
        write_private_file(adc, "Owner ADC private password 17!\n");
        write_private_file(key, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n");
    }

    std::string call(const Arguments& args, bool success = false,
                     std::source_location where = std::source_location::current()) const {
        const auto result = capture(append(base, args), 20s);
        require((result.status == 0) == success && result.status < 126,
                "Unexpected owner CLI exit: " + std::to_string(result.status), where);
        for (const std::string& secret : {std::string("Owner CLI private password"),
                std::string("Wrong CLI private password"), std::string("WebAdmin Owner separate password"),
                std::string("Owner ADC private password"), std::string("$dc24h-scrypt$"), proof.string(), adc.string()}) {
            excludes(result.out + result.err, secret);
        }
        return result.out;
    }

    std::string stopped(const Arguments& args, bool success = false,
                        std::source_location where = std::source_location::current()) const {
        return call(append(args, {"--confirm-stopped"}), success, where);
    }

    void use_fixture_timestamps(const std::string& owner) const {
        // Subsequent CLI processes read the wall clock independently of bootstrap.
        database.sql("UPDATE dc24h.dc24h_accounts a JOIN dc24h.dc24h_account_credentials c ON c.account_id=a.id "
                     "SET a.created_at=42,a.updated_at=42,c.created_at=42 WHERE a.id=" + owner);
    }

    const MariaDb& database;
    const Arguments base;
    const fs::path proof = database.directory.path / "owner-account.password";
    const fs::path wrong = database.directory.path / "owner-wrong.password";
    const fs::path adc = database.directory.path / "owner-adc.password";
    const fs::path key = database.directory.path / "adc.key";
};

std::string bootstrap_hub_owner(const OwnerFixture& f) {
    const auto proof = f.proof.string();
    const Arguments bootstrap{"--bootstrap", "HubOwnerCLI", "--password-file", proof};
    f.call(bootstrap);
    fs::permissions(f.proof, public_mode);
    f.stopped(bootstrap);
    fs::permissions(f.proof, private_mode);
    const auto link = f.database.directory.path / "owner-linked.password";
    fs::create_symlink(f.proof, link);
    f.stopped({"--bootstrap", "HubOwnerCLI", "--password-file", link.string()});
    f.stopped(append(bootstrap, {"--revision", "1"}));
    require(f.database.sql("SELECT COUNT(*) FROM dc24h.dc24h_accounts WHERE role='owner'") == "0");
    const auto owner = owner_id(f.stopped(bootstrap, true));
    f.stopped(bootstrap);
    require(f.database.sql("SELECT COUNT(*) FROM dc24h.dc24h_accounts WHERE role='owner'") == "1");
    f.use_fixture_timestamps(owner);

    const std::string cid = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFA";
    const Arguments enroll{"--hub-enroll-owner", "HubOwnerCLI", "--nickname", "HubOwnerCLI", "--cid", cid,
                           "--adc-key-file", f.key.string(), "--adc-password-file", f.adc.string(), "--password-file", proof};
    auto invalid = enroll;
    f.call(append(enroll, {"--hub-enroll-account", "HubOwnerCLI"}));
    invalid[1] = "OwnerCLISuccessor";
    f.stopped(invalid);
    invalid = enroll;
    invalid.back() = f.wrong.string();
    f.stopped(invalid);
    invalid = enroll;
    invalid[9] = proof;
    f.stopped(invalid);
    fs::permissions(f.key, public_mode);
    f.stopped(enroll);
    fs::permissions(f.key, private_mode);
    require(f.database.sql("SELECT COUNT(*) FROM dc24h.dc24h_account_adc_credentials") == "0");
    require(f.database.sql("SELECT COUNT(*) FROM dc24h.dc24h_account_identities WHERE account_id=" + owner) == "0");
    contains(f.call(enroll, true), "owner_id=" + owner + " owner_revision=1");
    require(f.database.sql("SELECT COUNT(*) FROM dc24h.dc24h_account_adc_credentials") == "1");
    require(f.database.sql("SELECT CONCAT(nickname,':',cid) FROM dc24h.dc24h_account_identities WHERE account_id=" +
                           owner) == "HubOwnerCLI:" + cid);
    require(f.database.sql("SELECT LEFT(secret,9) FROM dc24h.dc24h_account_adc_credentials WHERE account_id=" +
                           owner) == "DC24HADC1");
    f.stopped(enroll);
    return owner;
}

void transfer_hub_owner(const OwnerFixture& f, const std::string& owner) {
    const auto& db = f.database;
    db.sql("INSERT INTO dc24h.dc24h_accounts(name,role,status,created_at,updated_at) "
           "SELECT 'OwnerCLISuccessor','administrator','active',created_at,updated_at FROM dc24h.dc24h_accounts WHERE id=" +
           owner + ';');
    const auto target = db.sql("SELECT id FROM dc24h.dc24h_accounts WHERE name='OwnerCLISuccessor'");
    db.sql("INSERT INTO dc24h.dc24h_account_credentials(account_id,verifier,created_at) SELECT " +
           target + ",verifier,created_at FROM dc24h.dc24h_account_credentials WHERE account_id=" + owner + ';');
    Arguments transfer{"--transfer", owner, "--revision", "1", "--to", target, "--to-revision", "1",
                       "--password-file", f.proof.string(), "--target-password-file", f.wrong.string()};
    f.stopped(transfer);
    require(db.sql("SELECT role FROM dc24h.dc24h_accounts WHERE id=" + owner) == "owner");
    transfer.back() = f.proof.string();
    const auto result = f.stopped(transfer, true);
    contains(result, "former_owner_id=" + owner + " former_owner_revision=2");
    contains(result, "owner_id=" + target + " owner_revision=2");
    const std::string role = "SELECT CONCAT(role,':',status) FROM dc24h.dc24h_accounts WHERE id=";
    require(db.sql(role + owner) == "administrator:disabled");
    require(db.sql(role + target) == "owner:active");
    f.stopped(transfer);
    require(db.sql("SELECT COUNT(*) FROM dc24h.dc24h_account_adc_credentials") == "0");
    require(db.sql("SELECT COUNT(*) FROM dc24h.dc24h_accounts WHERE role='owner' AND status='active'") == "1");
}

void shared_web_owner(const OwnerFixture& f, const fs::path& source) {
    const auto& db = f.database;
    db.sql("CREATE TABLE dc24h.dc24h_emails (account_id BIGINT NOT NULL PRIMARY KEY,"
           "email VARCHAR(254) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,"
           "initial_owner TINYINT NULL UNIQUE,verified_at BIGINT NULL,"
           "FOREIGN KEY (account_id) REFERENCES dc24h.dc24h_accounts(id)) ENGINE=InnoDB");
    const auto proof = (db.directory.path / "web-owner.password").string();
    const auto email = (db.directory.path / "web-owner.email").string();
    write_private_file(proof, "WebAdmin Owner separate password 99!\n");
    write_private_file(email, "webowner@example.test\n");
    const auto owner = owner_id(f.stopped({"--stage4-bootstrap", "WebPanelOwner", "--password-file", proof,
                                         "--email-file", email}, true));
    require(db.sql("SELECT CONCAT(name,':',role,':',status) FROM dc24h.dc24h_accounts WHERE id=" + owner) ==
            "WebPanelOwner:owner:disabled");
    require(db.sql("SELECT CONCAT(email,':',initial_owner) FROM dc24h.dc24h_emails WHERE account_id=" + owner) ==
            "webowner@example.test:1");
    f.use_fixture_timestamps(owner);
    f.stopped({"--stage4-bootstrap", "SecondWebOwner", "--password-file", proof, "--email-file", email});
    f.stopped({"--bootstrap", "SecondHubOwner", "--password-file", f.proof.string()});
    const std::string cid = "BBCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFI";
    const auto enroll = [&](const std::string& name, const std::string& password) -> Arguments {
        return {"--hub-enroll-owner", name, "--nickname", name, "--cid", cid, "--adc-key-file",
                f.key.string(), "--adc-password-file", f.adc.string(), "--password-file", password};
    };
    f.stopped(enroll("WebPanelOwner", proof));
    f.stopped(enroll("OwnerCLISuccessor", proof));
    f.stopped(enroll("OwnerCLISuccessor", f.proof.string()), true);
    require(db.sql("SELECT COUNT(*) FROM dc24h.dc24h_account_adc_credentials") == "1");
    require(db.sql("SELECT COUNT(*) FROM dc24h.dc24h_accounts WHERE role='owner'") == "2");

    const Arguments session{"--hub-enroll-owner", "WebPanelOwner", "--session-cid", "--adc-key-file",
                           f.key.string(), "--adc-password-file", f.adc.string(), "--password-file", proof};
    f.stopped(session);
    auto invalid = session;
    invalid.back() = f.wrong.string();
    f.stopped(append(invalid, {"--share-webadmin-owner"}));
    invalid = session;
    invalid[6] = proof;
    f.stopped(append(invalid, {"--share-webadmin-owner"}));
    const auto identities = "SELECT COUNT(*) FROM dc24h.dc24h_account_identities WHERE account_id=" + owner;
    const auto state = "SELECT CONCAT(status,':',revision) FROM dc24h.dc24h_accounts WHERE id=" + owner;
    const auto credential = "SELECT LEFT(secret,9) FROM dc24h.dc24h_account_adc_credentials WHERE account_id=" + owner;
    const auto unverified = "SELECT verified_at IS NULL FROM dc24h.dc24h_emails WHERE account_id=" + owner;
    require(db.sql(identities) == "0" && db.sql(state) == "disabled:1");
    const auto shared = append(session, {"--share-webadmin-owner"});
    contains(f.stopped(shared, true), "owner_id=" + owner + " owner_revision=2");
    require(db.sql(credential) == "DC24HADC2" && db.sql(identities) == "0");
    require(db.sql(state) == "active:2" && db.sql(unverified) == "1");
    f.stopped(shared);
    f.stopped(append(enroll("WebPanelOwner", proof), {"--share-webadmin-owner"}));
    require(db.sql(identities) == "0");

    const auto migration = read_file(source / "database/stage4/0007_shared_owner_hub_login.sql");
    const auto separator = migration.find("\n@@\n");
    require(separator != migration.npos, "Missing Stage IV SQL delimiter");
    db.sql("USE dc24h;\nDELIMITER //\n" + migration.substr(0, separator) + "//\nDELIMITER ;\n");
    const auto backfill = "USE dc24h;\n" + migration.substr(separator + 4) + ';';
    db.sql("UPDATE dc24h.dc24h_accounts SET status='disabled' WHERE id=" + owner);
    db.sql(backfill);
    require(db.sql(state) == "disabled:2");
    db.sql("UPDATE dc24h.dc24h_accounts SET revision=1,updated_at=created_at WHERE id=" + owner);
    db.sql(backfill);
    db.sql(backfill);
    require(db.sql(state) == "active:2" && db.sql(unverified) == "1" && db.sql(credential) == "DC24HADC2");
    db.sql("CALL dc24h.stage4_confirm_owner(" + owner + ",2,UNIX_TIMESTAMP() * 1000)");
    require(db.sql(state) == "active:3" && db.sql(unverified) == "0");
    const auto hub = db.sql("SELECT id FROM dc24h.dc24h_accounts WHERE name='OwnerCLISuccessor'");
    db.sql("INSERT INTO dc24h.dc24h_accounts(name,role,status,created_at,updated_at) "
           "SELECT 'WebOwnerSuccessor','administrator','active',created_at,updated_at FROM dc24h.dc24h_accounts WHERE id=" +
           owner + ';');
    const auto successor = db.sql("SELECT id FROM dc24h.dc24h_accounts WHERE name='WebOwnerSuccessor'");
    db.sql("INSERT INTO dc24h.dc24h_account_credentials(account_id,verifier,created_at) SELECT " +
           successor + ",verifier,created_at FROM dc24h.dc24h_account_credentials WHERE account_id=" + owner + ';');
    f.stopped({"--transfer", owner, "--revision", "3", "--to", successor, "--to-revision", "1",
               "--password-file", proof, "--target-password-file", proof});
    require(db.sql("SELECT CONCAT(role,':',status) FROM dc24h.dc24h_accounts WHERE id=" + owner) == "owner:active");
    require(db.sql("SELECT account_id FROM dc24h.dc24h_emails WHERE initial_owner=1") == owner);
    require(db.sql("SELECT COUNT(*) FROM dc24h.dc24h_accounts WHERE role='owner' AND status='active'") == "2");
    db.sql("INSERT INTO dc24h.dc24h_accounts(name,role,status,created_at,updated_at) "
           "SELECT 'HubOwnerCLINext','administrator','active',created_at,updated_at FROM dc24h.dc24h_accounts WHERE id=" +
           hub + ';');
    const auto hub_next = db.sql("SELECT id FROM dc24h.dc24h_accounts WHERE name='HubOwnerCLINext'");
    db.sql("INSERT INTO dc24h.dc24h_account_credentials(account_id,verifier,created_at) SELECT " +
           hub_next + ",verifier,created_at FROM dc24h.dc24h_account_credentials WHERE account_id=" + hub + ';');
    const auto hub_transfer = f.stopped({"--transfer", hub, "--revision", "2", "--to", hub_next, "--to-revision", "1",
                                         "--password-file", f.proof.string(), "--target-password-file", f.proof.string()}, true);
    contains(hub_transfer, "former_owner_id=" + hub);
    require(db.sql("SELECT CONCAT(role,':',status) FROM dc24h.dc24h_accounts WHERE id=" + hub) == "administrator:disabled");
    require(db.sql("SELECT CONCAT(role,':',status) FROM dc24h.dc24h_accounts WHERE id=" + hub_next) == "owner:active");
    require(db.sql("SELECT account_id FROM dc24h.dc24h_emails WHERE initial_owner=1") == owner);
    db.sql("UPDATE dc24h.dc24h_accounts SET role='administrator',status='disabled' WHERE id=" + hub_next);
    require(db.sql("SELECT COUNT(*) FROM dc24h.dc24h_accounts WHERE role='owner' AND status='active'") == "1");
    f.stopped({"--bootstrap", "SharedHubBypass", "--password-file", f.proof.string()});
    const auto shared_transfer = f.stopped({"--transfer", owner, "--revision", "3", "--to", successor, "--to-revision", "1",
                                            "--password-file", proof, "--target-password-file", proof}, true);
    contains(shared_transfer, "former_owner_id=" + owner);
    require(db.sql("SELECT CONCAT(role,':',status) FROM dc24h.dc24h_accounts WHERE id=" + owner) == "administrator:disabled");
    require(db.sql("SELECT CONCAT(role,':',status) FROM dc24h.dc24h_accounts WHERE id=" + successor) == "owner:active");
    require(db.sql("SELECT CONCAT(account_id,':',email) FROM dc24h.dc24h_emails WHERE initial_owner=1") ==
            successor + ":webowner@example.test");
    require(db.sql("SELECT COUNT(*) FROM dc24h.dc24h_accounts WHERE role='owner' AND status='active'") == "1");
    db.sql("DROP TABLE dc24h.dc24h_emails");
}

void enroll_pinger(const OwnerFixture& f, const std::string& owner) {
    const auto& db = f.database;
    db.sql("INSERT INTO dc24h.dc24h_accounts(name,role,status,created_at,updated_at) "
           "SELECT 'MonitorCLI','pinger','active',created_at,updated_at FROM dc24h.dc24h_accounts WHERE id=" + owner + ';');
    const auto pinger = db.sql("SELECT id FROM dc24h.dc24h_accounts WHERE name='MonitorCLI'");
    db.sql("INSERT INTO dc24h.dc24h_account_credentials(account_id,verifier,created_at) SELECT " +
           pinger + ",verifier,created_at FROM dc24h.dc24h_account_credentials WHERE account_id=" + owner + ';');
    const Arguments enroll{"--hub-enroll-pinger", "MonitorCLI", "--adc-key-file", f.key.string(),
                           "--password-file", f.proof.string(), "--adc-password-file", f.wrong.string()};
    auto invalid = enroll;
    invalid[1] = "OwnerCLISuccessor";
    f.stopped(invalid);
    contains(f.call(enroll, true), "pinger_id=" + pinger + " pinger_revision=1");
    require(db.sql("SELECT COUNT(*) FROM dc24h.dc24h_account_adc_credentials WHERE account_id=" + pinger) == "1");
    require(db.sql("SELECT COUNT(*) FROM dc24h.dc24h_schema_migrations") == "15");
}
} // namespace

void stage4_bootstrap_lost_commit(const OwnerFixture& f, const std::string& binary) {
    const auto& db = f.database;
    db.sql("CREATE TABLE dc24h.dc24h_emails (account_id BIGINT NOT NULL PRIMARY KEY,"
           "email VARCHAR(254) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,"
           "initial_owner TINYINT NULL UNIQUE,verified_at BIGINT NULL,"
           "FOREIGN KEY (account_id) REFERENCES dc24h.dc24h_accounts(id)) ENGINE=InnoDB");
    const auto proof = (db.directory.path / "lost-commit.password").string();
    const auto email = (db.directory.path / "lost-commit.email").string();
    write_private_file(proof, "WebAdmin Owner separate password 99!\n");
    write_private_file(email, "lostcommit@example.test\n");
    const auto proxy_config = db.directory.path / "lost-commit.ini";
    const auto proxy_socket = db.directory.path / "commit_ack.sock";
    write_private_file(proxy_config, "[database]\nenabled=on\nsocket=" + proxy_socket.string() +
                       "\nuser=dc24h\npassword_file=" + db.password_file.string() + "\ntimeout=2\n");
    const auto result = database_fault_command(
        {binary, "--config", proxy_config.string(), "--stage4-bootstrap", "LostCommitOwner",
         "--password-file", proof, "--email-file", email, "--confirm-stopped"},
        db.directory.path, db.socket, DatabaseFault::commit_ack);
    result.expect(3);
    contains(result.err, "Ownership outcome unknown; inspect storage before retrying");
    require(db.sql("SELECT CONCAT(name,':',role,':',status) FROM dc24h.dc24h_accounts WHERE name='LostCommitOwner'") ==
            "LostCommitOwner:owner:disabled");
    f.stopped({"--stage4-bootstrap", "LostCommitOwner", "--password-file", proof, "--email-file", email});
    db.sql("DROP TABLE dc24h.dc24h_emails");
}

void exercise_owner_cli(const std::string& binary, const fs::path& config, const MariaDb& database,
                        const fs::path& source) {
    const OwnerFixture fixture(binary, config, database);
    const auto owner = bootstrap_hub_owner(fixture);
    transfer_hub_owner(fixture, owner);
    shared_web_owner(fixture, source);
    enroll_pinger(fixture, owner);
    stage4_bootstrap_lost_commit(fixture, binary);
}
} // namespace process_test
