#include "database_fault_proxy.hpp"
#include "process_test_support.hpp"

#include <curl/curl.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <regex>
#include <thread>
#include <utility>
#include <vector>

namespace {
using namespace process_test;

inline constexpr char operator_password[] = "WebAdmin operator password!";
inline constexpr char created_password[] = "Created account password!";
inline constexpr char replacement_password[] = "Replacement account password!";
inline constexpr char final_password[] = "Final account password!";

#include "account_webadmin_process_tests_fixture_and_accounts.inc"

void check_bans(HttpClient& api, const Fixture& fixture) {
    const auto [created_code, created] = api.post(bans_path, {
        {"actor_id", fixture.actor}, {"proof", operator_password}, {"kind", "account"},
        {"subject", fixture.target}, {"reason", "Private account ban"}, {"expires_at", ""},
    });
    require(created_code == 200 && created.at("restart_required") == false &&
            created.at("ban").at("subject") == fixture.target);
    const auto [list_code, list] = api.get("/api/v1/bans?after=0");
    require(list_code == 200 && list.at("bans").size() == 1 &&
            list.at("maintenance") == true && list.at("restart_required") == false);
    require(api.get(bans_path, {.authorized = false}).status == 401);

    const auto& ban = created.at("ban");
    const auto revoke_path = std::string(bans_path) + "/" + field(ban, "id") + "/revoke";
    const Form revoke{{"actor_id", fixture.actor}, {"proof", operator_password}, {"revision", field(ban, "revision")}};
    const auto [revoked_code, revoked] = api.post(revoke_path, revoke);
    require(revoked_code == 200 && !revoked.at("ban").at("revoked_at").is_null() &&
            revoked.at("ban").at("revision") == "2");
    require(api.post(revoke_path, revoke).status == 409);

    const Form timed{{"actor_id", fixture.actor}, {"proof", operator_password}, {"kind", "ip"},
                     {"subject", "192.0.2.201"}, {"reason", "Temporary HTTP"}, {"duration_seconds", "3"}};
    const auto [timed_code, temporary] = api.post(bans_path, timed);
    require(timed_code == 200);
    const auto& record = temporary.at("ban");
    const auto now = std::chrono::duration<double>(std::chrono::system_clock::now().time_since_epoch()).count();
    require(record.at("expires_at") == record.at("created_at").get<long long>() + 3 &&
            std::abs(temporary.at("observed_at").get<double>() - now) < 3);
    const auto [active_code, active] = api.get("/api/v1/bans?after=0&state=temporary");
    require(active_code == 200 && active.at("bans") == Json::array({record}) && active.at("observed_at").is_number_integer());
    require(api.get("/api/v1/bans?state=permanent").body.at("bans") == Json::array());
    for (const auto* query : {"?state=invalid", "?after=00&state=active",
                              "?after=0&state=active&state=expired", "?after=0&", "?state="}) {
        require(api.get(std::string(bans_path) + query).status == 400);
    }
    for (const auto* duration : {"0", "01", "31536001", "-1", "9223372036854775807"}) {
        auto invalid = timed;
        invalid["duration_seconds"] = duration;
        require(api.post(bans_path, invalid).status == 400);
    }
    auto conflicting = timed;
    conflicting["expires_at"] = "";
    require(api.post(bans_path, conflicting).status == 400);
    const auto [expired_code, expired] = api.get("/api/v1/bans?after=0&state=expired");
    require(expired_code == 200 && expired.at("observed_at") >= record.at("expires_at") &&
            expired.at("bans") == Json::array({record}));
    require(api.get("/api/v1/bans?state=active").body.at("bans") == Json::array());
    require(api.get("/api/v1/bans?state=revoked").body.at("bans") == Json::array({revoked.at("ban")}));
}

#include "account_webadmin_process_tests_ban_pagination.inc"

void check_stage4_ban_times(const Fixture& fixture, const char* executable, const MariaDb& database,
                            const std::string& verified, const std::string& revision) {
    const auto session = random_token();
    database.sql("CREATE TABLE dc24h.dc24h_sessions (token BINARY(32) NOT NULL PRIMARY KEY,"
                 "account_id BIGINT NOT NULL,revision BIGINT NOT NULL,seen_at BIGINT NOT NULL,"
                 "expires_at BIGINT NOT NULL) ENGINE=InnoDB");
    database.sql("INSERT INTO dc24h.dc24h_emails(account_id,email,verified_at) VALUES (" + fixture.actor +
                 ",'webactor@example.test'," + verified + ")");
    database.sql("INSERT INTO dc24h.dc24h_sessions(token,account_id,revision,seen_at,expires_at) VALUES (UNHEX('" +
                 session + "')," + fixture.actor + "," + revision + "," + verified + "," + verified + "+900000)");

    Child authority({executable, "--config", fixture.config.string(), "--stage4-serving"},
                    database.directory.path / "stage4-authority.log");
    const auto deadline = std::chrono::steady_clock::now() + 10s;
    while (!fs::is_socket(fixture.socket)) {
        require(!authority.poll() && std::chrono::steady_clock::now() < deadline,
                "Stage IV account authority did not open its socket");
        std::this_thread::sleep_for(20ms);
    }

    const HttpClient api(fixture);
    constexpr std::string_view path = "/api/v1/stage4/admin";
    const std::string operation_id = "cca82b00-b2d0-41bd-b36a-94cc645ad373";
    Form draft{{"operation", "bans.create"}, {"session_digest", session}, {"operation_id", operation_id},
        {"kind", "ip"}, {"subject", "192.0.2.202"}, {"reason", "Stage IV temporary fixture"}, {"expiry", "duration:3600"}};
    const auto [create_status, created] = api.post(path, draft);
    require(create_status == 200, "Stage IV ban creation failed");
    const auto& ban = created.at("ban");
    require(ban.at("created_at").is_number_integer() && ban.at("expires_at").is_number_integer(),
        "Stage IV ban creation and expiry timestamps must be integers");
    const auto created_at = ban.at("created_at").get<std::int64_t>();
    const auto expires_at = ban.at("expires_at").get<std::int64_t>();
    require(expires_at == created_at + 3600, "Stage IV ban expiry must be one hour after creation");
    ban_observed_at(created, created_at);
    const auto replay = api.post(path, draft);
    require(replay.status == 200 && replay.body.at("ban") == ban);
    const Form receipt_request{{"operation", "bans.operation"}, {"session_digest", session}, {"operation_id", operation_id}};
    const auto receipt = api.post(path, receipt_request);
    require(receipt.status == 200 && receipt.body.at("ban") == ban);

    // Reproduce the ordering after a backward clock step without changing the host clock.
    const auto future = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now())
        .time_since_epoch().count() + 300;
    const auto where_ban = " WHERE id=" + field(ban, "id");
    const auto set_lifetime = [&](std::int64_t start, std::int64_t end) {
        database.sql("UPDATE dc24h.dc24h_bans SET created_at=" + std::to_string(start) +
            ",expires_at=" + std::to_string(end) + where_ban);
    };
    set_lifetime(future, future + 3600);
    const auto future_create = api.post(path, receipt_request);
    require(future_create.status == 200 && future_create.body.at("ban").at("created_at") == future,
        "Stage IV receipt did not return the future fixture creation time");
    require(ban_observed_at(future_create.body, future) == future,
        "Stage IV receipt observation must use the creation floor when the wall clock is earlier");
    set_lifetime(created_at, expires_at);

    draft["reason"] = "Different Stage IV decision";
    const auto conflict = api.post(path, draft);
    require(conflict.status == 409 && conflict.body.at("error") == "operation_conflict");
    const auto [revoke_status, revoked] = api.post(path, {{"operation", "bans.revoke"}, {"session_digest", session},
        {"id", field(ban, "id")}, {"revision", field(ban, "revision")}});
    require(revoke_status == 200, "Stage IV ban revocation failed");
    const auto& revocation = revoked.at("ban").at("revoked_at");
    require(revocation.is_number_integer(), "Stage IV ban revocation timestamp must be an integer");
    const auto revoked_at = revocation.get<std::int64_t>();
    ban_observed_at(revoked, revoked_at);

    database.sql("UPDATE dc24h.dc24h_bans SET revoked_at=" + std::to_string(future) + where_ban);
    const auto future_revoke = api.post(path, receipt_request);
    require(future_revoke.status == 200 && future_revoke.body.at("ban").at("revoked_at") == future,
        "Stage IV receipt did not return the future fixture revocation time");
    require(ban_observed_at(future_revoke.body, future) == future,
        "Stage IV receipt observation must use the revocation floor when the wall clock is earlier");
    database.sql("UPDATE dc24h.dc24h_bans SET revoked_at=" + std::to_string(revoked_at) + where_ban);

    check_stage4_ban_retries(api, session);

    authority.stop("Stage IV account authority");
    database.sql("DROP TABLE dc24h.dc24h_sessions");
}

void check_audit(HttpClient& api, const Fixture& fixture) {
    require(api.get(audit_path).status == 405);
    Form query{{"actor_id", fixture.actor}, {"proof", operator_password}, {"after", "0"}};
    auto history = api.post(audit_path, query);
    require(history.status == 200 && history.body.at("maintenance") == true && history.body.at("restart_required") == true);
    Json events = history.body.at("events");
    while (!history.body.at("next_after").is_null()) {
        const auto next = field(history.body, "next_after");
        require(next != query.at("after"), "Audit cursor did not advance");
        query["after"] = next;
        history = api.post(audit_path, query);
        require(history.status == 200);
        const auto& page = history.body.at("events");
        events.insert(events.end(), page.begin(), page.end());
    }
    for (const auto* action : {"accounts.create", "bans.create", "bans.revoke", "configuration.write",
                               "configuration.restore"}) {
        require(std::ranges::any_of(events, [&](const Json& event) { return event.at("action") == action; }));
    }

    std::vector<Json> service_events;
    for (const auto& event : events) {
        const auto& kind = event.at("target_kind");
        if (kind == "service") {
            service_events.push_back(event);
        } else if (kind != "configuration") {
            require(event.at("outcome") == "succeeded");
        }
    }
    require(service_events.size() == 1 && service_events.front().at("action") == "hub.start" &&
            service_events.front().at("outcome") == "failed");
    for (const auto* outcome : {"failed", "succeeded"}) {
        require(std::ranges::any_of(events, [&](const Json& event) {
            return event.at("action") == "configuration.restore" && event.at("outcome") == outcome;
        }));
    }
    const auto audit_json = events.dump();
    for (const auto* secret : {operator_password, "Private account ban", "Temporary HTTP"}) {
        require(audit_json.find(secret) == std::string::npos, "Audit response exposed private data");
    }
    require(api.post(audit_path, {{"actor_id", fixture.target}, {"proof", operator_password}, {"after", "0"}}).status == 403);
    require(api.post(audit_path, {{"actor_id", fixture.actor}, {"proof", operator_password}, {"after", "00"}}).status == 400);
    const auto before = api.get(admin_path).body.at("statistics");
    require(std::stoi(field(before, "attempts")) > 0 && std::stoi(field(before, "succeeded")) >= 6 &&
            std::stoi(field(before, "refused")) >= 4);
    require(api.post(admin_path, {{"actor_id", fixture.actor}, {"proof", operator_password}}).status == 405);
    require(api.post(accounts_path, {{"x", "y"}}, {.wait_for_budget = false}).status == 429);
    require(api.get(admin_path).body.at("statistics") == before);
}


void exercise(const Fixture& fixture, const MariaDb& database) {
    HttpClient api(fixture);
    check_access(api, fixture.actor);
    check_maintenance(api);
    check_configuration(api, fixture.config);
    check_accounts(api, fixture);
    check_bans(api, fixture);
    check_audit(api, fixture);
    check_ban_pagination(api, fixture, database);
}

void run(char** args) {
    require(curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK, "Cannot initialize libcurl");
    struct CurlCleanup {
        ~CurlCleanup() { curl_global_cleanup(); }
    } cleanup;
    MariaDb database({args[4], args[5], args[6], args[7]});
    const auto& folder = database.directory.path;
    const auto tool_log = folder / "command.log";
    const auto hub_log = folder / "maintenance.log";
    Fixture fixture{folder / "hub.ini", folder / "admin.sock", random_token(), {}, {}};
    write_private_file(folder / "admin.token", fixture.token + "\n");
    write_private_file(fixture.config,
                       "[general]\nlanguage=us\n[network]\nlisten=127.0.0.1:0\n" + database.config() +
                       "[api]\nenabled=on\nsocket=" + fixture.socket.string() + "\ntoken_file=admin.token\n");
    run_command({args[1], "--config", fixture.config.string(), "--migrate-database"}, tool_log, "Hub database migration");
    run_command({args[3], database.socket.string(), database.password_file.string()}, tool_log, "Account fixture seeding", 90s);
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
    exercise(fixture, database);
    hub.stop("Maintenance API");
    require(!fs::exists(fixture.socket), "Maintenance API left its Unix socket behind");
    const auto logs = read_file(hub_log);
    require(logs.find("Network listening") == std::string::npos && logs.find("ADCS listening") == std::string::npos,
            "Maintenance process opened ADC or ADCS listeners");
    for (const std::string_view secret :
         std::array<std::string_view, 5>{fixture.token, operator_password, created_password, replacement_password, final_password}) {
        require(logs.find(secret) == std::string::npos, "Maintenance logs exposed a credential");
    }
    database.sql("CREATE TABLE dc24h.dc24h_emails (account_id BIGINT NOT NULL PRIMARY KEY,"
                 "email VARCHAR(254) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,"
                 "initial_owner TINYINT NULL UNIQUE,verified_at BIGINT NULL,"
                 "FOREIGN KEY (account_id) REFERENCES dc24h.dc24h_accounts(id)) ENGINE=InnoDB");
    database.sql("CREATE TABLE dc24h.dc24h_password_resets ("
                 "token BINARY(32) NOT NULL PRIMARY KEY,account_id BIGINT NOT NULL,revision BIGINT NOT NULL,"
                 "mailbox_digest BINARY(32) NOT NULL,verified_at BIGINT NOT NULL,created_at BIGINT NOT NULL,"
                 "expires_at BIGINT NOT NULL,delivered BOOLEAN NOT NULL DEFAULT FALSE,"
                 "FOREIGN KEY (account_id) REFERENCES dc24h.dc24h_accounts(id)) ENGINE=InnoDB");
    const auto verified = database.sql("SELECT CAST(UNIX_TIMESTAMP(NOW(3))*1000 AS UNSIGNED)");
    database.sql("UPDATE dc24h.dc24h_accounts SET status='active' WHERE id=" + fixture.target);
    database.sql("INSERT INTO dc24h.dc24h_emails(account_id,email,verified_at) VALUES (" + fixture.target +
                 ",'webtarget@example.test'," + verified + ")");
    const auto revision = database.sql("SELECT revision FROM dc24h.dc24h_accounts WHERE id=" + fixture.target);
    database.sql("INSERT INTO dc24h.dc24h_password_resets(token,account_id,revision,mailbox_digest,verified_at,created_at,expires_at,delivered) "
                 "VALUES (UNHEX(SHA2('" + std::string(64, 'a') + "',256))," + fixture.target + "," + revision +
                 ",UNHEX(SHA2('webtarget@example.test',256))," + verified + "," + verified + "," +
                 std::to_string(std::stoull(verified) + 900000) + ",TRUE)");
    database_fault_case(args[3], folder, database.socket, database.password_file, DatabaseFault::commit_ack,
                        {"recover", fixture.target, revision});
    require(database.sql("SELECT revision FROM dc24h.dc24h_accounts WHERE id=" + fixture.target) != revision,
            "Lost recover acknowledgement did not leave the committed password change");
    const auto actor_revision = database.sql("SELECT revision FROM dc24h.dc24h_accounts WHERE id=" + fixture.actor);
    check_stage4_ban_times(fixture, args[2], database, verified, actor_revision);
    database_fault_case(args[3], folder, database.socket, database.password_file, DatabaseFault::commit_ack,
                        {"change", fixture.actor, actor_revision});
    require(database.sql("SELECT revision FROM dc24h.dc24h_accounts WHERE id=" + fixture.actor) != actor_revision,
            "Lost change acknowledgement did not leave the committed password change");
    database.sql("DROP TABLE dc24h.dc24h_password_resets");
    database.sql("DROP TABLE dc24h.dc24h_emails");
    database.stop();
}
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 8, "Expected three test binaries and four MariaDB tools");
        run(argv);
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
