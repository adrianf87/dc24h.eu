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

struct Fixture {
    fs::path config;
    fs::path socket;
    std::string token;
    std::string actor;
    std::string target;
};

using Json = nlohmann::json;
using Form = std::map<std::string, std::string>;
using namespace std::chrono_literals;

constexpr std::string_view access_path = "/api/v1/admin/access";
constexpr std::string_view admin_path = "/api/v1/admin";
constexpr std::string_view accounts_path = "/api/v1/accounts";
constexpr std::string_view status_path = "/api/v1/status";
constexpr std::string_view configuration_path = "/api/v1/management/configuration";
constexpr std::string_view config_write_path = "/api/v1/management/configuration/write";
constexpr std::string_view config_restore_path = "/api/v1/management/configuration/restore";
constexpr std::string_view bans_path = "/api/v1/bans";
constexpr std::string_view audit_path = "/api/v1/audit";

struct Response {
    long status;
    Json body;
};

struct Session {
    std::string grant;
    std::string session;
    std::string csrf;
};

struct RequestOptions {
    bool authorized = true;
    bool use_grant = true;
    bool bind = true;
    bool wait_for_budget = true;
    std::optional<std::string> grant_header = {};
    std::optional<std::string> session_override = {};
    std::optional<std::string> csrf_override = {};
};

class HttpClient {
public:
    explicit HttpClient(const Fixture& fixture) : fixture_(fixture) {}

    Response get(std::string_view path, const RequestOptions& options = {}) const {
        return request("GET", path, {}, options);
    }

    Response post(std::string_view path, const Form& form, const RequestOptions& options = {}) const {
        if (options.wait_for_budget) {
            // The Unix API replenishes the POST budget once per second.
            std::this_thread::sleep_for(1050ms);
        }
        return request("POST", path, form, options);
    }

    Session session;

private:
    static size_t collect_body(char* data, size_t size, size_t count, void* context) noexcept {
        auto& body = *static_cast<std::string*>(context);
        const auto bytes = size * count;
        if (bytes > 1024 * 1024 - body.size()) {
            return 0;
        }
        try {
            body.append(data, bytes);
            return bytes;
        } catch (...) {
            return 0;
        }
    }

    static std::string escape(CURL* handle, const std::string& value) {
        const std::unique_ptr<char, decltype(&curl_free)> encoded(
            curl_easy_escape(handle, value.c_str(), static_cast<int>(value.size())), curl_free);
        require(encoded != nullptr, "Cannot encode form field");
        return encoded.get();
    }

    Response request(const char* method, std::string_view path, const Form& form,
                     const RequestOptions& options) const {
        const std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> curl(curl_easy_init(), curl_easy_cleanup);
        require(curl != nullptr, "Cannot initialize HTTP client");
        auto set = [&](CURLoption option, auto value) {
            require(curl_easy_setopt(curl.get(), option, value) == CURLE_OK, "Cannot configure HTTP client");
        };

        std::string encoded;
        for (const auto& [key, value] : form) {
            if (!encoded.empty()) {
                encoded += '&';
            }
            encoded += escape(curl.get(), key) + '=' + escape(curl.get(), value);
        }

        std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> headers(nullptr, curl_slist_free_all);
        auto add_header = [&](const std::string& value) {
            auto* next = curl_slist_append(headers.get(), value.c_str());
            require(next != nullptr, "Cannot append HTTP header");
            headers.release();
            headers.reset(next);
        };
        if (options.authorized) {
            add_header("Authorization: Bearer " + fixture_.token);
        }
        const auto grant = options.grant_header.value_or(options.authorized && options.use_grant ? session.grant : "");
        if (!grant.empty()) {
            add_header("X-DC24H-Admin-Grant: " + grant);
            if (path != access_path && options.bind) {
                add_header("X-DC24H-Session: " + options.session_override.value_or(session.session));
                add_header("X-DC24H-Csrf: " + options.csrf_override.value_or(session.csrf));
            }
        }

        const auto url = "http://localhost" + std::string(path);
        set(CURLOPT_URL, url.c_str());
        set(CURLOPT_UNIX_SOCKET_PATH, fixture_.socket.c_str());
        set(CURLOPT_PROXY, "");
        set(CURLOPT_HTTP_VERSION, static_cast<long>(CURL_HTTP_VERSION_1_1));
        set(CURLOPT_TIMEOUT_MS, 15000L);
        set(CURLOPT_NOSIGNAL, 1L);
        set(CURLOPT_CUSTOMREQUEST, method);
        if (std::string_view(method) == "POST") {
            add_header("Content-Type: application/x-www-form-urlencoded");
            set(CURLOPT_POSTFIELDSIZE, static_cast<long>(encoded.size()));
            set(CURLOPT_POSTFIELDS, encoded.c_str());
        }
        set(CURLOPT_HTTPHEADER, headers.get());
        std::string raw;
        set(CURLOPT_WRITEFUNCTION, collect_body);
        set(CURLOPT_WRITEDATA, &raw);
        const auto result = curl_easy_perform(curl.get());
        require(result == CURLE_OK, std::string(method) + " " + std::string(path) + ": " + curl_easy_strerror(result));

        require(raw.find(fixture_.token) == std::string::npos && raw.find(operator_password) == std::string::npos &&
                raw.find("verifier") == std::string::npos, "HTTP response exposed a credential");
        if (path != access_path) {
            for (const auto* secret : {&session.grant, &session.session, &session.csrf}) {
                require(secret->empty() || raw.find(*secret) == std::string::npos, "HTTP response exposed session material");
            }
        }
        long status = 0;
        require(curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &status) == CURLE_OK, "Missing HTTP status");
        auto json = Json::parse(raw, nullptr, false);
        require(!json.is_discarded(), std::string(method) + " " + std::string(path) + ": Invalid response JSON");
        return {status, std::move(json)};
    }

    const Fixture& fixture_;
};

std::string field(const Json& value, const char* key) {
    return value.at(key).get<std::string>();
}

bool is_hex(std::string_view value, std::size_t length) {
    return value.size() == length && value.find_first_not_of("0123456789abcdef") == std::string_view::npos;
}

void check_access(HttpClient& api, const std::string& actor) {
    for (const auto path : {status_path, std::string_view{"/api/v1/health"}}) {
        require(api.get(path, {.authorized = false}).status == 401);
        require(api.get(path, {.use_grant = false}).status == 200);
        require(api.get(path, {.grant_header = std::string(64, '0')}).status == 200);
    }
    require(api.get(accounts_path, {.authorized = false}).status == 401);
    require(api.get(admin_path, {.authorized = false}).body.at("error") == "unauthorized");
    require(api.get(status_path, {.use_grant = false, .grant_header = "ab"}).status == 400);
    require(api.get(admin_path).body.at("error") == "admin_grant_required");
    require(api.get(accounts_path).body.at("error") == "admin_grant_required");
    require(api.get(access_path).status == 405);
    require(api.post(access_path, {{"actor_id", actor}, {"proof", "not-the-password"}},
                     {.use_grant = false, .wait_for_budget = false}).status == 403);
    const Form credentials{{"actor_id", actor}, {"proof", operator_password}};
    const auto [code, access] = api.post(access_path, credentials, {.use_grant = false});
    require(code == 200 && access.at("expires_in") == 600 && access.at("actor").at("id") == actor);
    require(access.at("actor").at("role") == "administrator" && access.at("actor").at("status") == "active");
    const Session first{field(access, "grant"), field(access, "session"), field(access, "csrf")};
    require(is_hex(first.grant, 64) && is_hex(first.session, 32) && is_hex(first.csrf, 64) && first.csrf != first.grant);

    const auto& permissions = access.at("permissions");
    const auto permission = [&](const char* key) {
        return std::ranges::find_if(permissions, [&](const Json& item) { return item.at("key") == key; });
    };
    const auto configuration = permission("configuration.manage");
    const auto hub = permission("hub.manage");
    require(configuration != permissions.end() &&
            *configuration == Json{{"key", "configuration.manage"}, {"granted", true}, {"implemented", true}});
    require(hub != permissions.end() && *hub == Json{{"key", "hub.manage"}, {"granted", false}, {"implemented", true}});
    require(permissions.size() == 17 && access.at("routes").size() == 12);

    const auto [replaced_code, replacement] = api.post(access_path, credentials, {.use_grant = false});
    const Session second{field(replacement, "grant"), field(replacement, "session"), field(replacement, "csrf")};
    require(replaced_code == 200 && second.grant != first.grant && second.session != first.session && second.csrf != first.csrf);
    const auto replacement_json = replacement.dump();
    require(replacement_json.find(first.grant) == std::string::npos && replacement_json.find(first.csrf) == std::string::npos);
    api.session = first;
    require(api.get(admin_path).body.at("error") == "admin_grant_required");
    api.session = second;

    const Form invalid{{"x", "y"}};
    require(api.post(accounts_path, invalid, {.bind = false}).body.at("error") == "csrf_required");
    require(api.post(accounts_path, invalid, {.csrf_override = std::string(64, 'a')}).body.at("error") == "csrf_required");
    require(api.post(accounts_path, invalid, {.csrf_override = "zz"}).status == 400);
    const auto unbound = api.get(accounts_path, {.bind = false});
    require(unbound.body.at("error") == "csrf_required" && unbound.body.dump().find("WebAdmin") == std::string::npos);
    require(api.get(accounts_path, {.session_override = std::string(32, 'a')}).body.at("error") == "csrf_required");
    require(api.get(admin_path, {.csrf_override = "zz"}).status == 400);
    require(api.get(admin_path).status == 200);
}

void check_maintenance(HttpClient& api) {
    constexpr std::string_view start = "/api/v1/management/hub/start";
    constexpr std::string_view status = "/api/v1/management/hub/status";
    require(api.post(start, {{"confirm", "START"}}, {.authorized = false}).status == 401);
    require(api.post(start, {{"confirm", "START"}}).status == 403);
    require(api.get(status).status == 403);
    require(api.get(status, {.authorized = false}).status == 401);
    require(api.post(status, {{"confirm", "STATUS"}}).status == 403);
    const auto other_status = api.get("/api/v1/management/hub/status?unit=other.service").status;
    require(other_status == 403 || other_status == 404);
    require(api.post("/api/v1/management/hub/restart", {{"confirm", "RESTART"}}).status == 403);
    const auto other_stop = api.post("/api/v1/management/hub/stop?unit=other.service", {{"confirm", "STOP"}}).status;
    require(other_stop == 403 || other_stop == 404);

    const auto [core_code, core] = api.get(admin_path);
    require(core_code == 200 && core.at("maintenance") == true);
    const std::vector<bool> expected{true, true, true, true, true, true, false, false, true, true};
    std::vector<bool> available;
    for (const auto& action : core.at("actions")) {
        available.push_back(action.at("available").get<bool>());
    }
    require(available == expected);
    require(std::ranges::all_of(core.at("statistics"), [](const Json& value) { return value == "0"; }));

    require(api.post("/api/v1/accounts/owner", {{"password", operator_password}}).status == 400);
    require(api.get(status_path, {.use_grant = false}).body.at("server").at("core_running") == false);
    const auto policy = api.get(status_path).body.at("configuration");
    require(policy.at("mode") == "maintenance" && policy.at("authentication").at("enabled") == false);
    require(policy.at("database").at("enabled") == true && policy.at("restart_required") == true);
}

void check_configuration(HttpClient& api, const std::filesystem::path& path) {
    using std::filesystem::perms;
    constexpr auto private_file = perms::owner_read | perms::owner_write;
    const auto initial_bytes = read_file(path);
    const auto [code, view] = api.get(configuration_path);
    require(code == 200 && view.at("maintenance") == true && view.at("read_only") == true);
    require(view.at("schema") == 2 && view.at("can_disable_idle_timeout") == false);
    const auto revision = field(view, "revision");
    const std::string next_limit = view.at("saved").at("network_max_connections") == "301" ? "302" : "301";
    const Form update{{"revision", revision}, {"network_max_connections", next_limit}};
    require(api.post(config_write_path, update, {.authorized = false}).status == 401);
    require(api.post(config_write_path, update, {.bind = false}).body.at("error") == "csrf_required");
    const auto invalid = api.post(config_write_path, {{"revision", revision}, {"network_max_connections", "0"}});
    require(invalid.status == 422 && invalid.body == Json{{"error", "invalid_configuration"}});
    require(read_file(path) == initial_bytes);

    const auto [saved_code, saved] = api.post(config_write_path, update);
    require(saved_code == 200 && saved.at("written") == true && saved.at("restart_required") == true);
    const auto saved_revision = field(saved, "revision");
    require(saved_revision != revision && saved.at("backup_available") == true);
    const auto backup = path.string() + ".dc24h.bak";
    require(read_file(backup) == initial_bytes && std::filesystem::status(backup).permissions() == private_file);
    require(api.get(configuration_path).body.at("saved").at("network_max_connections") == next_limit);
    require(api.post(config_write_path, {{"revision", revision}, {"network_max_connections", "400"}}).status == 409);
    require(api.post(config_restore_path, {{"revision", revision}}).status == 409);
    const auto [restored_code, restored] = api.post(config_restore_path, {{"revision", saved_revision}});
    require(restored_code == 200 && restored.at("written") == true && restored.at("revision") == revision);
    require(read_file(path) == initial_bytes);
    const auto undo = path.string() + ".dc24h.undo";
    require(std::filesystem::status(undo).permissions() == private_file && read_file(undo).find(next_limit) != std::string::npos);
}

void check_accounts(HttpClient& api, const Fixture& fixture) {
    const auto [page_code, page] = api.get("/api/v1/accounts?after=0");
    require(page_code == 200 && page.at("maintenance") == true && page.at("accounts").size() == 2);
    const auto [staff_code, staff] = api.get("/api/v1/accounts?staff_after=0");
    require(staff_code == 200 && staff.at("staff_only") == true && staff.at("accounts").size() == 1);
    require(staff.at("accounts").at(0).at("id") == fixture.actor);
    require(api.get("/api/v1/accounts?staff_after=00").status == 400);

    const auto target_path = std::string(accounts_path) + "/" + fixture.target;
    const auto current = api.get(target_path).body.at("account");
    require(current.at("status") == "active");
    Form payload{{"actor_id", fixture.actor}, {"proof", operator_password}, {"revision", "1"}};
    require(api.post(target_path + "/disable", payload).status == 409);
    payload["revision"] = field(current, "revision");
    const auto [disabled_code, disabled] = api.post(target_path + "/disable", payload);
    require(disabled_code == 200 && disabled.at("account").at("status") == "disabled");

    const Form new_account{{"actor_id", fixture.actor}, {"proof", operator_password},
                           {"name", "WebCreated"}, {"password", created_password}};
    require(api.post(accounts_path, new_account).status == 200);
    require(api.post(accounts_path, new_account).status == 409);

    payload["revision"] = field(disabled.at("account"), "revision");
    payload["password"] = replacement_password;
    const auto [reset_code, reset] = api.post(target_path + "/reset", payload);
    require(reset_code == 200 && reset.at("account").at("status") == "disabled");

    payload.erase("password");
    payload["revision"] = field(reset.at("account"), "revision");
    const auto [active_code, active] = api.post(target_path + "/activate", payload);
    require(active_code == 200 && active.at("account").at("status") == "active");
    const Form own_password{{"proof", replacement_password}, {"password", final_password},
                            {"revision", field(active.at("account"), "revision")}};
    require(api.post(target_path + "/password", own_password).status == 403);
    const auto admin_session = api.session;
    const auto proved = api.post(access_path, {{"actor_id", fixture.target}, {"proof", replacement_password}},
                                 {.use_grant = false});
    require(proved.status == 200);
    api.session = {field(proved.body, "grant"), field(proved.body, "session"), field(proved.body, "csrf")};
    require(api.post(target_path + "/password", own_password).status == 200);
    api.session = admin_session;

    payload["revision"] = field(api.get(target_path).body.at("account"), "revision");
    payload["role"] = "vip";
    const auto [role_code, role] = api.post(target_path + "/role", payload);
    require(role_code == 200 && role.at("account").at("role") == "vip" && role.at("account").at("status") == "active");
    payload["revision"] = field(role.at("account"), "revision");
    payload["role"] = "owner";
    require(api.post(target_path + "/role", payload).status == 403);
    payload["role"] = "guest";
    require(api.post(target_path + "/role", payload).status == 403);
    require(api.post(std::string(accounts_path) + "/" + fixture.actor + "/disable",
                     {{"actor_id", fixture.actor}, {"proof", operator_password},
                      {"revision", field(page.at("accounts").at(0), "revision")}}).status == 403);
}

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

void check_ban_pagination(HttpClient& api, const Fixture& fixture, const MariaDb& database) {
    const auto insert = [&](int suffix) {
        database.sql("INSERT INTO dc24h.dc24h_bans(kind,subject,reason,created_at,created_by,revision) VALUES "
                     "('ip','198.51.100." + std::to_string(suffix) + "','Pagination fixture',1," + fixture.actor + ",1)");
    };
    for (int suffix = 1; suffix <= 16; ++suffix) {
        insert(suffix);
    }
    const auto full = api.get("/api/v1/bans?state=permanent");
    require(full.status == 200 && full.body.at("bans").size() == 16 && full.body.at("next_after").is_null());

    insert(17);
    const auto first = api.get("/api/v1/bans?state=permanent");
    require(first.status == 200 && first.body.at("bans") == full.body.at("bans"));
    const auto next = field(first.body, "next_after");
    require(next == field(first.body.at("bans").back(), "id"));
    const auto last = api.get("/api/v1/bans?after=" + next + "&state=permanent");
    require(last.status == 200 && last.body.at("bans").size() == 1 && last.body.at("next_after").is_null() &&
            last.body.at("bans").front().at("subject") == "198.51.100.17");
}

void check_stage4_ban_retries(const HttpClient& api, const std::string& session) {
    constexpr std::string_view path = "/api/v1/stage4/admin";
    auto entries = Json::array();
    for (int index = 0; index < 5; ++index) {
        std::string subject(39, 'A');
        subject.front() = static_cast<char>('B' + index);
        entries.push_back({{"kind", "cid"}, {"subject", subject}, {"reason", std::string(256, '"')},
            {"expiry", "duration:3600"}});
    }
    Form preview{{"operation", "bans.batch.preview"}, {"session_digest", session}, {"entries", entries.dump()}};
    const auto ready = api.post(path, preview);
    require(ready.status == 200 && ready.body.at("rows").size() == 5, "Full-size ban preview failed");
    for (const auto& item : ready.body.at("rows")) { require(item.at("state") == "ready"); }

    entries.at(0)["expiry"] = "duration:31536001";
    preview["entries"] = entries.dump();
    const auto mixed = api.post(path, preview);
    require(mixed.status == 200 && mixed.body.at("rows").at(0).at("state") == "invalid" &&
            mixed.body.at("rows").at(1).at("state") == "ready", "Ban preview did not preserve valid entries");

    using Clock = std::chrono::system_clock;
    const auto expires = std::chrono::floor<std::chrono::seconds>(Clock::now()) + 5s;
    const auto end = "until:" + std::to_string(expires.time_since_epoch().count());
    for (auto& entry : entries) { entry["expiry"] = end; }
    const std::string id = "27e11f87-28c3-4018-ace8-04da769de296";
    const Form batch{{"operation", "bans.batch"}, {"session_digest", session}, {"operation_id", id},
        {"entries", entries.dump()}};
    const auto saved = api.post(path, batch);
    require(saved.status == 200 && saved.body.at("bans").size() == 5, "Full-size ban batch failed");
    Form plan{{"operation", "bans.plan.submit"}, {"session_digest", session},
        {"operation_id", "afa03fc0-2fb3-41cb-8a64-52ad0189c5eb"}, {"starts_at", "0"}, {"expiry", end},
        {"kind", "cid"}, {"subject", "H" + std::string(38, 'A')}, {"reason", "Plan receipt fixture"}};
    const auto pending = api.post(path, plan);
    require(pending.status == 200 && pending.body.at("state") == "pending", "Ban plan was not saved");
    std::this_thread::sleep_until(expires + 100ms);
    const auto replay = api.post(path, batch);
    require(replay.status == 200 && replay.body.at("bans") == saved.body.at("bans"),
        "Replaying an expired ban batch lost its receipt");
    const auto receipt = api.post(path, {{"operation", "bans.batch.result"}, {"session_digest", session},
        {"operation_id", id}});
    require(receipt.status == 200 && receipt.body.at("bans") == saved.body.at("bans"));
    const auto plan_replay = api.post(path, plan);
    require(plan_replay.status == 200 && plan_replay.body.at("id") == pending.body.at("id"),
        "Replaying an expired ban plan lost its receipt");
    plan["reason"] = "Different plan";
    const auto conflict = api.post(path, plan);
    require(conflict.status == 409 && conflict.body.at("error") == "operation_conflict");
    plan["operation_id"] = "947e817b-ed8c-4363-a7c9-8682e51a6dec";
    require(api.post(path, plan).status == 400, "A new ban plan accepted a past end time");
}

std::int64_t ban_observed_at(const Json& response, std::int64_t event_time) {
    const auto& value = response.at("observed_at");
    require(value.is_number_integer(), "Stage IV ban observed_at must be an integer");
    const auto observed = value.get<std::int64_t>();
    require(observed >= event_time, "Stage IV ban observation precedes its event (observed " +
        std::to_string(observed) + ", event " + std::to_string(event_time) + ")");
    return observed;
}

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
