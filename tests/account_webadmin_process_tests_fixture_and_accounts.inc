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
