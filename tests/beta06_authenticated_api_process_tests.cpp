#include "beta_recovery_support.hpp"
#include "beta_private_files.hpp"
#include "beta06_auth_gate.hpp"
#include "apache_https_fixture.hpp"
#include "api_support.hpp"

#include <curl/curl.h>
#include <openssl/hmac.h>

#include <cmath>
#include <csignal>
#include <fstream>
#include <future>
#include <iomanip>
#include <regex>
#include <sstream>
#include <thread>
#include <unistd.h>

namespace beta_test {
namespace {

using Clock = std::chrono::steady_clock;
constexpr auto spacing = 2200ms;
constexpr int requests = 24;
constexpr int concurrency = 2;
constexpr int max_p99 = 2000;
constexpr auto seed = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
constexpr auto password = "WebAdmin operator password!";

std::int64_t unix_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

std::int64_t otp_step() { return unix_ms() / 30000; }

std::string code_now() {
    constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    std::string key;
    unsigned bits = 0;
    unsigned count = 0;
    for (const char digit : std::string_view(seed)) {
        bits = (bits << 5) | static_cast<unsigned>(alphabet.find(digit));
        count += 5;
        if (count >= 8) {
            count -= 8;
            key += static_cast<char>((bits >> count) & 255U);
        }
    }
    std::array<unsigned char, 8> message{};
    auto step = static_cast<std::uint64_t>(otp_step());
    for (auto i = message.rbegin(); i != message.rend(); ++i, step >>= 8) {
        *i = static_cast<unsigned char>(step & 255U);
    }
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned length = 0;
    require(HMAC(EVP_sha1(), key.data(), static_cast<int>(key.size()), message.data(), message.size(),
                 digest.data(), &length) && length == 20, "Cannot generate synthetic TOTP");
    const unsigned offset = digest[length - 1] & 15U;
    const unsigned value = (static_cast<unsigned>(digest[offset] & 127U) << 24) |
        (static_cast<unsigned>(digest[offset + 1]) << 16) | (static_cast<unsigned>(digest[offset + 2]) << 8) |
        digest[offset + 3];
    std::ostringstream result;
    result << std::setfill('0') << std::setw(6) << value % 1000000;
    return result.str();
}

void wait_fresh_step(std::int64_t previous) {
    const auto deadline = Clock::now() + 35s;
    while (otp_step() <= previous) {
        require(Clock::now() < deadline, "Fresh TOTP window did not arrive");
        std::this_thread::sleep_for(250ms);
    }
}

fs::path gateway_directory(const fs::path& root, const fs::path& temporary, const fs::path& historical) {
    const auto live = root / "webadmin";
    require(fs::is_directory(live / "node_modules/tsx"), "Installed Node gateway dependencies required");
    if (historical.empty()) {
        return live;
    }
    verify_checkout(historical);
    constexpr std::array historical_parsers{
        std::pair{"status.ts", "7bd1abc9c38d8f9f62f990fa0aec12c6f992bfab"},
        std::pair{"access.ts", "4d4e16ddd76a34a68934f468e648fc572eeaf193"},
        std::pair{"management.ts", "04e21be677a9cf724ab4428e0aaf7ce6e88fc47d"},
        std::pair{"roles.ts", "d2f9633c5274bd35441cb84319f12c6e2e9d51fc"},
        std::pair{"dashboard.ts", "6cc33927779499f818ad7f81f60f93953cd26785"},
        std::pair{"mute.ts", "67a489e0a35188debda297e83d439aa90978b7b6"},
        std::pair{"kick.ts", "5842501a332eb60952a44472285504fcaed32840"},
        std::pair{"transfer-status.ts", "5149028f891530ecb74e1bbdf57bf7487703eba4"},
        std::pair{"search-status.ts", "7004ab066435eb01e58f8b541a46b21792141221"},
        std::pair{"configuration.ts", "c5004a4c88fcb5460890bd1bcff6a71d1b5d905c"},
        std::pair{"moderation.ts", "d93b76ab72cd4329a49d3e8b485c8f1dcd18ac3b"}};
    const auto fixture = temporary / "historical-identity-gateway";
    private_directory(fixture);
    for (const auto& entry : fs::directory_iterator(live)) {
        const auto name = entry.path().filename();
        if (name != "node_modules" && name != "dist" && name != "coverage" && name != "test-results" &&
            name != "playwright-report") {
            fs::copy(entry.path(), fixture / name, fs::copy_options::recursive | fs::copy_options::copy_symlinks);
        }
    }
    const auto parsers = fixture / "src/lib/beta05";
    private_directory(parsers);
    for (const auto& [name, blob] : historical_parsers) {
        const auto old = historical / "webadmin/src/lib" / name;
        require(fs::is_regular_file(fs::symlink_status(old)) &&
                trim(checked({"git", "-C", historical.string(), "hash-object", old.string()}, 10s)) == blob,
                "Historical gateway parser differs from immutable source");
        write_private_file(parsers / name, read_file(old));
    }
    // The rollback gateway exercises the historical wire parsers while
    // shared transports load their current status contract and limits.
    const auto gateway = fixture / "server/remote-gateway.ts";
    auto source = read_file(gateway);
    for (const auto* name : {"status.ts", "access.ts", "management.ts"}) {
        const auto current = std::string("\"../src/lib/") + name + '"';
        const auto position = source.find(current);
        require(position != source.npos && source.find(current, position + current.size()) == source.npos,
                "Expected one wire parser import in the test gateway");
        source.replace(position, current.size(), std::string("\"../src/lib/beta05/") + name + '"');
    }
    write_private_file(gateway, source);
    fs::create_directory_symlink(fs::canonical(live / "node_modules"), fixture / "node_modules");
    return fixture;
}

void wait_tcp(unsigned port, Session& process) {
    const auto deadline = Clock::now() + 20s;
    while (Clock::now() < deadline && !process.child().poll()) {
        try {
            (void)connect_ipv4_loopback(port, 1s);
            return;
        } catch (const std::runtime_error&) {
            std::this_thread::sleep_for(50ms);
        }
    }
    throw std::runtime_error("Disposable Node gateway readiness failed");
}

void wait_api(const ApiCredentials& api, Session& process, bool serving) {
    const auto deadline = Clock::now() + 15s;
    while (Clock::now() < deadline && !process.child().poll()) {
        if (fs::is_socket(api.endpoint)) {
            try {
                if (fetch_status(api.endpoint, api.token).at("server").at("core_running") == serving) {
                    return;
                }
            } catch (const std::system_error&) {
            }
        }
        std::this_thread::sleep_for(50ms);
    }
    throw std::runtime_error("Disposable API failed to reach the required serving mode");
}

unsigned proof_status(const ApiCredentials& api, const std::string& actor) {
    const auto socket = connect_api(api.endpoint);
    const auto body = "actor_id=" + actor + "&proof=WebAdmin+operator+password!";
    const auto header = api_request_head("POST", "/api/v1/admin/access", api.token) +
        "Content-Type: application/x-www-form-urlencoded\r\nConnection: close\r\nContent-Length: " +
        std::to_string(body.size()) + "\r\n\r\n";
    send_all(socket.get(), header + body);
    return parse_api_reply(read_api_reply(socket)).status;
}

std::vector<std::string> gateway_env(const ApiCredentials& api, const fs::path& files,
                                     const std::string& origin, unsigned port) {
    return {"DC24H_API_SOCKET=" + api.endpoint.string(),
            "DC24H_API_TOKEN_FILE=" + (api.endpoint.parent_path() / "admin.token").string(),
            "DC24H_REMOTE_ORIGIN=" + origin, "DC24H_REMOTE_PORT=" + std::to_string(port),
            "DC24H_REMOTE_MFA_FILE=" + (files / "mfa.json").string(),
            "DC24H_REMOTE_MFA_REPLAY_FILE=" + (files / "replay.jsonl").string(),
            "DC24H_REMOTE_AUDIT_FILE=" + (files / "audit.jsonl").string(),
            "DC24H_REMOTE_PASSKEY_FILE=" + (files / "passkeys.json").string(),
            "DC24H_REMOTE_RATE_LIMIT_FILE=" + (files / "rate-limits.json").string(),
            "DC24H_REMOTE_RP_ID=localhost"};
}

std::string cookie(const HttpResponse& response, std::string_view name = "dc24h_remote") {
    const auto prefix = std::string(name) + '=';
    for (const std::string_view header : response.cookies) {
        const auto value = header.substr(0, header.find(';'));
        if (value.starts_with(prefix) && hex_string(value.substr(prefix.size()), 64)) {
            return std::string(value);
        }
    }
    throw std::runtime_error("Gateway did not issue the expected disposable cookie");
}

Json payload(const HttpResponse& response) {
    return Json::parse(response.body, nullptr, false);
}

class GatewayClient {
public:
    GatewayClient(unsigned port, fs::path ca)
        : origin("https://localhost:" + std::to_string(port)), port_(port), ca_(std::move(ca)) {}

    HttpResponse request(const HttpRequest& value) const {
        return apache_request(port_, value, ca_, false, {}, 5000, "localhost");
    }

    HttpResponse challenge() const {
        auto result = request({"GET", "/remote/v1/challenge"});
        require(result.status == 200, "Actual Apache/Node challenge unavailable");
        return result;
    }

    HttpResponse submit(std::string_view path, const Json& data, const HttpResponse& challenge) const {
        const auto csrf = member(payload(challenge), "csrf");
        require(csrf.is_string() && hex_string(csrf.get<std::string>(), 64), "Gateway challenge CSRF missing");
        const auto body = data.dump();
        return request({"POST", path, {{"Origin", origin}, {"Content-Type", "application/json"},
            {"Cookie", cookie(challenge, "dc24h_remote_init")}, {"X-DC24H-Remote-CSRF", csrf.get<std::string>()}}, body});
    }

    HttpResponse login(const std::string& actor) const {
        return submit("/remote/v1/login", {{"actor_id", actor}, {"password", password}, {"otp", code_now()}},
                      challenge());
    }

    const std::string origin;

private:
    unsigned port_;
    fs::path ca_;
};

void browser_phase(Session& browser, std::string_view expected) {
    const auto result = browser.receive(60s);
    static const std::regex category("client_error:[a-z_0-9]{1,48}");
    require(result == expected, "Chromium " + std::string(expected) + " phase failed: " +
            (std::regex_match(result, category) ? result : "no_verified_result"));
}

double rounded(double value) { return std::round(value * 1000) / 1000; }

Json percentile(const std::vector<double>& sorted, std::size_t frequency) {
    if (sorted.empty()) {
        return nullptr;
    }
    return rounded(sorted.at((sorted.size() * frequency + 99) / 100 - 1));
}

double cpu_seconds(pid_t pid) {
    const auto stat = read_file("/proc/" + std::to_string(pid) + "/stat");
    const auto end = stat.rfind(')');
    require(end != stat.npos, "Missing process CPU data");
    std::istringstream fields(stat.substr(end + 1));
    for (int i = 3; i < 14; ++i) {
        std::string ignored;
        fields >> ignored;
    }
    double user = 0, system = 0;
    const auto ticks = ::sysconf(_SC_CLK_TCK);
    require((fields >> user >> system) && ticks > 0, "Missing process CPU counters");
    return (user + system) / static_cast<double>(ticks);
}

struct Usage {
    std::map<std::string, double> cpu;
    std::map<std::string, long> rss;
};

Usage usage(const std::map<std::string, pid_t>& processes) {
    Usage result;
    for (const auto& [name, pid] : processes) {
        result.cpu[name] = cpu_seconds(pid);
        result.rss[name] = rss_kib(pid);
        require(result.rss[name] > 0, "Missing process RSS evidence");
    }
    return result;
}

double elapsed(Clock::time_point since) {
    return std::chrono::duration<double>(Clock::now() - since).count();
}

Json measure(const GatewayClient& client, const std::string& session,
             const std::map<std::string, pid_t>& processes, const std::string& sha, const std::string& image) {
    const auto measure_one = [&]() -> std::optional<double> {
        const auto started = Clock::now();
        const auto response = client.request({"GET", "/remote/v1/summary", {{"Cookie", session}}});
        const auto duration = elapsed(started) * 1000;
        const auto summary = payload(response);
        if (response.status == 200 && member(summary, "schema") == 1 && member(summary, "mode") == "read-only" &&
            member(member(summary, "server"), "running") == false) {
            return duration;
        }
        return std::nullopt;
    };
    auto windows = Json::array();
    std::vector<double> samples;
    Usage baseline, final;
    const auto started = Clock::now();
    for (int window = 1; window <= 3; ++window) {
        if (window != 1) {
            std::this_thread::sleep_for(spacing);
        }
        const auto before = usage(processes);
        const auto start = Clock::now();
        std::vector<double> successes;
        // Two legal concurrent requests every 2.2 seconds keep grant
        // rechecks below the maintenance API's independent budget.
        for (int batch = 0; batch < requests / 3 / concurrency; ++batch) {
            std::this_thread::sleep_until(start + batch * spacing);
            std::array<std::future<std::optional<double>>, concurrency> pending{
                std::async(std::launch::async, measure_one), std::async(std::launch::async, measure_one)};
            for (auto& sample : pending) {
                if (const auto value = sample.get()) {
                    successes.push_back(*value);
                }
            }
        }
        const auto seconds = elapsed(start);
        const auto after = usage(processes);
        double total_cpu = 0;
        Json cpu = Json::object();
        for (const auto& [name, value] : after.cpu) {
            const auto used = value - before.cpu.at(name);
            require(used >= 0, "Regressed process CPU counter");
            cpu[name] = rounded(100 * used / seconds);
            total_cpu += used;
        }
        std::sort(successes.begin(), successes.end());
        auto latencies = successes;
        std::transform(latencies.begin(), latencies.end(), latencies.begin(), rounded);
        windows.push_back({{"schema", 1}, {"window", window}, {"requests", requests / 3},
            {"success", successes.size()}, {"failure", requests / 3 - successes.size()},
            {"rate_limit_safe_batch_spacing_ms", spacing.count()}, {"concurrency", concurrency},
            {"elapsed_seconds", rounded(seconds)},
            {"successful_requests_per_second", rounded(static_cast<double>(successes.size()) / seconds)},
            {"p50_ms", percentile(successes, 50)}, {"p95_ms", percentile(successes, 95)},
            {"p99_ms", percentile(successes, 99)}, {"latency_samples_ms", latencies},
            {"rss_before_kib", before.rss}, {"rss_after_kib", after.rss},
            {"cpu_mean_percent_one_core_by_process", cpu}, {"cpu_mean_percent_one_core", rounded(100 * total_cpu / seconds)},
            {"production_sla_claim", false}});
        samples.insert(samples.end(), successes.begin(), successes.end());
        if (window == 1) {
            baseline = before;
        }
        final = after;
    }
    const auto seconds = elapsed(started);
    require(samples.size() == requests && seconds > 0, "Real authenticated API workload had failed requests");
    std::sort(samples.begin(), samples.end());
    const auto p99 = percentile(samples, 99);
    require(p99 <= max_p99, "Real authenticated API p99 exceeded CI regression ceiling");
    double total_cpu = 0;
    for (const auto& [name, value] : final.cpu) {
        total_cpu += value - baseline.cpu.at(name);
    }
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image},
        {"evidence", "real-account-admin-node-apache-authenticated-totp"},
        {"maintenance_mode", true}, {"hub_readonly_boundary_verified", true}, {"requests", requests},
        {"success", samples.size()}, {"failure", 0}, {"concurrency", concurrency},
        {"elapsed_seconds", rounded(seconds)}, {"request_spacing_ms", spacing.count() / concurrency},
        {"batch_spacing_ms", spacing.count()}, {"successful_requests_per_second", rounded(requests / seconds)},
        {"p50_ms", percentile(samples, 50)}, {"p95_ms", percentile(samples, 95)}, {"p99_ms", p99},
        {"max_ci_p99_ms", max_p99}, {"max_ms", rounded(samples.back())},
        {"rss_before_kib", baseline.rss}, {"rss_after_kib", final.rss}, {"beta07_three_windows", windows},
        {"cpu_mean_percent_one_core", rounded(100 * total_cpu / seconds)}, {"synthetic_credentials_only", true},
        {"passkey_browser_flow_exercised", false}, {"capacity_claim", false}, {"production_sla_claim", false}};
}

void require_login(const HttpResponse& response, std::string_view failure) {
    require(response.status == 200 && member(payload(response), "authenticated") == true,
            std::string(failure) + " (HTTP " + std::to_string(response.status) + ')');
}

} // namespace

void run_authenticated_process(const fs::path& root, const fs::path& binary, const fs::path& seeder,
                               const fs::path& admin, const fs::path& previous, bool publish_reports) {
    const auto image = disposable_fixture_image();
    const auto sha = environment("SOURCE_SHA");
    require(beta06::valid_source_sha(sha), "Exact source SHA required");
    require(fs::is_regular_file(binary) && fs::is_regular_file(seeder) && fs::is_regular_file(admin),
            "Built hub, maintenance authority and database seeder required");
    require(curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK, "Cannot initialize HTTPS client");
    struct CurlCleanup { ~CurlCleanup() { curl_global_cleanup(); } } curl_cleanup;
    const TestDirectory base("dc24h-beta06-auth");
    fs::permissions(base.path, fs::perms::group_exec | fs::perms::others_exec, fs::perm_options::add);
    const auto gateway = gateway_directory(root, base.path, previous);
    const auto private_files = base.path / "gateway";
    const auto recovery = base.path / "recovery";
    private_directory(private_files);
    private_directory(recovery);

    const auto db_tools = recovery_database_tools();
    MariaDb database(db_tools);
    const auto config = database_config(database);
    migrate(binary, config);
    const auto seeded = checked({seeder.string(), database.socket.string(), database.password_file.string()}, 90s);
    std::smatch ids;
    require(std::regex_search(seeded, ids, std::regex("actor=([1-9][0-9]{0,18}) target=([1-9][0-9]{0,18})")),
            "Synthetic C++ account seed missing");
    const auto actor = ids[1].str();
    const auto api = enable_api(config, database.directory.path);
    {
        Session hub({binary.string(), "--config", config.string()});
        wait_api(api, hub, true);
        require(proof_status(api, actor) == 400, "Serving hub unexpectedly enabled private password proof");
    }
    require(!fs::exists(api.endpoint), "Serving hub did not release its Unix socket");
    if (previous.empty()) {
        Session hub({binary.string(), "--config", config.string()},
                    {"DC24H_STAGE4_PRIVATE_AUTH_ACK=OWNER_WEBADMIN_PUBLIC_ACTIVATION_GO"});
        wait_api(api, hub, true);
        require(proof_status(api, actor) == 200, "Stage IV private C++ password proof unavailable");
    }
    require(!fs::exists(api.endpoint), "Opted-in serving hub did not release its Unix socket");
    auto cpp = std::make_unique<Session>(std::vector<std::string>{admin.string(), "--config", config.string()});
    wait_api(api, *cpp, false);
    require(proof_status(api, actor) == 200, "C++ maintenance password proof unavailable");
    std::this_thread::sleep_for(1100ms);

    save(private_files / "mfa.json", {{"schema", 1}, {"accounts", {{actor, seed}}}});
    checked({"node", "--import", "tsx", "server/remote-private-init.ts", "--directory", private_files.string(),
             "--rp-id", "localhost", "--offline-ack", "--first-install-ack"}, 20s, gateway);
    const auto assets = base.path / "public";
    fs::create_directory(assets);
    const auto page = assets / "remote.html";
    write_private_file(page, "<title>Disposable remote fixture</title>");
    fs::permissions(page, fs::perms::group_read | fs::perms::others_read, fs::perm_options::add);
    const TlsCredentials tls{base.path / "fixture.pem", base.path / "fixture.key"};
    create_loopback_certificate(tool("openssl"), tls.cert, tls.key, base.path / "openssl.log");
    auto reservation = reserve_apache_port();
    const auto node_port = socket_port(reservation);
    ApacheFixture apache({.executable = tool("apache2"), .modules = "/usr/lib/apache2/modules",
        .example = root / "config/apache2-webadmin-remote.conf.example", .assets = assets,
        .tls = tls, .upstream_port = node_port, .remote = true});
    reservation = Fd{};
    const GatewayClient client(apache.https_port(), tls.cert);
    const auto start_gateway = [&](const ApiCredentials& backend, const fs::path& files) {
        auto instance = std::make_unique<Session>(
            std::vector<std::string>{"node", "--import", "tsx", "server/remote-main.ts"},
            gateway_env(backend, files, client.origin, node_port), gateway);
        wait_tcp(node_port, *instance);
        return instance;
    };
    auto node = start_gateway(api, private_files);
    const auto login = client.login(actor);
    require_login(login, "Real synthetic TOTP login refused");
    const auto report = measure(client, cookie(login),
        {{"account_admin", cpp->child().pid()}, {"gateway", node->child().pid()}, {"apache", apache.pid()}}, sha, image);
    if (image.starts_with("debian-")) {
        (void)beta06::validate_debian_auth_report(report, sha, image);
    } else {
        (void)beta06::validate_auth_report(report, sha, image);
    }
    if (publish_reports) {
        report_if_requested("beta06-authenticated-https.json", report);
    }
    std::cout << "Authenticated HTTPS: " << requests << '/' << requests << " success, p99=" <<
        report.at("p99_ms") << " ms\n";

    wait_fresh_step(otp_step());
    std::this_thread::sleep_for(1100ms);
    const auto fresh = client.login(actor);
    require_login(fresh, "Fresh C++ password+TOTP grant for browser enrollment refused");
    const auto original_cookie = cookie(fresh);
    Session browser({"node", "tests/beta07-live-passkey-client.mjs"}, {}, gateway, true);
    browser.send(Json{{"origin", client.origin}, {"actor", actor}, {"sessionCookie", original_cookie},
                      {"csrf", payload(fresh).at("csrf")}}.dump() + '\n');
    browser_phase(browser, "enrolled");

    node.reset();
    cpp.reset();
    require(!fs::exists(api.endpoint), "Maintenance process did not release its Unix socket");
    const auto migrations = root / "database/migrations";
    const int schema = previous.empty() ? latest_migration_version(migrations) : 11;
    const RecoveryPair pair(recovery, database, private_files, migrations, sha, schema);
    database.stop();
    MariaDb recovered(db_tools);
    const auto restored_config = database_config(recovered);
    const auto restored = recovery / "restored";
    pair.restore(recovered, restored);
    require(recovered.sql("SELECT role FROM dc24h.dc24h_accounts WHERE id=" + actor) == "administrator",
            "Recovered C++ actor authority changed");
    auto restored_api = enable_api(restored_config, recovered.directory.path);
    // Keep the original API key so restored HMAC limiter buckets remain live.
    restored_api.token = api.token;
    write_private_file(recovered.directory.path / "admin.token", api.token + '\n');
    cpp = std::make_unique<Session>(std::vector<std::string>{admin.string(), "--config", restored_config.string()});
    wait_api(restored_api, *cpp, false);
    node = start_gateway(restored_api, restored);
    require(client.request({"GET", "/remote/v1/session", {{"Cookie", original_cookie}}}).status == 401,
            "Pre-restore browser cookie survived process restart");
    std::istringstream replay(read_file(restored / "replay.jsonl"));
    Json last;
    for (std::string line; std::getline(replay, line);) {
        last = Json::parse(line);
    }
    require(member(last, "step").is_number_integer(), "Invalid restored MFA replay step");
    const auto consumed = last.at("step").get<std::int64_t>();
    const auto step = otp_step();
    if (step == consumed) {
        const auto challenge = client.challenge();
        const auto reused = code_now();
        if (otp_step() == step) {
            require(client.submit("/remote/v1/login", {{"actor_id", actor}, {"password", password}, {"otp", reused}},
                                  challenge).status == 403,
                    "Restored MFA replay ledger accepted consumed OTP");
        }
    }
    wait_fresh_step(consumed);
    const auto reauthenticated = client.login(actor);
    require_login(reauthenticated, "Fresh restored C++/Node login failed");
    require(client.request({"GET", "/remote/v1/summary", {{"Cookie", cookie(reauthenticated)}}}).status == 200,
            "Fresh restored read-only grant unusable");

    const auto limiter = Json::parse(read_file(restored / "rate-limits.json"));
    const auto cooldown = restored_login_budget(limiter, api.token, actor, unix_ms());
    require(cooldown <= 61500ms, "Unexpected recovered login-budget duration");
    std::this_thread::sleep_for(std::max(spacing, cooldown));
    browser.send("{\"action\":\"restore\"}\n");
    browser_phase(browser, "authenticated_and_revoked");
    require(browser.child().wait(10s, "Restored Chromium credential helper") == 0,
            "Restored Chromium credential helper failed");
    node.reset();
    node = start_gateway(restored_api, restored);
    std::this_thread::sleep_for(1100ms);
    const auto denied = client.submit("/remote/v1/passkey/login/options", {{"actor_id", actor}, {"password", password}},
                                      client.challenge());
    require(denied.status == 403, "Revoked restored passkey unexpectedly began authentication");
    if (publish_reports) {
        report_if_requested("beta06-restored-login.json", {{"schema", 1}, {"source_sha", sha}, {"os_image", image},
            {"evidence", "fresh-mariadb-five-store-real-reauth"}, {"old_browser_cookie_refused", true},
            {"fresh_password_totp_login_accepted", true}, {"fresh_private_summary_accepted", true},
            {"replay_ledger_preserved", true}, {"revoked_passkey_catalog_restored", true},
            {"revoked_passkey_login_options_refused", true}, {"restored_browser_password_passkey_accepted", true},
            {"restored_browser_summary_accepted", true}, {"restored_browser_assertion_replay_refused", true},
            {"restored_browser_revoke_invalidated_session", true}, {"revoked_passkey_persisted_after_restart", true},
            {"production_recovery_claim", false}, {"real_browser_webauthn_exercised", true}});
    }
    node.reset();
    cpp.reset();
    recovered.stop();
}

} // namespace beta_test
