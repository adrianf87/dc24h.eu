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

#include "beta06_authenticated_api_process_tests_gateway_fixture.inc"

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
