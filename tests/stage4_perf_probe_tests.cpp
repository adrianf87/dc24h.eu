#include "stage4_performance.hpp"

#include <sys/stat.h>

using namespace beta_test;

int main() {
    return test_main([] {
        const auto accepts = [](const std::vector<std::string>& parts) {
            auto next = parts.begin();
            std::size_t offset = 0;
            return adc_greeting([&](std::size_t limit) {
                if (next == parts.end()) {
                    return std::string{};
                }
                auto piece = next->substr(offset, limit);
                offset += piece.size();
                if (offset == next->size()) {
                    ++next;
                    offset = 0;
                }
                return piece;
            });
        };
        require(accepts({"IS", "UP ADBASE ADTIGR\nISID AAAB\n"}));
        for (const auto& invalid : {"ISTA 240 Rejected\n", "ISUP ADNONSENSE\n", "ISUP ADBASE", ""}) {
            require(!accepts({invalid}));
        }
        require(!accepts({std::string("ISUP ADBASE ") + std::string(2400, 'X') + '\n'}));

        const auto summary = [](std::string_view version) {
            return Json{{"schema", 1}, {"mode", "read-only"}, {"server", {{"version", version}, {"running", true}}}}.dump();
        };
        const auto valid = summary("0.9.20-rc.2+build.88");
        for (const auto* version : {"0.9.20-rc.2+build.88", "0.9.20", "alpha-0.5.10", "beta-0.3", "beta-0.4.16"}) {
            require(valid_http_response("api", 200, "application/json; charset=utf-8", summary(version)));
        }
        for (const auto* version : {"0.9.20-rc.2+build.0", "0.9.20-rc.2+build.88 extra", "1.0"}) {
            require(!valid_http_response("api", 200, "application/json", summary(version)));
        }
        for (const auto& [mime, body] : std::initializer_list<std::pair<std::string_view, std::string_view>>{
                {"text/html", "<html>Unauthorized</html>"},
                {"application/json", R"({"error":"unavailable"})"},
                {"application/json", R"({"schema":1,"mode":"read-only"})"},
                {"application/json", R"({"schema":1,"mode":"read-only","server":{}})"},
                {"application/json", R"({"schema":1,"mode":"read-only","server":{"version":"beta-0.4.16","running":false}})"},
                {"application/json", "not JSON"}, {"application/json-attacker", valid}}) {
            require(!valid_http_response("api", 200, mime, body));
        }
        require(valid_http_response("webadmin", 200, "text/html; charset=utf-8", "<!doctype html><html></html>"));
        require(!valid_http_response("webadmin", 200, "application/json", valid));
        require(!valid_http_response("webadmin", 302, "text/html", "<html></html>"));
        require(!valid_http_response("webadmin", 200, "text/html", std::string(65537, 'x')));

        const auto options = probe_arguments({"--profile", "api", "--port", "8443", "--ca-file", "ca.pem",
                                               "--cookie-file", "/private/cookie", "--ack-isolated"});
        const auto report = summarize_probe(options, {{true, 10, "ok"}, {true, 20, "ok"}, {false, 30, "tls_failure"}},
                                           2, 120, 130);
        require(report.at("requests") == 3 && report.at("success") == 2 &&
                report.at("error_kinds") == Json{{"tls_failure", 1}} && report.at("p50_ms") == 10 &&
                report.at("p95_ms") == 20 && report.at("successful_requests_per_second") == 1 &&
                report.at("capacity_claim") == false && report.at("target_cpu_mean_percent_one_core").is_null() &&
                report.dump().find("cookie") == std::string::npos);
        require(summarize_probe(options, {}, 2).at("p95_ms").is_null());
        const auto measured = summarize_probe(options, {{true, 10, "ok"}}, 2, 100, 130, 1, 1.5);
        require(measured.at("target_cpu_mean_percent_one_core") == 25 && measured.at("target_rss_before_kib") == 100);

        using Arguments = std::vector<std::string>;
        for (const auto& command : {Arguments{"--profile", "adc", "--port", "411"},
                Arguments{"--profile", "adc", "--port", "411", "--ack-isolated", "--rate", "21"},
                Arguments{"--profile", "adc", "--port", "411", "--ack-isolated", "--requests", "1001"},
                Arguments{"--profile", "adc", "--port", "411", "--ack-isolated", "--concurrency", "9"},
                Arguments{"--profile", "webadmin", "--port", "8443", "--ack-isolated"},
                Arguments{"--profile", "api", "--port", "8443", "--ack-isolated", "--ca-file", "ca.pem"}}) {
            rejects([&] { (void)probe_arguments(command); });
        }
        require(probe_arguments({"--profile", "adc", "--port", "411", "--ack-isolated"}).profile == "adc");

        TestDirectory directory("dc24h-cookie");
        const auto path = directory.path / "cookie";
        const auto link = directory.path / "link";
        const auto cookie = "dc24h_remote=" + std::string(64, 'a');
        write_private_file(path, cookie + '\n');
        require(private_probe_cookie(path) == cookie);
        const auto aliased_directory = directory.path / "aliased-directory";
        fs::create_directory_symlink(directory.path, aliased_directory);
        rejects([&] { (void)private_probe_cookie(aliased_directory / "cookie"); });
        require(::chmod(path.c_str(), 0644) == 0);
        rejects([&] { (void)private_probe_cookie(path); });
        require(::chmod(path.c_str(), 0600) == 0);
        fs::create_symlink(path, link);
        rejects([&] { (void)private_probe_cookie(link); });
        fs::remove(path);
        write_private_file(path, "dc24h_remote=" + std::string(64, 'Z'));
        rejects([&] { (void)private_probe_cookie(path); });
        fs::remove(path);
        require(::mkfifo(path.c_str(), 0600) == 0);
        rejects([&] { (void)private_probe_cookie(path); });
    });
}
