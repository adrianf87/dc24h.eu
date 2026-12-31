#include "beta_source_checks.hpp"
#include "process_test_command.hpp"
#include "remote_pilot_check.hpp"

namespace {
using namespace beta_test;
using namespace dc24h::remote_pilot;

struct PilotFixture {
    std::vector<std::string> seen;
    std::map<std::string, long> statuses{{"/remote.html", 200}, {"/remote/v1/session", 401}, {"/remote/v1/summary", 401},
                                        {"/admin-api", 403}, {"/index.html", 403}};
    std::optional<Response> reply;
    std::string cache = "no-store";
    std::string response_path;

    Response request(const Request& request) {
        require(request.host == "localhost" && request.port == 8443 && request.timeout_seconds == 4,
                "Pilot escaped the fixed loopback HTTPS origin");
        require(request.method == "GET" && request.accept == "text/html, application/json",
                "Pilot did not send a read-only request");
        const auto path = std::string(request.path);
        seen.push_back(path);
        if (reply && (response_path.empty() || response_path == path)) {
            return *reply;
        }
        Response result{statuses.at(path), {{"Cache-Control", cache}, {"X-Content-Type-Options", "nosniff"}}};
        if (path == "/remote.html") {
            result.headers.emplace("Content-Type", "text/html; charset=utf-8");
        } else if (path.starts_with("/remote/v1/")) {
            result.headers.emplace("Content-Type", "application/json; charset=utf-8");
        }
        return result;
    }

    std::size_t check() {
        return check_endpoints([&](const Request& read) { return request(read); });
    }
};

void pilot_contract() {
    PilotFixture good;
    require(good.check() == 5, "Expected five pilot reads");
    require(good.seen == Arguments{"/remote.html", "/remote/v1/session", "/remote/v1/summary", "/admin-api", "/index.html"},
            "Pilot request path or order changed");
    for (const auto path : {"/admin-api", "/index.html"}) {
        PilotFixture hidden;
        hidden.statuses[path] = 404;
        require(hidden.check() == 5, "Expected 404 to be accepted for unavailable private routes");
    }

    for (const auto& [path, status] : {std::pair{"/remote/v1/session", 302}, {"/admin-api", 200}, {"/remote/v1/summary", 200}}) {
        PilotFixture denied;
        denied.statuses[path] = status;
        rejects([&] { denied.check(); }, "unexpected HTTP status");
        require(denied.seen.back() == path, "Pilot continued probing after unexpected HTTP status");
    }

    for (const auto cache : {"NO-STORE", "private, no-store, no-store", R"(private="foo,bar", no-store)"}) {
        PilotFixture checked;
        checked.cache = cache;
        require(checked.check() == 5, "Expected an explicit no-store directive");
    }
    for (const auto cache : {"private", "x-no-store", "no-store=value", "no-store, must-understand",
                             R"(private="foo, no-store, bar")", R"(no-store, private="foo)"}) {
        PilotFixture bad_cache;
        bad_cache.cache = cache;
        rejects([&] { bad_cache.check(); }, "missing no-store");
    }
    PilotFixture bad_nosniff;
    bad_nosniff.reply = Response{200, {{"Cache-Control", "no-store"}}};
    rejects([&] { bad_nosniff.check(); }, "missing nosniff");

    for (const auto type : {"application/json", "text/html-malformed", "", "text/plain",
                             "text/html; charset=utf-8, application/json"}) {
        PilotFixture wrong_media;
        wrong_media.reply = Response{200, {{"Cache-Control", "no-store"}, {"X-Content-Type-Options", "nosniff"},
                                           {"Content-Type", type}}};
        rejects([&] { wrong_media.check(); }, "unexpected Content-Type");
    }
    PilotFixture duplicated_type;
    duplicated_type.reply = Response{200, {{"Cache-Control", "no-store"}, {"X-Content-Type-Options", "nosniff"},
        {"Content-Type", "text/html; charset=utf-8"}, {"content-type", "text/plain"}}};
    rejects([&] { duplicated_type.check(); }, "unexpected Content-Type");

    PilotFixture split_cache;
    split_cache.response_path = "/remote.html";
    split_cache.reply = Response{200, {{"Cache-Control", "private"}, {"cache-control", "no-store"},
        {"X-Content-Type-Options", "nosniff"}, {"Content-Type", "Text/HTML"}}};
    require(split_cache.check() == 5, "Split Cache-Control fields must be evaluated together");
    split_cache.reply->headers.emplace("Cache-Control", "must-understand");
    rejects([&] { split_cache.check(); }, "missing no-store");

    for (const auto path : {"/remote/v1/session", "/remote/v1/summary"}) {
        PilotFixture login_page;
        login_page.response_path = path;
        login_page.reply = Response{401, {{"Cache-Control", "no-store"}, {"X-Content-Type-Options", "nosniff"},
                                         {"Content-Type", "text/html; charset=utf-8"}}};
        rejects([&] { login_page.check(); }, "unexpected Content-Type");
        require(login_page.seen.back() == path, "Pilot continued probing after an HTML API denial");
    }
}
} // namespace

int main(int argc, char** argv) {
    return beta_test::test_main([&] {
        require(argc == 3, "Expected the source tree and pilot executable");
        pilot_contract();
        const TestDirectory directory("dc24h-pilot");
        const auto missing_ca = (directory.path / "missing-ca.pem").string();
        capture({argv[2], "--ca-file", missing_ca}).expect(2);
        capture({argv[2], "--ca-file", missing_ca, "--host", "example.invalid"}).expect(2);
        SourceChecks sources(argv[1]);
        sources.check("src/operations/remote_pilot_check.cpp",
            {R"(CURLOPT_PROXY, "")", "CURL_NETRC_IGNORED", "CURLOPT_SSL_VERIFYPEER, 1L", "CURLOPT_SSL_VERIFYHOST, 2L",
             "CURL_SSLVERSION_TLSv1_2", "CURLOPT_CAINFO, ca.c_str()", "CURLOPT_RESOLVE", "127.0.0.1"},
            {"https://0.0.0.0"});
        sources.finish();
    });
}
