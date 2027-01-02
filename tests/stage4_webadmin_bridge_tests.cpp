#include "maxmind_fixtures.hpp"
#include "process_test_command.hpp"
#include "webadmin_bridge.hpp"
#include "../src/operations/private_files.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdlib>
#include <ctime>
#include <mutex>
#include <optional>
#include <signal.h>
#include <poll.h>
#include <sstream>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <iostream>
#include <unistd.h>

namespace {
using namespace process_test;
using dc24h::stage4::BridgePaths;
using dc24h::stage4::BridgeServer;
using dc24h::stage4::checked_hub_credentials;
using Fields = std::map<std::string, std::string>;
using Json = nlohmann::json;

#include "stage4_webadmin_bridge_tests_http_fixture.inc"

#include "stage4_webadmin_bridge_tests_route_checks.inc"

std::string mmdb_bundle(long long epoch, bool wrong_city = false) {
    std::string lengths;
    std::string body;
    for (const std::string edition : editions) {
        const auto contents = archive(edition, epoch, wrong_city && edition == editions[1] ? editions[2] : "");
        for (const auto offset : {24, 16, 8, 0}) {
            lengths += static_cast<char>((contents.size() >> offset) & 0xFF);
        }
        body += contents;
    }
    return lengths + body;
}

Reply Fixture::install(long long epoch, bool wrong_city, const std::string& who) const {
    return request("POST", databases, {{digest, who}, {"Content-Type", "application/octet-stream"}},
                   mmdb_bundle(epoch, wrong_city));
}

void manual_mmdb() {
    const Fixture fixture;
    const auto root = fixture.paths.live.token.parent_path() / "maxminddb";
    const auto status = [&] { return fixture.request("GET", databases, {{digest, staff}}); };
    const auto initial = status();
    require(initial.status == 200 && initial.json().at("databases") == Json::array() &&
            initial.json().at("automatic").at("state") == "disabled", "Unexpected empty MMDB status");
    fixture.expect(databases, 401, "GET", {{digest, denied}});
    constexpr long long first_epoch = 1796342400;
    constexpr long long second_epoch = 1796428800;
    require(fixture.install(first_epoch, false, staff).status == 403, "Staff installed MaxMind databases");
    write_private_file(root, "Unavailable MaxMind staging directory");
    const auto unavailable = fixture.request("POST", databases, {{digest, owner},
        {"Content-Type", "application/octet-stream"}, {"Content-Length", "16777216"}}, {}, true);
    require(unavailable.status == 503 && unavailable.json() == Json{{"error", "maxminddb_unavailable"}},
            "MaxMind upload did not receive the early storage refusal");
    require(fs::remove(root), "Cannot clear the unavailable MaxMind staging fixture");
    const auto installed = fixture.install(first_epoch);
    require(installed.status == 200, "First MMDB bundle failed");
    const auto entries = installed.json().at("databases");
    require(entries.size() == editions.size(), "Incomplete MMDB bundle");
    for (std::size_t i = 0; i < editions.size(); ++i) {
        require(entries[i].at("edition") == editions[i] && entries[i].at("build_epoch") == first_epoch,
                "Unexpected MMDB edition or build epoch");
    }
    const auto previous = fs::read_symlink(root / "current");
    const auto invalid = fixture.install(second_epoch, true);
    require(invalid.status == 400 && invalid.json() == Json{{"error", "invalid_city_archive"}},
            "Wrong MMDB edition accepted");
    const auto upload = mmdb_bundle(second_epoch);
    const auto truncated = fixture.request("POST", databases, {{digest, owner},
        {"Content-Type", "application/octet-stream"}, {"Content-Length", std::to_string(upload.size())}},
        std::string_view(upload).substr(0, upload.size() - 1));
    require(truncated.status == 400 && truncated.json() == Json{{"error", "invalid_archives"}},
            "The bridge did not reject an incomplete GeoLite2 upload");
    require(fs::read_symlink(root / "current") == previous && status().status == 200 &&
            status().json() == installed.json(), "Failed MMDB upload changed the active set");
    const auto updated = fixture.install(second_epoch);
    require(updated.status == 200, "Replacement MMDB bundle failed");
    const auto updated_entries = updated.json().at("databases");
    require(updated_entries.size() == editions.size(), "Incomplete replacement MMDB bundle");
    for (const auto& entry : updated_entries) {
        require(entry.at("build_epoch") == second_epoch, "Unexpected replacement epoch");
    }
    require(!fs::exists(root / previous) && status().status == 200 && status().json() == updated.json(),
            "MMDB set did not switch completely");
}

void fragmented_mmdb_upload() {
    using namespace dc24h::stage4::maxmind;
    const TestDirectory directory("dc24h-maxmind-fragments");
    const auto root = directory.path / "maxminddb";
    Databases catalog(root);
    const auto install = [&](std::string_view wire) {
        std::size_t offset = 0;
        const auto result = catalog.install([&](std::span<char> buffer) {
            const auto bytes = std::min({buffer.size(), wire.size() - offset, std::size_t{3}});
            std::copy_n(wire.data() + offset, bytes, buffer.data());
            offset += bytes;
            return bytes;
        }, wire.size(), [&] {
            require(offset == wire.size(), "GeoLite2 upload was authorized before its body ended");
        });
        require(offset == wire.size(), "GeoLite2 upload did not consume all fragments");
        return result;
    };
    require(install(mmdb_bundle(1796342400)).at("databases").size() == editions.size(),
            "Fragmented GeoLite2 upload failed");
    const auto current = fs::read_symlink(root / "current");
    bool rejected = false;
    try {
        (void)catalog.install([](std::span<char> buffer) { return buffer.size() + 1; }, frame_header_bytes + 1, [] {});
    } catch (const Error& error) {
        rejected = error.status == 400 && std::string_view(error.what()) == "invalid_archives";
    }
    require(rejected && fs::read_symlink(root / "current") == current,
            "Invalid upload read size disturbed the active catalog");
}

struct Download {
    std::string host;
    std::string method;
    std::string path;
    std::string authorization;
};

void automatic_mmdb() {
    using namespace dc24h::stage4::maxmind;
    const Fixture fixture;
    const auto root = fixture.paths.live.token.parent_path() / "maxminddb";
    const auto saved = root / "automatic.json";
    const std::string primary = "download.maxmind.com";
    const std::string storage = "mm-prod-geoip-databases.a2649acb697e2c09b632799562c076f2.r2.cloudflarestorage.com";
    std::map<std::string, long long> epochs;
    for (const auto* edition : editions) {
        epochs.emplace(edition, 1796428800);
    }
    auto modified = epochs;
    std::vector<Download> calls;
    bool bad_archive = false, foreign_redirect = false, disable_during_download = false;
    Databases reopened(root, [&](const std::string& address, const std::string& credentials, bool head,
                                 int output, std::chrono::seconds, std::size_t limit, const Check& check) -> DownloadReply {
        check();
        const auto slash = address.find('/', 8);
        const auto host = address.substr(8, slash - 8);
        const auto path = address.substr(slash, address.find('?') - slash);
        calls.push_back({host, head ? "HEAD" : "GET", path, credentials});
        if (host == primary) {
            constexpr std::string_view prefix = "/geoip/databases/";
            require(path.starts_with(prefix), "Unexpected MaxMind download path");
            const auto edition = path.substr(prefix.size(), path.rfind('/') - prefix.size());
            return {302, "https://" + (foreign_redirect ? "foreign.example.test" : storage) + '/' + edition + "?fixture", 0, 0};
        }
        require(host == storage && path.starts_with('/'), "Unexpected MaxMind storage host");
        const auto edition = path.substr(1);
        const auto epoch = epochs.at(edition);
        const auto stamp = modified.at(edition);
        if (head) {
            return {200, {}, stamp, 0};
        }
        if (disable_during_download) {
            require(fixture.configure("action=disable").status == 200, "Could not disable during download");
            check();
        }
        const auto body = bad_archive ? "invalid archive" : archive(edition, epoch);
        require(body.size() <= limit, "Fixture archive size limit exceeded");
        dc24h::operations::write_all(output, body);
        return {200, {}, stamp, body.size()};
    });
    constexpr std::string_view license = "Fixture_Only_mmk";
    const auto command = "action=save&account_id=42&license_key=" + std::string(license);
    require(fixture.configure(command, staff).status == 403, "Staff configured MaxMind downloads");
    require(fixture.configure("action=check").json().at("error") == "maxminddb_not_configured",
            "Unconfigured MaxMind download did not fail");
    require(fixture.configure("action=save&account_id=42&license_key=invalid+key").status == 400,
            "Invalid MaxMind credentials were accepted");
    const auto queued = fixture.configure(command);
    require(queued.status == 200 && queued.json().at("automatic").at("state") == "queued" && permissions(saved) == 0600,
            "MaxMind update was not queued securely");
    excludes(queued.body, license);

    const auto update = [&] { reopened.check_updates(); };
    const auto status = [&] { return reopened.status(); };
    update();
    const auto first = status();
    const auto& schedule = first.at("automatic");
    const auto next = schedule.at("next_check_at").get<long long>();
    require(schedule.at("result") == "updated" && next - schedule.at("last_checked_at").get<long long>() ==
            6 * 60 * 60, "Automatic MaxMind update did not persist its schedule");
    require(first.at("databases").size() == editions.size(), "Automatic installation did not install all editions");
    for (std::size_t i = 0; i < editions.size(); ++i) {
        require(first.at("databases").at(i).at("edition") == editions[i], "Unexpected automatically installed edition");
    }
    require(std::ranges::count(calls, std::string("GET"), &Download::method) == 6, "Unexpected first download count");
    for (const auto& call : calls) {
        require(call.host == primary ? call.authorization == "42:Fixture_Only_mmk" : call.authorization.empty(),
                "MaxMind Basic credentials crossed the storage boundary");
    }
    const auto previous = fs::read_symlink(root / "current");
    calls.clear();
    update();
    require(calls.empty(), "MaxMind checked ahead of its scheduled time");
    require(fixture.configure("action=check").status == 200, "Could not request an immediate update");
    update();
    require(!calls.empty() && std::ranges::all_of(calls, [](const auto& call) { return call.method == "HEAD"; }) &&
            status().at("automatic").at("result") == "up_to_date" && fs::read_symlink(root / "current") == previous,
            "MaxMind redownloaded an unchanged edition");

    calls.clear();
    auto& city_epoch = epochs.at(editions[1]);
    auto& city_modified = modified.at(editions[1]);
    city_epoch += 86400;
    city_modified += 86400;
    require(fixture.configure("action=check").status == 200, "Could not request an immediate update");
    update();
    std::vector<std::string> downloaded;
    for (const auto& call : calls) {
        if (call.host == storage && call.method == "GET") {
            downloaded.push_back(call.path);
        }
    }
    const auto updated = fs::read_symlink(root / "current");
    require(downloaded == std::vector<std::string>{"/GeoLite2-City"} && updated != previous &&
            status().at("databases").at(1).at("build_epoch") == epochs.at(editions[1]),
            "MaxMind did not download only the changed edition");

    city_epoch -= 86400;
    city_modified += 86400;
    fixture.configure("action=check");
    update();
    require(status().at("automatic").at("result") == "up_to_date" && fs::read_symlink(root / "current") == updated,
            "An older MaxMind build changed the active catalog");

    city_epoch += 2 * 86400;
    city_modified -= 3 * 86400;
    fixture.configure("action=check");
    update();
    require(status().at("automatic").at("result") == "updated" &&
            status().at("databases").at(1).at("build_epoch") == city_epoch,
            "An earlier HTTP date prevented installation of a newer MaxMind build");

    const auto repaired_cache = root / fs::read_symlink(root / "current") / "download-dates.json";
    write_private_file(repaired_cache, "{");
    fixture.configure("action=check");
    update();
    const auto recovered = fs::read_symlink(root / "current");
    require(status().at("automatic").at("result") == "updated" &&
            Json::parse(read_file(root / recovered / "download-dates.json")).at(editions[1]) == city_modified,
            "MaxMind failed to rebuild an unreadable HTTP date cache");

    bad_archive = true;
    city_epoch += 86400;
    city_modified += 86400;
    fixture.configure("action=check");
    update();
    require(status().at("automatic").at("result") == "invalid_database" && fs::read_symlink(root / "current") == recovered,
            "Invalid download replaced a working MMDB set");

    calls.clear();
    foreign_redirect = true;
    fixture.configure("action=check");
    update();
    require(!calls.empty() && std::ranges::all_of(calls, [&](const auto& call) { return call.host == primary; }) &&
            status().at("automatic").at("result") == "download_failed", "Foreign MaxMind redirect was followed");
    foreign_redirect = bad_archive = false;
    disable_during_download = true;
    fixture.configure("action=check");
    update();
    require(status().at("automatic").at("state") == "disabled" && fs::read_symlink(root / "current") == recovered &&
            !fs::exists(saved), "Disabling MaxMind did not cancel its pending update");
}
} // namespace

int main() {
    if (::geteuid() == 0) {
        const auto* runner = std::getenv("RUNNER_ENVIRONMENT");
        std::cerr << "The bridge rejects UID 0. Run the fixture with an unprivileged user.\n";
        return runner && std::string_view(runner) == "github-hosted" ? 1 : 77;
    }
    ::signal(SIGPIPE, SIG_IGN);
    try {
        tls_routes();
        allowlist();
        framing();
        upstream_response_type();
        manual_mmdb();
        fragmented_mmdb_upload();
        automatic_mmdb();
        live_routes();
        peer_and_credentials();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
