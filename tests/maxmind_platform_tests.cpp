#include "maxmind_fixtures.hpp"
#include "../src/network/maxmind_location.hpp"
#include "../src/operations/stage4/maxmind_archive.hpp"
#include "../src/operations/stage4/maxmind_files.hpp"

#include <algorithm>
#include <archive.h>
#include <archive_entry.h>
#include <array>
#include <ctime>
#include <filesystem>
#include <iostream>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <thread>
#include <vector>
#ifdef _WIN32
#include <sddl.h>
#endif

namespace {
namespace fs = std::filesystem;
namespace maxmind = dc24h::stage4::maxmind;
using namespace std::chrono_literals;

void require(bool condition, const char* message) {
    if (!condition) { throw std::runtime_error(message); }
}

class TestDirectory final {
public:
    TestDirectory() {
#ifdef _WIN32
        // A protected fixture under ProgramData avoids runner-specific temp paths.
        const auto* base = _wgetenv(L"ProgramData");
        require(base && *base, "Cannot locate ProgramData");
        path = fs::path(base) / ("dc24h-maxmind-test-" + maxmind::files::random_hex(16));
        PSECURITY_DESCRIPTOR raw{};
        require(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)", SDDL_REVISION_1, &raw, nullptr), "Cannot construct fixture ACL");
        const std::unique_ptr<void, decltype(&LocalFree)> description(raw, LocalFree);
        SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), raw, FALSE};
        require(CreateDirectoryW(path.c_str(), &attributes), "Cannot create protected fixture directory");
#else
        path = fs::temp_directory_path() / ("dc24h-maxmind-test-" + maxmind::files::random_hex(16));
        require(maxmind::files::create_directory(path), "Cannot create protected fixture directory");
#endif
    }
    ~TestDirectory() {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }
    fs::path path;
};

std::string archive(std::string_view edition, std::string_view city, bool invalid) {
    const auto source = dc24h::test::fixture_database(edition, 1796342400, city);
    std::array<char, 16384> data{};
    std::size_t written{};
    const std::unique_ptr<struct archive, decltype(&archive_write_free)> pack(archive_write_new(), archive_write_free);
    require(pack && archive_write_add_filter_gzip(pack.get()) == ARCHIVE_OK &&
        archive_write_set_format_ustar(pack.get()) == ARCHIVE_OK &&
        archive_write_open_memory(pack.get(), data.data(), data.size(), &written) == ARCHIVE_OK, "Cannot write archive fixture");
    const std::unique_ptr<archive_entry, decltype(&archive_entry_free)> entry(archive_entry_new(), archive_entry_free);
    require(bool(entry), "Cannot create archive fixture entry");
    const auto name = invalid ? std::string("GeoLite2-ASN.mmdb") : std::string(edition) + ".mmdb";
    archive_entry_set_pathname(entry.get(), name.c_str());
    archive_entry_set_filetype(entry.get(), AE_IFREG);
    archive_entry_set_size(entry.get(), static_cast<la_int64_t>(source.size()));
    archive_entry_set_perm(entry.get(), 0600);
    require(archive_write_header(pack.get(), entry.get()) == ARCHIVE_OK &&
        archive_write_data(pack.get(), source.data(), source.size()) == static_cast<la_ssize_t>(source.size()) &&
        archive_write_close(pack.get()) == ARCHIVE_OK, "Cannot finish archive fixture");
    return {data.data(), written};
}

nlohmann::json install(maxmind::Databases& databases, std::string_view city, bool invalid = false,
                      const maxmind::Check& authorize = [] {}) {
    std::string header, body;
    for (const auto& edition : maxmind::editions) {
        const bool city_edition = std::string_view(edition.name) == "GeoLite2-City";
        const auto next = archive(edition.name, city_edition ? city : std::string_view{}, city_edition && invalid);
        for (const auto bits : {24, 16, 8, 0}) { header += static_cast<char>((next.size() >> bits) & 255U); }
        body += next;
    }
    const auto wire = header + body;
    std::size_t position{};
    return databases.install([&](std::span<char> target) {
        const auto count = std::min(target.size(), wire.size() - position);
        std::copy_n(wire.data() + position, count, target.data());
        position += count;
        return count;
    }, wire.size(), authorize);
}

void publication_recovery(const fs::path& root) {
    maxmind::Databases databases(root);
    require(install(databases, "Warsaw").at("databases").size() == 3, "Missing initial GeoLite2 set");
    const auto initial = maxmind::files::read_current(root);
    require(initial.has_value(), "Expected an active generation");
    bool denied = false;
    try {
        (void)install(databases, "Krakow", false, [] { throw maxmind::Error(403, "forbidden"); });
    } catch (const maxmind::Error& error) { denied = error.status == 403; }
    require(denied && maxmind::files::read_current(root) == initial, "Authorization failure changed the active set");
    require(std::distance(fs::directory_iterator(root), fs::directory_iterator()) == 2,
            "Authorization failure left a staged generation");

    fs::remove_all(root / *initial);
    require(databases.status().at("databases").empty(), "Missing generation was reported as installed");
    require(install(databases, "Krakow").at("databases").size() == 3 && maxmind::files::read_current(root) != initial,
            "Manual installation could not recover a missing generation");
}

void update_schedule(const fs::path& root) {
    int downloads = 0;
    maxmind::Databases databases(root, [&](const std::string&, const std::string&, bool, int, std::chrono::seconds,
                                          std::size_t, const maxmind::Check&) -> maxmind::DownloadReply {
        ++downloads;
        return {429, "", 0, 0};
    });
    (void)databases.configure({{"action", "save"}, {"account_id", "42"}, {"license_key", "Fixture_Only_mmk"}});
    const auto settings = root / "automatic.json";
    const auto before = maxmind::read_json(settings);
    std::stop_source stop;
    stop.request_stop();
    databases.check_updates(stop.get_token());
    require(downloads == 0 && maxmind::read_json(settings) == before &&
            std::distance(fs::directory_iterator(root), fs::directory_iterator()) == 1,
            "Stopped automatic update changed persistent state");

    auto future = before;
    future["next_check_at"] = std::time(nullptr) + 24 * 60 * 60;
    maxmind::files::replace_private_file(settings, future.dump());
    require(databases.status().at("automatic").at("state") == "queued", "Clock adjustment did not queue a fresh check");
    databases.check_updates();
    const auto automatic = databases.status().at("automatic");
    require(downloads == 1 && automatic.at("state") == "enabled" && automatic.at("result") == "download_limited",
            "Automatic check did not recover its schedule");
    require(automatic.at("next_check_at").get<long long>() - automatic.at("last_checked_at").get<long long>() == 6 * 60 * 60,
            "Unexpected delay after recovering the schedule");
    databases.check_updates();
    require(downloads == 1, "Automatic check ran before its next scheduled time");
}

void automatic_recovery(const fs::path& root) {
    constexpr std::int64_t modified = 1796342400;
    std::vector<std::string> fetched;
    maxmind::Databases databases(root, [&](const std::string& url, const std::string&, bool head, int output,
                                          std::chrono::seconds, std::size_t limit, const maxmind::Check&) -> maxmind::DownloadReply {
        if (head) { return {200, {}, modified, 0}; }
        for (const auto& edition : maxmind::editions) {
            if (url.find(edition.name) == url.npos) { continue; }
            fetched.emplace_back(edition.name);
            const auto body = archive(edition.name, {}, false);
            require(body.size() <= limit, "Fixture exceeds the MaxMind download limit");
            maxmind::files::write_all(output, body);
            return {200, {}, modified, body.size()};
        }
        throw std::runtime_error("Unexpected GeoLite2 download");
    });
    const auto current = [&] { return root / maxmind::files::read_current(root).value(); };
    (void)databases.configure({{"action", "save"}, {"account_id", "42"}, {"license_key", "Fixture_Only_mmk"}});
    databases.check_updates();
    require(fetched.size() == maxmind::editions.size(), "Automatic installation did not fetch all editions");

    for (const auto& invalid : {std::string{}, std::string(2049, ' ')}) {
        const auto initial = current();
        maxmind::files::replace_private_file(initial / "download-dates.json", invalid);
        fetched.clear();
        (void)databases.configure({{"action", "check"}});
        databases.check_updates();
        require(fetched.size() == maxmind::editions.size() && current() != initial &&
                maxmind::read_json(current() / "download-dates.json").at(maxmind::city_edition.name) == modified,
                "Invalid optional date cache prevented a fresh download");
    }

    const auto incomplete = current();
    require(fs::remove(incomplete / "GeoLite2-City.mmdb"), "Cannot remove the fixture City database");
    fetched.clear();
    const auto queued = databases.configure({{"action", "check"}});
    require(queued.at("databases").empty() && queued.at("automatic").at("state") == "queued",
            "Missing edition prevented a repair request or exposed an incomplete catalog");
    databases.check_updates();
    require(fetched == std::vector<std::string>{maxmind::city_edition.name} && current() != incomplete &&
            databases.status().at("databases").size() == maxmind::editions.size(),
            "Automatic repair did not restore just the missing edition");

    maxmind::files::replace_private_file(root / "automatic.json", "");
    require(databases.status().at("automatic").at("state") == "unavailable",
            "Empty private settings were accepted as a missing optional cache");
}

void write_location_database(const fs::path& generation, const maxmind::Edition& edition, std::string_view city) {
    const auto path = generation / (std::string(edition.name) + ".mmdb");
    const auto file = maxmind::files::create_file(path);
    maxmind::files::write_all(file.get(), dc24h::test::fixture_database(edition.name, 1796342400, city));
}

void partial_location_startup(const fs::path& root) {
    require(maxmind::files::create_directory(root), "Cannot create partial GeoLite2 fixture");
    const auto city_only = root / ("set-" + maxmind::files::random_hex(16));
    const auto country_only = root / ("set-" + maxmind::files::random_hex(16));
    require(maxmind::files::create_directory(city_only) && maxmind::files::create_directory(country_only),
            "Cannot create partial GeoLite2 sets");
    write_location_database(city_only, maxmind::city_edition, "Warsaw");
    maxmind::files::write_current(root, city_only);
    dc24h::network::MaxMindLocation existing(root);
    const auto city = existing.lookup("127.0.0.1");
    require(city.country == "PL=Poland" && city.city == "Warsaw", "City-only GeoLite2 startup lost the working edition");

    write_location_database(country_only, maxmind::country_edition, "Krakow");
    maxmind::files::write_current(root, country_only);
    dc24h::network::MaxMindLocation restarted(root);
    const auto country = restarted.lookup("127.0.0.1");
    require(country.country == "PL=Poland" && country.city.empty(), "Country-only GeoLite2 startup lost the working edition");
    std::this_thread::sleep_for(1100ms);
    require(existing.lookup("127.0.0.1").city == "Warsaw", "Incomplete replacement displaced the previous GeoLite2 set");

    write_location_database(country_only, maxmind::city_edition, "Krakow");
    std::this_thread::sleep_for(1100ms);
    require(restarted.lookup("127.0.0.1").city == "Krakow", "Missing edition was not retried for the selected GeoLite2 set");
    require(existing.lookup("127.0.0.1").city == "Krakow", "Completed replacement did not become the active GeoLite2 set");
}
} // namespace

int main() {
    try {
        std::cerr << "Prepare protected MaxMind fixture directory\n";
        const TestDirectory directory;
        std::cerr << "Recover publication after a failed or missing generation\n";
        publication_recovery(directory.path / "recovery");
        std::cerr << "Recover automatic update schedule\n";
        update_schedule(directory.path / "schedule");
        std::cerr << "Repair automatic updates with incomplete data\n";
        automatic_recovery(directory.path / "automatic");
        std::cerr << "Load and complete a partial lookup generation\n";
        partial_location_startup(directory.path / "partial");
        std::cerr << "Replace and reload the active lookup generation\n";
        const auto root = directory.path / "maxminddb";
        maxmind::Databases databases(root);
        require(databases.status().at("databases").empty(), "Expected an empty GeoLite2 catalog");
        require(install(databases, "Warsaw").at("databases").size() == 3, "Incomplete GeoLite2 publication");
        const auto first = maxmind::files::read_current(root);
        require(first && maxmind::files::valid_generation_name(*first), "Missing GeoLite2 generation pointer");
        dc24h::network::MaxMindLocation lookup(root);
        const auto original = lookup.lookup("127.0.0.1");
        require(original.country == "PL=Poland" && original.city == "Warsaw", "First GeoLite2 lookup failed");
        const auto mapped = lookup.lookup("::ffff:127.0.0.1");
        require(mapped.country == original.country && mapped.city == original.city,
                "IPv4-mapped IPv6 address did not match the IPv4 database");
        require(lookup.lookup(std::string("127.0.0.1\0invalid", 17)).city.empty(),
                "Invalid address with an embedded NUL was accepted");
        bool refused{};
        try { (void)install(databases, "Krakow", true); }
        catch (const maxmind::Error& error) { refused = error.status == 400 && std::string_view(error.what()) == "invalid_city_archive"; }
        require(refused && maxmind::files::read_current(root) == first, "Rejected archive disturbed the active catalog");
        const auto incomplete = root / ("set-" + maxmind::files::random_hex(16));
        require(maxmind::files::create_directory(incomplete), "Cannot create incomplete GeoLite2 set");
        maxmind::files::write_current(root, incomplete);
        std::this_thread::sleep_for(1100ms);
        require(lookup.lookup("127.0.0.1").city == "Warsaw", "Incomplete GeoLite2 set replaced a working lookup");
        maxmind::files::write_current(root, root / *first);
        (void)install(databases, "Krakow");
        require(maxmind::files::read_current(root) != first, "GeoLite2 generation pointer did not advance");
        for (int attempt = 0; attempt < 50; ++attempt) {
            if (lookup.lookup("127.0.0.1").city == "Krakow") {
                require(fs::remove(root / "current"), "Cannot remove GeoLite2 generation pointer");
                std::this_thread::sleep_for(1100ms);
                require(lookup.lookup("127.0.0.1").city.empty(), "Removed GeoLite2 selector stayed active");
                std::cerr << "Remove protected MaxMind fixture directory\n";
                return 0;
            }
            std::this_thread::sleep_for(40ms);
        }
        throw std::runtime_error("Location did not reload the new database set");
    } catch (const std::exception& error) { std::cerr << error.what() << '\n'; }
    return 1;
}
