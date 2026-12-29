#include "maxmind_fixtures.hpp"
#include "../src/network/maxmind_location.hpp"
#include "../src/operations/stage4/maxmind_archive.hpp"
#include "../src/operations/stage4/maxmind_files.hpp"

#include <algorithm>
#include <archive.h>
#include <archive_entry.h>
#include <array>
#include <filesystem>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <thread>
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

nlohmann::json install(maxmind::Databases& databases, std::string_view city, bool invalid = false) {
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
    }, wire.size(), [] {});
}
} // namespace

int main() {
    try {
        const TestDirectory directory;
        const auto root = directory.path / "maxminddb";
        maxmind::Databases databases(root);
        require(databases.status().at("databases").empty(), "Expected an empty GeoLite2 catalog");
        require(install(databases, "Warsaw").at("databases").size() == 3, "Incomplete GeoLite2 publication");
        const auto first = maxmind::files::read_current(root);
        require(first && maxmind::files::valid_generation_name(*first), "Missing GeoLite2 generation pointer");
        dc24h::network::MaxMindLocation lookup(root);
        const auto original = lookup.lookup("127.0.0.1");
        require(original.country == "PL=Poland" && original.city == "Warsaw", "First GeoLite2 lookup failed");
        bool refused{};
        try { (void)install(databases, "Krakow", true); }
        catch (const maxmind::Error& error) { refused = error.status == 400 && std::string_view(error.what()) == "invalid_city_archive"; }
        require(refused && maxmind::files::read_current(root) == first, "Rejected archive disturbed the active catalog");
        (void)install(databases, "Krakow");
        require(maxmind::files::read_current(root) != first, "GeoLite2 generation pointer did not advance");
        for (int attempt = 0; attempt < 50; ++attempt) {
            if (lookup.lookup("127.0.0.1").city == "Krakow") { return 0; }
            std::this_thread::sleep_for(40ms);
        }
        throw std::runtime_error("Location did not reload the new database set");
    } catch (const std::exception& error) { std::cerr << error.what() << '\n'; }
    return 1;
}
