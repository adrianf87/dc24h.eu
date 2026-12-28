#include "beta_source_checks.hpp"
#include "project_checks.hpp"

#include <charconv>
#include <regex>
#include <sstream>

namespace {
using namespace beta_test;
using project_checks::Paths;

Paths markdown_at(const fs::path& directory) {
    Paths paths;
    for (const auto& entry : fs::recursive_directory_iterator(directory)) {
        if (entry.is_regular_file() && entry.path().extension() == ".md") {
            paths.insert(entry.path().lexically_relative(directory));
        }
    }
    return paths;
}

std::string percent_decode(std::string_view text) {
    std::string decoded;
    for (std::size_t offset = 0; offset < text.size(); ++offset) {
        if (text[offset] == '%' && text.size() - offset >= 3) {
            unsigned byte = 0;
            const auto* begin = text.data() + offset + 1;
            const auto [end, error] = std::from_chars(begin, begin + 2, byte, 16);
            if (error == std::errc{} && end == begin + 2) {
                decoded += static_cast<char>(byte);
                offset += 2;
                continue;
            }
        }
        decoded += text[offset];
    }
    return decoded;
}

void check_documentation(SourceChecks& sources, const std::string& display) {
    const auto& root = sources.root();
    const auto us = markdown_at(root / "doc/us");
    const auto pl = markdown_at(root / "doc/pl");
    const auto [us_only, pl_only] = project_checks::documentation_language_mismatches(us, pl);
    sources.expect(!us.empty(), "US documentation tree is empty");
    for (const auto& name : us_only) {
        sources.expect(false, "Missing PL counterpart for " + name.string());
    }
    for (const auto& name : pl_only) {
        sources.expect(false, "Missing US counterpart for " + name.string());
    }

    const Paths introductions{"README.md", "webadmin/README.md", "doc/README.md", "doc/us/README.md",
                              "doc/pl/README.md", "doc/us/WEBADMIN.md", "doc/pl/WEBADMIN.md"};
    Paths documents{"README.md", "webadmin/README.md", "CHANGELOG.md"};
    for (const auto& name : markdown_at(root / "doc")) {
        documents.insert("doc" / name);
    }
    const std::regex links(R"(\[[^\]]*\]\(([^\s)]+)\))");
    const std::regex scheme(R"(^[A-Za-z][A-Za-z0-9+.-]*:)");
    for (const auto& name : documents) {
        const auto text = sources.check(name);
        try {
            // The JSON encoder validates UTF-8 bytes before serializing a string.
            static_cast<void>(Json(text).dump());
        } catch (const Json::type_error&) {
            sources.expect(false, name.string() + " contains invalid UTF-8");
        }
        if (introductions.contains(name)) {
            std::istringstream lines(text);
            bool found = false;
            std::string line;
            for (int index = 0; index < 6 && std::getline(lines, line); ++index) {
                found |= line.find(display) != line.npos;
            }
            sources.expect(found, name.string() + " is missing the current version from its introduction");
        }
        for (auto match = std::sregex_iterator(text.begin(), text.end(), links); match != std::sregex_iterator(); ++match) {
            const auto target = (*match)[1].str();
            if (target.starts_with("//") || std::regex_search(target, scheme)) {
                continue;
            }
            const auto path = target.substr(0, target.find_first_of("?#"));
            if (path.empty()) {
                continue;
            }
            const auto decoded = percent_decode(path);
            if (decoded.find('\0') != decoded.npos) {
                sources.expect(false, name.string() + ": invalid local link target " + target);
                continue;
            }
            const auto local = fs::weakly_canonical(root / name.parent_path() / decoded);
            const auto relative = local.lexically_relative(root);
            if (relative.empty() || *relative.begin() == "..") {
                sources.expect(false, name.string() + ": link leaves project: " + target);
            } else {
                sources.expect(fs::exists(local), name.string() + ": missing local link target: " + target);
            }
        }
    }
}

void check_manifest(SourceChecks& sources, const std::string& display) {
    const std::regex release(R"((.+-rc\.\d+\+build\.)(\d+))");
    std::smatch match;
    if (!std::regex_match(display, match, release)) {
        return;
    }
    const auto directory = sources.root() / "config/upgrades";
    const auto filename = display + ".json";
    const auto manifest = Json::parse(read_file(directory / filename));
    const auto native_catalog = Json::parse(sources.check("database/migrations/manifest.json")).at("migrations");
    require(native_catalog.is_array() && !native_catalog.empty(), "Invalid native migration catalog");
    const Json expected{{"version", display}, {"hub_migration", native_catalog.size()},
                        {"webadmin_migration", sources.sql_file_count("database/stage4")},
                        {"files", "stage4-install-inventory"}};
    for (const auto& [field, value] : expected.items()) {
        sources.expect(manifest.contains(field) && manifest.at(field) == value, filename + ": incorrect " + field);
    }
    const auto from = manifest.value("from", std::vector<std::string>{});
    sources.expect(std::ranges::find(from, display) != from.end(), filename + ": missing same-version upgrade path");
    const auto previous = match[1].str() + std::to_string(std::stoll(match[2]) - 1);
    if (fs::is_regular_file(directory / (previous + ".json"))) {
        sources.expect(std::ranges::find(from, previous) != from.end(), filename + ": missing direct upgrade from " + previous);
    }
}

void check_project(const fs::path& root) {
    SourceChecks sources(fs::canonical(root));
    const auto cmake = sources.check("CMakeLists.txt");
    std::smatch match;
    require(std::regex_search(cmake, match, std::regex(R"(project\(dc24h VERSION (\d+\.\d+\.\d+) LANGUAGES CXX\))")),
            "CMake project version is missing");
    const auto version = match[1].str();
    require(std::regex_search(cmake, match, std::regex(R"re(set\(DC24H_VERSION "([^"]+)"\))re")),
            "DC24H_VERSION is missing");
    const auto display = match[1].str();
    const auto package = Json::parse(sources.check("webadmin/package.json"));
    const auto lock = Json::parse(sources.check("webadmin/package-lock.json"));
    sources.expect(package.value("version", "") == version, "package.json version differs from CMake");
    sources.expect(lock.value("version", "") == version, "package-lock.json version differs from CMake");
    sources.expect(lock.value("packages", Json::object()).value("", Json::object()).value("version", "") == version,
                   "package-lock.json root package version differs from CMake");
    sources.check("webadmin/src/lib/status.ts", {"export const WEBADMIN_VERSION = \"" + display + "\";"});
    check_manifest(sources, display);

    const std::regex releases(R"((?:alpha|beta)-\d+\.\d+(?:\.\d+)?|\d+\.\d+\.\d+-rc\.\d+\+build\.\d+)");
    // The dashboard spec uses the versioned snapshot in fixtures.ts.
    for (const auto name : {"tests/process_tests.cpp", "webadmin/tests/fixtures.ts", "webadmin/tests/panel.spec.ts",
                            "webadmin/tests/live-panel.mjs"}) {
        const auto fixture = sources.check(name);
        std::set<std::string> versions;
        for (auto it = std::sregex_iterator(fixture.begin(), fixture.end(), releases); it != std::sregex_iterator(); ++it) {
            versions.insert(it->str());
        }
        sources.expect(versions == std::set{display}, std::string(name) + ": release fixtures differ from DC24H_VERSION");
    }
    constexpr auto incident_fixture = "webadmin/tests/remote-incident-journal.test.ts";
    const auto journal = sources.check(incident_fixture, {"version: WEBADMIN_VERSION"});
    sources.expect(!std::regex_search(journal, releases), std::string(incident_fixture) + ": use the current WebAdmin version");

    check_documentation(sources, display);
    sources.finish();
    std::cout << "Release metadata, documentation UTF-8, PL/US file parity and local Markdown targets passed\n";
}
} // namespace

int main(int argc, char** argv) {
    return beta_test::test_main([&] {
        require(argc == 2, "Expected the source tree");
        check_project(argv[1]);
    });
}
