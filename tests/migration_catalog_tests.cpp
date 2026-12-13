#include "beta_test_support.hpp"
#include "process_test_command.hpp"

namespace {
using namespace process_test;
using Json = nlohmann::json;

struct Catalog {
    const TestDirectory directory{"dc24h-catalog"};
    const fs::path migrations = directory.path / "migrations";
    const fs::path output = directory.path / "generated.hpp";
    const fs::path script = directory.path / "catalog.cmake";
    const fs::path second = migrations / "0002_migration_state.sql";
    const std::string cmake;
    Json manifest;

    Catalog(const fs::path& root, std::string cmake_path) : cmake(std::move(cmake_path)) {
        fs::copy(root / "database/migrations", migrations, fs::copy_options::recursive);
        manifest = Json::parse(read_file(migrations / "manifest.json"));
        write_private_file(script, "cmake_minimum_required(VERSION 3.22)\ninclude([[" +
            (root / "cmake/Migrations.cmake").string() + "]])\ndc24h_generate_migrations([[" +
            migrations.string() + "]] [[" + output.string() + "]])\n");
    }

    std::string generate(bool success = true) const {
        write_private_file(migrations / "manifest.json", manifest.dump());
        const auto result = capture({cmake, "-P", script.string()}, 10s);
        require((result.status == 0) == success, "Unexpected migration generator result: " + result.err);
        return success ? read_file(output) : "";
    }
};

void exact_bytes(Catalog& catalog) {
    constexpr std::string_view a = "INSERT INTO fixture VALUES ('ż; @name@ $<CONFIG> ${unchanged}')\n";
    constexpr std::string_view b = "UPDATE fixture SET value='second;step'\n";
    auto& entries = catalog.manifest.at("migrations");
    const auto version = entries.size() + 1;
    auto prefix = std::to_string(version);
    prefix.insert(0, 4 - prefix.size(), '0');
    const auto first = prefix + "_fixture_01.sql";
    const auto second = prefix + "_fixture_02.sql";
    entries.push_back({{"version", version}, {"name", "fixture"}, {"files", {first, second}}});
    write_private_file(catalog.migrations / first, a);
    write_private_file(catalog.migrations / second, b);
    const auto generated = catalog.generate();
    contains(generated, beta_test::file_sha256(catalog.migrations / "0001_schema_migrations.sql"));
    const auto joined = std::to_string(a.size()) + ':' + std::string(a) + std::to_string(b.size()) + ':' + std::string(b);
    contains(generated, beta_test::sha256(joined));
    contains(generated, a);
    contains(generated, b);
}

void invalid_entries(Catalog& catalog) {
    auto& second = catalog.manifest.at("migrations").at(1);
    for (const Json& version : {Json(3), Json("2")}) {
        second["version"] = version;
        catalog.generate(false);
    }
    second["version"] = 2;
    second["files"] = {"../0002_migration_state.sql"};
    catalog.generate(false);
}

void invalid_contents(Catalog& catalog) {
    const auto original = read_file(catalog.second);
    const std::vector<std::string> invalid{"", std::string(65537, 'x'), ")DC24H_MIG\"",
                                           "SELECT 1\r\n", std::string("SELECT 1\0", 9)};
    for (const auto& contents : invalid) {
        write_private_file(catalog.second, contents);
        catalog.generate(false);
    }
    write_private_file(catalog.second, original);
    write_private_file(catalog.migrations / "0003_forgotten.sql", "SELECT 1");
    catalog.generate(false);
}

void invalid_files(Catalog& catalog) {
    const auto contents = read_file(catalog.second);
    fs::remove(catalog.second);
    catalog.generate(false);
    const auto external = catalog.directory.path / "external.sql";
    write_private_file(external, contents);
    fs::create_symlink(external, catalog.second);
    catalog.generate(false);
    fs::remove(catalog.second);
    write_private_file(catalog.second, contents);
    auto& files = catalog.manifest.at("migrations").at(1).at("files");
    const auto duplicate = files.at(0);
    files.push_back(duplicate);
    catalog.generate(false);
}
} // namespace

int main(int argc, char** argv) {
    return beta_test::test_main([&] {
        process_test::require(argc == 3, "Expected the source tree and CMake executable");
        for (const auto test : {exact_bytes, invalid_entries, invalid_contents, invalid_files}) {
            Catalog catalog(argv[1], argv[2]);
            test(catalog);
        }
    });
}
