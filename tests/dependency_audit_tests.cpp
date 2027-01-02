#include "beta_test_support.hpp"
#include "process_test_command.hpp"

#include <algorithm>
#include <cstdlib>
#include <map>
#include <regex>
#include <set>
#include <sstream>

namespace {
using namespace process_test;
using Json = nlohmann::json;
using Libraries = std::set<std::string>;

const Libraries product{"libcrypto.so.3", "libgcrypt.so.20", "libmaxminddb.so.0", "libssl.so.3"};
// Ubuntu 22.04 uses SONAME 2. Debian 12/13 and Ubuntu 24.04/26.04 use 3.
const Libraries utf8proc{"libutf8proc.so.2", "libutf8proc.so.3"};
const Libraries runtime{"libc.so.6", "libgcc_s.so.1", "libm.so.6", "libstdc++.so.6"};
const Libraries bullseye_runtime{"libc++.so.1", "libc++abi.so.1", "libunwind.so.1", "libpthread.so.0",
                                 "libdl.so.2", "librt.so.1"};
const std::map<std::string, Libraries> sanitizers{
    {"address", {"libasan.so.6", "libasan.so.8"}},
    {"undefined", {"libubsan.so.1"}},
    {"thread", {"libtsan.so.0", "libtsan.so.2"}}
};

enum class RuntimeProfile { gnu, clang, bullseye };

bool static_sanitizer(RuntimeProfile profile, std::string_view mode) {
    return profile != RuntimeProfile::gnu && (mode == "address" || mode == "undefined");
}

Libraries needed_entries(const fs::path& binary, const std::string& readelf, const std::string& expected_runpath) {
    const auto result = capture({readelf, "-d", binary.string()}, 5s, {}, {"LC_ALL=C"});
    require(result.status == 0, "Cannot read dynamic section of " + binary.filename().string());
    const auto runpath = result.out.find("(RUNPATH)");
    const auto exact_path = runpath != result.out.npos &&
        result.out.find("(RUNPATH)", runpath + 1) == result.out.npos &&
        result.out.substr(runpath, result.out.find('\n', runpath) - runpath)
            .ends_with("Library runpath: [" + expected_runpath + "]");
    require(result.out.find("(RPATH)") == result.out.npos &&
            (expected_runpath.empty() ? runpath == result.out.npos : exact_path),
            binary.filename().string() + " has an unexpected runtime search path");
    const std::regex needed(R"(\(NEEDED\)\s+Shared library: \[([^\]]+)\])");
    Libraries libraries;
    for (std::sregex_iterator item(result.out.begin(), result.out.end(), needed), end; item != end; ++item) {
        libraries.insert((*item)[1].str());
    }
    return libraries;
}

bool check_libraries(std::string_view name, const Libraries& needed, bool with_database,
                     const std::string& mode, std::ostream& errors, RuntimeProfile profile = RuntimeProfile::gnu,
                     const std::string& clang_tsan_soname = {}) {
    auto required = product;
    if (with_database) { required.insert("libmariadb.so.3"); }
    if (name == "dc24h") {
        required.insert("libcurl.so.4");
    }
    for (const auto& library : required) {
        if (!needed.contains(library)) {
            errors << name << " is missing a required library: " << library << '\n';
            return false;
        }
    }
    auto allowed = required;
    allowed.insert(runtime.begin(), runtime.end());
    if (profile == RuntimeProfile::bullseye) {
        allowed.insert(bullseye_runtime.begin(), bullseye_runtime.end());
    }
    const bool sanitizer_is_static = static_sanitizer(profile, mode);
    if (sanitizer_is_static) {
        // The static Clang runtimes can use these glibc components.
        allowed.insert("libresolv.so.2");
        if (mode == "undefined") { allowed.insert("ld-linux-x86-64.so.2"); }
    }
    const auto selected_utf8 = std::count_if(utf8proc.begin(), utf8proc.end(), [&](const auto& library) {
        return needed.contains(library);
    });
    if (selected_utf8 != 1) {
        errors << name << " must link exactly one of libutf8proc.so.2 and libutf8proc.so.3\n";
        return false;
    }
    allowed.insert(utf8proc.begin(), utf8proc.end());
    if (!mode.empty() && !sanitizers.contains(mode)) {
        errors << "DC24H_SANITIZER must be address, undefined, thread, or empty\n";
        return false;
    }
    const bool uses_clang_tsan = mode == "thread" && profile != RuntimeProfile::gnu;
    if (uses_clang_tsan) {
        if (clang_tsan_soname.empty() || !needed.contains(clang_tsan_soname)) {
            errors << name << " is missing the configured Clang ThreadSanitizer runtime\n";
            return false;
        }
        allowed.insert(clang_tsan_soname);
    }
    for (const auto& [sanitizer, libraries] : sanitizers) {
        const auto count = std::count_if(libraries.begin(), libraries.end(), [&](const auto& library) {
            return needed.contains(library);
        });
        if (sanitizer == mode && !sanitizer_is_static && !uses_clang_tsan) {
            if (count != 1) {
                errors << name << " must link exactly one " << mode << " sanitizer runtime\n";
                return false;
            }
            allowed.insert(libraries.begin(), libraries.end());
        } else if (count != 0) {
            errors << name << " links an unexpected shared " << sanitizer << " sanitizer runtime\n";
            return false;
        }
    }
    for (const auto& library : needed) {
        if (!allowed.contains(library)) {
            errors << name << " links an unexpected library: " << library << '\n';
            return false;
        }
    }
    return true;
}

void check_clang_sanitizer(const fs::path& binary, const std::string& readelf, const std::string& mode) {
    const std::map<std::string, std::string> symbols{{"address", "__asan_init"},
        {"undefined", "__ubsan_handle_type_mismatch_v1_abort"}};
    const auto result = capture({readelf, "--syms", "--wide", binary.string()}, 10s, {}, {"LC_ALL=C"});
    require(result.status == 0, "Cannot read Clang sanitizer symbols");
    const auto pattern = std::regex("\\bFUNC\\s+\\w+\\s+\\w+\\s+[0-9]+\\s+" + symbols.at(mode) + "\\b");
    require(std::regex_search(result.out, pattern), "Missing linked Clang " + mode + " sanitizer runtime");
}

void check_policy_regressions() {
    // Independent fixture. Removing a required SONAME from the audit must fail this check.
    for (const std::string_view name : {"dc24h", "dc24h-owner", "dc24h-account-admin"}) {
        for (const auto* utf8 : {"libutf8proc.so.2", "libutf8proc.so.3"}) {
            const Libraries common{"libcrypto.so.3", "libssl.so.3", "libgcrypt.so.20",
                                   "libmariadb.so.3", "libmaxminddb.so.0", "libc.so.6", utf8};
            auto normal = common;
            if (name == "dc24h") {
                normal.insert("libcurl.so.4");
            }
            const auto check = [&](std::string_view label, bool expected, const std::string& mode = "",
                                   std::initializer_list<std::string> add = {}, const std::string& remove = "",
                                   RuntimeProfile profile = RuntimeProfile::gnu, const std::string& clang_tsan_soname = "") {
                auto fixture = normal;
                fixture.erase(remove);
                fixture.insert(add);
                std::ostringstream errors;
                require(check_libraries(name, fixture, true, mode, errors, profile, clang_tsan_soname) == expected,
                        "Dependency policy regression for " + std::string(name) + ": " + std::string(label));
            };
            check("required libraries", true);
            check("missing MariaDB", false, "", {}, "libmariadb.so.3");
            auto without_database = normal;
            without_database.erase("libmariadb.so.3");
            std::ostringstream errors;
            require(check_libraries(name, without_database, false, "", errors) &&
                    !check_libraries(name, normal, false, "", errors),
                    "MariaDB-free dependency policy regression for " + std::string(name));
            check("missing MaxMindDB", false, "", {}, "libmaxminddb.so.0");
            check("wrong MaxMindDB SONAME", false, "", {"libmaxminddb.so.1"}, "libmaxminddb.so.0");
            check("extra MaxMindDB SONAME", false, "", {"libmaxminddb.so.1"});
            check("unexpected library", false, "", {"libunexpected.so.1"});
            check("unselected sanitizer", false, "", {"libubsan.so.1"});
            check("selected UBSan", true, "undefined", {"libubsan.so.1"});
            check("selected ASan 6", true, "address", {"libasan.so.6"});
            check("selected ASan 8", true, "address", {"libasan.so.8"});
            check("selected TSan 0", true, "thread", {"libtsan.so.0"});
            check("selected TSan 2", true, "thread", {"libtsan.so.2"});
            check("missing selected sanitizer", false, "undefined");
            check("foreign sanitizer", false, "undefined", {"libubsan.so.1", "libasan.so.8"});
            const auto* clang_tsan = "libclang_rt.tsan-x86_64.so";
            check("Clang shared TSan in a GNU TSan build", false, "thread", {"libtsan.so.2", clang_tsan});
            for (const auto profile : {RuntimeProfile::clang, RuntimeProfile::bullseye}) {
                check("Clang shared TSan", true, "thread", {clang_tsan}, "", profile, clang_tsan);
                check("missing Clang shared TSan", false, "thread", {}, "", profile, clang_tsan);
                check("Clang shared TSan from another build", false, "thread",
                      {"libclang_rt.tsan.so"}, "", profile, clang_tsan);
                check("Clang shared TSan with a second thread runtime", false, "thread",
                      {clang_tsan, "libtsan.so.2"}, "", profile, clang_tsan);
                check("Clang shared TSan in a release build", false, "", {clang_tsan}, "", profile, clang_tsan);
                check("static ASan resolver", true, "address", {"libresolv.so.2"}, "", profile);
                check("static UBSan loader and resolver", true, "undefined",
                      {"ld-linux-x86-64.so.2", "libresolv.so.2"}, "", profile);
                check("shared ASan in a static build", false, "address", {"libasan.so.8"}, "", profile);
                check("shared UBSan in a static build", false, "undefined", {"libubsan.so.1"}, "", profile);
                check("Clang release resolver", false, "", {"libresolv.so.2"}, "", profile);
                check("Clang release loader", false, "", {"ld-linux-x86-64.so.2"}, "", profile);
                check("unexpected static ASan dependency", false, "address", {"ld-linux-x86-64.so.2"}, "", profile);
            }
        }
    }
}

void check_webadmin(const fs::path& root) {
    const auto package = Json::parse(read_file(root / "webadmin/package.json"));
    const auto lockfile = Json::parse(read_file(root / "webadmin/package-lock.json"));
    require(lockfile.at("lockfileVersion") == 3, "Unsupported WebAdmin lockfile version");
    const auto& packages = lockfile.at("packages");
    const auto& locked = packages.at("");
    require(locked.is_object(), "WebAdmin lockfile has no root package");
    const std::regex exact(R"([0-9]+\.[0-9]+\.[0-9]+)");
    for (const auto* field : {"dependencies", "devDependencies"}) {
        const auto declared = package.value(field, Json::object());
        require(declared == locked.value(field, Json::object()), std::string("WebAdmin lockfile differs in ") + field);
        for (const auto& [name, version] : declared.items()) {
            require(version.is_string() && std::regex_match(version.get_ref<const std::string&>(), exact),
                    "WebAdmin dependency is not an exact version: " + name);
            require(packages.at("node_modules/" + name).at("version") == version,
                    "WebAdmin package version does not match the direct dependency: " + name);
        }
    }
    const std::regex sha512(R"(sha512-[A-Za-z0-9+/]{86}==)");
    for (const auto& [name, meta] : packages.items()) {
        if (name.empty()) { continue; }
        require(meta.is_object() && meta.value("resolved", std::string{}).starts_with("https://registry.npmjs.org/"),
                "WebAdmin package is not from the npm registry: " + name);
        require(std::regex_match(meta.value("integrity", std::string{}), sha512),
                "WebAdmin package has no sha512 integrity: " + name);
    }
}

void check_security_tests(const fs::path& root, const fs::path& build, const std::string& ctest, bool integration_required) {
    const auto result = capture({ctest, "--test-dir", build.string(), "--show-only=json-v1"});
    result.expect(0);
    std::set<std::string> registered;
    const auto catalog = Json::parse(result.out);
    for (const auto& test : catalog.at("tests")) {
        registered.insert(test.at("name").get<std::string>());
    }
    std::set<std::string> required;
    std::istringstream manifest(read_file(root / "tests/security_tests.manifest"));
    for (std::string line; std::getline(manifest, line);) {
        const auto first = line.find_first_not_of(" \t\r");
        if (first == line.npos || line[first] == '#') {
            continue;
        }
        auto name = line.substr(first, line.find_last_not_of(" \t\r") - first + 1);
        constexpr std::string_view integration_prefix = "integration:";
        if (name.starts_with(integration_prefix)) {
            if (!integration_required) { continue; }
            name.erase(0, integration_prefix.size());
        }
        require(required.insert(name).second, "Security test manifest contains a duplicate name: " + name);
        require(registered.contains(name), "Security test is not registered: " + name);
    }
}
} // namespace

int main(int argc, char** argv) {
    return beta_test::test_main([&] {
        process_test::require(argc == 9, "Expected source tree, build tree, CTest, readelf, integration flag and three hub binaries");
        check_policy_regressions();
        check_security_tests(argv[1], argv[2], argv[3], std::string_view(argv[5]) == "ON");
        check_webadmin(argv[1]);
        const auto* sanitizer = std::getenv("DC24H_SANITIZER");
        const std::string mode = sanitizer ? sanitizer : "";
        const bool bullseye = os_release_value("ID") == "debian" && os_release_value("VERSION_ID") == "11";
#if defined(__clang__)
        constexpr auto default_profile = RuntimeProfile::clang;
#else
        constexpr auto default_profile = RuntimeProfile::gnu;
#endif
        const auto profile = bullseye ? RuntimeProfile::bullseye : default_profile;
        const fs::path clang_tsan = mode == "thread" ? DC24H_CLANG_TSAN_RUNTIME : "";
        const auto clang_tsan_soname = clang_tsan.filename().string();
        auto expected_runpath = clang_tsan.parent_path().string();
        if (bullseye) {
            if (!expected_runpath.empty()) { expected_runpath += ':'; }
            expected_runpath += "/opt/dc24h-bullseye/lib";
        }
        bool valid = true;
        for (int index = 6; index < argc; ++index) {
            const process_test::fs::path binary = argv[index];
            process_test::require(process_test::fs::is_regular_file(binary), "Missing audited binary: " + binary.filename().string());
            valid = check_libraries(binary.filename().string(), needed_entries(binary, argv[4], expected_runpath),
                                    DC24H_ENABLE_DATABASE, mode, std::cerr, profile, clang_tsan_soname) && valid;
            if (static_sanitizer(profile, mode)) {
                check_clang_sanitizer(binary, argv[4], mode);
            }
        }
        process_test::require(valid, "Dependency audit failed");
        std::cout << "Dependency audit OK\n";
    });
}
