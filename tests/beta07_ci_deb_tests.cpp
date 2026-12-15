#include "beta07_ci_deb.hpp"

#include <sys/stat.h>

using namespace beta_test;

int main() {
    if (tool("dpkg").empty() || tool("dpkg-deb").empty() || trim(checked({"dpkg", "--print-architecture"})) != "amd64") {
        std::cout << "Requires amd64 Debian dpkg tools\n";
        return 77;
    }
    // Reproduce the restrictive umask of disposable Debian VM CI.
    ::umask(0077);
    return test_main([] {
        const TestDirectory root("dc24h-ci-deb");
        const auto old = root.path / "old";
        const auto current = root.path / "new";
        const auto make_executable = [](const fs::path& path, std::string_view body) {
            write_private_file(path, body);
            fs::permissions(path, fs::perms::owner_exec, fs::perm_options::add);
        };
        make_executable(old, "#!/bin/sh\necho old\n");
        make_executable(current, "#!/bin/sh\necho new\n");
        const std::string sha(40, 'a'), other(40, 'b');
        const auto controls = [](const fs::path& package) {
            return checked({"dpkg-deb", "--ctrl-tarfile", package.string()});
        };
        const auto field = [](const fs::path& package, const std::string& key = "") {
            std::vector<std::string> args{"dpkg-deb", "--field", package.string()};
            if (!key.empty()) {
                args.push_back(key);
            }
            return checked(std::move(args));
        };
        const auto contains = [](const std::string& value, std::string_view substring) {
            return value.find(substring) != value.npos;
        };
        for (const bool legacy : {true, false}) {
            const auto paths = deb::layout(legacy);
            const auto binary = legacy ? old : current;
            const auto archive = deb::build(binary, root.path / (paths.name + "-stage"),
                legacy ? deb::prior_version : deb::current_version, legacy ? sha : other, binary, false, false, legacy);
            const auto control = field(archive);
            require(contains(control, "Package: " + paths.name + "\n") &&
                    contains(control, "Conflicts: " + paths.opposite + "\n") &&
                    contains(control, "Depends: libc6, libstdc++6") && !contains(control, "Replaces:") &&
                    !contains(control, "Provides:") && !contains(control, "Breaks:"));
            require(trim(field(archive, "Package")) == paths.name);
            const auto scripts = controls(archive);
            require(!contains(scripts, "preinst") && !contains(scripts, "postinst") && !contains(scripts, "#!/bin/sh"));
            const auto extracted = root.path / (paths.name + "-extract");
            checked({"dpkg-deb", "--extract", archive.string(), extracted.string()});
            constexpr auto directory_mode = fs::perms::owner_all | fs::perms::group_read |
                fs::perms::group_exec | fs::perms::others_read | fs::perms::others_exec;
            constexpr auto access_mask = fs::perms::all;
            require((fs::status(root.path).permissions() & access_mask) == fs::perms::owner_all,
                    "Fixture parent must remain private");
            require((fs::status(root.path / (paths.name + "-stage")).permissions() & access_mask) ==
                    fs::perms::owner_all, "Staging root must become private again");
            for (const auto& entry : fs::recursive_directory_iterator(extracted)) {
                if (fs::is_directory(entry.symlink_status())) {
                    require((entry.status().permissions() & access_mask) == directory_mode,
                            "DEB payload directories must be 0755 independent of umask");
                }
            }
            require(read_file(extracted / paths.binary) == read_file(binary));
            require(read_file(extracted / paths.admin) == read_file(binary));
            const auto unit = read_file(extracted / paths.service);
            require(contains(unit, "ConditionPathExists=" + std::string(deb::unit_guard)) &&
                    contains(unit, "ExecStart=/" + paths.binary.string() + " --version") &&
                    !contains(unit, "WantedBy") && !contains(unit, "[Install]"));
            const auto provenance = read_file(extracted / paths.provenance);
            require(contains(provenance, "source-sha=" + (legacy ? sha : other)) &&
                    contains(provenance, "binary-sha256=" + file_sha256(binary)));
            rejects([&] { deb::build(binary, root.path / (paths.name + "-stage"),
                legacy ? deb::prior_version : deb::current_version, sha, {}, false, false, legacy); });
        }
        const auto invalid = root.path / "invalid";
        for (const auto* version : {deb::current_version, deb::preinst_version}) {
            rejects([&] { deb::build(old, invalid, version, sha, {}, false, false, true); });
        }
        rejects([&] { deb::build(old, invalid, deb::prior_version, sha, {}, false, true, true); });
        for (const bool preinst : {true, false}) {
            const auto version = preinst ? deb::preinst_version : deb::postinst_version;
            const auto archive = deb::build(current, root.path / version, version, other, {}, preinst, !preinst);
            require(trim(field(archive, "Version")) == version);
            const auto scripts = controls(archive);
            require(contains(scripts, preinst ? "preinst" : "postinst") &&
                    contains(scripts, preinst ? "#!/bin/sh\nexit 41\n" : "#!/bin/sh\nexit 42\n"));
            rejects([&] { deb::build(current, invalid, version, other); });
        }
        rejects([&] { deb::build(current, invalid, deb::current_version, other, {}, true); });
        rejects([&] { deb::build(current, invalid, deb::postinst_version, other, {}, true, true); });
        const auto archive = deb::build(old, root.path / "historical-stage", deb::prior_version, sha, current);
        const auto extracted = root.path / "historical";
        checked({"dpkg-deb", "--extract", archive.string(), extracted.string()});
        const auto paths = deb::layout();
        require(read_file(extracted / paths.admin) == read_file(current));
        require(contains(read_file(extracted / paths.provenance), "account-admin-sha256=" + file_sha256(current)));
        rejects([&] { deb::build(old, invalid, deb::prior_version, sha, root.path / "missing"); });
        rejects([&] { deb::build(root.path / "missing", invalid, "0.7.99", sha); });
        rejects([&] { deb::build(root.path / "missing", invalid, deb::prior_version, "no-sha"); });
        rejects([&] { deb::build(root.path / "missing", invalid, deb::prior_version, sha); });
        require(!fs::exists(invalid));
    });
}
