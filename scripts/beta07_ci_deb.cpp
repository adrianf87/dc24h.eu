#include "beta07_ci_deb.hpp"

#include <unistd.h>

namespace beta_test::deb {
namespace {

void write(const fs::path& path, std::string_view value, fs::perms mode) {
    fs::create_directories(path.parent_path());
    write_private_file(path, value);
    fs::permissions(path, mode);
}

constexpr auto public_file = fs::perms::owner_read | fs::perms::owner_write |
    fs::perms::group_read | fs::perms::others_read;
constexpr auto executable = public_file | fs::perms::owner_exec | fs::perms::group_exec | fs::perms::others_exec;

} // namespace

Layout layout(bool legacy) {
    const std::string name = legacy ? legacy_package : package;
    const auto unit = name + ".service";
    const auto prefix = fs::path("usr/lib") / name;
    return {name, legacy ? package : legacy_package, unit, prefix / "dc24h", prefix / "dc24h-account-admin",
            fs::path("lib/systemd/system") / unit, fs::path("usr/share/doc") / name / "ci-provenance"};
}

fs::path build(const fs::path& binary, const fs::path& stage, std::string_view version, std::string_view sha,
               const fs::path& admin, bool preinst, bool postinst, bool legacy) {
    require(!(preinst && postinst), "Only one controlled package failure is allowed");
    require(!legacy || (version == prior_version && !preinst && !postinst),
            "Legacy named fixture only accepts the pinned previous release");
    const bool version_allowed = preinst ? version == preinst_version : postinst ? version == postinst_version :
        version == prior_version || version == current_version;
    require(version_allowed && hex_string(sha, 40), "Unreviewed package version or source identity");
    const auto usable = [](const fs::path& path) {
        return fs::is_regular_file(path) && ::access(path.c_str(), X_OK) == 0;
    };
    require(stage.is_absolute() && usable(binary), "Exact executable and absolute fixture directory required");
    require(admin.empty() || usable(admin), "Exact account-maintenance executable required");
    const auto files = layout(legacy);
    const auto archive = stage.parent_path() / (files.name + "_" + std::string(version) + "_amd64.deb");
    require(!fs::exists(fs::symlink_status(stage)) && !fs::exists(fs::symlink_status(archive)),
            "Cannot overwrite existing staging directory or package");
    require(trim(checked({"dpkg", "--print-architecture"})) == "amd64", "CI package fixture is pinned to amd64");
    require(fs::create_directory(stage), "Cannot create CI staging directory");
    fs::permissions(stage, fs::perms::owner_all);
    const auto control = stage / "DEBIAN";
    const auto description = preinst ? " Injected pre-unpack failure; never deploy or start.\n" :
        postinst ? " Injected post-unpack failure; never deploy or start.\n" :
        " Not a deployable service, cannot be enabled, has no maintainer scripts.\n";
    write(control / "control", "Package: " + files.name + "\nVersion: " + std::string(version) +
          "\nArchitecture: amd64\nSection: admin\nPriority: optional\n"
          "Maintainer: Isolated CI Fixture <ci@example.invalid>\n"
          "Depends: libc6, libstdc++6, libcurl4t64 | libcurl4\nConflicts: " + files.opposite +
          "\nDescription: Ephemeral dc24h package-manager regression fixture\n" + description, public_file);
    if (preinst) {
        write(control / "preinst", "#!/bin/sh\nexit 41\n", executable);
    }
    if (postinst) {
        write(control / "postinst", "#!/bin/sh\nexit 42\n", executable);
    }
    const auto copy = [&](const fs::path& from, const fs::path& to) {
        fs::create_directories(to.parent_path());
        fs::copy_file(from, to);
        fs::permissions(to, executable);
    };
    copy(binary, stage / files.binary);
    if (!admin.empty()) {
        copy(admin, stage / files.admin);
    }
    write(stage / files.service, "[Unit]\nDescription=Disposable dc24h CI fixture; MUST NOT START\n"
          "ConditionPathExists=" + std::string(unit_guard) + "\n[Service]\nType=oneshot\nExecStart=/" +
          files.binary.string() + " --version\nNoNewPrivileges=yes\nPrivateNetwork=yes\n", public_file);
    write(stage / files.provenance, "synthetic-test-only\nsource-sha=" + std::string(sha) +
          "\nbinary-sha256=" + file_sha256(binary) + "\n" +
          (admin.empty() ? "" : "account-admin-sha256=" + file_sha256(admin) + "\n"), public_file);
    // Package payload directories (including DEBIAN) must be 0755 regardless
    // of the invoking process's umask. The fixture's enclosing directory
    // remains private; only the explicitly synthetic package tree is affected.
    for (const auto& entry : fs::recursive_directory_iterator(stage)) {
        if (fs::is_directory(entry.symlink_status())) {
            fs::permissions(entry.path(), executable);
        }
    }
    // dpkg-deb may replace its output. Build inside the private stage, then
    // publish with a no-replace hard link on the same filesystem.
    const auto staging_archive = stage.parent_path() / (stage.filename().string() + ".archive");
    require(fs::create_directory(staging_archive), "Cannot reserve archive staging directory");
    fs::permissions(staging_archive, fs::perms::owner_all);
    try {
        const auto temporary = staging_archive / "fixture.deb";
        // The archive records the staging root as "./". Do not ship mode
        // 0700 for the package root. Restore private staging after building.
        fs::permissions(stage, executable);
        checked({"dpkg-deb", "--build", "--root-owner-group", stage.string(), temporary.string()}, 30s);
        fs::permissions(stage, fs::perms::owner_all);
        fs::create_hard_link(temporary, archive);
        fs::remove_all(staging_archive);
    } catch (...) {
        std::error_code permissions_error;
        fs::permissions(stage, fs::perms::owner_all, permissions_error);
        fs::remove_all(staging_archive);
        throw;
    }
    return archive;
}

} // namespace beta_test::deb
