#include "beta_test_support.hpp"
#include "install.hpp"

#include <set>
#include <sys/wait.h>
#include <unistd.h>

namespace {
using namespace beta_test;
using namespace dc24h::webadmin_install;

struct Build {
    fs::path tree;
    Json release;
};

class Publication {
public:
    const TestDirectory root{"dc24h-webadmin-install"};
    const fs::path destination = root.path / "install/share/dc24h/webadmin";

    Build build(int number, std::string shared = {}) {
        const auto label = std::to_string(number);
        const auto tree = root.path / ("build-" + label);
        fs::create_directories(tree / "assets");
        auto files = Json::object();
        const auto add = [&](const std::string& name, const std::string& content) {
            write_private_file(tree / name, content);
            files[name] = sha256(tree / name);
        };
        for (const auto* name : entry_files) {
            add(name, label);
        }
        add("assets/" + (shared.empty() ? label : shared) + ".js", "bundle " + label);
        add("assets/" + label + ".css", "style " + label);
        write_private_file(tree / manifest, Json{{"schema", 1}, {"clean", true}, {"version", label},
            {"commit", std::string(39, '0') + label}, {"files", files}}.dump());
        return {tree, verify_tree(tree)};
    }

    void install(const Build& build, const BeforeSync& hook = {}) const {
        publish(build.tree, build.release, destination, hook);
    }

    Snapshots snapshots() const { return inspect_backups(destination.parent_path()); }

    void active(const char* version, std::set<std::string> expected) const {
        require(verify_tree(destination, true).at("version") == version, "Unexpected active WebAdmin version");
        std::set<std::string> files;
        for (const auto& entry : fs::directory_iterator(destination / "assets")) {
            files.insert(entry.path().filename().string());
        }
        require(files == expected, "Unexpected active and retained WebAdmin assets");
    }
};

const std::set<std::string> first_assets{"1.css", "1.js"};
const std::set<std::string> first_and_second_assets{"1.css", "1.js", "2.css", "2.js"};
const std::set<std::string> final_assets{"3.css", "3.js", "4.css", "4.js", "5.css", "5.js"};

void retention() {
    Publication fixture;
    Build latest;
    for (int version = 1; version <= 5; ++version) {
        latest = fixture.build(version);
        fixture.install(latest);
    }
    fixture.active("5", final_assets);
    const auto backups = fixture.snapshots().backups;
    require(backups.size() == 2 && backups[0].release.at("version") == "4" &&
            backups[1].release.at("version") == "3", "Unexpected rollback inventory");
    fixture.install(latest);
    require(fixture.snapshots().backups == backups, "Reinstall changed rollback inventory");
    rejects([&] { verify_tree(fixture.destination); }, "does not match the files");
}

void rollback_retention() {
    Publication fixture;
    const auto first = fixture.build(1);
    const auto second = fixture.build(2);
    const auto third = fixture.build(3);
    fixture.install(first);
    fixture.install(second);
    fixture.install(third);

    const std::set<std::string> all_assets{"1.css", "1.js", "2.css", "2.js", "3.css", "3.js"};
    fixture.install(second);
    fixture.active("2", all_assets);
    const auto rolled_back = fixture.snapshots().backups;
    require(rolled_back.size() == 2 && rolled_back[0].release == third.release &&
            rolled_back[1].release == first.release, "Rollback pruned a distinct previous generation");

    fixture.install(third);
    fixture.active("3", all_assets);
    const auto upgraded = fixture.snapshots().backups;
    require(upgraded.size() == 2 && upgraded[0].release == second.release &&
            upgraded[1].release == first.release, "Reapplying the update pruned a distinct previous generation");
}

void release_metadata_retention() {
    Publication fixture;
    const auto first = fixture.build(1);
    fixture.install(first);

    const auto second = fixture.root.path / "build-2";
    fs::copy(first.tree, second, fs::copy_options::recursive);
    auto release = first.release;
    release["version"] = "2";
    release["commit"] = std::string(39, '0') + "2";
    write_private_file(second / manifest, release.dump());
    fixture.install({second, verify_tree(second)});

    fixture.active("2", first_assets);
    const auto backups = fixture.snapshots().backups;
    require(backups.size() == 1 && backups[0].release == first.release,
            "A distinct release with identical bundled files was pruned");
}

void clock_changes() {
    Publication fixture;
    const auto timestamp = fs::file_time_type::clock::now();
    for (int version = 1; version <= 5; ++version) {
        fixture.install(fixture.build(version));
        auto backups = fixture.snapshots().backups;
        for (const auto& backup : backups) {
            fs::last_write_time(backup.directory, timestamp);
        }
        if (version == 2) {
            // Simulate a future order left by a wall clock that has since moved back.
            fs::remove(backups[0].directory / "publication-order");
            write_private_file(backups[0].directory / "publication-order", "100000000000000000000\n");
        }
    }
    fixture.active("5", final_assets);
    const auto backups = fixture.snapshots().backups;
    require(backups.size() == 2 && backups[0].release.at("version") == "4" &&
            backups[1].release.at("version") == "3" && backups[0].order > backups[1].order,
            "Publication order was lost after a clock change");
}

void reused_asset() {
    Publication fixture;
    fixture.install(fixture.build(1, "shared"));
    const auto second = fixture.build(2, "shared");
    rejects([&] { fixture.install(second); }, "reused for different content");
    fixture.active("1", {"1.css", "shared.js"});
    require(fixture.snapshots().backups.empty(), "A refused build changed the install");
}

void synchronization_failure() {
    Publication fixture;
    fixture.install(fixture.build(1));
    const auto second = fixture.build(2);
    const auto fail_at = [&](SyncPoint target) {
        rejects([&] {
            fixture.install(second, [target](SyncPoint point) {
                if (point == target) {
                    throw std::system_error(EIO, std::generic_category(), "simulated sync failure");
                }
            });
        }, "simulated sync failure");
    };
    fail_at(SyncPoint::staged_file);
    fixture.active("1", first_assets);
    require(fixture.snapshots().backups.empty(), "Pre-exchange failure left a backup");
    fail_at(SyncPoint::after_rename);
    fixture.active("2", first_and_second_assets);
    fixture.install(second);
    const auto backups = fixture.snapshots().backups;
    require(backups.size() == 1 && backups[0].release.at("version") == "1", "Retry lost the previous release");
    fixture.active("2", first_and_second_assets);
}

void interruption() {
    Publication fixture;
    fixture.install(fixture.build(1));
    const auto second = fixture.build(2);
    for (const auto point : {SyncPoint::before_rename, SyncPoint::after_rename}) {
        const auto child = ::fork();
        require(child >= 0, "Could not fork publisher fixture");
        if (child == 0) {
            fixture.install(second, [point](SyncPoint current) {
                if (current == point) {
                    ::_exit(79);
                }
            });
            ::_exit(1);
        }
        int status = 0;
        require(::waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 79,
                "Publisher failed to reach the interruption point");
        if (point == SyncPoint::before_rename) {
            fixture.active("1", first_assets);
            require(fixture.snapshots().abandoned.size() == 1, "Interrupted staging tree was not identified");
        } else {
            fixture.active("2", first_and_second_assets);
        }
    }
    fixture.install(second);
    fixture.active("2", first_and_second_assets);
    const auto snapshots = fixture.snapshots();
    require(snapshots.abandoned.empty() && snapshots.backups.size() == 1 &&
            snapshots.backups[0].release.at("version") == "1", "Retry failed to recover the interrupted publication");
}
} // namespace

int main() {
    return beta_test::test_main([] {
        retention();
        rollback_retention();
        release_metadata_retention();
        clock_changes();
        reused_asset();
        synchronization_failure();
        interruption();
    });
}
