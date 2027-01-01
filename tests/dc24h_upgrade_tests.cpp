#include "beta_test_support.hpp"
#include "client.hpp"
#include "process_test_command.hpp"
#include "upgrade.hpp"

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <unistd.h>

namespace {
using namespace beta_test;
namespace upgrade = dc24h::upgrade;
using upgrade::Strings;

Json entry(const std::string& path, bool secret = false, const char* component = "hub") {
    return {{"installed_path", path}, {"is_secret", secret}, {"component", component}};
}

upgrade::Strings units(const fs::path& directory) {
    upgrade::Strings paths;
    for (const auto* unit : {"dc24h.eu.service", "dc24h-stage3-adcs.service", "dc24h-stage4-auth.service",
                             "dc24h-stage4-bridge.service", "dc24h-stage4-webadmin.service"}) {
        paths.push_back((directory / unit).string());
    }
    return paths;
}

Json engine(const std::string& binary, std::string operation, const Json& request, int expected = 0) {
    const TestDirectory directory("dc24h-upgrade-command");
    const auto input = directory.path / "request.json";
    write_private_file(input, request.dump() + '\n');
    const CommandStreams output(input);
    Child child({binary, std::move(operation)}, output.in.get(), output.out.get(), output.err.get());
    const auto result = output.wait(child, 5s);
    result.expect(expected);
    if (expected == 0) {
        require(result.err.empty());
        return Json::parse(result.out);
    }
    require(!result.err.empty() && result.out.empty());
    return nullptr;
}

void interrupted_upgrade_command() {
    const CommandStreams streams;
    pid_t child = 0;
    rejects([&] {
        upgrade::run_command({"/bin/sh", "-c", "printf '%s\n' \"$$\"; exec /bin/sleep 15"}, streams.in.get(),
                             streams.out.get(), streams.err.get(), "Fixture command failed", [&] {
            auto line = streams.output();
            if (line.ends_with('\n')) {
                child = static_cast<pid_t>(std::stoi(line));
                require(::getpgid(child) == child, "Interruptible command must own its process group");
                throw upgrade::Error("Fixture interruption");
            }
        });
    }, "Fixture interruption");
    require(child > 0 && ::kill(child, 0) < 0 && errno == ESRCH, "Interrupted command was left running");
}

void file_plan(const std::string& binary) {
    const Json prior = Json::array({entry("/opt/dc24h/bin/old"), entry("/opt/dc24h/bin/keep"),
        entry("/opt/dc24h/bin/secret", true), entry("/etc/passwd"),
        entry("/opt/dc24h/bin/../config/key"), entry("/opt/dc24h/bin-other/old"),
        entry("/opt/dc24h/bin/config", false, "config")});
    const auto installed_units = units("/etc/systemd/system");
    const auto plan = engine(binary, "plan", {{"old", prior}, {"new", {"/opt/dc24h/bin/keep", "/opt/dc24h/bin/new"}},
                                            {"units", installed_units}});
    require(plan.at("retire") == Json::array({"/opt/dc24h/bin/old"}));
    require(plan.at("new") == Json::array({"/opt/dc24h/bin/new"}));
    require(plan.at("preserve").size() == 5);
    engine(binary, "plan", {{"old", Json::array({prior.at(0), prior.at(0)})},
                            {"new", Json::array()}, {"units", installed_units}}, 1);

    Json old = Json::array();
    auto split = upgrade::Strings(installed_units.begin() + 1, installed_units.end());
    for (const auto& unit : split) {
        old.push_back(entry(unit, false, "systemd"));
    }
    std::ranges::sort(split);
    require(upgrade::plan_files(old, {installed_units.front()}, installed_units).at("retire") == Json(split));
}

void retire_units() {
    const TestDirectory directory("dc24h-upgrade-units");
    const auto paths = units(directory.path);
    const auto first = paths.begin() + 1;
    const auto end = paths.end();
    Json indexed = Json::object();
    for (auto path = first; path != end; ++path) {
        write_private_file(*path, "");
        indexed[*path] = entry(*path, false, "systemd");
    }
    const auto verify = [](const Json& value) { return fs::path(value.at("installed_path").get<std::string>()); };
    const auto present = [&] {
        return std::all_of(first, end, [](const auto& path) { return fs::is_regular_file(path); });
    };
    const upgrade::Strings target{fs::path(paths.front()).filename().string()};
    int disabled = 0;
    const auto disable = [&](const upgrade::Strings& names) {
        ++disabled;
        require(present(), "Service files were removed before disablement");
        upgrade::Strings expected;
        for (auto path = first; path != end; ++path) {
            expected.push_back(fs::path(*path).filename().string());
        }
        require(names == expected);
    };
    rejects([&] { upgrade::remove_managed_units(paths, {{*first, indexed.at(*first)}}, target, verify, disable); },
            "missing from the installed inventory");
    require(disabled == 0 && present());
    upgrade::remove_managed_units(paths, indexed, target, verify, disable);
    require(disabled == 1 && std::none_of(first, end, [](const auto& path) { return fs::exists(path); }));
}

void paths_and_journal(const std::string& binary) {
    const TestDirectory directory("dc24h-upgrade-paths");
    const auto actual = directory.path / "actual";
    fs::create_directory(actual);
    write_private_file(actual / "file", "data");
    const auto link = directory.path / "link";
    fs::create_directory_symlink(actual, link);
    rejects([&] { upgrade::canonical_path((link / "file").string()); }, "symlink");
    engine(binary, "check-publish", {{"paths", {(link / "new").string()}}}, 1);

    engine(binary, "journal", {{"folder", directory.path.string()}, {"phase", "backed-up"},
                               {"fields", {{"original_sha256", "hash"}}}});
    engine(binary, "journal", {{"folder", directory.path.string()}, {"phase", "qualified"},
                               {"fields", {{"prepared_sha256", "other"}}}});
    const auto data = Json::parse(read_file(directory.path / "upgrade.json"));
    require(data.at("original_sha256") == "hash" && data.at("prepared_sha256") == "other" &&
            data.at("phase") == "qualified");
}

void sql_metadata() {
    constexpr char tick = 96;
    require(upgrade::identifier("dc24h_db") == tick + std::string("dc24h_db") + tick);
    for (const auto& value : {std::string("mysql;DROP"), std::string("a.b"), std::string{}, std::string(65, 'a')}) {
        rejects([&] { upgrade::identifier(value); }, "Unsafe SQL identifier");
    }

    const TestDirectory directory("dc24h-upgrade-schema");
    const auto a = directory.path / "a";
    const auto b = directory.path / "b";
    write_private_file(a, "CREATE TABLE t (x INT\n) ENGINE=InnoDB AUTO_INCREMENT=2");
    write_private_file(b, "CREATE TABLE t (x INT\n) ENGINE=InnoDB AUTO_INCREMENT=9");
    require(upgrade::normalized_schema(a) == upgrade::normalized_schema(b));
    write_private_file(b, "CREATE TABLE t (x BIGINT\n) ENGINE=InnoDB AUTO_INCREMENT=9");
    require(upgrade::normalized_schema(a) != upgrade::normalized_schema(b));
    for (const auto& tables : {
            Json::array({{{"name", "a"}, {"type", "VIEW"}, {"engine", nullptr}}}),
            Json::array({{{"name", "a"}, {"type", "BASE TABLE"}, {"engine", "MyISAM"}}})}) {
        rejects([&] { upgrade::check_tables(tables); }, "non-InnoDB table or view");
    }
}

class FakeDatabase : public upgrade::Database {
public:
    FakeDatabase(fs::path root, Strings& trace, bool source = false)
        : datadir(std::move(root)), events(trace), is_source(source) {}

    Json info() override {
        return {{"datadir", datadir.string()}, {"version", "11"}, {"network", 1}, {"binlog", 0}, {"events", "OFF"},
                {"charset", "utf8mb4"}, {"collation", collation}};
    }

    std::set<std::string> schemas() override { return restored ? std::set<std::string>{"dc24h"} : std::set<std::string>{}; }
    void idle() override {}
    void drop(const std::string&) override { events.push_back(is_source ? "drop-source" : "drop-scratch"); }
    void create(const std::string&) override { events.push_back("create-clean"); }

    void restore(const fs::path& path, const std::string&, const std::string&) override {
        if (fail_restore) {
            throw upgrade::Error("restore failed");
        }
        restored = true;
        events.push_back("restore:" + path.filename().string());
    }

    std::string dump(const std::string&, const fs::path& path, std::string_view kind) override {
        const auto name = path.filename().string();
        if (is_source) {
            events.push_back("source-data");
            return "original";
        }
        events.push_back("dump:" + name);
        if (kind == "schema") {
            write_private_file(path, "CREATE TABLE accounts (id INT)");
        }
        const std::map<std::string, std::string> digests{{"restored-data.sql", bad_restore_hash ? "different" : "original"},
            {"migrated-data.sql", "migrated"}, {"clean-data.sql", "migrated"}, {"prepared.sql", "prepared"}};
        return digests.contains(name) ? digests.at(name) : "schema";
    }

    Json tables(const std::string&) override {
        return Json::array({{{"name", "accounts"}, {"type", "BASE TABLE"}, {"engine", "InnoDB"}, {"next", nullptr}}});
    }
    Json rows(const std::string&, const std::string&) override { return Json::array(); }
    Strings sql(const std::string&, const std::string&) override {
        events.push_back("sql");
        return {"0"};
    }

    fs::path datadir;
    Strings& events;
    std::string collation = "utf8mb4_general_ci";
    bool is_source, fail_restore = false, bad_restore_hash = false, restored = false;
};

class AuditDatabase : public FakeDatabase {
public:
    using FakeDatabase::FakeDatabase;

    Json tables(const std::string&) override {
        Json result = Json::array({{{"name", "dc24h_audit_events"}, {"type", "BASE TABLE"},
                                    {"engine", "InnoDB"}, {"next", nullptr}}});
        if (split) {
            result.push_back({{"name", "dc24h_live_kick_audit"}, {"type", "BASE TABLE"},
                              {"engine", "InnoDB"}, {"next", nullptr}});
        }
        return result;
    }

    Strings sql(const std::string& query, const std::string& name) override {
        if (query.starts_with("SELECT COUNT(*) FROM `dc24h_audit_events`")) {
            return {std::to_string(maintenance.size() + (split ? 0 : kicks.size()))};
        }
        if (query.starts_with("SELECT COUNT(*) FROM `dc24h_live_kick_audit`")) {
            return {std::to_string(kicks.size())};
        }
        if (query.find("WHERE action='users.kick'") != query.npos ||
            query.find("FROM dc24h_live_kick_audit WHERE") != query.npos) {
            return kicks;
        }
        if (query.find("FROM dc24h_audit_events WHERE") != query.npos) {
            return maintenance;
        }
        return FakeDatabase::sql(query, name);
    }

    Strings maintenance{"1\t10\t6163636F756E74732E637265617465\t2\t6163636F756E74\t3\t737563636565646564"};
    Strings kicks{"2\t11\t75736572732E6B69636B\t2\t73657373696F6E\t13\t73746172746564",
                  "3\t12\t75736572732E6B69636B\t2\t73657373696F6E\t15\t6661696C6564"};
    bool split = false;
};

void rebuild_cases() {
    const TestDirectory directory("dc24h-upgrade-rebuild");
    const auto source_root = directory.path / "production";
    const auto scratch_root = directory.path / "scratch";
    fs::create_directory(source_root);
    fs::create_directory(scratch_root);
    Strings events;
    FakeDatabase source(source_root, events, true);
    FakeDatabase scratch(source_root, events);
    rejects([&] { upgrade::assert_scratch(source, scratch, "dc24h", true); }, "distinct datadir");
    scratch.datadir = scratch_root;
    scratch.collation = "utf8mb4_unicode_ci";
    rejects([&] { upgrade::assert_scratch(source, scratch, "dc24h", true); }, "collation_server");
    scratch.collation = source.collation;
    const auto migrate = [&] { events.push_back("migrate"); };
    const auto rebuild = [&] {
        return upgrade::rebuild_database(source, scratch, "dc24h", directory.path, migrate,
                                         directory.path / "original.sql", "backup");
    };
    const auto has = [&](std::string_view name) {
        return std::ranges::find(events, name) != events.end();
    };
    scratch.fail_restore = true;
    rejects(rebuild, "restore failed");
    require(!has("drop-scratch") && !has("drop-source"));
    scratch.fail_restore = false;

    scratch.bad_restore_hash = true;
    rejects(rebuild, "differs from the source database");
    require(!has("drop-scratch") && !has("drop-source") && !has("migrate"));
    scratch.bad_restore_hash = false;
    scratch.restored = false;
    events.clear();

    const auto result = rebuild();
    require(result.prepared == directory.path / "prepared.sql" &&
            result.prepared_hash == "prepared" && result.data_hash == "migrated");
    const auto order = [&](std::string_view first, std::string_view next) {
        require(has(first) && has(next) && std::ranges::find(events, first) < std::ranges::find(events, next),
                "Incorrect database rebuild operation order");
    };
    order("restore:original.sql", "drop-scratch");
    order("dump:migrated-data.sql", "drop-scratch");
    order("create-clean", "restore:migrated-data.sql");
    order("dump:clean-data.sql", "dump:prepared.sql");
    require(std::ranges::count(events, "migrate") == 2 && !has("drop-source"));
}

void audit_rebuild_cases() {
    enum class Change { none, lost_kick, changed_kick, lost_maintenance };
    for (const auto change : {Change::none, Change::lost_kick, Change::changed_kick, Change::lost_maintenance}) {
        const TestDirectory directory("dc24h-upgrade-audit");
        const auto source_root = directory.path / "production";
        const auto scratch_root = directory.path / "scratch";
        fs::create_directory(source_root);
        fs::create_directory(scratch_root);
        Strings events;
        AuditDatabase source(source_root, events, true);
        AuditDatabase scratch(scratch_root, events);
        const auto migrate = [&] {
            scratch.split = true;
            if (change == Change::lost_kick) { scratch.kicks.pop_back(); }
            if (change == Change::changed_kick) { scratch.kicks.front().back() = '3'; }
            if (change == Change::lost_maintenance) { scratch.maintenance.clear(); }
        };
        const auto rebuild = [&] {
            return upgrade::rebuild_database(source, scratch, "dc24h", directory.path, migrate,
                                             directory.path / "original.sql", "backup");
        };
        if (change == Change::none) {
            require(rebuild().prepared_hash == "prepared");
        } else {
            rejects(rebuild, "Audit rows changed during the live kick migration");
            require(std::ranges::find(events, "drop-scratch") == events.end());
        }
        require(std::ranges::find(events, "drop-source") == events.end());
    }
}
void installation_snapshot() {
    // The operator command requires root and rejects world-writable ancestors.
    if (::geteuid() != 0 || ::access("/run", W_OK) != 0) {
        return;
    }
    auto name = std::string("/run/dc24h-upgrade-fixture-XXXXXX");
    require(::mkdtemp(name.data()) != nullptr, "Cannot create isolated snapshot fixture");
    const fs::path root(name);
    struct Cleanup {
        fs::path root;
        ~Cleanup() {
            std::error_code error;
            fs::remove_all(root, error);
        }
    } cleanup{root};
    const auto managed = root / "files";
    fs::create_directory(managed);
    const auto config = managed / "service.conf";
    const auto backup = root / "backup";
    fs::create_directory(backup);
    fs::permissions(backup, fs::perms::owner_all);
    write_private_file(config, "original configuration\n");
    const Strings paths{managed.string()};
    const auto snapshot = upgrade::snapshot_files(backup, paths, false);
    const auto archive = snapshot.at(0).get<std::string>();
    const auto checksum = snapshot.at(1).get<std::string>();
    const auto journal_path = backup / "upgrade.json";
    write_private_file(config, "replacement configuration\n");
    rejects([&] { upgrade::restore_files(backup, archive, std::string(64, '0'), paths); }, "checksum");
    require(read_file(config) == "replacement configuration\n");

    upgrade::journal(backup, "rollback-required", {{"quarantine", "invalid"}});
    rejects([&] { upgrade::restore_files(backup, archive, checksum, paths); }, "Invalid upgrade quarantine journal");
    require(read_file(config) == "replacement configuration\n", "Refused journal must leave managed files in place");
    upgrade::journal(backup, "rollback-required", {{"quarantine", Json::array()}});

    upgrade::restore_files(backup, archive, checksum, paths);
    require(read_file(config) == "original configuration\n");
    const auto journal = Json::parse(read_file(journal_path)).at("quarantine");
    require(journal.size() == 1, "Missing quarantine record");
    const fs::path quarantine(journal.at(0).get<std::string>());
    require(read_file(quarantine / config.filename()) == "replacement configuration\n");

    upgrade::restore_files(backup, archive, checksum, paths);
    const auto retried = Json::parse(read_file(journal_path)).at("quarantine");
    require(retried.size() == 2 && retried.at(0) == journal.at(0), "Retry lost the previous quarantine record");
    require(read_file(config) == "original configuration\n");

    require(fs::remove(config) && fs::remove(managed), "Cannot remove fixture root");
    upgrade::restore_files(backup, archive, checksum, paths);
    require(read_file(config) == "original configuration\n", "Restore must recreate a missing managed root");
    require(Json::parse(read_file(journal_path)).at("quarantine") == retried,
            "Restoring a missing managed root changed the quarantine");
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--verify-command-group") {
        return ::getpgrp() == ::getpid() ? 0 : 1;
    }
    return beta_test::test_main([&] {
        process_test::require(argc == 2, "Usage: dc24h_upgrade_tests UPGRADE-CORE");
        interrupted_upgrade_command();
        const CommandStreams streams;
        upgrade::run_command({"/proc/self/exe", "--verify-command-group"}, streams.in.get(),
                             streams.out.get(), streams.err.get(), "Protected command shares the foreground process group");
        file_plan(argv[1]);
        retire_units();
        paths_and_journal(argv[1]);
        installation_snapshot();
        sql_metadata();
        rebuild_cases();
        audit_rebuild_cases();
    });
}
