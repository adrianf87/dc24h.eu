#include "stage4_private_recovery_fixture.hpp"
#include "beta_private_files.hpp"

#include <regex>
#include <set>
#include <sys/stat.h>

using namespace beta_test;

namespace {
void confirm_audit_contract(const fs::path& root) {
    const auto source = read_file(root / "webadmin/server/remote-audit.ts");
    constexpr std::string_view start = "export const remoteAuditEvents = [";
    const auto declaration = source.find(start);
    require(declaration != source.npos, "WebAdmin audit event declaration missing");
    const auto begin = declaration + start.size();
    const auto end = source.find("] as const", begin);
    require(end != source.npos, "WebAdmin audit event declaration incomplete");
    const auto list = source.substr(begin, end - begin);
    const std::regex quoted("\"([a-z_]+)\"");
    std::set<std::string> events;
    for (std::sregex_iterator item(list.begin(), list.end(), quoted), last; item != last; ++item) {
        events.insert((*item)[1].str());
    }
    const std::set<std::string> native_events(private_audit_events.begin(), private_audit_events.end());
    require(events == native_events, "Native audit events diverge from WebAdmin");
}

void snapshot_and_restore() {
    TestDirectory root("dc24h-private-roundtrip");
    const auto source = private_recovery_fixture(root.path);
    const auto backup = root.path / "backup", restored = root.path / "restored";
    const auto nested_backup = source / "nested-backup", nested_restore = backup / "nested-restore";
    rejects([&] { (void)snapshot_private_state(source, nested_backup); }, "separate from its source");
    require(!fs::exists(nested_backup));
    const std::vector<std::string> arguments{"snapshot", "--source", source.string(), "--destination", backup.string()};
    rejects([&] { (void)private_recovery_command(arguments); }, "acknowledgment");
    auto acknowledged = arguments;
    acknowledged.insert(acknowledged.end(), {"--ack-stopped", "--ack-isolated"});
    const auto report = private_recovery_command(acknowledged);
    require(report.at("verified_files") == 5 && report.at("target_recovery_completed") == false &&
            report.dump().find("AAAAAAAA") == std::string::npos && report.dump().find(root.path.string()) == std::string::npos);
    require(verify_private_snapshot(backup).at("files").size() == 5);
    rejects([&] { (void)restore_private_state(backup, nested_restore); }, "separate from its source");
    require(!fs::exists(nested_restore));
    require(restore_private_state(backup, restored) == 5 && !fs::exists(restored / private_manifest));
    constexpr auto file_mode = fs::perms::owner_read | fs::perms::owner_write;
    for (const auto& [name, maximum] : private_recovery_files) {
        require(read_file(source / name) == read_file(restored / name));
        require(fs::status(restored / name).permissions() == file_mode && fs::status(backup / name).permissions() == file_mode);
    }
    require(fs::status(backup / private_manifest).permissions() == file_mode &&
            fs::status(restored).permissions() == fs::perms::owner_all);
    rejects([&] { (void)restore_private_state(backup, restored); }, "exclusively create");
    auto manifest = verify_private_snapshot(backup);
    for (const auto* timestamp : {"not-a-date", "2030-02-30T01:02:03+00:00", "2026-11-23T01:02:03+05:00"}) {
        manifest["created_utc"] = timestamp;
        store_json(backup / private_manifest, manifest);
        rejects([&] { (void)verify_private_snapshot(backup); }, "Invalid private backup manifest");
    }
}

void invalid_files() {
    TestDirectory root("dc24h-private-invalid");
    const auto source = private_recovery_fixture(root.path);
    const auto backup = root.path / "backup";
    const auto destination = root.path / "refused";
    write_private_file(source / "replay.jsonl", "{\"actor\":\"7\"");
    rejects([&] { (void)snapshot_private_state(source, destination); }, "Truncated");
    require(!fs::exists(destination));
    write_private_file(source / "replay.jsonl", "");
    require(snapshot_private_state(source, backup) == 5);
    auto audit = read_file(backup / "audit.jsonl");
    const auto original = audit;
    audit.replace(audit.find("login_ok"), 8, "logout__");
    write_private_file(backup / "audit.jsonl", audit);
    rejects([&] { (void)verify_private_snapshot(backup); });
    require(read_file(source / "audit.jsonl") == original, "Corrupt backup mutated the original audit log");
    const auto alias = root.path / "aliased-parent";
    fs::create_directory_symlink(root.path, alias);
    rejects([&] { (void)verify_private_snapshot(alias / backup.filename()); }, "Unsafe private directory path");
    rejects([&] { (void)snapshot_private_state(alias / source.filename(), destination); }, "Unsafe private directory path");
    require(!fs::exists(destination));

    for (const auto& [name, bad] : std::initializer_list<std::pair<std::string_view, Json>>{
            {"mfa.json", {{"schema", 1}, {"accounts", {{"9223372036854775808", std::string(32, 'A')}}}}},
            {"replay.jsonl", {{"actor", "9223372036854775808"}, {"step", 1}}},
            {"mfa.json", {{"schema", 1}, {"accounts", {{"7", std::string(32, 'A')}, {"8", std::string(32, 'A')}}}}},
            {"replay.jsonl", {{"actor", "7"}, {"step", 1}, {"nonce", "bad"}}},
            {"passkeys.json", {{"schema", 1}, {"rpID", "localhost"}, {"users", Json::array()},
                              {"credentials", Json::array({Json{{"actor", "7"}}})}}},
            {"rate-limits.json", {{"schema", 1}, {"buckets", Json::array({
                Json{{"key", std::string(64, 'a')}, {"count", 1}, {"starts", 1}},
                Json{{"key", std::string(64, 'a')}, {"count", 2}, {"starts", 2}}})}}},
            {"audit.jsonl", audit_fixture("unlisted_event")}}) {
        const auto old = read_file(source / name);
        store_json(source / name, bad);
        rejects([&] { (void)snapshot_private_state(source, destination); });
        require(!fs::exists(destination));
        write_private_file(source / name, old);
    }
    const auto mfa = source / "mfa.json";
    fs::remove(mfa);
    rejects([&] { (void)snapshot_private_state(source, destination); }, "Unsafe private source");
    fs::create_symlink(source / "passkeys.json", mfa);
    rejects([&] { (void)snapshot_private_state(source, destination); }, "Unsafe private source");
    fs::remove(mfa);
    require(::mkfifo(mfa.c_str(), 0600) == 0);
    rejects([&] { (void)snapshot_private_state(source, destination); }, "Unsafe private source");
    require(!fs::exists(destination));
}

void passkey_contract() {
    TestDirectory root("dc24h-private-passkeys");
    const auto source = private_recovery_fixture(root.path);
    const auto handle = std::string(42, 'a') + "Y";
    const auto maximum_name = std::string(62, 'a') + "\xf0\x9f\x94\x91";
    const Json record{{"schema", 1}, {"rpID", "localhost"},
        {"users", Json::array({Json{{"actor", "7"}, {"handle", handle}, {"epoch", 1}}})},
        {"credentials", Json::array({Json{{"actor", "7"}, {"id", std::string(32, 'c')}, {"userHandle", handle},
            {"publicKey", std::string(60, 'b')}, {"counter", 2}, {"deviceType", "multiDevice"}, {"backedUp", true},
            {"transports", Json::array({"internal", "hybrid"})}, {"name", maximum_name},
            {"createdAt", 1000}, {"lastUsedAt", 2000}, {"revokedAt", nullptr}}})}};
    store_json(source / "passkeys.json", record);
    require(snapshot_private_state(source, root.path / "backup") == 5);
    require(restore_private_state(root.path / "backup", root.path / "restored") == 5);
    require(read_file(source / "passkeys.json") == read_file(root.path / "restored/passkeys.json"));
    const auto noncanonical = std::string(42, 'A') + "B";
    for (const auto* field : {"handle", "id", "publicKey", "transports", "name"}) {
        auto changed = record;
        auto& credential = changed["credentials"][0];
        if (std::string_view(field) == "handle") {
            changed["users"][0]["handle"] = noncanonical;
            credential["userHandle"] = noncanonical;
        } else if (std::string_view(field) == "transports") {
            credential["transports"] = Json::array({"internal", "internal"});
        } else if (std::string_view(field) == "name") {
            credential["name"] = maximum_name + 'a';
        } else {
            credential[field] = noncanonical;
        }
        store_json(source / "passkeys.json", changed);
        const auto destination = root.path / "refused";
        rejects([&] { (void)snapshot_private_state(source, destination); }, "Invalid private passkey catalog");
        require(!fs::exists(destination));
    }
}

void interrupted_copies() {
    TestDirectory root("dc24h-private-interrupted");
    const auto source = private_recovery_fixture(root.path);
    const auto backup = root.path / "backup", restored = root.path / "restored";
    const auto mfa = source / "mfa.json";
    const auto original = read_file(mfa);
    auto changed = original;
    changed.replace(changed.find(std::string(32, 'A')), 32, std::string(32, 'B'));

    const auto fd = open_private_directory(source);
    rejects([&] {
        (void)read_private(fd.get(), "mfa.json", 16384, false, [&] { write_private_file(mfa, changed); });
    }, "contents changed while reading");
    write_private_file(mfa, original);
    rejects([&] {
        (void)snapshot_private_state(source, backup, [&](auto name) {
            if (name == "mfa.json") {
                write_private_file(mfa, changed);
            }
        });
    }, "changed after preflight");
    require(!fs::exists(backup));
    write_private_file(mfa, original);

    rejects([&] {
        (void)snapshot_private_state(source, backup, [&](auto name) {
            if (name.empty()) {
                write_private_file(mfa, changed);
            }
        });
    }, "Corrupt private backup or restored payload");
    require(!fs::exists(backup));
    write_private_file(mfa, original);

    const auto interrupted = [](std::string_view name) {
        if (name == "passkeys.json") {
            throw std::runtime_error("simulated isolated disk outage");
        }
    };
    rejects([&] { (void)snapshot_private_state(source, backup, interrupted); }, "simulated isolated disk outage");
    require(!fs::exists(backup));
    for (const auto& [name, maximum] : private_recovery_files) {
        require(fs::is_regular_file(source / name));
    }
    require(snapshot_private_state(source, backup) == 5);
    rejects([&] {
        (void)restore_private_state(backup, restored, [&](auto name) {
            if (name == "mfa.json") {
                write_private_file(backup / name, changed);
            }
        });
    }, "changed after preflight");
    require(!fs::exists(restored));
    write_private_file(backup / "mfa.json", original);
    rejects([&] {
        (void)restore_private_state(backup, restored, [&](auto name) {
            if (name.empty()) {
                write_private_file(restored / "mfa.json", changed);
            }
        });
    }, "Corrupt private backup or restored payload");
    require(!fs::exists(restored));

    const auto untrusted = root.path / "untrusted";
    const auto refuse_cleanup = [&](std::string_view name) {
        if (name == "passkeys.json") {
            fs::permissions(untrusted, fs::perms::group_read, fs::perm_options::add);
            throw std::runtime_error("simulated interrupted storage");
        }
    };
    rejects([&] { (void)snapshot_private_state(source, untrusted, refuse_cleanup); }, "simulated interrupted storage");
    require(fs::is_directory(untrusted));
    fs::permissions(untrusted, fs::perms::owner_all);
    fs::remove_all(untrusted);
    rejects([&] { (void)restore_private_state(backup, untrusted, refuse_cleanup); }, "simulated interrupted storage");
    require(fs::is_directory(untrusted));
    fs::permissions(untrusted, fs::perms::owner_all);
}
} // namespace

int main(int argc, char** argv) {
    return test_main([&] {
        require(argc == 2, "Pass the dc24h source checkout");
        confirm_audit_contract(argv[1]);
        snapshot_and_restore();
        invalid_files();
        passkey_contract();
        interrupted_copies();
    });
}
