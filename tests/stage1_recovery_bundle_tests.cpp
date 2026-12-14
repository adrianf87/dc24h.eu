#include "stage4_private_recovery_fixture.hpp"

using namespace beta_test;

int main() {
    return test_main([] {
        TestDirectory root("dc24h-offline-pair");
        const auto source = private_recovery_fixture(root.path);
        const auto snapshot = root.path / "private-snapshot";
        const auto dump = root.path / "mariadb.sql";
        const auto destination = root.path / "pair";
        const auto manifest = destination / recovery_pair_manifest;
        const std::string sha(40, 'a');
        constexpr auto sql = "-- disposable test fixture\nCREATE TABLE fixture (id INT);\n";
        write_private_file(dump, sql);
        require(snapshot_private_state(source, snapshot) == 5);
        fs::create_directory(destination);
        fs::permissions(destination, fs::perms::owner_all);

        for (const auto& overlapping : {snapshot, snapshot / ".." / snapshot.filename()}) {
            rejects([&] { (void)create_recovery_pair(dump, snapshot, overlapping, sha); }, "separate from its source");
            require(!fs::exists(snapshot / recovery_pair_manifest) && verify_private_snapshot(snapshot).at("files").size() == 5);
        }
        fs::permissions(dump, fs::perms::owner_read | fs::perms::owner_write | fs::perms::group_read);
        rejects([&] { (void)create_recovery_pair(dump, snapshot, destination, sha); }, "Unsafe recovery input");
        fs::permissions(dump, fs::perms::owner_read | fs::perms::owner_write);
        const auto link = root.path / "linked.sql";
        fs::create_symlink(dump, link);
        rejects([&] { (void)create_recovery_pair(link, snapshot, destination, sha); }, "Unsafe recovery input");

        const auto created = create_recovery_pair(dump, snapshot, destination, sha);
        require(created.at("verified_files") == 6 && created.at("mariadb_restored") == false &&
                created.at("rpo_rto_measured") == false);
        require(created == verify_recovery_pair(dump, snapshot, manifest) &&
                created == verify_recovery_pair(dump, snapshot, manifest, sha));
        rejects([&] { (void)verify_recovery_pair(dump, snapshot, manifest, std::string(40, 'b')); }, "different source commit");
        const auto text = read_file(manifest);
        require(text.find(dump.string()) == text.npos && text.find("CREATE TABLE") == text.npos &&
                (fs::status(manifest).permissions() & fs::perms::mask) ==
                (fs::perms::owner_read | fs::perms::owner_write));
        rejects([&] { (void)create_recovery_pair(dump, snapshot, destination, sha); }, "exclusively create");
        require(text == read_file(manifest), "Pair creation overwrote a prior manifest");

        write_private_file(dump, "-- corrupted dump\n");
        rejects([&] { (void)verify_recovery_pair(dump, snapshot, manifest); }, "pair mismatch");
        write_private_file(dump, sql);
        store_json(snapshot / "mfa.json", Json::object());
        rejects([&] { (void)verify_recovery_pair(dump, snapshot, manifest); });
    });
}
