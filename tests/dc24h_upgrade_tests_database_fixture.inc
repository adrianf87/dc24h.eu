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
