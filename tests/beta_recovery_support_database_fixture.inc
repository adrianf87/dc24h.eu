MariaDbTools recovery_database_tools() {
    MariaDbTools commands{tool("mariadb-install-db"), tool("mariadbd"), tool("mariadb"), tool("mariadb-admin")};
    require(!commands.install.empty() && !commands.daemon.empty() && !commands.client.empty() &&
            !commands.admin.empty() && !tool("mariadb-dump").empty(), "MariaDB fixture tools unavailable");
    return commands;
}

fs::path database_config(const MariaDb& database) {
    const auto path = database.directory.path / "hub.ini";
    write_private_file(path, "[network]\nlisten=127.0.0.1:0\n" + database.config());
    return path;
}

void migrate(const fs::path& binary, const fs::path& config) {
    checked({binary.string(), "--config", config.string(), "--migrate-database"}, 30s);
}

void verify_database_status(const fs::path& binary, const fs::path& config, int version) {
    const auto schema = std::to_string(version);
    const auto result = checked({binary.string(), "--config", config.string(), "--database-status"}, 30s);
    require(result.find("version=" + schema + " latest=" + schema + " pending=0 dirty=no") != result.npos,
            "C++ binary did not accept the recovered database schema");
}

std::string program_version(const fs::path& binary) {
    return trim(checked({binary.string(), "--version"}, 30s));
}

std::string current_version() {
    return "dc24h.eu " + std::string(dc24h::release_name) + " (" + std::string(dc24h::version) + ")";
}

void verify_checkout(const fs::path& historical) {
    require(trim(checked({"git", "-C", historical.string(), "rev-parse", "HEAD"}, 10s)) == previous_sha,
            "Historical checkout provenance is not pinned");
}

void report_if_requested(std::string_view name, const Json& value) {
    const auto directory = environment("DC24H_VM_REPORT_DIR");
    if (!directory.empty()) {
        require(fs::is_directory(directory), "Expected isolated evidence directory is missing");
        save(fs::path(directory) / name, value);
    }
}

std::string hex_bytes(std::string_view input) {
    require(input.size() % 2 == 0 && hex_string(input, input.size()), "Invalid fixture hex encoding");
    std::string bytes;
    for (std::size_t i = 0; i < input.size(); i += 2) {
        unsigned int byte = 0;
        (void)std::from_chars(input.data() + i, input.data() + i + 2, byte, 16);
        bytes += static_cast<char>(byte);
    }
    return bytes;
}

void locked_offline_capture(bool database_ready, std::vector<std::string> client,
                            const std::function<void()>& capture, std::chrono::seconds timeout) {
    require(database_ready, "Isolated MariaDB is not available for capture");
    Session lock(std::move(client), {}, {}, true);
    lock.send("FLUSH TABLES WITH READ LOCK;\nSELECT 'CI_LOCKED';\n");
    std::string marker;
    try {
        marker = lock.receive(timeout);
    } catch (const std::runtime_error&) {
        throw std::runtime_error("Cannot confirm isolated MariaDB read lock");
    }
    require(marker == "CI_LOCKED" && !lock.child().poll(), "Cannot acquire isolated MariaDB read lock");
    capture();
    require(!lock.child().poll(), "MariaDB read lock expired before offline capture completed");
    lock.send("UNLOCK TABLES;\nquit\n");
    require(lock.child().wait(5s, "MariaDB read lock release") == 0, "Cannot release MariaDB snapshot lock");
}

void record_offline_pair(const fs::path& manifest, const fs::path& dump, const fs::path& snapshot,
                         std::string_view sha, int version) {
    require(hex_string(sha, 40) && version >= min_recovery_migration_version &&
            version <= max_recovery_migration_version, "Exact recovery identity required");
    // Validate before building the initializer list. On Ubuntu 22.04 the
    // compiler can leak JSON temporaries when an element throws during setup.
    auto dump_info = describe(private_contents(dump, max_dump));
    auto private_files = inspect_stores(snapshot);
    save(manifest, {{"schema", 1}, {"commit_sha", sha}, {"migration_rows", version},
                    {"mariadb_dump", std::move(dump_info)}, {"private_files", std::move(private_files)}});
}

RecoveryPair::RecoveryPair(const fs::path& root, const MariaDb& database, const fs::path& gateway,
                           const fs::path& migrations, std::string sha, int version)
    : dump_(root / "checkpoint.sql"), snapshot_(root / "snapshot"), manifest_(root / "recovery-pair.json"),
      authentication_(root / "recovery-auth.json"), source_sha_(std::move(sha)), version_(version) {
    require(hex_string(source_sha_, 40), "Exact source SHA required");
    auto client = sql_client(database, "mariadb");
    client.insert(client.end(), {"--batch", "--skip-column-names", "--unbuffered"});
    locked_offline_capture(database.running(), std::move(client), [&] {
        const auto before = inspect_stores(gateway);
        auto dump = sql_client(database, "mariadb-dump");
        dump.insert(dump.end(), {"--single-transaction", "--quick", "--skip-lock-tables", "--hex-blob", "dc24h"});
        checked(std::move(dump), 45s, {}, {}, dump_);
        private_directory(snapshot_);
        const auto snapshot = inspect_stores(gateway, snapshot_);
        require(before == snapshot && inspect_stores(gateway) == before,
                "Private files changed during the stopped-writer capture");
        record_offline_pair(manifest_, dump_, snapshot_, source_sha_, version_);
        captured_ = Json::parse(private_contents(manifest_, 4096));
        const auto rows = sql_migration_rows(private_contents(dump_, max_dump), migration_identities(migrations));
        require(rows == version_, "Unexpected matched schema migration version");
        verify_pair();
    });
}

RecoveryPair::RecoveryPair(const fs::path& manifest, const fs::path& dump, const fs::path& snapshot, std::string sha)
    : dump_(dump), snapshot_(snapshot), manifest_(manifest), authentication_(manifest.parent_path() / "recovery-auth.json"),
      captured_(Json::parse(private_contents(manifest_, 4096))), source_sha_(std::move(sha)),
      version_(member(captured_, "migration_rows").get<int>()) {
    require(hex_string(source_sha_, 40) && member(captured_, "commit_sha") == source_sha_,
            "Recovery pair belongs to a different source commit");
    require(captured_.is_object() && captured_.size() == 5 && member(captured_, "schema") == 1 &&
            member(captured_, "migration_rows").is_number_integer() && member(captured_, "migration_rows") == version_ &&
            version_ >= min_recovery_migration_version && version_ <= max_recovery_migration_version,
            "Malformed paired recovery manifest");
}

void check_recovery_destinations(const std::array<fs::path, 3>& sources, const fs::path& sql_target,
                                 const fs::path& private_target) {
    const auto within = [](const fs::path& path, const fs::path& parent) {
        const auto relative = path.lexically_relative(parent);
        return !relative.empty() && *relative.begin() != "..";
    };
    for (const auto& target : {sql_target, private_target}) {
        require(target.is_absolute() && target.has_filename() && target.filename() != "." && target.filename() != "..",
                "Absolute fresh recovery path required");
        const auto resolved = fs::weakly_canonical(target);
        for (const auto& source : sources) {
            require(source.is_absolute() && !within(resolved, fs::canonical(source)), "Recovery target overlaps original evidence");
        }
        const auto parent = open_private_directory(target.parent_path());
        struct stat existing{};
        require(::fstatat(parent.get(), target.filename().c_str(), &existing, AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT,
                "Recovery target already exists or could not be verified");
    }
    const auto sql = fs::weakly_canonical(sql_target);
    const auto state = fs::weakly_canonical(private_target);
    require(!within(sql, state) && !within(state, sql), "Recovery destinations overlap");
}
