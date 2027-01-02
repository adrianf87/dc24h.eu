void unit() {
    verify_legacy_archives();
    const auto& entries = detail::builtin_migrations;
    detail::validate_catalog(entries);
    require(migration_catalog().size() == 15 && entries[0].info.version == 1 && entries[1].info.version == 2);
    require(entries[8].info.version == 9 && entries[8].info.name == "audit_events");
    require(entries[9].info.version == 10 && entries[9].info.name == "configuration_audit");
    require(entries[10].info.version == 11 && entries[10].info.name == "hub_service_audit");
    require(entries[11].info.version == 12 && entries[11].info.name == "live_kick_audit");
    require(entries[12].info.version == 13 && entries[12].info.name == "pinger_role");
    require(entries[13].info.version == 14 && entries[13].info.name == "separate_live_kick_audit");
    require(entries[10].statements.size() == 1 &&
        entries[10].statements[0].find("'hub.start','hub.stop','hub.restart'") != std::string_view::npos &&
        entries[10].statements[0].find("target_kind = 'service'") != std::string_view::npos);
    require(entries[0].info.name == "schema_migrations" && entries[1].info.name == "migration_state");
    auto invalid = entries;
    invalid[1].info.version = 3;
    rejects(MigrationErrorKind::catalog,[&] { detail::validate_catalog(invalid); });
    invalid = entries; invalid[0].info.checksum = std::string_view("wrong");
    rejects(MigrationErrorKind::catalog,[&] { detail::validate_catalog(invalid); });
    invalid = entries; invalid[1].info.name = "BadPrivateName";
    rejects(MigrationErrorKind::catalog,[&] { detail::validate_catalog(invalid); });
    invalid = entries; invalid[0].statements = {};
    rejects(MigrationErrorKind::catalog,[&] { detail::validate_catalog(invalid); });
    rejects(MigrationErrorKind::catalog,[&] { detail::validate_catalog({}); });
    constexpr std::array<std::string_view,1> nul{std::string_view("x\0y",3)};
    invalid = entries; invalid[1].statements = nul;
    rejects(MigrationErrorKind::catalog,[&] { detail::validate_catalog(invalid); });
}
void legacy(Connection& c) {
    const auto catalog = migration_catalog();
    const auto bootstrap = std::span(detail::builtin_migrations).first(2);
    require(detail::inspect(c,bootstrap).current_version == 2 && detail::run(c,bootstrap) == 0);
    const auto original_time = c.scalar("SELECT applied_at FROM dc24h_schema_migrations WHERE version=1");
    c.execute("DELETE FROM dc24h_schema_migrations WHERE version=2");
    c.execute("ALTER TABLE dc24h_schema_migrations DROP COLUMN state");
    auto status = detail::inspect(c,bootstrap);
    require(status.current_version == 1 && status.latest_version == 2 && status.pending == 1 && !status.dirty);
    c.execute("UPDATE dc24h_schema_migrations SET checksum=REPEAT('0',64) WHERE version=1");
    rejects(MigrationErrorKind::history,[&] { (void)detail::run(c,bootstrap); });
    require(c.scalar("SELECT COUNT(*) FROM information_schema.columns WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='dc24h_schema_migrations' AND COLUMN_NAME='state'") == "0");
    c.execute("UPDATE dc24h_schema_migrations SET checksum=? WHERE version=1",{std::string(catalog[0].checksum)});
    require(detail::run(c,bootstrap) == 1 && detail::run(c,bootstrap) == 0);
    require(c.scalar("SELECT applied_at FROM dc24h_schema_migrations WHERE version=1") == original_time);
    // The v2 DDL without its row could also indicate deletion of applied history.
    const auto state_time = c.scalar("SELECT applied_at FROM dc24h_schema_migrations WHERE version=2");
    c.execute("DELETE FROM dc24h_schema_migrations WHERE version=2");
    status = detail::inspect(c, bootstrap);
    require(status.current_version == 1 && status.pending == 1 && status.dirty);
    rejects(MigrationErrorKind::dirty, [&] { (void)detail::run(c, bootstrap); });
    c.execute("INSERT INTO dc24h_schema_migrations(version,name,checksum,applied_at) VALUES (2,'migration_state',?,?)",
        {std::string(catalog[1].checksum), state_time.value()});
    c.execute("UPDATE dc24h_schema_migrations SET name='PrivateMismatch' WHERE version=2");
    rejects(MigrationErrorKind::history,[&] { (void)detail::inspect(c,bootstrap); });
    c.execute("UPDATE dc24h_schema_migrations SET name='migration_state' WHERE version=2");
    c.execute("UPDATE dc24h_schema_migrations SET state='applying' WHERE version=2");
    rejects(MigrationErrorKind::history,[&] { (void)detail::run(c,bootstrap); });
    c.execute("UPDATE dc24h_schema_migrations SET state='applied' WHERE version=2");
    c.execute("UPDATE dc24h_schema_migrations SET version=99 WHERE version=2");
    rejects(MigrationErrorKind::history,[&] { (void)detail::run(c,bootstrap); });
    c.execute("UPDATE dc24h_schema_migrations SET version=2 WHERE version=99");
    c.execute("ALTER TABLE dc24h_schema_migrations MODIFY state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NULL DEFAULT 'applied'");
    rejects(MigrationErrorKind::schema,[&] { (void)detail::run(c,bootstrap); });
    c.execute("ALTER TABLE dc24h_schema_migrations MODIFY state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT 'applied'");
    c.execute("ALTER TABLE dc24h_schema_migrations ADD INDEX extra_index(name)");
    rejects(MigrationErrorKind::schema, [&] { (void)detail::run(c, bootstrap); });
    c.execute("ALTER TABLE dc24h_schema_migrations DROP INDEX extra_index");
    c.execute("ALTER TABLE dc24h_schema_migrations MODIFY applied_at TIMESTAMP NOT NULL DEFAULT '2000-01-01 00:00:00'");
    rejects(MigrationErrorKind::schema, [&] { (void)detail::inspect(c, bootstrap); });
    c.execute("ALTER TABLE dc24h_schema_migrations MODIFY applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP");
    c.execute("ALTER TABLE dc24h_schema_migrations ENGINE=MyISAM");
    rejects(MigrationErrorKind::schema, [&] { (void)detail::run(c, bootstrap); });
    c.execute("ALTER TABLE dc24h_schema_migrations ENGINE=InnoDB");
    require(detail::run(c,bootstrap) == 0);
}
void locking(Connection& c, const Options& options) {
    const std::string expression = "CONCAT('dc24h:',LEFT(SHA2(DATABASE(),256),52))";
    Connection rival(options);
    require(rival.scalar("SELECT GET_LOCK("+expression+",0)") == "1");
    rejects(MigrationErrorKind::lock_unavailable,[&] { (void)migrate(c); });
    require(inspect_migrations(c).current_version == 2); // inspection takes no lock
    require(rival.scalar("SELECT RELEASE_LOCK("+expression+")") == "1");
    {
        detail::SchemaLock lock(c);
        require(c.scalar("SELECT RELEASE_LOCK(" + expression + ")") == "1");
        rejects(MigrationErrorKind::lock_release, [&] { lock.release(); });
        try { c.ping(); require(false); } catch (const Error& e) { require(e.kind() == ErrorKind::connection); }
        c.reconnect();
    }
    require(c.scalar("SELECT GET_LOCK("+expression+",0)") == "1");
    rejects(MigrationErrorKind::lock_unavailable,[&] { (void)migrate(c); });
    require(c.scalar("SELECT RELEASE_LOCK("+expression+")") == "1");
    require(rival.scalar("SELECT GET_LOCK("+expression+",0)") == "1"); // no recursive lock leaked
    require(rival.scalar("SELECT RELEASE_LOCK("+expression+")") == "1");
    { auto tx = c.transaction();
      try { (void)inspect_migrations(c); require(false); } catch (const Error& e) { require(e.kind() == ErrorKind::transaction); }
      try { (void)migrate(c); require(false); } catch (const Error& e) { require(e.kind() == ErrorKind::transaction); }
      tx.rollback(); }
}
void wait_for_schema_unlock(Connection& c) {
    // The client can finish before MariaDB tears down its interrupted session.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (c.scalar("SELECT IS_FREE_LOCK(CONCAT('dc24h:',LEFT(SHA2(DATABASE(),256),52)))") != "1") {
        require(std::chrono::steady_clock::now() < deadline);
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}
