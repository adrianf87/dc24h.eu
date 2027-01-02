void seed_web_sessions(const Suite& suite) {
    const auto schema = read_file(suite.options.source / "database/stage4/0001_tables.sql");
    std::string sql = "USE dc24h;\n";
    unsigned tables = 0;
    for (const auto& statement : split(schema, "\n@@\n")) {
        if (statement.starts_with("CREATE TABLE IF NOT EXISTS stage4_emails ") ||
            statement.starts_with("CREATE TABLE IF NOT EXISTS stage4_sessions ")) {
            sql += statement + ";\n";
            ++tables;
        }
    }
    expect_equal(tables, 2U);
    suite.database.sql(sql + R"SQL(
        RENAME TABLE stage4_emails TO dc24h_emails, stage4_sessions TO dc24h_sessions;
        -- Seed an existing session with room for wall-clock adjustments during setup.
        SET @now_ms = UNIX_TIMESTAMP() * 1000 - 30000;
        INSERT INTO dc24h_emails(account_id,email,verified_at)
            SELECT id, CONCAT('fixture-', id, '@example.test'), @now_ms
            FROM dc24h_accounts WHERE name IN ('RoleOwnerAccount','RoleVipAccount');
        INSERT INTO dc24h_sessions(token,account_id,revision,issued_at,seen_at,expires_at)
            SELECT UNHEX(REPEAT(IF(name='RoleOwnerAccount','a','b'),64)), id, revision, @now_ms, @now_ms,
                   @now_ms + IF(name='RoleOwnerAccount',86400000,1800000)
            FROM dc24h_accounts WHERE name IN ('RoleOwnerAccount','RoleVipAccount');
    )SQL");
    suite.database.sql("USE dc24h;\n" + session_migration(suite.options, "0008_webadmin_session_idle_timeout.sql"));
    const std::string idle = "SELECT session_idle_seconds FROM dc24h.dc24h_webadmin_settings";
    expect_equal(suite.database.sql(idle), "1800");
    suite.database.sql("UPDATE dc24h.dc24h_webadmin_settings SET session_idle_seconds=86400;");
    const auto migration = "USE dc24h;\n" + session_migration(suite.options, "0010_webadmin_session_idle_limit.sql");
    suite.database.sql(migration);
    suite.database.sql(migration);
    expect_equal(suite.database.sql(idle), "43200");
    expect_equal(suite.database.sql("SELECT expires_at-seen_at FROM dc24h.dc24h_sessions ORDER BY token"),
                 "43200000\n1800000");
}

void check_audit(const Suite& suite) {
    require(std::stoul(suite.database.sql("SELECT COUNT(*) FROM dc24h.dc24h_live_kick_audit "
                                         "WHERE outcome='succeeded'")) >= 2,
            "Live kick history missing after hub shutdown");
    require(std::stoul(suite.database.sql("SELECT COUNT(*) FROM dc24h.dc24h_bans WHERE reason='CommandBanTest' "
                                         "AND revoked_at IS NOT NULL")) >= 2, "ADC ban/unban history missing");
    for (const auto* outcome : {"succeeded", "failed"}) {
        const unsigned minimum = std::string_view(outcome) == "failed" ? 2 : 1;
        require(std::stoul(suite.database.sql("SELECT COUNT(*) FROM dc24h.dc24h_audit_events WHERE action='hub.restart' "
                                             "AND target_kind='service' AND outcome='" + std::string(outcome) + "'")) >= minimum,
                std::string("Hub restart audit missing outcome ") + outcome);
    }
}

void ncdc(const Suite& suite, NcdcScenario scenario) {
#ifdef DC24H_TEST_NCDC
    exercise_ncdc(suite.options, suite.database.config(), suite.key, scenario);
#else
    (void)suite;
    (void)scenario;
    std::cout << "SKIP (ncdc or SQLite development library unavailable)\n";
#endif
}

std::string fixture_database_password(const MariaDb& database) {
    auto value = read_file(database.password_file);
    require(value.size() == 65 && value.find_first_not_of("0123456789abcdef") == 64 && value.back() == '\n',
            "Invalid fixture database credential");
    value.pop_back();
    return value;
}

void run_adc(const Suite& suite, const std::string& seeder, std::string_view mode) {
    const auto db_password = fixture_database_password(suite.database);
    suite.database.sql("CREATE USER 'adc_runtime'@'localhost' IDENTIFIED BY '" + db_password + "';" R"SQL(
        GRANT SELECT,INSERT,UPDATE ON dc24h.dc24h_bans TO 'adc_runtime'@'localhost';
        GRANT SELECT,INSERT,UPDATE ON dc24h.dc24h_audit_events TO 'adc_runtime'@'localhost';
        GRANT SELECT,INSERT,UPDATE (outcome) ON dc24h.dc24h_live_kick_audit TO 'adc_runtime'@'localhost';
        GRANT SELECT,INSERT,UPDATE (result,resolved_at) ON dc24h.dc24h_live_kick_details TO 'adc_runtime'@'localhost';
        GRANT SELECT ON dc24h.dc24h_account_restrictions TO 'adc_runtime'@'localhost';
        GRANT SELECT ON dc24h.dc24h_ban_ip_exceptions TO 'adc_runtime'@'localhost';
        GRANT SELECT ON dc24h.dc24h_moderation_duties TO 'adc_runtime'@'localhost';
        GRANT SELECT ON dc24h.dc24h_moderation_settings TO 'adc_runtime'@'localhost';
        GRANT SELECT ON dc24h.dc24h_ban_plans TO 'adc_runtime'@'localhost';
        GRANT SELECT ON dc24h.dc24h_moderation_mail_preferences TO 'adc_runtime'@'localhost';
        GRANT SELECT, INSERT ON dc24h.dc24h_moderation_mail TO 'adc_runtime'@'localhost';
        GRANT SELECT ON dc24h.dc24h_schema_migrations TO 'adc_runtime'@'localhost';
        GRANT SELECT ON dc24h.dc24h_accounts TO 'adc_runtime'@'localhost';
        GRANT SELECT ON dc24h.dc24h_account_identities TO 'adc_runtime'@'localhost';
        GRANT SELECT ON dc24h.dc24h_account_adc_credentials TO 'adc_runtime'@'localhost';
    )SQL");
    const auto log = suite.database.directory.path / "seed.log";
    run_command({seeder, suite.database.socket.string(), suite.database.password_file.string(), suite.key.string()},
                log, "ADC credential fixture seeding", 45s);
    excludes(read_file(log), {password, owner_password, db_password, "Access denied"});
    if (mode == "live") {
        live_ip_exception_expiry(suite);
        live_accounts(suite);
        return;
    }
    seed_web_sessions(suite);
    if (mode == "messages") {
        message_actions(suite);
        return;
    }
    // Keep case names in CTest output without logging wire data or the terminal transcript.
    for (const auto& [name, test] : {std::pair{"Stage IV direct kick after a stale instance", &stage4_kick_after_stale_instance},
              {"Stage IV delayed kick", stage4_delayed_kick},
              {"raw challenges", raw_challenges},
              {"shared Owner", shared_owner}, {"verified PID/CID", verified_identity},
              {"role and global user limits", user_limits}, {"pinger", pinger}, {"roster roles", roster_roles},
              {"public role policy", public_role_policy}, {"Owner WebAdmin commands", owner_webadmin},
              {"hub language", hub_language}, {"role welcomes", role_welcomes},
              {"share limits", share_limits}, {"Owner reload", owner_reload},
              {"Owner restart and listener conflict", owner_restart}, {"SIGTERM during restart", sigterm_restart},
              {"Owner restart recovery during an audit lock", owner_restart_with_blocked_audit},
              {"live mute", live_mute}, {"live kick", live_kick}, {"live kick duty", live_kick_duty}, {"live ban", live_ban},
              {"live ban refusals", live_ban_refusals}, {"ban list", ban_list},
              {"role permissions and global switches", role_grants}, {"authentication attempt limits", attempt_limits},
              {"attempt configuration bounds", attempt_bounds}, {"fresh login after disconnect", fresh_login},
              {"revocation and restart", revocation}, {"wrong key and config validation", wrong_key}}) {
        std::cout << name << std::endl;
        test(suite);
    }
    for (const auto& [name, scenario] : {std::pair{"ncdc password rejection and login", NcdcScenario::login},
                                         {"ncdc kick", NcdcScenario::kick}, {"ncdc mute", NcdcScenario::mute}}) {
        std::cout << name << std::endl;
        ncdc(suite, scenario);
    }
    check_audit(suite);
}
