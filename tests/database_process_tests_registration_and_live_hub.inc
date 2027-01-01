    std::string create_user(const std::string& name) const {
        return "CREATE USER '" + name + "'@'localhost' IDENTIFIED BY PASSWORD '" + native_hash + "';";
    }

    void check_registration(const std::string& executable) const {
        sql(create_user("registration_limited") + "GRANT SELECT ON dc24h.* TO 'registration_limited'@'localhost';"
            "GRANT INSERT ON dc24h.dc24h_accounts TO 'registration_limited'@'localhost';");
        const auto result = run_fixture(executable);
        excludes(result.out + result.err, registration_password);
        excludes(result.out + result.err, "$dc24h-scrypt$");
        std::istringstream input(sql("SELECT HEX(c.verifier) FROM dc24h.dc24h_account_credentials c "
            "JOIN dc24h.dc24h_accounts a ON a.id=c.account_id "
            "WHERE a.name IN ('RegisteredOne','RegisteredTwo') ORDER BY a.name"));
        std::string first, second, extra;
        require(std::getline(input, first) && std::getline(input, second) && !std::getline(input, extra) &&
                first != second, "Independent salts missing");
        for (const auto& text : {first, second}) {
            const auto verifier = bytes_from_hex(text);
            constexpr std::string_view prefix = "$dc24h-scrypt$v=1,ln=17,r=8,p=1$";
            require(verifier.starts_with(prefix) && verifier.size() == prefix.size() + 129 &&
                    verifier[prefix.size() + 64] == '$', "Unexpected credential format");
            const auto salt = bytes_from_hex(std::string_view(verifier).substr(prefix.size(), 64));
            const auto stored = bytes_from_hex(std::string_view(verifier).substr(prefix.size() + 65));
            std::string key(32, '\0');
            require(EVP_PBE_scrypt(registration_password, std::string_view(registration_password).size(),
                        reinterpret_cast<const unsigned char*>(salt.data()), salt.size(), 131072, 8, 1,
                        256 * 1024 * 1024, reinterpret_cast<unsigned char*>(key.data()), key.size()) == 1 &&
                    key == stored, "Independent password derivation differs");
        }
    }

    void specialized_suites() const {
        if (const auto owner = opts.get("--owner-cli-test"); !owner.empty()) {
            exercise_owner_cli(owner, path, db, opts.source);
        }
        if (const auto migration = opts.get("--migration-test"); !migration.empty()) {
            run_fixture(migration);
        }
        if (const auto registration = opts.get("--registration-test"); !registration.empty()) {
            check_registration(registration);
        }
        if (const auto bans = opts.get("--bans-test"); !bans.empty()) {
            run_fixture(bans);
            const auto actor = sql("SELECT id FROM dc24h.dc24h_accounts WHERE name='BanOwner'");
            no_secrets(database_fault_case(bans, folder, db.socket, password, DatabaseFault::commit_ack, {actor}));
            require(sql("SELECT COUNT(*) FROM dc24h.dc24h_bans WHERE subject='192.0.2.99' AND revision=1") == "1",
                    "Ban COMMIT was replayed or not committed");
            sql("UPDATE dc24h.dc24h_bans SET revoked_at=UNIX_TIMESTAMP(),revoked_by=" + actor +
                ",revision=revision+1 WHERE revoked_at IS NULL");
        }
        if (const auto admin = opts.get("--admin-core-test"); !admin.empty()) {
            sql(create_user("management_limited") +
                "GRANT SELECT ON dc24h.* TO 'management_limited'@'localhost';"
                "GRANT UPDATE ON dc24h.dc24h_accounts TO 'management_limited'@'localhost';"
                "GRANT INSERT,UPDATE ON dc24h.dc24h_account_credentials TO 'management_limited'@'localhost';");
            run_fixture(admin);
            const auto actor = sql("SELECT id FROM dc24h.dc24h_accounts WHERE name='CoreSuccessor'");
            no_secrets(database_fault_case(admin, folder, db.socket, password, DatabaseFault::commit_ack, {actor}));
            require(sql("SELECT COUNT(*) FROM dc24h.dc24h_accounts WHERE name='CoreUnknownWrite' AND revision=1") == "1",
                    "Admin Core lost COMMIT was replayed or not committed");
            require(sql("SELECT COUNT(*) FROM dc24h.dc24h_account_credentials c JOIN dc24h.dc24h_accounts a "
                        "ON a.id=c.account_id WHERE a.name='CoreUnknownWrite'") == "1", "Admin Core commit was not atomic");
        }
        if (const auto passwords = opts.get("--password-test"); !passwords.empty()) {
            sql(create_user("password_limited") + create_user("password_no_credentials") +
                "GRANT SELECT ON dc24h.dc24h_schema_migrations TO 'password_limited'@'localhost';"
                "GRANT SELECT ON dc24h.dc24h_accounts TO 'password_limited'@'localhost';"
                "GRANT SELECT ON dc24h.dc24h_account_credentials TO 'password_limited'@'localhost';"
                "GRANT SELECT ON dc24h.dc24h_schema_migrations TO 'password_no_credentials'@'localhost';"
                "GRANT SELECT ON dc24h.dc24h_accounts TO 'password_no_credentials'@'localhost';");
            const auto result = run_fixture(passwords);
            excludes(result.out + result.err, registration_password);
            excludes(result.out + result.err, "$dc24h-scrypt$");
        }
        for (const auto* option : {"--identity-test", "--account-test"}) {
            if (const auto executable = opts.get(option); !executable.empty()) {
                run_fixture(executable);
            }
        }
        if (const auto core = opts.get("--core-test"); !core.empty()) {
            sql("DELIMITER //\nCREATE PROCEDURE dc24h.dc24h_core_multiple_results() BEGIN SELECT 1; SELECT 2; END//\n"
                "DELIMITER ;\nGRANT EXECUTE ON PROCEDURE dc24h.dc24h_core_multiple_results TO 'dc24h'@'localhost';");
            run_fixture(core);
        }
    }

    void readonly_and_legacy() const {
        sql(create_user("runtime") + "GRANT SELECT ON dc24h.* TO 'runtime'@'localhost';");
        config({}, "runtime");
        cli({"--check-database"}).expect(0);
        for (const auto* option : {"--core-test", "--account-test"}) {
            if (const auto executable = opts.get(option); !executable.empty()) {
                run_fixture(executable, {"--readonly"});
            }
        }
        const auto no_op = cli({"--migrate-database"});
        no_op.expect(0);
        contains(no_op.out, "applied=0");
        cli({"--database-status"}).expect(0);
        for (const auto* option : {"--registration-test", "--identity-test", "--password-test"}) {
            if (const auto executable = opts.get(option); !executable.empty()) {
                run_fixture(executable, {"--readonly"});
            }
        }
        sql("DROP TABLE dc24h.dc24h_moderation_mail,dc24h.dc24h_moderation_mail_preferences,dc24h.dc24h_moderation_case_events,dc24h.dc24h_moderation_cases,dc24h.dc24h_moderation_redirects,dc24h.dc24h_moderation_duties,dc24h.dc24h_moderation_settings,dc24h.dc24h_ban_ip_exceptions,dc24h.dc24h_account_restrictions,dc24h.dc24h_ban_reviews,dc24h.dc24h_ban_plans,dc24h.dc24h_ban_replacements,dc24h.dc24h_ban_requests,dc24h.dc24h_live_kick_details;"
            "DROP TABLE dc24h.dc24h_live_kick_audit;"
            "DROP TABLE dc24h.dc24h_audit_events;"
            "DROP TABLE dc24h.dc24h_bans;"
            "DROP TABLE dc24h.dc24h_account_adc_credentials;"
            "DROP TABLE dc24h.dc24h_account_identities;"
            "DROP TABLE dc24h.dc24h_account_credentials;"
            "DROP TABLE dc24h.dc24h_accounts;"
            "DELETE FROM dc24h.dc24h_schema_migrations WHERE version>=2;"
            "ALTER TABLE dc24h.dc24h_schema_migrations DROP COLUMN state;");
        const auto refused = cli({"--migrate-database"});
        refused.expect(1);
        no_secrets(refused);
        contains(cli({"--database-status"}).out, "version=1 latest=15 pending=14 dirty=no");
        // All 14 durable migrations share one deadline, including DDL and
        // migration journal writes on runners with busy disks.
        config({}, "dc24h", {}, 20);
        const auto upgraded = cli({"--migrate-database"});
        no_secrets(upgraded);
        upgraded.expect(0);
        contains(upgraded.out, "applied=14");
        const auto status = cli({"--database-status"});
        status.expect(0);
        contains(status.out, "version=15 latest=15 pending=0 dirty=no");
        config();
    }

    void wait_reachable(const ApiCredentials& api, bool expected) const {
        const auto deadline = std::chrono::steady_clock::now() + 8s;
        for (;;) {
            const auto state = fetch_status(api.endpoint, api.token).at("database");
            if (state.contains("reachable") && state.at("reachable") == expected) {
                require(state.at("enabled") == true, "API database configuration changed");
                const auto& checked = state.at("checked_unix_ms");
                require(checked.is_number_integer() && checked.get<std::int64_t>() > 0,
                    "API did not timestamp the database check");
                return;
            }
            require(std::chrono::steady_clock::now() < deadline, "API did not report database reachability");
            std::this_thread::sleep_for(50ms);
        }
    }

    Json wait_scheduler(const ApiCredentials& api, bool healthy) const {
        const auto deadline = std::chrono::steady_clock::now() + 8s;
        for (;;) {
            auto status = fetch_status(api.endpoint, api.token);
            const auto& database = status.at("database");
            if (database.contains("ban_scheduler") && database.at("ban_scheduler").at("healthy") == healthy) {
                return status;
            }
            require(std::chrono::steady_clock::now() < deadline, "API did not report the ban scheduler status");
            std::this_thread::sleep_for(50ms);
        }
    }

    void scheduler_contention(const ApiCredentials& api) const {
        (void)wait_scheduler(api, true);
        InteractiveCommand locker({opts.tools.client, "--no-defaults", "--skip-ssl", "--protocol=socket",
            "--socket=" + db.socket.string(), "--user=root", "--batch", "--skip-column-names", "--unbuffered"});
        locker.send("USE dc24h; SELECT GET_LOCK(CONCAT('dc24h:plans:',LEFT(SHA2(DATABASE(),256),40)),0);\n");
        locker.expect("1", 5s);

        sql("INSERT INTO dc24h.dc24h_accounts (id,name,role,status,created_at,updated_at,revision) "
            "VALUES (900000,'scheduler-fixture','registered','active',1,1,1);"
            "INSERT INTO dc24h.dc24h_ban_plans (actor_id,operation_id,kind,subject,reason,issued_at,"
            "proposal_until,starts_at,ends_at,requires_approval) "
            "VALUES (900000,'9dca5c46-ac2c-4cce-b55f-b158f2f287d1','account','900000','Fixture',1,2,1,2,0);");

        const auto status = [&] { return fetch_status(api.endpoint, api.token); };
        const auto deadline = std::chrono::steady_clock::now() + 8s;
        Json blocked;
        for (;;) {
            blocked = status();
            const auto& database = blocked.at("database");
            if (database.contains("ban_scheduler_blocked_since_unix_ms")) { break; }
            require(std::chrono::steady_clock::now() < deadline, "API did not report the busy ban scheduler");
            std::this_thread::sleep_for(50ms);
        }
        const auto first = blocked.at("database");
        require(first.at("reachable") == true && first.at("ban_scheduler").at("healthy") == true &&
                first.at("ban_scheduler_blocked_since_unix_ms").is_number_integer() &&
                first.at("ban_scheduler_blocked_for_ms").is_number_unsigned() &&
                blocked.at("ban_refresh").at("degraded") == false,
            "Workflow contention changed the outcome of unrelated database workers");
        for (;;) {
            const auto next = status().at("database");
            if (next.at("checked_unix_ms") != first.at("checked_unix_ms")) {
                require(next.at("ban_scheduler_blocked_since_unix_ms") == first.at("ban_scheduler_blocked_since_unix_ms") &&
                        next.at("ban_scheduler_blocked_for_ms") > first.at("ban_scheduler_blocked_for_ms") &&
                        next.at("ban_scheduler") == first.at("ban_scheduler"),
                    "A second deferral changed the first blocked time or the last completed result");
                break;
            }
            require(std::chrono::steady_clock::now() < deadline, "Ban scheduler did not recheck the held lock");
            std::this_thread::sleep_for(50ms);
        }

        locker.send("SELECT RELEASE_LOCK(CONCAT('dc24h:plans:',LEFT(SHA2(DATABASE(),256),40)));\n");
        locker.expect("1", 5s);
        for (;;) {
            const auto database = status().at("database");
            if (!database.contains("ban_scheduler_blocked_since_unix_ms")) {
                require(!database.contains("ban_scheduler_blocked_for_ms") && database.at("ban_scheduler").at("healthy") == true,
                    "Ban scheduler did not recover after lock release");
                break;
            }
            require(std::chrono::steady_clock::now() < deadline, "API did not report that contention cleared");
            std::this_thread::sleep_for(50ms);
        }
        require(sql("SELECT state FROM dc24h.dc24h_ban_plans WHERE actor_id=900000") == "missed",
            "The pending plan did not settle on the first successful poll");
        sql("DELETE FROM dc24h.dc24h_ban_plans WHERE actor_id=900000; DELETE FROM dc24h.dc24h_accounts WHERE id=900000;");
    }

    void scheduler_failure(const ApiCredentials& api) const {
        const auto initial = wait_scheduler(api, true).at("database");
        require(!initial.contains("account_refresh"), "Account refresh reported when ADC authentication was disabled");
        require(initial.at("ban_scheduler").at("last_success_unix_ms").is_number_integer(),
            "Successful scheduler poll lacks its timestamp");

        // Only the scheduler table is unavailable. The active ban policy still loads.
        sql("RENAME TABLE dc24h.dc24h_ban_plans TO dc24h.dc24h_ban_plans_fixture");
        const auto failed = wait_scheduler(api, false);
        const auto& database = failed.at("database");
        const auto& scheduler = database.at("ban_scheduler");
        require(scheduler.at("checked_unix_ms").is_number_integer() && scheduler.at("last_success_unix_ms").is_number_integer(),
            "Failed scheduler poll lacks its check or the previous success");
        require(database.at("reachable") == true && failed.at("ban_refresh").at("degraded") == false,
            "Scheduler failure was reported as an outage or a stale active ban policy");

        sql("RENAME TABLE dc24h.dc24h_ban_plans_fixture TO dc24h.dc24h_ban_plans");
        const auto recovered = wait_scheduler(api, true).at("database").at("ban_scheduler");
        require(recovered.at("last_success_unix_ms") == recovered.at("checked_unix_ms"),
            "Scheduler recovery lacks a successful check time");
    }

    void outage(const std::string& resilience, const ApiCredentials& api, unsigned port) {
        InteractiveCommand recovery({resilience, db.socket.string(), password.string(), "restart"});
        recovery.expect("ready", 15s);
        wait_reachable(api, true);
        db.stop();
        recovery.send("down\n");
        recovery.expect("down", 15s);
        wait_reachable(api, false);
        require(fetch_status(api.endpoint, api.token).at("server").at("core_running") == true,
                "Database outage stopped hub API");
        {
            AdcPeer peer(connect_ipv4_loopback(port));
            peer.handshake();
        }
        const auto unavailable = cli({"--check-database"});
        unavailable.expect(1);
        no_secrets(unavailable);
        const auto tcp_port = ipv4_socket_port(bind_ipv4_loopback());
        db.start(tcp_port);
        recovery.send("up\n");
        recovery.expect("recovered", 15s);
        require(recovery.child().wait(5s, "Database recovery") == 0, "Database recovery failed");
        no_secrets({0, {}, recovery.errors()});
        cli({"--check-database"}).expect(0);
        wait_reachable(api, true);
        const auto tcp = folder / "tcp.ini";
        for (const std::string host : {"127.0.0.1", "localhost"}) {
            write_private_file(tcp, "[database]\nenabled=on\nsocket=\nhost=" + host +
                "\nport=" + std::to_string(tcp_port) + "\npassword_file=" + password.string() + "\ntimeout=2\n");
            const auto checked = capture({opts.hub, "--config", tcp.string(), "--check-database"});
            checked.expect(0);
            no_secrets(checked);
        }
    }

    void stop_with_locked_bans(Child& hub, const ApiCredentials& api) const {
        InteractiveCommand locker({opts.tools.client, "--no-defaults", "--skip-ssl", "--protocol=socket",
            "--socket=" + db.socket.string(), "--user=root", "--batch", "--skip-column-names", "--unbuffered"});
        locker.send("LOCK TABLES dc24h.dc24h_bans WRITE; SELECT 'locked';\n");
        locker.expect("locked", 5s);
        const auto deadline = std::chrono::steady_clock::now() + 8s;
        while (sql("SELECT COUNT(*) FROM information_schema.processlist WHERE USER='dc24h' "
                   "AND STATE LIKE 'Waiting%' AND INFO LIKE '%FROM dc24h_bans%'") == "0") {
            require(std::chrono::steady_clock::now() < deadline, "Ban refresh did not wait for the table lock");
            std::this_thread::sleep_for(50ms);
        }
        const auto initial = fetch_status(api.endpoint, api.token);
        for (;;) {
            std::this_thread::sleep_for(50ms);
            const auto next = fetch_status(api.endpoint, api.token);
            require(next.at("database") == initial.at("database"), "API refreshed a pending SQL observation");
            if (next.at("observation") != initial.at("observation")) { break; }
            require(std::chrono::steady_clock::now() < deadline, "Hub reactor did not publish during blocked SQL");
        }
        hub.signal(SIGTERM, "Hub with blocked ban refresh");
        require(hub.wait(4s, "Hub with blocked ban refresh") == 0, "Blocked database prevented clean hub shutdown");
        locker.child().signal(SIGTERM, "MariaDB fixture table locker");
        locker.child().wait(4s, "MariaDB fixture table locker");
    }

    void live_hub(const std::string& resilience, bool core) {
        const auto api = enable_api(path, folder);
        const CommandStreams output;
        Child hub({opts.hub, "--config", path.string()}, output.in.get(), output.out.get(), output.err.get());
        const auto port = wait_hub_listener(hub, output.error_path(), loopback);
        const auto startup = output.errors();
        require(startup.find("Database connected") < startup.find(loopback), "Database connection must precede listener");
        wait_reachable(api, true);
        const auto policy = cli({"--show-configuration"});
        policy.expect(0);
        require(fetch_status(api.endpoint, api.token).at("configuration") == Json::parse(policy.out),
                "Serving and CLI effective policy differ");
        if (!resilience.empty()) {
            scheduler_contention(api);
            scheduler_failure(api);
            outage(resilience, api, port);
        }
        if (core) {
            stop_with_locked_bans(hub, api);
        } else {
            hub.signal(SIGTERM, "Database-enabled hub");
        }
        const auto result = output.wait(hub, 5s);
        result.expect(0);
        if (!resilience.empty()) {
            contains(result.err, "Database connection unavailable");
            contains(result.err, "Database connection recovered");
            contains(result.err, "Ban scheduler unavailable");
            contains(result.err, "Ban scheduler recovered");
        }
        excludes(result.out + result.err, secret);
        require(!fs::exists(api.endpoint), "API socket leaked after database shutdown");
    }
