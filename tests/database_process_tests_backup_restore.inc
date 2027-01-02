    CapturedCommand cli(const Arguments& args) const {
        return capture(append({opts.hub, "--config", path.string()}, args), 30s);
    }

    void no_secrets(const CapturedCommand& result) const {
        for (const std::string& marker : {secret, std::string("wrong-secret"), std::string("Access denied"), folder.string(),
                                        std::string("missing_private_user"), std::string("missing_private_database")}) {
            excludes(result.err, marker);
        }
        excludes(result.out, secret);
    }

    CapturedCommand run_fixture(const std::string& executable, const Arguments& args = {}) const {
        const auto result = capture(append({executable, db.socket.string(), password.string()}, args), 30s);
        no_secrets(result);
        if (result.status != 0) {
            const auto fixture = fs::path(executable).filename().string();
            auto message = fixture + " exited with status " + std::to_string(result.status);
            const auto diagnostic = trim(result.err);
            const std::string_view marker = fixture == "bans_tests" ? "Ban assertion at line " :
                fixture == "database_tests" ? "Database assertion failed at line " : "";
            if (!marker.empty() && diagnostic.starts_with(marker)) {
                const auto line = std::string_view(diagnostic).substr(marker.size());
                if (!line.empty() && line.find_first_not_of("0123456789") == line.npos) {
                    message += " (" + diagnostic + ")";
                }
            }
            require(false, message);
        }
        return result;
    }

    void check_timeouts(const std::string& resilience) const {
        sql("GRANT CREATE TEMPORARY TABLES ON dc24h.* TO 'dc24h'@'localhost';");
        no_secrets(database_fault_case(resilience, folder, db.socket, password, DatabaseFault::handshake));
        no_secrets(database_fault_case(resilience, folder, db.socket, password, DatabaseFault::handshake,
            {"without-socket"}));
        no_secrets(database_fault_case(resilience, folder, db.socket, password, DatabaseFault::session_setup));
        for (const std::string key : {"connect_timeout", "read_timeout", "write_timeout"}) {
            for (const auto* value : {"1", "60"}) {
                config(key + '=' + value + '\n');
                cli({"--check-config"}).expect(0);
            }
            for (const auto* value : {"0", "61", "-1", "x", ""}) {
                config(key + '=' + value + '\n');
                cli({"--check-config"}).expect(2);
            }
            config(key + "=1\n" + key + "=2\n");
            cli({"--check-config"}).expect(2);
        }
        config();
    }

    void check_fresh_database() const {
        for (const auto* action : {"--check-config", "--check-database", "--database-status"}) {
            const auto checked = cli({action});
            checked.expect(0);
            no_secrets(checked);
        }
        contains(cli({"--database-status"}).out, "version=0 latest=15 pending=15 dirty=no");
        const auto early = folder / "early.bk";
        const auto refused = cli({"--backup-database", early.string()});
        refused.expect(1);
        no_secrets(refused);
        require(!fs::exists(early), "Unfinished schema left a backup file");
        require(sql("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='dc24h'") == "0",
                "Check command modified schema");
    }

    void erase_backup_user() const {
        sql("DELETE FROM dc24h.dc24h_live_kick_audit; DELETE FROM dc24h.dc24h_audit_events;"
            "DELETE FROM dc24h.dc24h_account_credentials; DELETE FROM dc24h.dc24h_accounts;");
    }

    void verify_backup_file(const fs::path& snapshot, const fs::path& link, const std::string& payload) const {
        const auto verify = Arguments{opts.hub, "--verify-database-backup", snapshot.string()};
        const auto verified = capture(verify, 30s);
        verified.expect(0);
        require(verified.out == "Database backup verified schema=15 bytes=" + std::to_string(payload.size()) +
                " rows=4\n", "Unexpected offline verification report");
        no_secrets(verified);
        const auto polish = capture(append(verify, {"--language", "pl"}), 30s);
        polish.expect(0);
        contains(polish.out, "Zweryfikowano kopię bazy danych, schemat=15");
        require(read_file(snapshot) == payload);

        int output[2];
        require(::pipe2(output, O_CLOEXEC) == 0, "Cannot open verification output pipe");
        const Fd writer(output[1]);
        ::close(output[0]);
        const CommandStreams streams;
        Child closed_output(verify, streams.in.get(), writer.get(), streams.err.get());
        streams.wait(closed_output, 30s).expect(1);

        capture(append(verify, {"--database-status"}), 30s).expect(2);
        capture(append(verify, {"--verify-database-backup", snapshot.string()}), 30s).expect(2);
        capture({opts.hub, "--verify-database-backup", link.string()}, 30s).expect(1);
        const auto incomplete = folder / "incomplete-backup.bk";
        write_private_file(incomplete, payload.substr(0, payload.size() - 1));
        const auto rejected = capture({opts.hub, "--verify-database-backup", incomplete.string()}, 30s);
        rejected.expect(1);
        no_secrets(rejected);
        excludes(rejected.err, "backup-user");
        fs::remove(incomplete);
    }

    void backup_restore() const {
        sql("INSERT INTO dc24h.dc24h_accounts (id,name,role,status,created_at,updated_at,revision) "
            "VALUES (7,'backup-user','registered','active',1,1,1);"
            "INSERT INTO dc24h.dc24h_account_credentials (account_id,verifier,created_at) VALUES (7,UNHEX('00FF61'),1);"
            "INSERT INTO dc24h.dc24h_audit_events (occurred_at,action,actor_id,target_kind,target_id,outcome) "
            "VALUES (1,'accounts.create',7,'account',7,'succeeded');"
            "INSERT INTO dc24h.dc24h_live_kick_audit (occurred_at,actor_id,target_id,outcome) VALUES (2,7,9,'started');");
        const auto snapshot = folder / "cli-backup.bk";
        const auto link = folder / "cli-backup.link";
        const auto backup = Arguments{"--backup-database", snapshot.string()};
        const auto restore = Arguments{"--restore-database", snapshot.string()};
        const auto backup_started = std::chrono::steady_clock::now();
        const auto saved = cli(backup);
        const auto backup_ms = elapsed_ms(backup_started);
        saved.expect(0);
        require(saved.out.starts_with("Database backup written bytes="));
        no_secrets(saved);
        excludes(saved.out, folder.string());
        require(fs::status(snapshot).permissions() == permissions_private, "Backup file is not owner-only");
        const auto payload = read_file(snapshot);
        excludes(payload, secret);
        contains(payload, "backup-user");
        contains(payload, std::string_view("\x00\xff" "a", 3));
        const auto again = cli(backup);
        again.expect(1);
        no_secrets(again);
        require(read_file(snapshot) == payload);
        fs::create_symlink(snapshot, link);
        cli({"--backup-database", link.string()}).expect(1);
        require(read_file(snapshot) == payload);
        verify_backup_file(snapshot, link, payload);

        erase_backup_user();
        const std::string count = "SELECT COUNT(*) FROM dc24h.dc24h_accounts";
        fs::permissions(snapshot, permissions_private | fs::perms::group_read);
        capture({opts.hub, "--verify-database-backup", snapshot.string()}, 30s).expect(1);
        const auto exposed = cli(restore);
        exposed.expect(1);
        no_secrets(exposed);
        require(sql(count) == "0");
        fs::permissions(snapshot, permissions_private);
        const auto restore_started = std::chrono::steady_clock::now();
        const auto loaded = cli(append({"--language", "pl"}, restore));
        const auto restore_ms = elapsed_ms(restore_started);
        loaded.expect(0);
        contains(loaded.out, "wiersze=");
        excludes(loaded.out + loaded.err, folder.string());
        require(sql("SELECT HEX(verifier) FROM dc24h.dc24h_account_credentials WHERE account_id=7") == "00FF61",
                "Restored credential bytes differ");
        require(sql("SELECT outcome FROM dc24h.dc24h_live_kick_audit WHERE actor_id=7 AND target_id=9") == "started");
        require(sql("SELECT action FROM dc24h.dc24h_audit_events WHERE actor_id=7") == "accounts.create");
        const auto report = environment("DC24H_VM_REPORT_DIR");
        if (!report.empty() && opts.suites.empty()) {
            save(fs::path(report) / "disposable-db-cli-restore.json",
                 {{"schema", 1}, {"evidence", "ubuntu-ci-disposable-cli-backup-restore-only"},
                  {"backup_elapsed_ms", backup_ms}, {"restore_elapsed_ms", restore_ms}, {"verified_schema_version", 15},
                  {"credential_bytes_revalidated", true}, {"matched_gateway_restored", false},
                  {"rpo_rto_measured", false}, {"capacity_claim", false}});
        }
        cli(restore).expect(1);
        require(sql(count) == "1");
        erase_backup_user();
        require(sql(count) == "0", "Backup test left an account");
        const auto proxy_config = folder / "restore-commit.ini";
        write_private_file(proxy_config, "[database]\nenabled=on\nsocket=" + (folder / "commit_ack.sock").string() +
                           "\nuser=dc24h\npassword_file=" + password.string() + "\ntimeout=2\n");
        const auto lost = database_fault_command(
            {opts.hub, "--config", proxy_config.string(), "--restore-database", snapshot.string()},
            folder, db.socket, DatabaseFault::commit_ack);
        lost.expect(3);
        contains(lost.err, "Database write outcome unknown; inspect storage before retrying");
        no_secrets(lost);
        require(sql(count) == "1", "Lost restore COMMIT did not leave the committed rows");
        erase_backup_user();
        require(sql(count) == "0", "Lost restore COMMIT test left an account");
        sql("ALTER TABLE dc24h.dc24h_accounts AUTO_INCREMENT=1");
        fs::remove(link);
        fs::remove(snapshot);
    }
