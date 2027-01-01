void fresh_login(const Suite& suite) {
    const Config config(suite.options, suite.database.config(), suite.key, false);
    Hub hub(suite.options, config, true);
    Peer observer(hub, config, false);
    observer.login("SessionObserver", 110);
    std::string previous;
    for (const bool secure : {false, true}) {
        for (unsigned attempt = 0; attempt < 2; ++attempt) {
            Peer peer(hub, config, secure);
            const auto nonce = peer.challenge();
            require(nonce != previous);
            observer.silence(50ms);
            peer.answer(nonce);
            peer.finish();
            joined(observer, peer);
            const auto chat = "BMSG " + peer.sid + " FreshSession";
            peer.send(chat);
            expect_equal(peer.line(), chat);
            expect_equal(observer.line(), chat);
            peer.close();
            expect_equal(observer.line(), "IQUI " + peer.sid);
            previous = nonce;
        }
    }
    hub.stop();
    expect_equal(count(hub.log(), "event=login_ready"), 5U);
    excludes(hub.log(), {password, "HPAS", "IGPA", "FreshSession"});
}

void revocation(const Suite& suite) {
    // All updates target the mapped fixture account in this runner's disposable MariaDB.
    const std::string joined_account = " FROM dc24h.dc24h_accounts AS a JOIN dc24h.dc24h_account_identities AS i "
                                       "ON i.account_id=a.id WHERE i.nickname='RegisteredADC';";
    const auto update = [&](const std::string& status) {
        return "UPDATE dc24h.dc24h_accounts AS a JOIN dc24h.dc24h_account_identities AS i ON i.account_id=a.id "
               "SET a.status='" + status + "', a.revision=a.revision+1 WHERE i.nickname='RegisteredADC' "
               "AND a.status<>'" + status + "'; SELECT ROW_COUNT(); ";
    };
    const auto select_status = "SELECT a.status" + joined_account;
    const Config config(suite.options, suite.database.config(), suite.key, false);
    std::string first;
    {
        Hub hub(suite.options, config, true);
        Peer authenticated(hub, config);
        first = authenticated.challenge();
        authenticated.answer(first);
        authenticated.finish();
        expect_equal(suite.database.sql("START TRANSACTION; " + update("disabled") + "ROLLBACK; " + select_status),
                     "1\nactive");
        const auto marker = "BMSG " + authenticated.sid + " RollbackStillActive";
        authenticated.send(marker);
        expect_equal(authenticated.line(), marker);

        expect_equal(suite.database.sql(update("disabled") + select_status), "1\ndisabled");
        hub.stop();
        authenticated.terminal();
        excludes(hub.log(), {password, "HPAS", "IGPA"});
    }
    {
        Hub revoked(suite.options, config, true);
        for (const bool secure : {false, true}) {
            Peer peer(revoked, config, secure);
            peer.refused(peer.identify());
        }
        revoked.stop();
        excludes(revoked.log(), {password, "HPAS", "IGPA"});
    }
    expect_equal(suite.database.sql(update("active") + select_status), "1\nactive");
    Hub recovered(suite.options, config, true);
    Peer peer(recovered, config);
    const auto fresh = peer.challenge();
    require(fresh != first);
    peer.answer(fresh);
    peer.finish();
    recovered.stop();
    excludes(recovered.log(), {password, "HPAS", "IGPA"});
}

void live_ip_exception_expiry(const Suite& suite) {
    Config config(suite.options, suite.database.config(), suite.key, true, {}, 8);
    config.enable_api();
    Hub hub(suite.options, config, true);
    const auto initial = config.api().at("ban_refresh").at("applied");

    suite.database.sql(
        "USE dc24h; START TRANSACTION; "
        "INSERT INTO dc24h_bans(kind,subject,reason,created_at,created_by) "
        "SELECT 'ip','127.0.0.1','Exception expiry fixture',UNIX_TIMESTAMP(),id FROM dc24h_accounts "
        "WHERE name='RoleOwnerAccount'; "
        "SET @ban=LAST_INSERT_ID(); "
        "INSERT INTO dc24h_ban_ip_exceptions(ban_id,account_id,created_by,reason,ends_at) "
        "SELECT @ban,i.account_id,a.id,'Exception expiry fixture',"
        "UNIX_TIMESTAMP()+CASE i.nickname WHEN 'RegisteredADC' THEN 12 ELSE 60 END "
        "FROM dc24h_account_identities i JOIN dc24h_accounts a ON a.name='RoleOwnerAccount' "
        "WHERE i.nickname IN ('RegisteredADC','ModeratorADC'); COMMIT;");
    hub.wait_for([&] { return config.api().at("ban_refresh").at("applied") != initial; });

    Peer target(hub, config);
    target.authenticate();
    Peer witness(hub, config);
    witness.authenticate("ModeratorADC", 12);
    joined(target, witness);
    suite.database.sql("RENAME TABLE dc24h.dc24h_ban_ip_exceptions TO dc24h.dc24h_ip_exceptions_fixture");
    hub.wait_for([&] { return config.api().at("ban_refresh").at("degraded") == true; });

    target.timeout(20s);
    target.refused(target.line(), R"(ISTA 231 Access\sblocked)");
    expect_equal(witness.line(), "IQUI " + target.sid);
    const auto marker = "BMSG " + witness.sid + " OtherExceptionStillActive";
    witness.send(marker);
    expect_equal(witness.line(), marker);
    const auto status = config.api();
    require(status.at("ban_refresh").at("degraded") == true &&
        status.at("database").at("account_refresh").at("healthy") == true,
        "Expected cached ban enforcement while SQL account policy remained available");

    hub.stop();
    suite.database.sql("RENAME TABLE dc24h.dc24h_ip_exceptions_fixture TO dc24h.dc24h_ban_ip_exceptions; "
        "DELETE FROM dc24h.dc24h_bans WHERE reason='Exception expiry fixture';");
}

void live_accounts(const Suite& suite) {
    using namespace dc24h::accounts;
    constexpr auto nickname = "LiveRegisteredADC";
    constexpr unsigned seed = 193;
    constexpr auto new_account_password = "Updated account password 73!";
    constexpr auto new_adc_password = "Updated ADC password 74!";
    Config config(suite.options, suite.database.config(), suite.key, true, "[users]\nmax_users_1=1\nmax_users_4=1\n", 8);
    config.enable_api();
    Hub hub(suite.options, config, true);

    dc24h::database::Options options;
    options.enabled = true;
    options.socket = suite.database.socket;
    options.password_file = suite.database.password_file;
    dc24h::database::Connection database(options);
    AccountManagementService management(database);
    const auto owner = AccountRepository(database).find_by_name(*AccountName::create("RoleOwnerAccount"));
    require(owner.has_value());
    // Account mutations use fixture timestamps after the seeded accounts (42).
    // Real time still drives enrollment, polling and the session deadlines.
    Timestamp mutation_time = 100;
    const auto next_mutation_time = [&] { return mutation_time++; };
    const auto enrollment_ini = config.directory.path / "enrollment.ini";
    write_private_file(enrollment_ini, suite.database.config());
    const auto enroll = [&](std::string_view proof, std::string_view adc_password) {
        const auto proof_file = config.directory.path / "account-password";
        const auto password_file = config.directory.path / "adc-password";
        write_private_file(proof_file, std::string(proof) + '\n');
        write_private_file(password_file, std::string(adc_password) + '\n');
        run_command({suite.options.owner_cli, "--config", enrollment_ini.string(), "--hub-enroll-account", nickname,
                     "--adc-key-file", suite.key.string(), "--password-file", proof_file.string(),
                     "--adc-password-file", password_file.string()},
                    config.directory.path / "enrollment.log", "Live ADC password enrollment");
    };

    Peer witness(hub, config, false);
    witness.login("AccountObserver", 192);
    Peer former_guest(hub, config, false);
    former_guest.login(nickname, seed);
    joined(witness, former_guest);
    auto account = management.create_account(*owner, owner_password, nickname, owner_password, next_mutation_time());
    former_guest.terminal();
    expect_equal(witness.line(), "IQUI " + former_guest.sid);
    Peer disabled(hub, config);
    disabled.refused(disabled.identify(nickname, seed));

    account = management.activate_account(*owner, owner_password, account, next_mutation_time());
    enroll(owner_password, password);
    const auto login_with_current_policy = [&](const std::string& login, unsigned identity,
                                                std::string_view proof, std::string_view public_role) {
        std::unique_ptr<Peer> peer;
        const auto deadline = std::chrono::steady_clock::now() + 5s;
        do {
            peer = std::make_unique<Peer>(hub, config);
            const auto response = peer->identify(login, identity);
            if (response.starts_with("IGPA ")) {
                peer->answer(response.substr(5), proof);
                if (public_role.empty()) { peer->refused(); }
                else { has_field(split(peer->finish(), " "), public_role); }
                return peer;
            }
            peer->refused(response);
            std::this_thread::sleep_for(250ms);
        } while (std::chrono::steady_clock::now() < deadline);
        throw std::runtime_error("Live ADC credential did not become available");
    };

    auto target = login_with_current_policy(nickname, seed, password, "CT2");
    joined(witness, *target);
    const auto published = [&](const Peer& peer, std::string_view role) {
        std::string session;
        hub.wait_for([&] {
            const auto directory = config.api("/api/v1/users");
            for (const auto& entry : directory.at("users")) {
                if (entry.at("sid") == peer.sid && entry.at("role") == role) {
                    session = entry.at("session").get<std::string>();
                    return true;
                }
            }
            return false;
        });
        return session;
    };
    const auto session = published(*target, "registered");
    account = management.change_role(*owner, owner_password, account, Role::operator_, next_mutation_time());
    const auto promoted = "BINF " + target->sid + R"( CT6 DEHello\sworld)";
    expect_equal(witness.line(), promoted);
    expect_equal(target->line(), promoted);
    expect_equal(published(*target, "operator"), session);

    account = management.change_role(*owner, owner_password, account, Role::registered, next_mutation_time());
    const auto demoted = "BINF " + target->sid + R"( CT2 DE🔒\sHello\sworld)";
    expect_equal(witness.line(), demoted);
    expect_equal(target->line(), demoted);
    expect_equal(published(*target, "registered"), session);
    expect_equal(target->command("!banlist"), R"(Ban\slist\srequires\sthe\susers.ban\spermission)");

    target->close();
    expect_equal(witness.line(), "IQUI " + target->sid);
    Peer pending(hub, config);
    (void)pending.challenge(nickname, seed);
    target = login_with_current_policy(nickname, seed, password, "CT2");
    joined(witness, *target);
    account = management.change_password(account, owner_password, new_account_password, next_mutation_time());
    target->terminal();
    pending.terminal();
    expect_equal(witness.line(), "IQUI " + target->sid);
    Peer revoked(hub, config);
    revoked.refused(revoked.identify(nickname, seed));

    enroll(new_account_password, new_adc_password);
    (void)login_with_current_policy(nickname, seed, password, {});
    auto updated = login_with_current_policy(nickname, seed, new_adc_password, "CT2");
    joined(witness, *updated);
    (void)management.disable_account(*owner, owner_password, account, next_mutation_time());
    updated->terminal();
    expect_equal(witness.line(), "IQUI " + updated->sid);

    Peer operator_peer(hub, config);
    const auto operator_info = operator_peer.authenticate("OperatorADC", 15);
    expect_equal(witness.line(), operator_info);
    Peer moving(hub, config);
    const auto moving_info = moving.authenticate("RegisteredADC", 7);
    expect_equal(witness.line(), moving_info);
    expect_equal(operator_peer.line(), moving_info);
    const auto operator_session = published(operator_peer, "operator");
    const auto registered_session = published(moving, "registered");

    // Both rows become visible in one database snapshot.
    const auto swapped = database.execute_prepared(
        "UPDATE dc24h_accounts SET role=CASE name WHEN 'RoleOperatorAccount' THEN 'registered' ELSE 'operator' END,"
        "updated_at=?,revision=revision+1 WHERE name IN ('RoleOperatorAccount','AuthAccountOne')", {next_mutation_time()});
    expect_equal(swapped.affected_rows, 2U);
    const std::set exchanged{"BINF " + operator_peer.sid + R"( CT2 DE🔒\sHello\sworld)",
        "BINF " + moving.sid + R"( CT6 DEHello\sworld)"};
    for (auto* peer : {&operator_peer, &moving, &witness}) {
        expect_equal((std::set{peer->line(), peer->line()}), exchanged);
    }
    expect_equal(published(operator_peer, "registered"), operator_session);
    expect_equal(published(moving, "operator"), registered_session);
    expect_equal(operator_peer.command("!banlist"), R"(Ban\slist\srequires\sthe\susers.ban\spermission)");
    expect_equal(moving.command("!banlist"), R"(Ban\slist\sis\sempty.)");
    const auto exchanged_capacity = config.api().at("user_capacity");
    expect_equal(exchanged_capacity.at("roles").at("registered").at("reserved"), 1);
    expect_equal(exchanged_capacity.at("roles").at("operator").at("reserved"), 1);
    expect_equal(exchanged_capacity.at("denials").at("role_changes").at("total"), "0");

    Peer newcomer(hub, config, false);
    const auto roster = newcomer.login("RoleRosterObserver", 194);
    const auto expect_public_role = [&](const Peer& peer, std::string_view type, std::string_view description) {
        const auto prefix = "BINF " + peer.sid + ' ';
        const auto frame = std::ranges::find_if(roster, [&](const auto& line) { return line.starts_with(prefix); });
        require(frame != roster.end(), "Missing user in the roster after the role exchange");
        const auto fields = split(*frame, " ");
        has_field(fields, type);
        has_field(fields, description);
    };
    expect_public_role(operator_peer, "CT2", R"(DE🔒\sHello\sworld)");
    expect_public_role(moving, "CT6", R"(DEHello\sworld)");
    for (auto* peer : {&operator_peer, &moving, &witness}) { joined(*peer, newcomer); }
    newcomer.close();
    for (auto* peer : {&operator_peer, &moving, &witness}) { expect_equal(peer->line(), "IQUI " + newcomer.sid); }

    const auto former_operator = AccountRepository(database).find_by_name(*AccountName::create("RoleOperatorAccount"));
    require(former_operator.has_value());
    (void)management.change_role(*owner, owner_password, *former_operator, Role::operator_, next_mutation_time());
    operator_peer.terminal();
    expect_equal(witness.line(), "IQUI " + operator_peer.sid);
    expect_equal(moving.line(), "IQUI " + operator_peer.sid);
    const auto denied = config.api().at("user_capacity").at("denials");
    expect_equal(denied.at("role_changes").at("total"), "1");
    expect_equal(denied.at("roles").at("operator").at("total"), "0");

    const auto wait_account_refresh = [&](bool healthy) {
        Json observed;
        hub.wait_for([&] {
            auto status = config.api().at("database");
            if (!status.contains("account_refresh") || status.at("account_refresh").at("healthy") != healthy) {
                return false;
            }
            observed = std::move(status);
            return true;
        });
        return observed;
    };
    const auto before_failure = wait_account_refresh(true).at("account_refresh");
    require(before_failure.at("last_success_unix_ms") == before_failure.at("checked_unix_ms"),
        "Successful account poll lacks its timestamp");
    suite.database.sql("RENAME TABLE dc24h.dc24h_account_adc_credentials TO dc24h.dc24h_adc_credentials_fixture");
    const auto failed = wait_account_refresh(false);
    require(failed.at("reachable") == true && failed.at("ban_scheduler").at("healthy") == true,
        "An account lookup error affected database or ban scheduler health");
    const auto& refresh = failed.at("account_refresh");
    require(refresh.at("checked_unix_ms").is_number_integer() && refresh.at("last_success_unix_ms").is_number_integer(),
        "Failed account poll lacks its check or the previous success");
    moving.terminal();
    expect_equal(witness.line(), "IQUI " + moving.sid);
    Peer suspended(hub, config);
    suspended.refused(suspended.identify());

    suite.database.sql("RENAME TABLE dc24h.dc24h_adc_credentials_fixture TO dc24h.dc24h_account_adc_credentials");
    const auto recovered = wait_account_refresh(true).at("account_refresh");
    require(recovered.at("last_success_unix_ms") == recovered.at("checked_unix_ms"),
        "Account recovery lacks a successful check time");
    auto restored = login_with_current_policy("RegisteredADC", 7, password, "CT6");
    joined(witness, *restored);

    hub.stop();
    expect_equal(count(hub.log(), "ADCS listening on "), 1U);
    expect_equal(count(hub.log(), "ADC account policy refresh unavailable"), 1U);
    expect_equal(count(hub.log(), "ADC account policy refresh recovered"), 1U);
    excludes(hub.log(), {password, new_account_password, new_adc_password, "HPAS", "IGPA"});
}
