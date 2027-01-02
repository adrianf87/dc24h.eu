void owner_reload(const Suite& suite) {
    Config config(suite.options, suite.database.config(), suite.key);
    const auto profile = set_profile(config, "Original");
    const auto hublist = set_hublist(config);
    config.enable_api();
    Hub hub(suite.options, config);
    Peer guest(hub, config, false);
    guest.login("CommandsGuest", 81);
    const auto guest_help = guest.command("!help");
    includes(guest_help, R"(!help\s[command])");
    constexpr auto hubinfo_usage = R"(!hubinfo\s[motd\s|\slimits\s|\ssession\s|\snetwork\s|\schat\s|\scapacity\s|\speaks\s|\snotices\s|\sdisplay])";
    includes(guest_help, hubinfo_usage);
    excludes(guest_help, {"!webadmin", "!restart", "!reload", "!sysinfo", "+kick"});
    includes(guest.command("!hubinfo"), R"(Hub:\sOriginal)");
    const auto network = guest.command("!hubinfo network");
    includes(network, R"(Observed\sIP:\s127.0.0.1\nAddress\sfamily:\sIPv4\nConnection\sprotocol:\sADC)");
    includes(network, R"(Search\sreply\spath:\sThrough\sthe\shub\nExternal\sreachability:\sUnverified)");
    expect_equal(guest.command("!hubinfo motd"), R"(No\smessage\sof\sthe\sday\sis\sconfigured.)");
    expect_equal(guest.command("!hubinfo limits extra"), hubinfo_usage);
    for (const auto* action : {"!restart", "!reload", "!sysinfo"}) {
        includes(guest.command(action), owner_required);
    }

    Peer administrator(hub, config);
    const auto admin_info = administrator.authenticate("AdministratorADC", 13);
    expect_equal(guest.line(), admin_info);
    includes(administrator.command("!restart"), owner_required);
    excludes(administrator.command("!help"), {"!webadmin"});

    Peer owner(hub, config);
    const auto owner_info = owner.authenticate("OwnerADC", 16);
    for (auto* peer : {&guest, &administrator}) {
        expect_equal(peer->line(), owner_info);
    }
    const auto owner_help = owner.command("!help");
    for (const auto* action : {"!hubinfo", "!restart", "!reload", "!sysinfo", "!webadmin", "!banlist",
                               "+kick", "+mute", "+unmute", "+ban", "+tempban", "+unban"}) {
        includes(owner_help, action);
    }
    const auto details = owner.command("!help webadmin");
    includes(details, R"(hub's\smain\schat)");
    includes(details, R"(!webadmin\sget\sconfig)");
    includes(details, R"(!webadmin\sset\shublist.registration_interval\s3600)");
    const auto host = owner.command("!sysinfo");
    includes(host, R"(System:\sLinux)");
    includes(host, R"(Architecture:\s)");

    const auto original_status = config.api();
    const auto& original_chat = original_status.at("chat_configuration");
    expect_equal(original_chat.at("public_enabled"), true);
    expect_equal(original_chat.at("motd_enabled"), false);
    write_private_file(profile, "name=Reloaded\ndescription=Direct Connect\ntopic=\n");
    write_private_file(config.directory.path / "motd.txt", "Reloaded MOTD\nSecond line\n");
    write_private_file(config.ini, replaced(read_file(config.ini), "welcome_message=Authentication ready.",
        "welcome_message=New welcome.\nmotd_file=motd.txt\npublic_enabled=off\n"
        "guest_slow_mode=observe\nguest_slow_mode_seconds=15") +
        "\n[hub]\nfailover_addresses=adcs://backup.test:1512\n");
    write_private_file(hublist, "[hublist]\nregistration_interval=31536001\n");
    includes(owner.command("!reload"), R"(Configuration\sreload\srefused)");
    expect_equal(config.api().at("server").at("hub_name"), "Original");
    expect_equal(config.api().at("chat_configuration"), original_chat);

    write_private_file(hublist, "[hublist]\nregistration_interval=3600\n");
    owner.chat("!reload");
    const std::vector<std::string> replies{owner.line(), owner.line()};
    expect_equal(owner.bot_reply(pick_prefix(replies, "DMSG ")), R"(Hub\sconfiguration\sreloaded)");
    const auto reloaded = pick_prefix(replies, "IINF ");
    includes(reloaded, "NIReloaded");
    includes(reloaded, "FOadcs://backup.test:1512");
    for (auto* peer : {&guest, &administrator}) {
        expect_equal(peer->line(), reloaded);
    }
    expect_equal(config.api(hublist_api).at("registration_interval"), 3600);
    includes(guest.command("Regular chat"), R"(ISTA 125 Chat\soperation\sis\sdisabled)");
    auto active_chat = original_chat;
    active_chat["public_enabled"] = false;
    active_chat["motd_enabled"] = true;
    active_chat["guest_slow_mode"] = Json{{"mode", "observe"}, {"interval_seconds", 15}};
    hub.wait_for([&] { return config.api().at("chat_configuration") == active_chat; });
    expect_equal(config.api().at("server").at("instance_id"), original_status.at("server").at("instance_id"));
    excludes(config.api().dump(), {"New welcome.", "Reloaded MOTD"});
    includes(guest.command("!hubinfo"), R"(Hub:\sReloaded)");
    includes(guest.command("!hubinfo chat"), R"(Public\schat:\sDisabled\sby\shub\nPrivate\schat:\sAvailable)");
    guest.send("DMSG " + guest.sid + " " + guest.bot_sid + R"( !hubinfo\smotd)");
    expect_equal(guest.bot_reply(), R"(Reloaded\sMOTD\nSecond\sline\n)");
    owner.silence(80ms);
    Peer newcomer(hub, config);
    newcomer.login("ReloadNewcomer", 82, R"(IMSG New\swelcome.)");
    starts(newcomer.line(), R"(IMSG Reloaded\sMOTD)");
    hub.stop();
}

constexpr auto restarting = R"(Hub\srestarting.\sReconnect\sin\sa\smoment.)";

void owner_restart(const Suite& suite) {
    Config config(suite.options, suite.database.config(), suite.key);
    config.enable_api();
    const auto original = read_file(config.ini);
    Hub hub(suite.options, config);
    const auto pid = hub.pid();
    const auto restart = [&](Peer& owner) {
        const auto instance_id = config.api().at("server").at("instance_id");
        hub.next_generation();
        expect_equal(owner.command("!restart"), restarting);
        owner.terminal();
        hub.wait_for([&] { return hub.log().find("ADCS listening on ") != std::string::npos &&
                                  fs::is_socket(config.api_socket); });
        expect_equal(hub.pid(), pid);
        require(config.api().at("server").at("instance_id") != instance_id,
                "Hub reused the instance ID after an in-process restart");
    };

    {
        Peer owner(hub, config);
        owner.authenticate("OwnerADC", 16);
        const auto occupied = Socket::occupy_tcp();
        write_private_file(config.ini, replaced(original, "adcs_listen=127.0.0.1:0",
                                                "adcs_listen=127.0.0.1:" + std::to_string(occupied.port())));
        restart(owner);
        includes(hub.log(), "Hub restart failed. Restoring previous startup settings.");
    }
    Peer owner(hub, config);
    owner.authenticate("OwnerADC", 168);
    write_private_file(config.ini, original + "\n[users]\nmax_users=23\n");
    restart(owner);
    Peer rejoined(hub, config);
    rejoined.authenticate("OwnerADC", 169);
    includes(rejoined.command("!hubinfo"), R"(Users:\s1\s/\s23)");
    hub.next_generation();
    hub.stop();
}

void owner_restart_with_blocked_audit(const Suite& suite) {
    const auto database = replaced(suite.database.config(), "\ntimeout=2\n", "\ntimeout=60\n");
    Config config(suite.options, database, suite.key);
    config.enable_api();
    Hub hub(suite.options, config);
    Peer owner(hub, config);
    owner.authenticate("OwnerADC", 16);

    dc24h::database::Options lock_options;
    lock_options.enabled = true;
    lock_options.socket = suite.database.socket;
    lock_options.password_file = suite.database.password_file;
    dc24h::database::Connection lock(lock_options);
    expect_equal(lock.scalar("SELECT GET_LOCK('dc24h_restart_audit_fixture',0)").value_or(""), "1");
    suite.database.sql("USE dc24h; CREATE TRIGGER hold_failed_restart_audit BEFORE UPDATE ON dc24h_audit_events "
        "FOR EACH ROW SET @restart_fixture = IF(OLD.action='hub.restart' AND NEW.outcome='failed',"
        "GET_LOCK('dc24h_restart_audit_fixture',20),NULL);");

    const auto occupied = Socket::occupy_tcp();
    write_private_file(config.ini, replaced(read_file(config.ini), "adcs_listen=127.0.0.1:0",
                                            "adcs_listen=127.0.0.1:" + std::to_string(occupied.port())));
    hub.next_generation();
    expect_equal(owner.command("!restart"), restarting);
    owner.terminal();
    hub.wait_for([&] { return hub.log().find("ADCS listening on ") != std::string::npos; });
    includes(hub.log(), "Hub restart audit outcome unavailable");
    includes(hub.log(), "Hub restart failed. Restoring previous startup settings.");
    Peer restored(hub, config);
    restored.authenticate("OwnerADC", 17);
    expect_equal(lock.scalar("SELECT RELEASE_LOCK('dc24h_restart_audit_fixture')").value_or(""), "1");
    suite.database.sql("DROP TRIGGER dc24h.hold_failed_restart_audit");
    hub.next_generation();
    hub.stop();
}

void sigterm_restart(const Suite& suite) {
    Config config(suite.options, suite.database.config(), suite.key);
    config.enable_api();
    Hub hub(suite.options, config, false, {"DC24H_TEST_PAUSE=restart"}, true);
    Peer owner(hub, config);
    owner.authenticate("OwnerADC", 16);
    expect_equal(owner.command("!restart"), restarting);
    hub.stop_while_restarting();
    require(!fs::exists(config.api_socket), "Hub left its Unix socket behind");
}

void live_mute(const Suite& suite) {
    for (const bool secure : {false, true}) {
        Config config(suite.options, suite.database.config(), suite.key, false);
        config.enable_api();
        Hub hub(suite.options, config, true);
        Peer target(hub, config, secure);
        target.authenticate();
        Peer witness(hub, config, !secure);
        witness.login("MuteWitness", 98);
        joined(target, witness);
        Peer actor(hub, config, secure);
        actor.authenticate("ModeratorADC", 12);
        for (auto* peer : {&target, &witness}) {
            joined(*peer, actor);
        }
        const auto change = [&](const std::string& command, const std::string& notice) {
            actor.chat(command);
            expect_equal(target.line(), "ISTA 000 " + notice);
            starts(actor.line(), R"(ISTA 000 User\s)");
        };
        change("+mute RegisteredADC public", R"(Public\schat\smuted)");
        target.send("BMSG " + target.sid + " SuppressedPublic ME1");
        expect_equal(target.line(), R"(ISTA 125 Public\schat\sis\smuted FCBMSG)");
        const auto envelope = "EMSG " + target.sid + " " + witness.sid + " ";
        const auto private_message = envelope + "AllowedPrivate PM" + target.sid;
        target.send(private_message);
        expect_equal(witness.line(), private_message);
        expect_equal(target.line(), private_message);
        change("+mute RegisteredADC private", R"(Private\schat\smuted)");
        includes(target.command("!hubinfo chat"),
            R"(Public\schat:\sMuted\sfor\sthis\ssession\nPrivate\schat:\sMuted\sfor\sthis\ssession)");
        target.send(envelope + "SuppressedPrivate PM" + target.sid + " ME1");
        expect_equal(target.line(), R"(ISTA 125 Private\schat\sis\smuted FCEMSG)");
        const auto incoming = "BMSG " + witness.sid + " IncomingAllowed";
        witness.send(incoming);
        for (auto* peer : {&target, &actor, &witness}) {
            expect_equal(peer->line(), incoming);
        }

        change("+unmute RegisteredADC public", R"(Public\schat\sunmuted)");
        const auto restored = "BMSG " + target.sid + " RestoredPublic";
        target.send(restored);
        for (auto* peer : {&target, &actor, &witness}) {
            expect_equal(peer->line(), restored);
        }
        const auto direct_message = "DMSG " + target.sid + " " + witness.sid + " ";
        target.send(direct_message + "StillPrivateBlocked");
        expect_equal(target.line(), R"(ISTA 125 Private\schat\sis\smuted FCDMSG)");
        change("+unmute RegisteredADC", R"(Public\sand\sprivate\schat\sunmuted)");
        includes(target.command("!hubinfo chat"), R"(Public\schat:\sAvailable\nPrivate\schat:\sAvailable)");
        target.send(direct_message + "RestoredPrivate");
        expect_equal(witness.line(), direct_message + "RestoredPrivate");
        expect_equal(config.api().at("mute"), (Json{{"attempts", "4"}, {"applied", "2"}, {"cleared", "2"},
            {"refused", "0"}, {"errors", "0"}, {"notice_failures", "0"}, {"public_blocked", "1"}, {"private_blocked", "2"}}));
        hub.stop();
        excludes(hub.log(), {"+mute", "+unmute", "SuppressedPublic", "SuppressedPrivate", password, "HPAS", "IGPA"});
    }
}

void stage4_kick_after_stale_instance(const Suite& suite) {
    Config config(suite.options, suite.database.config(), suite.key, false);
    config.enable_api();
    Hub hub(suite.options, config);
    Peer target(hub, config);
    target.login("Stage4KickTarget", 104);
    Json directory;
    hub.wait_for([&] {
        directory = config.api("/api/v1/users");
        return directory.at("users").size() == 1;
    });
    const auto instance = directory.at("moderation_instance").get<std::string>();
    auto stale = instance;
    stale.at(0) = stale.at(0) == '0' ? '1' : '0';
    constexpr std::string_view path = "/api/v1/stage4/kick";
    Form kick{{"session_digest", std::string(64, 'a')}, {"instance", stale}, {"confirm", "KICK"},
        {"target_session", directory.at("users").at(0).at("session").get<std::string>()}, {"reason", "Stage IV test"}};
    expect_equal(config.api(path, kick, 409).at("error"), "stale_session");
    kick["instance"] = instance;
    expect_equal(config.api(path, kick), (Json{{"kicked", true}}));
    expect_equal(target.line(), R"(ISTA 230 Stage\sIV\stest)");
    expect_equal(target.line(), "IQUI " + target.sid + R"( TL0 MSStage\sIV\stest)");
    target.terminal();
    hub.stop();
}

void stage4_delayed_kick(const Suite& suite) {
    // The audit trigger deliberately delays a write. Allow time for the rest
    // of that transaction under instrumented builds.
    const auto database = replaced(suite.database.config(), "\ntimeout=2\n", "\ntimeout=5\n");
    Config config(suite.options, database, suite.key, false);
    config.enable_api();
    Hub hub(suite.options, config);
    Peer target(hub, config);
    target.login("DelayedKickTarget", 103);
    Json directory;
    hub.wait_for([&] {
        directory = config.api("/api/v1/users");
        return directory.at("users").size() == 1;
    });

    constexpr std::string_view path = "/api/v1/stage4/kick";
    const std::string session(64, 'a');
    const std::string requested = "5b78013a-5ec0-4860-822d-dd4765b4ac40";
    const std::string rejected = "d48ed22a-4db4-4f4a-820d-bf1a41774f01";
    const std::string retried = "0ea4667c-3a4d-441d-b6a1-376b43896f65";
    const std::string executed = "9ecd05dd-42f3-4791-af57-497712bb67ad";
    Form draft{{"operation", "kicks.delay"}, {"session_digest", session},
        {"instance", directory.at("moderation_instance").get<std::string>()},
        {"target_session", directory.at("users").at(0).at("session").get<std::string>()},
        {"operation_id", requested}, {"reason", "Scheduled test"}, {"confirm", "KICK"},
        {"category", "other"}, {"staff_note", ""}};
    suite.database.sql("USE dc24h; CREATE TRIGGER slow_delayed_kick_audit BEFORE INSERT ON dc24h_live_kick_details "
        "FOR EACH ROW DO SLEEP(IF(NEW.operation_id='" + requested + "',1.2,0));");
    const auto scheduled = config.api(path, draft);
    suite.database.sql("DROP TRIGGER dc24h.slow_delayed_kick_audit;");
    const auto audit_started_at = std::stoll(suite.database.sql(
        "SELECT a.occurred_at FROM dc24h.dc24h_live_kick_audit a JOIN dc24h.dc24h_live_kick_details d ON d.kick_id=a.id "
        "WHERE d.operation_id='" + requested + "'"));
    require(scheduled.at("due_at").get<std::int64_t>() >= audit_started_at + 21,
        "The delayed kick deadline did not account for time spent saving the audit");
    expect_equal(config.api(path, draft), scheduled);

    draft["operation_id"] = rejected;
    expect_equal(config.api(path, draft, 429).at("error"), "rate_limited");
    expect_equal(config.api(path, draft, 429).at("error"), "rate_limited");

    const Form cancel{{"operation", "kicks.cancel"}, {"session_digest", session},
        {"id", scheduled.at("id").get<std::string>()}};
    expect_equal(config.api(path, cancel).at("changed"), true);
    expect_equal(config.api(path, cancel).at("changed"), true);
    draft["operation_id"] = requested;
    expect_equal(config.api(path, draft, 409).at("error"), "stale");
    expect_equal(suite.database.sql("SELECT result FROM dc24h.dc24h_live_kick_details WHERE operation_id='" +
        requested + "'"), "canceled");
    expect_equal(config.api("/api/v1/users").at("users").at(0).at("session"),
        directory.at("users").at(0).at("session"));

    draft["operation_id"] = retried;
    const auto pending = config.api(path, draft);
    auto retry_cancel = cancel;
    retry_cancel["id"] = pending.at("id").get<std::string>();
    suite.database.sql("CREATE TRIGGER dc24h.delayed_kick_cancel_failure BEFORE UPDATE ON dc24h.dc24h_live_kick_details "
        "FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Fixture settlement unavailable';");
    expect_equal(config.api(path, retry_cancel, 503).at("error"), "outcome_unknown");
    expect_equal(config.api(path, draft, 503).at("error"), "outcome_unknown");
    suite.database.sql("DROP TRIGGER dc24h.delayed_kick_cancel_failure;");
    hub.wait_for([&] {
        return suite.database.sql("SELECT result FROM dc24h.dc24h_live_kick_details WHERE kick_id=" +
            retry_cancel.at("id")) == "canceled";
    });
    expect_equal(config.api(path, retry_cancel).at("changed"), true);

    // Make the session check temporarily unavailable while keeping audit tables writable.
    draft["operation_id"] = "94d651ac-2cb1-41c5-9851-dd06308bc0b2";
    const auto audit_failure_started = std::chrono::steady_clock::now();
    const auto failed = config.api(path, draft);
    suite.database.sql("RENAME TABLE dc24h.dc24h_sessions TO dc24h.unavailable_kick_sessions;");
    const auto failed_id = failed.at("id").get<std::string>();
    std::this_thread::sleep_until(audit_failure_started + 20s);
    hub.wait_for([&] {
        return suite.database.sql("SELECT COUNT(*) FROM dc24h.dc24h_live_kick_audit a "
            "JOIN dc24h.dc24h_live_kick_details d ON d.kick_id=a.id "
            "WHERE a.outcome='failed' AND d.result='unavailable' AND a.id=" + failed_id) == "1";
    });
    suite.database.sql("RENAME TABLE dc24h.unavailable_kick_sessions TO dc24h.dc24h_sessions;");
    expect_equal(config.api(path, draft, 503).at("error"), "unavailable");
    expect_equal(config.api("/api/v1/users").at("users").at(0).at("session"),
        directory.at("users").at(0).at("session"));

    draft["operation_id"] = executed;
    const auto submitted_at = std::chrono::steady_clock::now();
    const auto execution = config.api(path, draft);
    target.timeout(26s);
    expect_equal(target.line(), R"(ISTA 230 Scheduled\stest)");
    require(std::chrono::steady_clock::now() >= submitted_at + 20s, "A delayed kick closed the target early");
    expect_equal(target.line(), "IQUI " + target.sid + R"( TL0 MSScheduled\stest)");
    target.terminal();
    hub.wait_for([&] {
        return suite.database.sql("SELECT result FROM dc24h.dc24h_live_kick_details WHERE kick_id=" +
            execution.at("id").get<std::string>()) == "closing";
    });
    expect_equal(config.api(path, draft, 409).at("error"), "already_closing");
    hub.stop();
}
