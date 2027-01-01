void live_kick(const Suite& suite) {
    for (const bool secure : {false, true}) {
        Config config(suite.options, suite.database.config(), suite.key, false);
        config.enable_api();
        Hub hub(suite.options, config, true);
        Peer target(hub, config, secure);
        target.authenticate();
        Peer witness(hub, config, !secure);
        witness.login("KickWitness", 98);
        joined(target, witness);
        Peer actor(hub, config, secure);
        actor.authenticate("ModeratorADC", 12);
        for (auto* peer : {&target, &witness}) {
            joined(*peer, actor);
        }

        starts(target.command("+kick ModeratorADC"), R"(ISTA 125 Kick\sdenied)");
        target.send("DSCH " + target.sid + " " + witness.sid + " ANKickQuery TOKickToken");
        starts(witness.line(), "DSCH ");
        expect_equal(config.api().at("search").at("statistics").at("tracked_searches"), 1);
        actor.chat("+kick RegisteredADC PrivateKickReason");
        expect_equal(target.line(), "ISTA 230 PrivateKickReason");
        expect_equal(target.line(), "IQUI " + target.sid + " ID" + actor.sid + " TL0 MSPrivateKickReason");
        target.terminal();
        expect_equal(witness.line(), "IQUI " + target.sid);
        const std::set messages{actor.line(), actor.line(), actor.line()};
        require(messages.size() == 3 && messages.contains(R"(ISTA 000 Kick\squeued;\sawaiting\saudit FCBMSG)") &&
                messages.contains("IQUI " + target.sid), "Missing kick confirmation or roster update");
        constexpr std::string_view receipt_prefix = R"(ISTA 000 User\skicked;\saudit\ssaved;\sID\s)";
        const auto receipt = std::ranges::find_if(messages, [=](const auto& line) { return line.starts_with(receipt_prefix); });
        require(receipt != messages.end(), "Missing durable kick receipt");
        const auto kick_id = split(receipt->substr(receipt_prefix.size()), " ").front();
        require(!kick_id.empty() && kick_id.find_first_not_of("0123456789") == kick_id.npos);
        starts(actor.command("!modstatus kick " + kick_id), "Kick\\s" + kick_id + R"(\s|\sclosing\sstarted)");
        const auto status = config.api();
        expect_equal(status.at("kick").at("succeeded"), "1");
        expect_equal(status.at("kick").at("refused"), "1");
        expect_equal(status.at("search").at("statistics").at("tracked_searches"), 0);
        Peer again(hub, config, secure);
        again.authenticate();
        joined(witness, again);
        hub.stop();
        includes(hub.log(), "event=kicked");
        excludes(hub.log(), {"PrivateKickReason", "+kick", password, "HPAS", "IGPA"});
    }
}

void live_ban(const Suite& suite) {
    for (const bool secure : {false, true}) {
        const Config config(suite.options, suite.database.config(), suite.key, false);
        Hub hub(suite.options, config, true);
        Peer actor(hub, config, secure);
        actor.authenticate("OperatorADC", 15);
        for (const bool temporary : {false, true}) {
            const std::string nick = temporary ? "CommandTemp" : "CommandGuest";
            const std::string command = temporary ? "+tempban" : "+ban";
            Peer target(hub, config, secure);
            target.timeout(8s);
            actor.timeout(8s);
            target.login(nick, temporary ? 102U : 101U);
            joined(actor, target);
            starts(target.command("+ban OperatorADC"), R"(ISTA 125 Ban\sdenied)");
            actor.chat(command + " " + nick + (temporary ? " 60" : "") + " CommandBanTest");
            starts(actor.line(), R"(ISTA 000 Moderation\squeued)");
            starts(target.line(), temporary ? "ISTA 232 " : "ISTA 231 ");
            starts(target.line(), "IQUI " + target.sid);
            target.terminal();
            const std::vector<std::string> replies{actor.line(), actor.line()};
            const auto saved = pick_prefix(replies, R"(ISTA 000 Ban\ssaved;\sID\s)");
            has_field(replies, "IQUI " + target.sid);
            const auto ban_id = split(split(saved, R"(\s)").back(), " ").front();
            require(!ban_id.empty() && ban_id.find_first_not_of("0123456789") == ban_id.npos);
            const auto created_at = std::stoll(suite.database.sql(
                "SELECT created_at FROM dc24h.dc24h_bans WHERE id=" + ban_id));
            // Let the successful revocation fixture tolerate a small backward step of the wall clock.
            hub.wait_for([&] {
                const auto now = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
                return now.time_since_epoch().count() >= created_at + 3;
            });
            actor.chat("+unban " + ban_id);
            starts(actor.line(), R"(ISTA 000 Moderation\squeued)");
            starts(actor.line(), R"(ISTA 000 Ban\srevoked;\sID\s)" + ban_id);
            // Policy refresh is independent of the SQL acknowledgement.
            std::this_thread::sleep_for(2500ms);
        }
        hub.stop();
        excludes(hub.log(), {"CommandBanTest"});
    }
}

void live_kick_duty(const Suite& suite) {
    constexpr auto moderator = "(SELECT account_id FROM dc24h_account_identities WHERE nickname='ModeratorADC')";
    suite.database.sql("USE dc24h; INSERT INTO dc24h_moderation_duties"
        "(account_id,starts_at,ends_at,max_seconds,channels,scope) VALUES (" + std::string(moderator) +
        ",UNIX_TIMESTAMP()-10,UNIX_TIMESTAMP()+3600,0,'webadmin','kick');");
    for (const bool allowed : {false, true}) {
        if (allowed) {
            suite.database.sql("USE dc24h; UPDATE dc24h_moderation_duties SET channels='adc' WHERE account_id=" +
                std::string(moderator) + ";");
        }
        const Config config(suite.options, suite.database.config(), suite.key, false);
        Hub hub(suite.options, config);
        Peer target(hub, config);
        target.login("DutyTarget", 174);
        Peer actor(hub, config);
        actor.authenticate("ModeratorADC", 12);
        joined(target, actor);
        actor.chat("+warn DutyTarget DutyWarning");
        if (allowed) {
            expect_equal(actor.bot_reply(), R"(Private\swarning\squeued)");
            expect_equal(target.bot_reply(), "DutyWarning");
        } else {
            constexpr auto refusal = R"(Moderation\sduty\sdoes\snot\spermit\sthis\saction)";
            expect_equal(actor.bot_reply(), refusal);
            expect_equal(actor.command("!kickwatch DutyTarget DutyWarning"), refusal);
            expect_equal(actor.command("!kicklater DutyTarget DutyWarning"), refusal);
            target.silence(200ms);
        }
        hub.stop();
    }
    suite.database.sql("USE dc24h; DELETE FROM dc24h_moderation_duties WHERE account_id=" + std::string(moderator));
}

void live_ban_refusals(const Suite& suite) {
    const Config config(suite.options, suite.database.config(), suite.key, false);
    Hub hub(suite.options, config);
    Peer actor(hub, config);
    actor.authenticate("OperatorADC", 15);

    suite.database.sql("INSERT INTO dc24h.dc24h_moderation_settings(id,require_approval) VALUES (1,1) "
        "ON DUPLICATE KEY UPDATE require_approval=1");
    actor.chat("+ban ip:198.51.100.91 ApprovalTest");
    starts(actor.line(), R"(ISTA 000 Moderation\squeued)");
    starts(actor.line(), R"(ISTA 100 Ban\srequires\sa\ssecond\sapproval)");
    suite.database.sql("UPDATE dc24h.dc24h_moderation_settings SET require_approval=0 WHERE id=1");

    const auto active = std::stoul(suite.database.sql("SELECT COUNT(*) FROM dc24h.dc24h_bans "
        "WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at>UNIX_TIMESTAMP())"));
    require(active < 4096, "The fixture ban catalog was already full");
    const std::string digits = "(SELECT 0 AS n UNION ALL SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4 "
        "UNION ALL SELECT 5 UNION ALL SELECT 6 UNION ALL SELECT 7 UNION ALL SELECT 8 UNION ALL SELECT 9)";
    suite.database.sql("USE dc24h; INSERT INTO dc24h_bans(kind,subject,reason,created_at,created_by) "
        "SELECT 'ip','198.51.100.90','ModerationCapacityTest',UNIX_TIMESTAMP(),"
        "(SELECT account_id FROM dc24h_account_identities WHERE nickname='OperatorADC') FROM " +
        digits + " a CROSS JOIN " + digits + " b CROSS JOIN " + digits + " c CROSS JOIN " + digits +
        " d LIMIT " + std::to_string(4096 - active));
    actor.chat("+ban ip:198.51.100.92 CapacityTest");
    starts(actor.line(), R"(ISTA 000 Moderation\squeued)");
    starts(actor.line(), R"(ISTA 100 Active\sban\scatalog\sis\sfull)");
    expect_equal(suite.database.sql("SELECT COUNT(*) FROM dc24h.dc24h_bans WHERE reason IN "
        "('ApprovalTest','CapacityTest')"), "0");
    suite.database.sql("DELETE FROM dc24h.dc24h_bans WHERE reason='ModerationCapacityTest'");
    hub.stop();
}

void ban_list(const Suite& suite) {
    constexpr auto owner = "(SELECT account_id FROM dc24h_account_identities WHERE nickname='OwnerADC')";
    const std::string reason = "PagedBanListTest " + std::string(56, ' ') + "Łącze ADC";
    std::string insert = "USE dc24h; INSERT INTO dc24h_bans(kind,subject,reason,created_at,expires_at,created_by,"
                         "revoked_at,revoked_by,revision) VALUES ";
    const std::array expiries{"NULL", "UNIX_TIMESTAMP()+3600", "2", "NULL"};
    const std::array states{"permanent", "temporary", "expired", "revoked"};
    std::vector<std::string> subjects;
    for (unsigned index = 0; index < 20; ++index) {
        const auto subject = "198.51.100." + std::to_string(index + 1);
        subjects.push_back(subject);
        if (index != 0) {
            insert += ',';
        }
        insert += "('ip','" + subject + "','" + reason + "',1," + expiries[index % 4] + "," + owner +
                  (index % 4 == 3 ? std::string(",3,") + owner + ",2)" : ",NULL,NULL,1)");
    }
    suite.database.sql(insert);
    for (const std::size_t output_limit : {1024, 256 * 1024}) {
        const Config config(suite.options, suite.database.config(), suite.key, true,
            "[network]\noutput_per_client_bytes=" + std::to_string(output_limit) + "\n");
        Hub hub(suite.options, config, true);
        Peer guest(hub, config);
        guest.login("BanListGuest", 171);
        Peer actor(hub, config);
        const auto info = actor.authenticate("OperatorADC", 15);
        expect_equal(guest.line(), info);
        expect_equal(guest.command("!banlist"), R"(Ban\slist\srequires\sthe\susers.ban\spermission)");
        auto page = actor.command("!banlist");
        std::string listing = page;
        const auto wire_reason = replaced(reason, " ", R"(\s)");
        unsigned pages = 1;
        while (page.find(R"(End\sof\sban\slist.)") == page.npos) {
            require(pages < 10, "Ban list exceeded its page bound");
            page = actor.bot_reply();
            listing += R"(\n)" + page;
            ++pages;
        }
        require(pages > 1, "Ban list was not paginated");
        const auto rows = split(listing, R"(\n)");
        for (std::size_t i = 0; i < subjects.size(); ++i) {
            const auto field = "ip:" + subjects[i] + R"(\s()" + states[i % 4];
            expect_equal(std::ranges::count_if(rows, [&](const auto& row) {
                return row.find(field) != row.npos && row.find(wire_reason) != row.npos;
            }), 1);
        }
        guest.silence(200ms);
        hub.stop();
        excludes(hub.log(), {reason});
    }
    suite.database.sql("DELETE FROM dc24h.dc24h_bans WHERE reason LIKE 'PagedBanListTest %';");
}

void publish_tcp4(const std::vector<Peer*>& peers) {
    for (auto* source : peers) {
        const auto update = "BINF " + source->sid + " SUTCP4";
        source->send(update);
        for (auto* peer : peers) {
            expect_equal(peer->line(), update);
        }
    }
}

void role_grants(const Suite& suite) {
    for (const bool secure : {false, true}) {
        {
            const Config config(suite.options, suite.database.config(), suite.key, false,
                                "[search]\nguest_queries=off\nguest_results=off\n"
                                "[transfers]\nguest_initiate=off\nguest_receive=off\n");
            Hub hub(suite.options, config, true);
            Peer guest(hub, config, secure);
            guest.login("RoleGuest", 99);
            Peer registered(hub, config, secure);
            registered.authenticate();
            joined(guest, registered);
            Peer moderator(hub, config, secure);
            moderator.authenticate("ModeratorADC", 12);
            for (auto* peer : {&guest, &registered}) {
                joined(*peer, moderator);
            }
            publish_tcp4({&guest, &registered, &moderator});
            guest.send("HSUP ADOPER");
            guest.send("DSCH " + guest.sid + " " + moderator.sid + " ANRoleGuest");
            starts(guest.line(), R"(ISTA 125 Search\soperation\snot\spermitted)");
            const auto query = "DSCH " + registered.sid + " " + moderator.sid + " ANRolePrivate TORoleToken";
            registered.send(query);
            expect_equal(moderator.line(), query);
            const auto result = "DRES " + moderator.sid + " " + registered.sid + " FN/file SI0 TR" +
                                std::string(39, 'A') + " TORoleToken";
            moderator.send(result);
            expect_equal(registered.line(), result);
            const auto transfer = "DCTM " + registered.sid + " " + moderator.sid + " ADC/1.0 1511 RolePrivateTransfer";
            registered.send(transfer);
            expect_equal(moderator.line(), transfer);
            guest.send("DCTM " + guest.sid + " " + moderator.sid + " ADC/1.0 1511 RolePrivateDenied");
            starts(guest.line(), R"(ISTA 125 Connection\soperation\snot\spermitted)");
            guest.send("BINF " + guest.sid + " CT4");
            starts(guest.line(), "ISTA 2");
            hub.stop();
            excludes(hub.log(), {password, "HPAS", "IGPA", "RolePrivate"});
        }
        const Config config(suite.options, suite.database.config(), suite.key, false,
                            "[search]\nqueries_enabled=off\n[transfers]\nctm_enabled=off\n");
        Hub blocked(suite.options, config, true);
        Peer admin(blocked, config, secure);
        admin.authenticate("AdministratorADC", 13);
        Peer target(blocked, config, secure);
        target.authenticate();
        joined(admin, target);
        publish_tcp4({&admin, &target});
        admin.send("DSCH " + admin.sid + " " + target.sid + " ANDisabled");
        starts(admin.line(), R"(ISTA 125 Search\soperation\sis\sdisabled)");
        admin.send("DCTM " + admin.sid + " " + target.sid + " ADC/1.0 1511 Disabled");
        starts(admin.line(), R"(ISTA 125 Connection\soperation\sis\sdisabled)");
        blocked.stop();
    }
}

void attempt_limits(const Suite& suite) {
    for (const bool by_ip : {true, false}) {
        const int ip_limit = by_ip ? 2 : 100;
        const int account_limit = by_ip ? 100 : 2;
        Config config(suite.options, suite.database.config(), suite.key, false,
                      "[authentication]\nattempts_per_ip=" + std::to_string(ip_limit) +
                      "\nattempts_per_account=" + std::to_string(account_limit) +
                      "\nattempt_window_seconds=60\nattempts_per_second=100000\n");
        config.enable_api();
        Hub hub(suite.options, config, true);
        const auto configured = config.api().at("configuration");
        const auto& authentication = configured.at("authentication");
        expect_equal(authentication.at("enabled"), true);
        expect_equal(authentication.at("require_tls"), false);
        expect_equal(configured.at("database").at("enabled"), true);
        expect_equal(authentication.at("attempt_window_seconds"), 60);
        expect_equal(authentication.at("attempts_per_ip"), ip_limit);
        expect_equal(authentication.at("attempts_per_account"), account_limit);
        excludes(configured.dump(), {suite.key.string()});
        const std::array sources{"127.0.0.1", "127.0.0.2", "127.0.0.3"};
        for (unsigned index = 0; index < sources.size(); ++index) {
            Peer peer(hub, config, index != 0, sources[by_ip ? 0 : index]);
            const auto first = peer.identify();
            if (index < 2) {
                starts(first, "IGPA ");
                peer.answer(first.substr(5), wrong_password);
                peer.refused();
            } else {
                peer.refused(first);
            }
        }
        Peer allowed(hub, config, true, sources[by_ip ? 1 : 2]);
        allowed.authenticate(by_ip ? "RegisteredADC" : "ModeratorADC", by_ip ? 7 : 12);
        expect_equal(config.api().at("network").at("security_closed"), 1);
        hub.stop();
        includes(hub.log(), "event=authentication_limit");
        expect_equal(count(hub.log(), "event=login_ready"), 1U);
        excludes(hub.log(), {password, "HPAS", "IGPA", "RegisteredADC", "ModeratorADC", "127.0.0.2", "127.0.0.3"});
    }

    const Config config(suite.options, suite.database.config(), suite.key, false,
                        "[authentication]\nattempts_per_ip=1\nattempts_per_account=1\n"
                        "attempt_window_seconds=1\nattempts_per_second=100000\n");
    Hub hub(suite.options, config, true);
    Peer wrong(hub, config, false, "127.0.0.1");
    const auto challenge = wrong.challenge();
    wrong.answer(challenge, wrong_password);
    wrong.refused();
    std::this_thread::sleep_for(1100ms);
    Peer recovered(hub, config, true, "127.0.0.1");
    const auto fresh = recovered.challenge();
    require(fresh != challenge);
    recovered.answer(fresh);
    recovered.finish();
    hub.stop();
}

int check_config(const Options& options, const fs::path& ini, const fs::path& log) {
    Child check({options.hub, "--config", ini.string(), "--check-config"}, log);
    return check.wait(3s, "Fixture configuration check");
}
