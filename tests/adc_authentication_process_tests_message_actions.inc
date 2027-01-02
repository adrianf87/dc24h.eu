void message_actions(const Suite& suite) {
    Config config(suite.options, suite.database.config() + "read_timeout=5\nwrite_timeout=5\n", suite.key, true,
        "message_burst=64\n");
    const auto profile = set_profile(config, "Message Hub");
    config.append("\n[users]\nmax_users=10\n");
    const auto messages = profile.parent_path() / "messages";
    fs::create_directory(messages);
    const auto rules_file = messages / "rules_XX.txt";
    write_private_file(rules_file, "Public file\r\nSecond line");
    write_private_file(messages / "only_PL.txt", "Polish source");
    write_private_file(messages / "lint_PL.txt", "%[TYPO] %[TYPO]");
    write_private_file(messages / "lint_XX.txt", "%[TYPO]");
    write_private_file(messages / "news_PL.txt", "Wiadomość %[HUBNAME]");
    write_private_file(messages / "news_XX.txt", "News %[HUBNAME]");
    fs::create_symlink(profile, messages / "outside.txt");
    fs::create_hard_link(rules_file, messages / "alias.txt");
    config.enable_api();
    constexpr std::string_view path = "/api/v1/stage4/hub/messages";
    auto request = [&](std::string_view operation, Form form = {}, int status = 200, char session = 'a') {
        form.emplace("operation", "hub.messages." + std::string(operation));
        form.emplace("session_digest", std::string(64, session));
        return config.api(path, form, status);
    };
    const auto fields = [](const std::string& command, const std::string& definition, unsigned flags,
                           std::string_view maximum = "owner", unsigned seconds = 0) {
        return Form{{"command", command}, {"definition", definition}, {"description", ""}, {"sender", ""},
            {"minimum", "guest"}, {"maximum", std::string(maximum)}, {"flags", std::to_string(flags)},
            {"interval_seconds", std::to_string(seconds)}};
    };

    {
        Hub hub(suite.options, config);
        request("list", {}, 401, 'c');
        request("list", {}, 403, 'b');
        const auto initial = request("list");
        expect_equal(initial.at("editable"), true);
        expect_equal(initial.at("rules"), Json::array());
        const auto initial_revision = initial.at("revision").get<std::string>();
        auto add = [&](Form form, int status = 200, std::string expected = "") {
            form.emplace("expected", expected.empty() ? request("list").at("revision").get<std::string>() : std::move(expected));
            return request("add", std::move(form), status);
        };
        const auto reject_initial = [&](Form form) { return add(std::move(form), 400, initial_revision); };
        auto setup_revision = initial_revision;
        const auto add_fixture = [&](Form form) {
            auto saved = add(std::move(form), 200, setup_revision);
            setup_revision = saved.at("revision").get<std::string>();
            return saved;
        };

        const auto candidate = fields("+Draft-News", "news_%[CC].txt", 32 | 64 | 1024);
        request("check_draft", candidate, 401, 'c');
        request("check_draft", candidate, 403, 'b');
        const auto draft_check = request("check_draft", candidate);
        expect_equal(draft_check.at("command"), "+draft-news");
        expect_equal(draft_check.at("warnings"), Json::array());
        expect_equal(draft_check.at("source"),
            Json{{"kind", "country_files"}, {"available", true}, {"countries", Json::array({"PL", "XX"})}});
        request("preview_draft", candidate, 403, 'b');
        expect_equal(request("preview_draft", candidate),
            Json{{"command", "+draft-news"}, {"message", "News Message Hub"}, {"file_variant", "XX"}});
        const auto draft_missing = request("check_draft", fields("+missing", "missing.txt", 0));
        expect_equal(draft_missing.at("source"), Json{{"kind", "file"}, {"available", false}, {"countries", Json::array()}});
        expect_equal(draft_missing.at("warnings").at(0).at("code"), "source_unavailable");
        expect_equal(request("preview_draft", fields("+missing", "missing.txt", 0)).at("message"), nullptr);
        request("check_draft", fields("+invalid", "../news_XX.txt", 0), 400);
        expect_equal(request("list"), initial);
        request("check", {{"command", "+draft-news"}}, 404);

        expect_equal(reject_initial(fields("!HeLp", "Reserved command", 16)).at("error"), "invalid_message_action");
        expect_equal(reject_initial(fields("+unsafe", "Run a command", 17)).at("error"), "invalid_message_action");
        reject_initial(fields("+wrong", "Optional individual reply", 16 | 256));
        reject_initial(fields("+wrong", "Individual topic change", 16 | 512));
        reject_initial(fields("+wrong", "news_%[CC].txt", 1024));
        reject_initial(fields("+wrong", "news_PL.txt", 64 | 1024));
        reject_initial(fields("+wrong", "news_%[CC].txt", 16 | 64 | 1024));
        reject_initial(fields("+wrong", "No broadcast", 16, "owner", 10));
        auto wrong_window = fields("+wrong", "Notice", 16 | 64, "owner", 10);
        wrong_window["schedule_window"] = "22:00-22:00";
        reject_initial(wrong_window);
        wrong_window["schedule_window"] = "22:00-03:00";
        wrong_window["interval_seconds"] = "0";
        reject_initial(wrong_window);
        reject_initial(fields("+wrong", "Not a role", 16, "pinger"));
        reject_initial(fields("+wrong", "../profile.txt", 0));
        reject_initial(fields("+wrong", "outside.txt", 0));
        reject_initial(fields("+wrong", "alias.txt", 0));
        fs::remove(messages / "alias.txt");
        reject_initial(fields("+wrong", std::string(513, 'x') + std::string(512, '&'), 16));
        auto rules = fields("+RuLeS", "Hello %[NICK] %[PAR1] (%[PARALL])\nHub %[HUBNAME]", 50);
        rules["sender"] = "%[NICK]";
        const auto after_rules = add_fixture(rules);
        expect_equal(after_rules.at("rules").at(0).at("command"), "+rules");
        expect_equal(after_rules.at("rules").at(0).at("definition"), rules.at("definition"));
        expect_equal(add(fields("+old", "Stale edit", 16), 409, initial_revision).at("error"), "stale");
        add(rules, 409, setup_revision);
        add_fixture(fields("+greet", "Welcome, %[NICK]", 54, "guest"));
        add_fixture(fields("+support", "Additional help", 24));
        add_fixture(fields("+local", "%[CFG]/rules_%[CC].txt", 0));
        add_fixture(fields("+announce", "Public %[NICK] [%[IP]] [%[PARALL]]", 112, "guest"));
        add_fixture(fields("+bulletin", "Optional %[NICK]", 112 | 256, "guest"));
        auto lint_rule = fields("+lint", "%[TYPO] %[TYPO] %[missing", 48 | 128);
        lint_rule["sender"] = "%[HUBNAME]";
        add_fixture(lint_rule);
        add_fixture(fields("+lint-country", "lint_%[CC].txt", 32 | 128));
        add_fixture(fields("+no-fallback", "only_%[CC].txt", 64 | 128, "owner", 10));
        add_fixture(fields("+topicnews", "Topic announcement %[HUBTOPIC]", 112 | 512, "guest"));
        add_fixture(fields("+geo", "news_%[CC].txt", 32 | 64 | 128 | 1024, "guest"));

        Peer owner(hub, config);
        owner.authenticate("OwnerADC", 16);
        includes(owner.command("!messages list"), "+rules");
        includes(owner.command("!messages get +RuLeS"), "%[HUBNAME]");
        expect_equal(owner.command("!messages copy +rules !Draft"), R"(Paused\smessage\saction\scopy\ssaved.)");
        includes(owner.command("!messages get !draft"), R"("flags":178)");
        const auto copy_revision = request("list").at("revision").get<std::string>();
        request("copy", {{"source", "+local"}, {"command", "!help"}, {"expected", copy_revision}}, 400);
        request("copy", {{"source", "+local"}, {"command", "!draft"}, {"expected", copy_revision}}, 409);
        const auto copy = request("copy", {{"source", "+local"}, {"command", "!file-copy"}, {"expected", copy_revision}});
        expect_equal(copy.at("rules").at(1).at("command"), "!file-copy");
        expect_equal(copy.at("rules").at(1).at("flags"), 128);
        expect_equal(owner.command("!messages preview !file-copy"), R"(Message\spreview\nPublic\sfile\nSecond\sline)");
        request("copy", {{"source", "+local"}, {"command", "!another"}, {"expected", copy_revision}}, 409);
        request("check", {{"command", "+lint"}}, 403, 'b');
        request("check", {{"command", "+missing"}}, 404);
        const auto warnings = request("check", {{"command", "+LINT"}});
        expect_equal(warnings.at("command"), "+lint");
        expect_equal(warnings.at("truncated"), false);
        expect_equal(warnings.at("warnings"), Json::array({
            {{"code", "sender_variable"}, {"field", "sender"}, {"variable", "HUBNAME"}},
            {{"code", "unknown_variable"}, {"field", "text"}, {"variable", "TYPO"}},
            {{"code", "malformed_variable"}, {"field", "text"}, {"variable", ""}},
        }));
        expect_equal(request("check", {{"command", "+lint-country"}}).at("warnings"), Json::array({
            {{"code", "unknown_variable"}, {"field", "text"}, {"variable", "TYPO"}, {"country", "PL"}},
            {{"code", "unknown_variable"}, {"field", "text"}, {"variable", "TYPO"}, {"country", "XX"}},
        }));
        includes(owner.command("!messages check +lint-country"), R"(Message\stext\s(PL)\s-\sUnknown\svariable.\s%[TYPO])");
        includes(owner.command("!messages check +no-fallback"), R"(Broadcasts\sneed\san\sXX\sfallback\sfile.)");
        const auto unusable = owner.command("!messages status +no-fallback");
        includes(unusable, R"(Message\ssource:\sUnavailable)");
        includes(unusable, R"(Broadcasts\sneed\san\sXX\sfallback\sfile.)");
        includes(owner.command("!messages check +announce"), R"(This\svariable\sis\somitted\sin\sbroadcasts.\s%[IP])");
        expect_equal(owner.command("!messages check +rules"), R"(No\stemplate\swarnings.)");
        includes(owner.command(R"(!messages check-draft {"command":"+draft-only","definition":"%[TYPO_DRAFT]","description":"","sender":"","minimum":"guest","maximum":"owner","flags":48,"interval_seconds":0})"),
            R"(Unknown\svariable.\s%[TYPO_DRAFT])");
        expect_equal(owner.command("!messages get +draft-only"), R"(Message\saction\snot\sfound.)");
        includes(owner.command("!messages help"), "!messages\\spreview");
        expect_equal(owner.command("!messages preview +RuLeS one two"),
            R"(Message\spreview\n[OwnerADC]\sHello\sOwnerADC\sone\s(one\stwo)\nHub\sMessage\sHub)");
        expect_equal(owner.command("!messages preview +local"), R"(Message\spreview\nPublic\sfile\nSecond\sline)");
        expect_equal(owner.command("!messages preview-country +geo pl"),
            R"(Country\spreview:\sPL\nWiadomość\sMessage\sHub)");
        expect_equal(owner.command("!messages preview-country +geo GB"), R"(Country\spreview:\sGB\nNews\sMessage\sHub)");
        expect_equal(owner.command("!messages preview-country +geo 123"),
            R"(Use\s!messages\spreview-country\s<command>\s<country\scode>.)");
        expect_equal(owner.command("!messages preview-country +local PL"),
            R"(This\smessage\saction\shas\sno\scountry-specific\sbroadcast.)");
        expect_equal(owner.command("!messages preview +missing"), R"(Message\saction\snot\sfound.)");
        expect_equal(owner.command("!messages preview-timer +rules"), R"(This\smessage\saction\shas\sno\stimer.)");
        expect_equal(owner.command(
            R"(!messages add {"command":"+chatdog","definition":"From chat","description":"","sender":"","minimum":"guest","maximum":"owner","flags":16,"interval_seconds":0})"),
            R"(Message\saction\ssaved.)");

        Peer guest(hub, config, false);
        guest.login("ActionGuest", 84);
        starts(owner.line(), "BINF " + guest.sid);
        expect_equal(guest.bot_reply(), R"(Welcome,\sActionGuest)");
        Peer observer(hub, config, false);
        observer.login("ActionObserver", 85);
        starts(owner.line(), "BINF " + observer.sid);
        starts(guest.line(), "BINF " + observer.sid);
        expect_equal(observer.bot_reply(), R"(Welcome,\sActionObserver)");
        expect_equal(guest.command("!hubinfo notices"), R"(Optional\sannouncements\sfor\sthis\ssession:\sOn)");
        const auto announcements = guest.command("!hubinfo notices list");
        includes(announcements, R"(+bulletin:\sOn)");
        excludes(announcements, {"+announce"});
        expect_equal(guest.command("!hubinfo notices preview +announce"), R"(Optional\sannouncement\sunavailable.)");
        expect_equal(guest.command("!hubinfo notices preview +bulletin"), R"(Announcement\spreview\nOptional\sActionGuest)");
        observer.silence(80ms);
        includes(guest.command("!hubinfo notices snooze 1441"), R"(Use\s!hubinfo\snotices\ssnooze)");
        includes(guest.command("!hubinfo notices snooze 30"),
            R"(Optional\sannouncements\sfor\sthis\ssession:\sOff\nAnnouncements\sresume\sin:)");
        includes(guest.command("!hubinfo notices list"), R"(+bulletin:\sOff)");
        expect_equal(guest.command("!hubinfo notices on"), R"(Optional\sannouncements\sfor\sthis\ssession:\sOn)");
        expect_equal(guest.command("!hubinfo notices off +announce"), R"(Optional\sannouncement\sunavailable.)");
        expect_equal(guest.command("!hubinfo notices off +BULLETIN"),
            R"(Optional\sannouncements\sfor\sthis\ssession:\sOn\n+bulletin:\sOff)");
        const auto audience = owner.command("!messages status +bulletin");
        includes(audience, R"(Current\sbroadcast\saudience:\s1\nMuted\ssessions\sin\srange:\s1)");
        excludes(audience, {"ActionGuest", "ActionObserver"});
        const auto active_revision = request("list").at("revision").get<std::string>();
        const Form live_bulletin{{"command", "+bulletin"}, {"expected", active_revision}};
        request("status", live_bulletin, 403, 'b');
        request("status", {{"command", "+bulletin"}, {"expected", initial_revision}}, 409);
        const auto live_audience = request("status", live_bulletin);
        expect_equal(live_audience.at("audience"), Json{{"eligible", 1}, {"muted", 1}});
        expect_equal(live_audience.at("last_run"), nullptr);
        expect_equal(live_audience.at("next_run_seconds"), nullptr);
        expect_equal(live_audience.at("executions"), "0");
        guest.chat("+bulletin");
        expect_equal(observer.line(), R"(IMSG Optional\sActionGuest)");
        const auto live_run = request("status", live_bulletin);
        expect_equal(live_run.at("executions"), "1");
        expect_equal(live_run.at("queued_deliveries"), "1");
        expect_equal(live_run.at("last_run").at("trigger"), "manual");
        expect_equal(live_run.at("last_run").at("eligible"), 1);
        expect_equal(live_run.at("last_run").at("queued"), 1);
        expect_equal(live_run.at("last_run").at("completed"), true);
        expect_equal(live_run.at("last_run").at("failures"), Json::object());
        expect_equal(request("preview", {{"command", "+geo"}, {"expected", active_revision}, {"topic", ""}, {"country", "PL"}}),
            Json{{"command", "+geo"}, {"message", "Wiadomość Message Hub"}, {"file_variant", "PL"}});
        expect_equal(request("preview", {{"command", "+geo"}, {"expected", active_revision}, {"topic", ""}, {"country", "GB"}}),
            Json{{"command", "+geo"}, {"message", "News Message Hub"}, {"file_variant", "XX"}});
        expect_equal(request("preview", {{"command", "+topicnews"}, {"expected", active_revision}, {"topic", "Draft topic"},
            {"country", ""}}).at("message"), "Topic announcement Draft topic");
        request("preview", {{"command", "+topicnews"}, {"expected", active_revision}, {"topic", ""}, {"country", "PL"}}, 400);
        guest.silence(80ms);
        expect_equal(guest.command("!hubinfo notices off"), R"(Optional\sannouncements\sfor\sthis\ssession:\sOff)");
        expect_equal(guest.command("!hubinfo notices on +bulletin"),
            R"(Optional\sannouncements\sfor\sthis\ssession:\sOff\n+bulletin:\sOff)");
        includes(guest.command("!hubinfo notices off +bulletin"), R"(+bulletin:\sOff)");
        includes(guest.command("!hubinfo notices reset +bulletin"), R"(Use\s!hubinfo\snotices)");
        includes(guest.command("!hubinfo notices list"), R"(+bulletin:\sOff)");
        expect_equal(guest.command("!hubinfo notices reset"), R"(Optional\sannouncement\spreferences\sreset.)");
        includes(guest.command("!hubinfo notices list"), R"(+bulletin:\sOn)");
        expect_equal(guest.command("!messages preview +rules"), R"(This\scommand\srequires\san\sauthenticated\sOwner)");
        expect_equal(guest.command("!messages status"), R"(This\scommand\srequires\san\sauthenticated\sOwner)");
        expect_equal(owner.command("!messages pause +ANNOUNCE"), R"(Message\saction\spaused.)");
        includes(owner.command("!messages list"), R"(+announce\s\s(Paused))");
        includes(owner.command("!messages status +announce"),
            R"(+announce\s\sPaused\s|\sNext\stimer\srun:\sNo\sactive\stimer\s|\sExecutions:\s0\s|\sQueued\sdeliveries:\s0)");
        guest.chat("+announce off-channel");
        expect_equal(guest.bot_reply(), R"(This\smessage\saction\sis\spaused.)");
        excludes(guest.command("!help"), {"+announce"});
        expect_equal(guest.line(), R"(IMSG Additional\shelp)");
        expect_equal(owner.command("!messages preview +announce hidden"),
            R"(Message\spreview\nPublic\sOwnerADC\s[]\s[])");
        guest.silence(80ms);
        observer.silence(80ms);
        const auto paused_revision = request("list").at("revision").get<std::string>();
        request("resume", {{"command", "+announce"}, {"expected", paused_revision}}, 403, 'b');
        request("resume", {{"command", "+announce"}, {"expected", initial_revision}}, 409);
        const auto resumed = request("resume", {{"command", "+announce"}, {"expected", paused_revision}});
        require(resumed.at("revision") != paused_revision, "Resuming a rule did not change its revision");
        guest.chat("+RULES one two");
        expect_equal(guest.bot_reply(), R"([ActionGuest]\sHello\sActionGuest\sone\s(one\stwo)\nHub\sMessage\sHub)");
        owner.silence(80ms);
        guest.send("EMSG " + guest.sid + " " + guest.bot_sid + R"( +RULES\sprivate PM)" + guest.sid);
        expect_equal(guest.bot_reply(), R"([ActionGuest]\sHello\sActionGuest\sprivate\s(private)\nHub\sMessage\sHub)");
        guest.chat("+help");
        includes(guest.bot_reply(), "+rules");
        expect_equal(guest.line(), R"(IMSG Additional\shelp)");
        guest.chat("+local");
        const auto local_reply = guest.line();
        require(local_reply == R"(IMSG Public\sfile\nSecond\sline)", "Unexpected +local fixture reply: " + local_reply);
        guest.chat("+chatdog");
        expect_equal(guest.line(), R"(IMSG From\schat)");
        observer.silence(80ms);
        guest.chat("+announce off-channel");
        expect_equal(guest.line(), R"(IMSG Public\sActionGuest\s[]\s[])");
        expect_equal(observer.line(), R"(IMSG Public\sActionGuest\s[]\s[])");
        owner.silence(80ms);
        includes(owner.command("!messages status"),
            R"(+announce\s\sEnabled\s|\sNext\stimer\srun:\sNo\sactive\stimer\s|\sExecutions:\s1\s|\sQueued\sdeliveries:\s2)");
        includes(owner.command("!messages status +bulletin"), R"(Executions:\s1\s|\sQueued\sdeliveries:\s1)");
        expect_equal(guest.command("!hubinfo notices on"), R"(Optional\sannouncements\sfor\sthis\ssession:\sOn)");
        includes(guest.command("!hubinfo notices list"), R"(+bulletin:\sOn)");
        includes(guest.command("!hubinfo notices off +bulletin"), R"(+bulletin:\sOff)");
        expect_equal(owner.command("!messages delete +bulletin"), R"(Message\saction\sdeleted.)");
        add(fields("+bulletin", "New optional %[NICK]", 112 | 256, "guest"));
        includes(guest.command("!hubinfo notices list"), R"(+bulletin:\sOn)");
        guest.chat("+bulletin");
        expect_equal(guest.line(), R"(IMSG New\soptional\sActionGuest)");
        expect_equal(observer.line(), R"(IMSG New\soptional\sActionGuest)");

        expect_equal(guest.command("!messages preview-topic +topicnews Unpublished"),
            R"(This\scommand\srequires\san\sauthenticated\sOwner)");
        expect_equal(owner.command("!messages preview-topic +TOPICNEWS Sample topic"),
            R"(Topic\schange\spreview\nTopic\sannouncement\sSample\stopic)");
        expect_equal(owner.command("!messages preview-topic +topicnews " + std::string(257, 'x')),
            R"(Invalid\ssample\shub\stopic.)");
        expect_equal(owner.command("!messages preview-topic +rules Sample topic"),
            R"(This\smessage\saction\sdoes\snot\srun\son\stopic\schanges.)");
        includes(owner.command("!messages status +topicnews"), R"(Executions:\s0\s|\sQueued\sdeliveries:\s0)");
        guest.silence(80ms);
        observer.silence(80ms);
        const auto set_topic = [&](const std::string& value) {
            owner.chat("!webadmin set hub.topic " + value);
            const std::vector<std::string> replies{owner.line(), owner.line()};
            expect_equal(owner.bot_reply(pick_prefix(replies, "DMSG ")), R"(Saved\shub.topic)");
            expect_equal(pick_prefix(replies, "IMSG "), R"(IMSG Topic:\s)" + value);
            for (auto* peer : {&guest, &observer}) {
                expect_equal(peer->line(), R"(IMSG Topic:\s)" + value);
            }
        };
        set_topic("PublicTopic");
        expect_equal(guest.line(), R"(IMSG Topic\sannouncement\sPublicTopic)");
        expect_equal(observer.line(), R"(IMSG Topic\sannouncement\sPublicTopic)");
        expect_equal(owner.command("!messages preview-topic +topicnews"),
            R"(Topic\schange\spreview\nTopic\sannouncement\sPublicTopic)");
        set_topic("NewTopic");
        guest.silence(80ms);
        observer.silence(80ms);
        includes(owner.command("!messages status +topicnews"), R"(Executions:\s1\s|\sQueued\sdeliveries:\s2)");

        auto revision = request("list").at("revision").get<std::string>();
        auto edit = fields("+chatdog", "Updated in WebAdmin", 16);
        edit.emplace("expected", revision);
        request("set", edit);
        guest.chat("+chatdog");
        expect_equal(guest.line(), R"(IMSG Updated\sin\sWebAdmin)");
        request("set", edit, 409);
        expect_equal(owner.command("!messages delete +chatdog"), R"(Message\saction\sdeleted.)");
        expect_equal(owner.command("!messages get +chatdog"), R"(Message\saction\snot\sfound.)");

        add(fields("+now", "Immediate scheduled %[USERS]/%[MAX_USERS] free %[FREE_USER_SLOTS] files %[TOTAL_FILES]", 112, "guest", 60));
        expect_equal(guest.command("!messages run-timer +now"), R"(This\scommand\srequires\san\sauthenticated\sOwner)");
        expect_equal(owner.command("!messages run-timer +now"), R"(Queued\sdeliveries:\s2)");
        expect_equal(guest.line(), R"(IMSG Immediate\sscheduled\s3/10\sfree\s7\sfiles\s0)");
        expect_equal(observer.line(), R"(IMSG Immediate\sscheduled\s3/10\sfree\s7\sfiles\s0)");
        expect_equal(owner.command("!messages run-timer +now"), R"(This\smessage\saction\sis\sin\sits\sbroadcast\scooldown.)");
        includes(owner.command("!messages status +now"), R"(Executions:\s1\s|\sQueued\sdeliveries:\s2)");
        expect_equal(owner.command("!messages pause +now"), R"(Message\saction\spaused.)");
        expect_equal(owner.command("!messages run-timer +now"), R"(This\smessage\saction\sis\spaused.)");

        auto quiet = fields("+quiet", "Paused timer", 112 | 128, "guest", 10);
        quiet["schedule_window"] = "22:00-03:00@WE,MO";
        add(quiet);
        includes(owner.command("!messages get +quiet"), R"("schedule_window":"22:00-03:00@MO,WE")");
        includes(owner.command("!messages status +quiet"), R"(Schedule\swindow\s(UTC):\s22:00-03:00@MO,WE)");
        const auto timer = add(fields("+pulse", "Scheduled %[USERS] %[NICK]", 112 | 256, "guest", 10));
        expect_equal(owner.command("!messages preview-timer +pulse"),
            R"(Timer\spreview\nScheduled\s3\s%[NICK])");
        includes(owner.command("!messages check +pulse"),
            R"(This\svariable\sstays\sas\swritten\swhen\sthe\stimer\sruns.\s%[NICK])");
        guest.chat("+pulse");
        expect_equal(guest.bot_reply(), R"(You\scannot\suse\sthis\smessage\scommand.)");
        guest.timeout(13s);
        expect_equal(guest.line(), R"(IMSG Scheduled\s3\s%[NICK])");
        expect_equal(observer.line(), R"(IMSG Scheduled\s3\s%[NICK])");
        owner.silence(100ms);
        includes(owner.command("!messages status +quiet"), R"(Executions:\s0\s|\sQueued\sdeliveries:\s0)");
        includes(owner.command("!messages status +pulse"), R"(Executions:\s1\s|\sQueued\sdeliveries:\s2)");
        const auto scheduled_status = request("status", {{"command", "+pulse"}, {"expected", timer.at("revision")}});
        expect_equal(scheduled_status.at("last_run").at("trigger"), "timer");
        expect_equal(scheduled_status.at("last_run").at("eligible"), 2);
        require(scheduled_status.at("next_run_seconds") > 0, "Active timer is missing its next run");
        request("delete", {{"command", "+pulse"}, {"expected", timer.at("revision").get<std::string>()}});

        write_private_file(rules_file, "Updated file");
        guest.chat("+local");
        expect_equal(guest.line(), R"(IMSG Public\sfile\nSecond\sline)");
        const auto files_revision = request("list").at("revision").get<std::string>();
        const auto saved_profile = read_file(profile);
        const Form reload_local{{"command", "+local"}, {"expected", files_revision}};
        request("reload_source", reload_local, 403, 'b');
        request("reload_source", {{"command", "+local"}, {"expected", initial_revision}}, 409);
        expect_equal(request("reload_source", reload_local).at("revision"), files_revision);
        expect_equal(read_file(profile), saved_profile);
        expect_equal(owner.command("!messages preview +local"), R"(Message\spreview\nUpdated\sfile)");
        expect_equal(owner.command("!messages preview !file-copy"), R"(Message\spreview\nPublic\sfile\nSecond\sline)");
        write_private_file(rules_file, std::string(1025, 'x'));
        request("reload_source", reload_local, 400);
        expect_equal(owner.command("!messages preview +local"), R"(Message\spreview\nUpdated\sfile)");
        write_private_file(rules_file, "Last file version");
        expect_equal(owner.command("!messages reload-source !file-copy"), R"(Message\ssource\sreloaded.)");
        expect_equal(owner.command("!messages preview !file-copy"), R"(Message\spreview\nLast\sfile\sversion)");
        expect_equal(owner.command("!messages preview +local"), R"(Message\spreview\nUpdated\sfile)");
        expect_equal(owner.command("!reload"), R"(Hub\sconfiguration\sreloaded)");
        guest.chat("+local");
        expect_equal(guest.line(), R"(IMSG Last\sfile\sversion)");
        excludes(config.api().dump(), {"Last file version", rules.at("definition")});
        expect_equal(owner.command("!messages pause +greet"), R"(Message\saction\spaused.)");
        hub.stop();
    }

    fs::remove(rules_file);
    Hub restarted(suite.options, config);
    expect_equal(request("list").at("unavailable"), Json::array({"!file-copy", "+local"}));
    Peer owner(restarted, config);
    owner.authenticate("OwnerADC", 16);
    expect_equal(owner.line(), R"(IMSG Topic:\sNewTopic)");
    expect_equal(owner.command("!messages preview +local"), R"(Message\spreview\sis\sunavailable.)");
    includes(owner.command("!messages status +greet"), R"(+greet\s\sPaused)");
    expect_equal(owner.command("!messages pause +local"), R"(Message\saction\spaused.)");
    Peer guest(restarted, config, false);
    guest.login("RestartGuest", 86);
    starts(owner.line(), "BINF " + guest.sid);
    expect_equal(guest.line(), R"(IMSG Topic:\sNewTopic)");
    guest.silence(80ms);
    guest.chat("+local");
    expect_equal(guest.bot_reply(), R"(This\smessage\saction\sis\spaused.)");
    expect_equal(owner.command("!messages resume +local"), R"(Message\saction\sresumed.)");
    guest.chat("+local");
    expect_equal(guest.bot_reply(), R"(Message\ssource\sfile\sis\sunavailable.)");
    guest.chat("+rules argument");
    includes(guest.bot_reply(), R"(Hello\sRestartGuest\sargument)");
    restarted.stop();
}
