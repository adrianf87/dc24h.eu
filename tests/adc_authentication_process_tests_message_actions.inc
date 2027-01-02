void message_actions(const Suite& suite) {
    Config config(suite.options, suite.database.config() + "read_timeout=5\nwrite_timeout=5\n", suite.key, true);
    const auto profile = set_profile(config, "Message Hub");
    const auto messages = profile.parent_path() / "messages";
    fs::create_directory(messages);
    const auto rules_file = messages / "rules_XX.txt";
    write_private_file(rules_file, "Public file\r\nSecond line");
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

        expect_equal(add(fields("!HeLp", "Reserved command", 16), 400).at("error"), "invalid_message_action");
        expect_equal(add(fields("+unsafe", "Run a command", 17), 400).at("error"), "invalid_message_action");
        add(fields("+wrong", "No broadcast", 16, "owner", 10), 400);
        add(fields("+wrong", "Not a role", 16, "pinger"), 400);
        add(fields("+wrong", "../profile.txt", 0), 400);
        add(fields("+wrong", "outside.txt", 0), 400);
        add(fields("+wrong", "alias.txt", 0), 400);
        fs::remove(messages / "alias.txt");
        add(fields("+wrong", std::string(513, 'x') + std::string(512, '&'), 16), 400);
        auto rules = fields("+RuLeS", "Hello %[NICK] %[PAR1] (%[PARALL])\nHub %[HUBNAME]", 50);
        rules["sender"] = "%[NICK]";
        const auto after_rules = add(rules);
        expect_equal(after_rules.at("rules").at(0).at("command"), "+rules");
        expect_equal(after_rules.at("rules").at(0).at("definition"), rules.at("definition"));
        expect_equal(add(fields("+old", "Stale edit", 16), 409, initial_revision).at("error"), "stale");
        add(rules, 409);
        add(fields("+greet", "Welcome, %[NICK]", 54, "guest"));
        add(fields("+support", "Additional help", 24));
        add(fields("+local", "%[CFG]/rules_%[CC].txt", 0));
        add(fields("+announce", "Public %[NICK] [%[IP]] [%[PARALL]]", 112, "guest"));

        Peer owner(hub, config);
        owner.authenticate("OwnerADC", 16);
        includes(owner.command("!messages list"), "+rules");
        includes(owner.command("!messages get +RuLeS"), "%[HUBNAME]");
        includes(owner.command("!messages help"), "!messages\\spreview");
        expect_equal(owner.command("!messages preview +RuLeS one two"),
            R"(Message\spreview\n[OwnerADC]\sHello\sOwnerADC\sone\s(one\stwo)\nHub\sMessage\sHub)");
        expect_equal(owner.command("!messages preview +local"), R"(Message\spreview\nPublic\sfile\nSecond\sline)");
        expect_equal(owner.command("!messages preview +missing"), R"(Message\saction\snot\sfound.)");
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
        expect_equal(guest.command("!messages preview +rules"), R"(This\scommand\srequires\san\sauthenticated\sOwner)");
        expect_equal(owner.command("!messages preview +announce hidden"),
            R"(Message\spreview\nPublic\sOwnerADC\s[]\s[])");
        guest.silence(80ms);
        observer.silence(80ms);
        guest.chat("+RULES one two");
        expect_equal(guest.bot_reply(), R"([ActionGuest]\sHello\sActionGuest\sone\s(one\stwo)\nHub\sMessage\sHub)");
        owner.silence(80ms);
        guest.send("EMSG " + guest.sid + " " + guest.bot_sid + R"( +RULES\sprivate PM)" + guest.sid);
        expect_equal(guest.bot_reply(), R"([ActionGuest]\sHello\sActionGuest\sprivate\s(private)\nHub\sMessage\sHub)");
        guest.chat("+help");
        includes(guest.bot_reply(), "+rules");
        expect_equal(guest.line(), R"(IMSG Additional\shelp)");
        guest.chat("+local");
        expect_equal(guest.line(), R"(IMSG Public\sfile\nSecond\sline)");
        guest.chat("+chatdog");
        expect_equal(guest.line(), R"(IMSG From\schat)");
        observer.silence(80ms);
        guest.chat("+announce off-channel");
        expect_equal(guest.line(), R"(IMSG Public\sActionGuest\s[]\s[])");
        expect_equal(observer.line(), R"(IMSG Public\sActionGuest\s[]\s[])");
        owner.silence(80ms);

        auto revision = request("list").at("revision").get<std::string>();
        auto edit = fields("+chatdog", "Updated in WebAdmin", 16);
        edit.emplace("expected", revision);
        request("set", edit);
        guest.chat("+chatdog");
        expect_equal(guest.line(), R"(IMSG Updated\sin\sWebAdmin)");
        request("set", edit, 409);
        expect_equal(owner.command("!messages delete +chatdog"), R"(Message\saction\sdeleted.)");
        expect_equal(owner.command("!messages get +chatdog"), R"(Message\saction\snot\sfound.)");

        const auto timer = add(fields("+pulse", "Scheduled %[USERS]", 112, "guest", 10));
        guest.chat("+pulse");
        expect_equal(guest.bot_reply(), R"(You\scannot\suse\sthis\smessage\scommand.)");
        guest.timeout(13s);
        expect_equal(guest.line(), R"(IMSG Scheduled\s3)");
        expect_equal(observer.line(), R"(IMSG Scheduled\s3)");
        owner.silence(100ms);
        request("delete", {{"command", "+pulse"}, {"expected", timer.at("revision").get<std::string>()}});

        write_private_file(rules_file, "Updated file");
        guest.chat("+local");
        expect_equal(guest.line(), R"(IMSG Public\sfile\nSecond\sline)");
        expect_equal(owner.command("!reload"), R"(Hub\sconfiguration\sreloaded)");
        guest.chat("+local");
        expect_equal(guest.line(), R"(IMSG Updated\sfile)");
        excludes(config.api().dump(), {"Updated file", rules.at("definition")});
        hub.stop();
    }

    fs::remove(rules_file);
    Hub restarted(suite.options, config);
    expect_equal(request("list").at("unavailable"), Json::array({"+local"}));
    Peer owner(restarted, config);
    owner.authenticate("OwnerADC", 16);
    expect_equal(owner.command("!messages preview +local"), R"(Message\spreview\sis\sunavailable.)");
    Peer guest(restarted, config, false);
    guest.login("RestartGuest", 86);
    expect_equal(guest.bot_reply(), R"(Welcome,\sRestartGuest)");
    guest.chat("+local");
    expect_equal(guest.bot_reply(), R"(Message\ssource\sfile\sis\sunavailable.)");
    guest.chat("+rules argument");
    includes(guest.bot_reply(), R"(Hello\sRestartGuest\sargument)");
    restarted.stop();
}
