void role_welcomes(const Suite& suite) {
    Config config(suite.options, suite.database.config() + "read_timeout=5\nwrite_timeout=5\n", suite.key, true,
        "motd_file=motd.txt\n");
    write_private_file(config.directory.path / "motd.txt", "Shared MOTD");
    const auto profile = set_profile(config, "Welcome Hub");
    config.enable_api();
    constexpr std::string_view path = "/api/v1/stage4/hub/welcome";
    const auto request = [&](std::string_view role, int status = 200, char session = 'a',
                             std::optional<std::string> message = {}, std::string_view expected = "") {
        Form form{{"session_digest", std::string(64, session)}, {"role", std::string(role)},
                  {"operation", message ? "hub.welcome.set" : "hub.welcome.get"}};
        if (message) {
            form.emplace("message", *message);
            form.emplace("expected", expected);
        }
        return config.api(path, form, status);
    };
    const auto authenticate = [&](const Hub& hub, const std::string& name, unsigned seed, const std::string& greeting) {
        Peer peer(hub, config);
        peer.answer(peer.challenge(name, seed));
        peer.finish(greeting);
        expect_equal(peer.line(), R"(IMSG Shared\sMOTD)");
    };
    const std::string guest_text = "Witaj gościu, <user-login>!";
    const std::string guest_frame = R"(IMSG Witaj\sgościu,\s<user-login>!)";
    const std::string operator_text = "Operator = active";
    const std::string operator_frame = R"(IMSG Operator\s=\sactive)";
    const std::string admin_text = "Welcome administrator";
    const std::string admin_frame = R"(IMSG Welcome\sadministrator)";
    {
        Hub hub(suite.options, config);
        expect_equal(config.api().at("server").at("hub_role_welcome_editable"), true);
        config.api(path, {}, 405);
        request("guest", 401, 'c');
        request("guest", 403, 'b');
        request("guest", 403, 'b', guest_text);
        request("pinger", 400);
        request("unknown", 400);
        expect_equal(request("guest"), (Json{{"role", "guest"}, {"message", nullptr}, {"editable", true}}));
        expect_equal(request("guest", 200, 'a', guest_text).at("message"), guest_text);
        expect_equal(request("operator", 200, 'a', operator_text).at("message"), operator_text);
        expect_equal(request("administrator", 200, 'a', admin_text).at("message"), admin_text);
        expect_equal(request("guest", 409, 'a', "Stale edit").at("error"), "stale");
        request("guest", 400, 'a', "First line\nSecond line", guest_text);
        request("guest", 400, 'a', std::string(1025, 'x'), guest_text);
        expect_equal(request("guest").at("message"), guest_text);
        const std::string full_message(1024, '&'), next_message(1024, '#');
        expect_equal(request("moderator", 200, 'a', full_message).at("message"), full_message);
        expect_equal(request("moderator", 200, 'a', next_message, full_message).at("message"), next_message);

        Peer first(hub, config, false);
        first.login("WelcomeGuestA", 81, guest_frame);
        expect_equal(first.line(), R"(IMSG Shared\sMOTD)");
        {
            Peer second(hub, config);
            second.login("WelcomeGuestB", 82, guest_frame);
            expect_equal(second.line(), R"(IMSG Shared\sMOTD)");
            starts(first.line(), "BINF " + second.sid);
        }
        starts(first.line(), "IQUI ");
        const std::string empty;
        expect_equal(request("guest", 200, 'a', empty, guest_text).at("message"), nullptr);
        first.silence(80ms);
        first.close();
        Peer fallback(hub, config, false);
        fallback.login("WelcomeFallback", 83);
        expect_equal(fallback.line(), R"(IMSG Shared\sMOTD)");
        authenticate(hub, "OperatorADC", 15, operator_frame);
        authenticate(hub, "AdministratorADC", 13, admin_frame);
        authenticate(hub, "RegisteredADC", 7, welcome);
        excludes(config.api().dump(), {guest_text, operator_text, admin_text});
        includes(read_file(profile), "welcome.operator=" + operator_text + "\n");
        excludes(read_file(profile), {"welcome.guest="});
        hub.stop();
        excludes(hub.log(), {guest_text, operator_text, admin_text});
    }
    {
        Hub restarted(suite.options, config);
        expect_equal(request("administrator").at("message"), admin_text);
        authenticate(restarted, "AdministratorADC", 13, admin_frame);
        restarted.stop();
    }
    write_private_file(config.ini, replaced(read_file(config.ini), "[chat]\n", "[chat]\nwelcome_enabled=off\n"));
    Hub muted(suite.options, config);
    Peer peer(muted, config);
    peer.answer(peer.challenge("OperatorADC", 15));
    peer.finish(R"(IMSG Shared\sMOTD)");
    peer.silence(80ms);
    muted.stop();
}
