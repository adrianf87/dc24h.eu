void share_limits(const Programs& programs) {
    Fixture fx(programs, "[hub]\nprofile_file=hub-profile.ini\n[users]\nmin_share=512MiB\n");
    write_private_file(fx.folder / "hub-profile.ini", "name=Share Hub\ndescription=Direct Connect\ntopic=\n");
    fx.start();
    constexpr auto route = "/api/v1/hub/share-limits";
    const auto save = [&](const char* scope, const char* min, const char* max, unsigned code = 200, bool auth = true) {
        return fx.post(route, {{"scope", scope}, {"min_share", min}, {"max_share", max}}, code, auth);
    };
    const auto threshold = [](std::uint64_t min, std::uint64_t max) {
        return Json{{"min_share", std::to_string(min)}, {"max_share", std::to_string(max)}};
    };
    const auto initial = fx.get(route);
    require(initial.at("editable") == true && initial.at("limits").at("global") == threshold(512ULL << 20, 0));
    save("global", "0", "1GiB", 401, false);
    save("global", "0", "64GiB");
    const auto roles = save("administrator", "2 GiB", "128GiB").at("limits");
    require(roles.at("global") == threshold(0, 64ULL << 30) &&
            roles.at("administrator") == threshold(2ULL << 30, 128ULL << 30) &&
            roles.at("guest") == threshold(0, 0));
    require(save("guest", "65GiB", "0", 400).at("error") == "invalid_share_limits");
    save("unknown", "0", "0", 400);
    fx.post(profile_route, {{"name", "Saved Hub"}, {"description", ""}, {"topic", ""},
                           {"bot_nickname", "ShareBot"}, {"bot_description", "Help"}});
    require(fx.status().at("server").at("share_limits") == roles);
    fx.stop();
    fx.start();
    require(fx.get(route) == Json{{"limits", roles}, {"editable", true}});
}

void user_limits(const Programs& programs) {
    Fixture fx(programs, "[hub]\nprofile_file=hub-profile.ini\n[users]\nmax_sessions=5\nmax_users=4\nmax_users_0=1\n");
    const auto profile = fx.folder / "hub-profile.ini";
    write_private_file(profile, "name=Limits Hub\ndescription=Direct Connect\ntopic=\n");
    fx.start();
    constexpr auto route = "/api/v1/hub/user-limits";
    const auto save = [&](const char* scope, const char* limit, unsigned code = 200, bool auth = true) {
        return fx.post(route, {{"scope", scope}, {"max_users", limit}}, code, auth);
    };
    const auto check = [](const Json& limits, int global, int guest) {
        require(limits.at("global") == global && limits.at("guest") == guest);
    };
    const auto slots = [](int maximum, int reserved, int available) {
        return Json{{"maximum", maximum}, {"reserved", reserved}, {"available", available}};
    };
    const auto capacity = [&](int maximum, int reserved, std::string_view revision) {
        const auto deadline = std::chrono::steady_clock::now() + 3s;
        for (;;) {
            const auto status = fx.status();
            const auto sample = status.find("user_capacity");
            if (sample != status.end() && sample->at("applied_revision") == revision &&
                sample->at("global") == slots(maximum, reserved, std::max(0, maximum - reserved))) {
                return *sample;
            }
            require(std::chrono::steady_clock::now() < deadline, "User capacity did not reflect the live reservations");
            std::this_thread::sleep_for(20ms);
        }
    };
    const auto initial = fx.get(route);
    check(initial.at("limits"), 4, 1);
    require(initial.at("overrides") == Json::object());
    require(initial.at("revision") == "0");
    check(initial.at("configuration").at("defaults"), 4, 1);
    require(initial.at("configuration").at("global_cli_ceiling") == false);
    require(capacity(4, 0, "0").at("roles").at("guest") == slots(1, 0, 1));
    save("global", "5", 401, false);
    save("global", "default", 401, false);
    save("global", "0", 400);
    save("owner", "65536", 400);
    save("guest", "defaults", 400);
    const auto saved = fx.post(route, {{"scope", "guest"}, {"max_users", "3"}, {"expected_override", "default"}});
    check(saved.at("limits"), 4, 3);
    require(saved.at("overrides") == Json{{"guest", 3}});
    require(saved.at("revision") == "1" && save("guest", "3").at("revision") == "1");
    const auto conflicted = fx.post(route, {{"scope", "guest"}, {"max_users", "2"}, {"expected_override", "default"}}, 409);
    require(conflicted.at("error") == "stale" && fx.get(route) == saved);
    fx.post(route, {{"scope", "global"}, {"max_users", "3"}, {"expected_override", "0"}}, 400);
    const auto status = fx.status().at("server");
    require(status.at("user_limits") == saved.at("limits") && status.at("user_limit_overrides") == saved.at("overrides") &&
        status.at("user_limit_revision") == saved.at("revision"));
    auto other_write = std::async(std::launch::async, [&] { return save("owner", "2"); });
    const auto guest_write = save("guest", "2");
    const auto owner_write = other_write.get();
    require(guest_write.at("overrides").at("guest") == 2 && owner_write.at("overrides").at("owner") == 2);
    const auto latest = fx.get(route);
    require(latest.at("revision") == "3" && latest.at("overrides") == Json{{"guest", 2}, {"owner", 2}} &&
        ((owner_write.at("revision") == "2" && guest_write.at("revision") == "3") ||
         (owner_write.at("revision") == "3" && guest_write.at("revision") == "2")));
    save("owner", "default");
    require(save("guest", "3").at("revision") == "5");
    {
        auto first = fx.peer();
        auto second = fx.peer();
        first.login("QuotaOne", 44, {.hub_name = "Limits Hub"});
        second.login("QuotaTwo", 45, {.hub_name = "Limits Hub"});
        const auto occupied = capacity(4, 2, "5");
        require(occupied.at("sessions") == slots(5, 2, 3));
        require(occupied.at("roles").at("guest") == slots(3, 2, 1));
        require(occupied.at("roles").at("owner") == slots(4, 0, 2));
        const auto lowered = save("global", "1");
        require(lowered.at("revision") == "6");
        require(capacity(1, 2, "6").at("roles").at("guest") == slots(1, 2, 0));
        const auto reset = save("global", "default");
        check(reset.at("limits"), 4, 3);
        require(reset.at("overrides") == Json{{"guest", 3}});
        require(reset.at("revision") == "7");
        require(capacity(4, 2, "7").at("roles").at("guest") == slots(3, 2, 1));
    }
    fx.stop();

    auto config = read_file(fx.ini);
    replace_once(config, "max_users=4", "max_users=6");
    write_private_file(fx.ini, config);
    fx.start();
    check(fx.get(route).at("limits"), 6, 3);
    require(capacity(5, 0, "0").at("sessions") == slots(5, 0, 5));
    save("global", "2");
    require(save("guest", "0").at("overrides") == Json{{"global", 2}, {"guest", 0}});
    fx.stop();

    fx.start({"--max-users", "3"});
    const auto with_cli = fx.get(route);
    check(with_cli.at("limits"), 2, 0);
    check(with_cli.at("configuration").at("defaults"), 3, 1);
    require(with_cli.at("configuration").at("global_cli_ceiling") == true);
    const auto lowered = save("global", "7");
    check(lowered.at("limits"), 3, 0);
    require(lowered.at("overrides") == Json{{"global", 7}, {"guest", 0}});
    check(save("global", "default").at("limits"), 3, 0);
    const auto reset = save("guest", "default");
    check(reset.at("limits"), 3, 1);
    require(reset.at("overrides") == Json::object());
    excludes(read_file(profile), "users.max_users");
    fx.stop();

    fx.start();
    check(fx.get(route).at("limits"), 6, 1);
}

void hublist_settings(const Programs& programs) {
    Fixture fx(programs, "[hub]\nname=Europe\ndescription=Direct Connect Europa\n"
                         "[hublist]\nsettings_file=hublist.ini\n"
                         "[users]\nmax_users=32\nmin_share=1024\nmax_share=2048\n", true);
    const auto settings = fx.folder / "hublist.ini";
    write_private_file(settings, "[hublist]\nenabled=off\n");
    fx.start();
    auto peer = fx.peer();
    peer.login("PublicShare", 54, {.hub_name = "Europe", .share = 1024});
    const auto update = "BINF " + peer.sid + " SF27";
    peer.send(update);
    require(peer.line() == update);
    const auto initial = fx.get(hublist_route);
    require(initial.at("enabled") == false && initial.at("editable") == true);
    fx.get(hublist_route, false, 401);

    const auto destination = bind_ipv4_loopback();
    require(::listen(destination.get(), 4) == 0, "Cannot listen on fixture registration port");
    const auto target = "http://127.0.0.1:" + std::to_string(ipv4_socket_port(destination)) + "/register";
    const auto no_registration = [&] {
        pollfd ready{destination.get(), POLLIN, 0};
        require(::poll(&ready, 1, 200) == 0, "Disabled registration reached the loopback destination");
    };
    const Json values = {{"enabled", "on"}, {"ping_enabled", "on"}, {"register_on_startup", "on"},
        {"registration_interval", "0"}, {"targets", target}, {"address", "adcs://hub.example.test:1512"},
        {"website", "https://hub.example.test"}, {"network", "Europe Network"}, {"owner", "Public Owner"},
        {"published", "website network software users total_share total_files minimum_share maximum_share maximum_users uptime minimum_slots"}};
    const auto save = [&](const Json& changes = Json::object(), unsigned code = 200) {
        auto body = values;
        body.update(changes);
        return fx.post(hublist_route, body, code);
    };
    save({{"targets", "https://owner:secret@hub.example.test/register"}}, 400);
    save({{"network", "\u0301Europe Network"}}, 400);
    save({{"owner", "\u0300Public Owner"}}, 400);
    require(read_file(settings) == "[hublist]\nenabled=off\n");
    require(save().at("registration").is_null());
    no_registration();

    for (const bool encrypted : {false, true}) {
        auto probe = fx.peer(encrypted);
        probe.send("HSUP ADBASE ADTIGR ADPING");
        require(probe.line() == "ISUP ADBASE ADTIGR ADPING");
        const auto sid = probe.line();
        require(std::regex_match(sid, std::regex("ISID [A-Z2-7]{4}")));
        probe.sid = sid.substr(5);
        std::istringstream wire(probe.line());
        std::string part;
        wire >> part;
        require(part == "IINF");
        std::map<std::string, std::string> fields;
        while (wire >> part) {
            fields.emplace(part.substr(0, 2), part.substr(2));
        }
        const std::map<std::string, std::string> expected{
            {"NI", "Europe"}, {"DE", R"(Direct\sConnect\sEuropa)"}, {"AP", "dc24h.eu"},
            {"HH", "adcs://hub.example.test:1512"}, {"WS", "https://hub.example.test"},
            {"NE", R"(Europe\sNetwork)"}, {"UC", "1"}, {"SS", "1024"}, {"SF", "27"},
            {"MC", "32"}, {"MS", "1024"}, {"XS", "2048"},
        };
        for (const auto& [key, value] : expected) {
            require(fields.at(key) == value, "Incorrect ADPING field " + key);
        }
        require(std::regex_match(fields.at("UP"), std::regex("[0-9]+")) &&
                !fields.contains("VE") && !fields.contains("OW") && !fields.contains("ML"));
        require(fx.status().at("users").at("online") == 1);
        if (encrypted) {
            probe.send(probe.identity("ListingGuest", adc_identity(55)) + " SS1024");
            require(probe.line().starts_with("BINF " + peer.sid + ' '));
            require(probe.line().starts_with("BINF " + peer.bot_sid() + ' '));
            require(probe.line().starts_with("BINF " + probe.sid + ' '));
            probe.read_welcome("ListingGuest", "Europe");
            require(peer.line().starts_with("BINF " + probe.sid + ' '));
        }
    }

    save({{"registration_interval", "60"}});
    Json current;
    for (int attempts = 0; attempts < 40; ++attempts) {
        current = fx.get(hublist_route).at("registration");
        if (!current.is_null()) {
            break;
        }
        std::this_thread::sleep_for(50ms);
    }
    require(!current.is_null() && current.at("attempts") ==
            Json::array({{{"target", target}, {"outcome", "unavailable"}}}));
    no_registration();
    save({{"registration_interval", "0"}, {"ping_enabled", "off"}});
    fx.stop();
    fx.start();
    const auto persisted = fx.get(hublist_route);
    require(persisted.at("registration_interval") == 0 && persisted.at("ping_enabled") == false);
    auto normal = fx.peer();
    normal.login("NormalGuest", 56, {.hub_name = "Europe", .share = 1024});
}
