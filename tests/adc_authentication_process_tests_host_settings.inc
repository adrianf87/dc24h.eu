void reply_to_host_settings(const Socket& listener, const Config& config, std::initializer_list<std::string> fields,
                            const Json& response_body) {
    const auto peer = listener.accept();
    std::string request;
    std::size_t end = request.npos;
    std::size_t length = 0;
    for (;;) {
        const auto chunk = peer.receive();
        require(chunk && !chunk->empty(), "Incomplete host settings request");
        request += *chunk;
        require(request.size() <= 16 * 1024, "Host settings request exceeded its bound");
        if (end == request.npos) {
            end = request.find("\r\n\r\n");
            if (end == request.npos) {
                continue;
            }
            const auto headers = split(request.substr(0, end), "\r\n");
            expect_equal(headers.front(), "POST /api/v1/internal/webadmin HTTP/1.1");
            has_field(headers, "Authorization: Bearer " + config.token);
            length = std::stoul(pick_prefix(headers, "Content-Length: ").substr(16));
            end += 4;
        }
        if (request.size() >= end + length) {
            break;
        }
    }
    expect_equal(request.size(), end + length);
    auto form = split(request.substr(end), "&");
    std::ranges::transform(form, form.begin(), decode_form_field);
    for (const auto& field : fields) {
        has_field(form, field);
    }
    const auto body = response_body.dump();
    peer.send("HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body);
}

void owner_webadmin(const Suite& suite) {
    // Audited mutations do synchronous SQL I/O on the disposable VM disk.
    // Give that fixture its own budget while keeping the ADC login deadline.
    Config config(suite.options, suite.database.config() +
        "connect_timeout=5\nread_timeout=5\nwrite_timeout=5\n", suite.key, true, "message_burst=64\n");
    set_profile(config, "Polska", "Direct Connect Polska");
    set_hublist(config);
    config.enable_api();
    const auto account_socket = config.directory.path / "account.sock";
    Hub hub(suite.options, config, false,
            {"DC24H_WEBADMIN_AUTH_SOCKET=" + account_socket.string(),
             "DC24H_WEBADMIN_AUTH_TOKEN_FILE=" + (config.directory.path / "admin.token").string()});
    Peer guest(hub, config);
    guest.login("WebAdminGuest", 81);
    Peer administrator(hub, config);
    const auto admin_info = administrator.authenticate("AdministratorADC", 13);
    expect_equal(guest.line(), admin_info);
    Peer owner(hub, config);
    const auto owner_info = owner.authenticate("OwnerADC", 16);
    for (auto* peer : {&guest, &administrator}) {
        expect_equal(peer->line(), owner_info);
    }

    // Audited settings changes write durable files and SQL off the reactor.
    owner.timeout(8s);
    direct(guest, "!hubinfo");
    includes(guest.bot_reply(), R"(Hub:\sPolska)");
    for (const auto* message : {"Plain chat", "+kick WebAdminGuest", "!unknown"}) {
        direct(owner, message);
        includes(owner.bot_reply(), R"(The\sbot\saccepts\sonly\shub\scommands)");
    }
    direct(administrator, "!webadmin get config", "DMSG");
    expect_equal(administrator.bot_reply(), webadmin_required);
    for (auto* peer : {&guest, &administrator}) {
        for (const auto* message : {"!webadmin get config", "!webadmin set hublist.registration_interval 42"}) {
            expect_equal(peer->command(message), webadmin_required);
        }
        expect_equal(peer->command("!hublist add 1"), owner_required);
    }

    direct(owner, "!webadmin get config", "EMSG", " PM" + owner.bot_sid + " ME0");
    const auto listed = owner.bot_reply();
    starts(listed, R"(\nhub.name=)");
    includes(listed, R"(!webadmin\sset\s<key>\s<value>)");
    auto fields = split(listed, R"(\n)");
    require(fields.size() >= 6);
    fields.erase(fields.begin());
    fields.resize(fields.size() - 2);
    expect_equal(std::vector<std::string>(fields.begin(), fields.begin() + 3),
                 std::vector<std::string>{"hub.name=Polska", R"(hub.description=Direct\sConnect\sPolska)", "hub.topic="});
    has_field(fields, "bot.nickname=dc24h.eu");
    has_field(fields, R"(bot.description=Hub\scommand\sbot)");
    std::set<std::string> keys;
    for (const auto& field : fields) {
        keys.insert(field.substr(0, field.find('=')));
    }
    std::set<std::string> expected_keys{"hub.name", "hub.description", "hub.topic", "hub.language", "hub.send_user_info",
                                        "bot.nickname", "bot.description", "hublist.enabled", "hublist.ping_enabled",
                                        "hublist.register_on_startup", "hublist.registration_interval", "hublist.max_entries",
                                        "hublist.address", "hublist.website", "hublist.network", "hublist.owner",
                                        "hublist.targets", "hublist.published", "users.max_users"};
    for (const std::string bound : {"users.min_share", "users.max_share"}) {
        for (const auto* suffix : {"", ".guest", ".registered", ".vip", ".moderator", ".operator", ".administrator", ".owner"}) {
            expected_keys.insert(bound + suffix);
        }
    }
    for (unsigned rank = 0; rank < 7; ++rank) {
        expected_keys.insert("users.max_users_" + std::to_string(rank));
    }
    expect_equal(keys, expected_keys);
    expect_equal(owner.command("!webadmin"), listed);
    includes(owner.command("!webadmin get config extra"), R"(Use\s!webadmin)");
    expect_equal(owner.command("!webadmin get hub.send_user_info"), "hub.send_user_info=0");
    const auto invalid_reply = owner.command("!webadmin set hub.send_user_info 2");
    require(invalid_reply != R"(WebAdmin\ssettings\sunavailable)", "Owner WebAdmin settings backend was unavailable");
    require(invalid_reply == invalid_value, "Owner WebAdmin did not reject a non-binary send_user_info value");
    expect_equal(config.api(profile_api).at("send_user_info"), 0);
    for (const int value : {1, 0}) {
        expect_equal(owner.command("!webadmin set hub.send_user_info " + std::to_string(value)), R"(Saved\shub.send_user_info)");
        expect_equal(config.api(profile_api).at("send_user_info"), value);
    }

    expect_equal(config.api(hublist_api).at("registration_interval"), 21600);
    for (const auto& [message, expected] : {
             std::pair{"set hublist.registration_interval 31536001", "Invalid\\sWebAdmin\\svalue"},
             {"set hublist.registration_interval 3600", R"(Saved\shublist.registration_interval)"},
             {"get hublist.registration_interval", "hublist.registration_interval=3600"},
             {"set hublist.published website network", R"(Saved\shublist.published)"},
             {"set hublist.published", R"(Saved\shublist.published)"}}) {
        expect_equal(owner.command(std::string("!webadmin ") + message), expected);
    }
    const auto saved = config.api(hublist_api);
    expect_equal(saved.at("registration_interval"), 3600);
    expect_equal(saved.at("published"), Json::array());
    expect_equal(saved.at("enabled"), false);
    const std::vector<std::string> host_values{"certificates.hub=custom",
        "certificates.webadmin=letsencrypt /etc/letsencrypt/live/hub.example.test",
        "tls.renewal=off", "webadmin.session_idle_timeout=1800"};
    {
        const auto upstream = Socket::listen_local(account_socket);
        owner.chat("!webadmin get config");
        reply_to_host_settings(upstream, config, {"operation=get", "key="}, Json{{"settings", host_values}});
        auto updated = split(owner.bot_reply(), R"(\n)");
        require(updated.size() >= host_values.size() + 3);
        updated.erase(updated.begin());
        updated.resize(updated.size() - 2);
        has_field(updated, "hublist.registration_interval=3600");
        has_field(updated, "hublist.published=");
        std::vector<std::string> escaped;
        for (const auto& value : host_values) {
            escaped.push_back(replaced(value, " ", R"(\s)"));
        }
        expect_equal(std::vector<std::string>(updated.end() - static_cast<std::ptrdiff_t>(escaped.size()), updated.end()),
                     escaped);
        direct(owner, "!webadmin set webadmin.session_idle_timeout 900");
        reply_to_host_settings(upstream, config, {"operation=set", "key=webadmin.session_idle_timeout", "value=900"},
                               Json{{"saved", true}});
        expect_equal(owner.bot_reply(), R"(Saved\swebadmin.session_idle_timeout)");
    }

    const auto help = owner.command("!help api");
    for (const auto* key : {"certificates.hub", "certificates.webadmin", "tls.renewal", "hublist.entries",
                            "webadmin.session_idle_timeout"}) {
        keys.insert(key);
    }
    for (const auto& key : keys) {
        includes(help, key + "=");
    }
    includes(owner.command("!help hublist.network="), R"(hublist.network=\sPublic\snetwork\sname)");
    includes(owner.command("!help api hublist.website="), R"(hublist.website=\sPublic\swebsite\sURL)");
    includes(owner.command("!help hublist"), R"(!hublist\s[list)");

    for (const auto* message : {"!hublist add 1", "!hublist add 1 address hublist.example.test", "!hublist add 1 port 2501"}) {
        expect_equal(owner.command(message), R"(Saved\shublist\sentry\s1)");
    }
    includes(owner.command("!hublist"), R"(1:\saddress=hublist.example.test\sport=2501)");
    expect_equal(config.api(hublist_api).at("targets"), Json::array({"adc://hublist.example.test:2501"}));
    includes(owner.command("!hublist del 1 port 2502"), R"(entry\sdiffers)");
    expect_equal(owner.command("!hublist del 1 address hublist.example.test"), R"(Saved\shublist\sentry\s1)");
    expect_equal(config.api(hublist_api).at("entries").at(0), (Json{{"address", ""}, {"port", 2501}, {"target", nullptr}}));
    expect_equal(owner.command("!hublist del 1 port 2501"), R"(Saved\shublist\sentry\s1)");
    expect_equal(owner.command("!hublist del 1"), R"(Deleted\shublist\sentry\s1)");
    expect_equal(owner.command("!hublist add 5 address adcs://registry.example.test"), R"(Saved\shublist\sentry\s5)");
    includes(owner.command("!hublist add 6"), R"(Invalid\shublist\sentry)");
    includes(owner.command("!help api hublist.max_entries="), R"(hublist.max_entries=\sMaximum)");
    expect_equal(owner.command("!hublist set max_entries 12"), R"(Saved\shublist.max_entries=12)");
    includes(owner.command("!hublist list"), R"(12:\sempty)");
    expect_equal(owner.command("!hublist add 12"), R"(Saved\shublist\sentry\s12)");
    includes(owner.command("!hublist set max_entries 7"), R"(Remove\shublist\sentries)");
    expect_equal(config.api(hublist_api).at("max_entries"), 12);
    expect_equal(owner.command("!hublist del 12"), R"(Deleted\shublist\sentry\s12)");
    expect_equal(owner.command("!hublist set max_entries 7"), R"(Saved\shublist.max_entries=7)");
    expect_equal(owner.command("!webadmin get hublist.max_entries"), "hublist.max_entries=7");

    const auto chat = "BMSG " + owner.sid + " !webadministrator";
    owner.send(chat);
    for (auto* peer : {&guest, &administrator, &owner}) {
        expect_equal(peer->line(), chat);
    }
    for (const auto& [key, value, inf] : {std::tuple{"bot.nickname", "PanelBot", "NIPanelBot"},
                                           {"bot.description", "Pomoc huba", R"(DEPomoc\shuba)"}}) {
        owner.chat(std::string("!webadmin set ") + key + " " + value);
        const auto update = "BINF " + owner.bot_sid + " " + inf;
        const std::vector<std::string> replies{owner.line(), owner.line()};
        has_field(replies, update);
        expect_equal(owner.bot_reply(pick_prefix(replies, "DMSG ")), std::string(R"(Saved\s)") + key);
        expect_equal(guest.line(), update);
        expect_equal(administrator.line(), update);
    }
    expect_equal(owner.command("!webadmin get bot.nickname"), "bot.nickname=PanelBot");

    owner.chat("!webadmin set hub.name Polska Północ");
    const std::vector<std::string> replies{owner.line(), owner.line()};
    expect_equal(owner.bot_reply(pick_prefix(replies, "DMSG ")), R"(Saved\shub.name)");
    includes(pick_prefix(replies, "IINF "), R"( NIPolska\sPółnoc )");
    for (auto* peer : {&guest, &administrator}) {
        includes(peer->line(), R"( NIPolska\sPółnoc )");
    }
    hub.stop();

    Hub restarted(suite.options, config);
    const auto settings = config.api(hublist_api);
    expect_equal(settings.at("registration_interval"), 3600);
    expect_equal(settings.at("entries"), Json::array({nullptr, nullptr, nullptr, nullptr,
        Json{{"address", "adcs://registry.example.test"}, {"port", nullptr}, {"target", nullptr}}, nullptr, nullptr}));
    expect_equal(settings.at("max_entries"), 7);
    expect_equal(config.api(profile_api),
                 (Json{{"name", "Polska Północ"}, {"description", "Direct Connect Polska"}, {"topic", ""},
                       {"bot_nickname", "PanelBot"}, {"bot_description", "Pomoc huba"}, {"send_user_info", 0}, {"editable", true}}));
    restarted.stop();
}

void hub_language(const Suite& suite) {
    Config config(suite.options, suite.database.config(), suite.key);
    const auto profile = set_profile(config, "Language Hub");
    config.append("language_directory=catalogs\n");
    config.enable_api();

    const auto web = [&](const std::string& operation, int status = 200, char session = 'a',
                         const std::string& code = "") {
        Form form{{"operation", "hub.language." + operation}, {"session_digest", std::string(64, session)}};
        if (!code.empty()) {
            form.emplace("code", code);
        }
        return config.api("/api/v1/stage4/hub/language", form, status);
    };

    {
        Hub hub(suite.options, config);
        Peer owner(hub, config);
        owner.authenticate("OwnerADC", 16);
        includes(owner.command("!hubinfo"), R"(Description:\sDirect\sConnect)");
        expect_equal(owner.command("!webadmin get język"), "hub.language=us");
        expect_equal(web("get"), (Json{{"code", "us"}, {"available", Json::array({"us"})}, {"editable", true}}));
        web("set", 403, 'b', "pl");
        web("set", 400, 'a', "pl");
        web("set", 400, 'a', "../pl");

        const auto catalogs = config.directory.path / "catalogs";
        fs::create_directories(catalogs / "de");
        fs::copy(suite.options.source / "languages" / "pl", catalogs / "pl", fs::copy_options::recursive);
        write_private_file(catalogs / "de" / "messages.tsv", "Description\tBeschreibung\n");
        expect_equal(web("get").at("available"), Json::array({"us", "de", "pl"}));
        expect_equal(owner.command("!webadmin set język us pl"), R"(Zapisano\shub.language=pl)");
        includes(owner.command("!hubinfo"), R"(Opis:\sDirect\sConnect)");
        expect_equal(owner.command("!hubinfo motd"), R"(Nie\sustawiono\swiadomości\sdnia.)");
        includes(owner.command("!hubinfo limits"), R"(Maksymalny\sudział:\sBez\slimitu)");
        includes(owner.command("!help"), "polecenia");
        includes(read_file(profile), "language=pl\n");
        expect_equal(web("get").at("code"), "pl");
        includes(owner.command("!webadmin set język us de"), "zmieniło");
        hub.stop();
    }

    Hub restarted(suite.options, config);
    Peer owner(restarted, config);
    owner.authenticate("OwnerADC", 16);
    includes(owner.command("!hubinfo"), R"(Opis:\sDirect\sConnect)");
    expect_equal(web("set", 200, 'a', "de").at("code"), "de");
    includes(owner.command("!hubinfo"), R"(Beschreibung:\sDirect\sConnect)");
    expect_equal(owner.command("!webadmin get język"), "hub.language=de");
    expect_equal(owner.command("!webadmin set język us"), R"(Saved\shub.language=us)");
    includes(read_file(profile), "language=us\n");
    restarted.stop();
}

void share_limits(const Suite& suite) {
    const Config config(suite.options, suite.database.config(), suite.key);
    set_profile(config, "Share Hub");
    Hub hub(suite.options, config);
    const auto connect = [&](const std::string& nick, unsigned seed, std::optional<unsigned> share, bool account = false) {
        auto peer = std::make_unique<Peer>(hub, config, account);
        peer->handshake();
        peer->send(peer->identity(nick, seed) + (share ? " SS" + std::to_string(*share) : ""));
        if (account) {
            const auto challenge = peer->line();
            starts(challenge, "IGPA ");
            peer->answer(challenge.substr(5));
        }
        return peer;
    };
    const auto refused = [](Peer& peer, const std::string& reason) {
        expect_equal(peer.line(), R"(ISTA 225 Share\ssize\s)" + reason + R"(\sbytes FCBINF)");
        starts(peer.line(), "IQUI " + peer.sid + " ");
    };
    const auto owner = connect("OwnerADC", 16, 0, true);
    owner->finish();
    expect_equal(owner->command("!hubinfo limits"),
        R"(Role:\sowner\nDeclared\sshare:\s0\sB\nMinimum\sshare:\sNo\slimit\nMaximum\sshare:\sNo\slimit)");
    for (const auto& [key, value] : {std::pair{"users.min_share", "1 KiB"}, {"users.max_share", "8KiB"},
                                    {"users.min_share.guest", "512"}, {"users.max_share.guest", "4KiB"},
                                    {"users.min_share.administrator", "3KiB"}, {"users.max_share.administrator", "16KiB"},
                                    {"users.max_share.owner", "6KiB"}}) {
        expect_equal(owner->command(std::string("!webadmin set ") + key + " " + value), std::string(R"(Saved\s)") + key);
    }
    expect_equal(owner->command("!webadmin set users.min_share 10KiB"), invalid_value);
    expect_equal(owner->command("!webadmin set users.max_share 8EiB"), invalid_value);
    expect_equal(owner->command("!webadmin get users.min_share"), "users.min_share=1024");
    refused(*connect("NoShare", 81, {}), R"(is\sbelow\sthe\sminimum\sof\s1024)");
    refused(*connect("LowShare", 82, 1023), R"(is\sbelow\sthe\sminimum\sof\s1024)");
    refused(*connect("HighShare", 83, 4097), R"(exceeds\sthe\smaximum\sof\s4096)");
    refused(*connect("AdministratorADC", 13, 3071, true), R"(is\sbelow\sthe\sminimum\sof\s3072)");
    refused(*connect("AdministratorADC", 13, 8193, true), R"(exceeds\sthe\smaximum\sof\s8192)");
    const auto guest = connect("AllowedShare", 84, 4096);
    const auto guest_info = guest->finish();
    expect_equal(owner->line(), guest_info);
    expect_equal(guest->command("!hubinfo limits"),
        R"(Role:\sguest\nDeclared\sshare:\s4096\sB\nMinimum\sshare:\s1024\sB\nMaximum\sshare:\s4096\sB)");
    owner->silence(80ms);
    guest->send("BINF " + guest->sid + " SS");
    refused(*guest, R"(is\sbelow\sthe\sminimum\sof\s1024)");
    expect_equal(owner->line(), "IQUI " + guest->sid);

    const auto administrator = connect("AdministratorADC", 13, 8192, true);
    const auto administrator_info = administrator->finish();
    expect_equal(owner->line(), administrator_info);
    expect_equal(administrator->command("!hubinfo limits"),
        R"(Role:\sadministrator\nDeclared\sshare:\s8192\sB\nMinimum\sshare:\s3072\sB\nMaximum\sshare:\s8192\sB)");
    const auto update = "BINF " + owner->sid + " SS6144";
    owner->send(update);
    expect_equal(owner->line(), update);
    expect_equal(administrator->line(), update);
    expect_equal(owner->command("!hubinfo limits"),
        R"(Role:\sowner\nDeclared\sshare:\s6144\sB\nMinimum\sshare:\s1024\sB\nMaximum\sshare:\s6144\sB)");
    owner->send("BINF " + owner->sid + " SS6145");
    refused(*owner, R"(exceeds\sthe\smaximum\sof\s6144)");
    expect_equal(administrator->line(), "IQUI " + owner->sid);
    hub.stop();
}
