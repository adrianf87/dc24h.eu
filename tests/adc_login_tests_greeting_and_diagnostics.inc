void command_bot_roster() {
    LoginLimits limits;
    limits.output_per_client = 512;
    limits.output_total = 512;
    limits.command_bot = true;
    limits.welcome_text.reset();
    LoginHub hub(limits);
    const auto first = handshake(hub, 1);
    hub.receive(1, identity(first, 1, "First"));
    drain(hub, 1);

    const auto second = handshake(hub, 2);
    hub.receive(2, identity(second, 2, "Second"));
    drain(hub, 1);
    auto profile = limits.hub_profile;
    profile.bot_nickname = "UpdatedBot";
    hub.update_hub_profile(profile);
    hub.poll_command_bot();
    require(drain(hub, 1) == std::vector<std::string>{"BINF 7777 NIUpdatedBot\n"},
            "An online user missed the bot rename");
    for (const auto& prefix : {std::string("IINF "), "BINF " + first + " "}) {
        const auto frame = hub.output_for_write(2);
        require(frame.starts_with(prefix) && !hub.consume(2, frame.size()), "Welcome roster lost an earlier entry");
    }
    const auto staged = hub.output_for_write(2);
    require(staged.starts_with("BINF 7777 ID") && staged.find(" NIdc24h.eu ") != std::string_view::npos,
            "Welcome roster did not keep the snapshotted bot nickname");
    profile.bot_nickname = "StagedBot";
    hub.update_hub_profile(profile);
    hub.poll_command_bot();
    require(hub.output_for_write(2).data() == staged.data(), "Bot rename moved a staged welcome frame");
    require(drain(hub, 1) == std::vector<std::string>{"BINF 7777 NIStagedBot\n"},
            "An online user missed the staged bot rename");
    const auto roster = drain(hub, 2);
    require(hub.ready(2) && roster.size() == 4 && roster[0].find(" NIdc24h.eu ") != std::string::npos &&
            roster[1].starts_with("BINF " + second + " ") && roster[2] == "BINF 7777 NIUpdatedBot\n" &&
            roster[3] == "BINF 7777 NIStagedBot\n",
            "Bot renames duplicated the roster or crossed the own-INF boundary");

    profile.name = "SharedHub";
    profile.bot_description = "Shared description";
    hub.update_hub_profile(profile);
    hub.poll_command_bot();
    const auto check_shared = [&](std::string_view expected) {
        const auto first_frame = hub.output_for_write(1);
        const auto second_frame = hub.output_for_write(2);
        require(first_frame.starts_with(expected) && first_frame == second_frame &&
                first_frame.data() == second_frame.data(), "Live profile update encoded the same frame per recipient");
        const auto queued = hub.queued_bytes();
        hub.consume(1, first_frame.size());
        hub.consume(2, second_frame.size());
        require(hub.queued_bytes() == queued - first_frame.size() - second_frame.size(),
                "Live profile update was not charged per recipient");
    };
    check_shared("IINF CT32 NISharedHub ");
    check_shared("BINF 7777 DEShared\\sdescription\n");

    const auto congested = dc24h::users::SessionId::from_value(2);
    const auto backlog = hub.send_hub_message(std::string(500, 'x'), congested);
    require(std::get<dc24h::chat::DispatchReport>(backlog).queued == 1, "Bot pressure fixture failed");
    profile.bot_nickname = "RenamedBot";
    hub.update_hub_profile(profile);
    hub.poll_command_bot();
    require(hub.overloaded(2) && hub.ready(1) && hub.queued_bytes() <= limits.output_total &&
            drain(hub, 1) == std::vector<std::string>{"BINF 7777 NIRenamedBot\n"},
            "Aggregate queue pressure left an online client with a stale bot nickname");
}

void pending_login_uses_current_hub_profile() {
    LoginLimits limits;
    dc24h::hublist::Settings listing;
    listing.enabled = true;
    limits.hublist = std::make_shared<const dc24h::hublist::Settings>(listing);
    limits.hub_profile.name = "OriginalHub";
    limits.welcome_text.reset();
    LoginHub hub(limits);

    hub.connect(1, "127.0.0.1");
    hub.receive(1, parse("HSUP ADBASE ADTIGR ADPING"));
    const auto intro = drain(hub, 1);
    require(intro.size() == 3 && intro[0] == "ISUP ADBASE ADTIGR ADPING\n" &&
            intro[1].starts_with("ISID ") && intro[2].starts_with("IINF CT32 NIOriginalHub "),
            "Expected early hub information for ADPING");
    const auto sid = intro[1].substr(5, 4);

    auto profile = limits.hub_profile;
    profile.name = "RenamedHub";
    profile.description = "Updated";
    hub.update_hub_profile(profile);
    hub.receive(1, identity(sid, 1, "Guest"));
    const auto welcome = drain(hub, 1);
    require(hub.ready(1) && welcome.size() == 2 && welcome[0] == "IINF CT32 NIRenamedHub DEUpdated\n" &&
            welcome[1].starts_with("BINF " + sid + ' '), "Guest kept stale hub information after login");
}

void hub_failover_publication() {
    LoginLimits limits;
    limits.welcome_text.reset();
    limits.hub_profile.failover_addresses =
        dc24h::hublist::FailoverAddresses::parse("adcs://first.example:1512,adcs://[2001:db8::2]:443");
    LoginHub hub(limits);
    const auto first = handshake(hub, 1);
    auto claimed = identity(first, 1, "First");
    claimed.parameters.emplace_back("FOadcs://client.example");
    hub.receive(1, claimed);
    const auto intro = drain(hub, 1);
    require(intro.size() == 2 && intro.front().ends_with(" FOadcs://first.example:1512,adcs://[2001:db8::2]:443\n") &&
        intro.back().find("client.example") == std::string::npos, "Hub INF omitted its failover list or accepted a peer's");

    const auto joining = handshake(hub, 2, "127.0.0.1", dc24h::users::Transport::adcs);
    hub.receive(2, identity(joining, 2, "Second"));
    (void)drain(hub, 1);
    auto updated = limits.hub_profile;
    updated.failover_addresses = {};
    hub.update_hub_profile(updated);
    const auto cleared = "IINF CT32 NIdc24h.eu DEDirect\\sConnect\\shub FO\n";
    require(drain(hub, 1) == std::vector<std::string>{cleared}, "Ready session did not receive an empty FO");
    const auto joining_output = drain(hub, 2);
    require(hub.ready(2) && joining_output.size() == 4 && joining_output.front().find("first.example") != std::string::npos &&
        joining_output.back() == cleared, "A session awaiting own INF missed the failover removal");
    const auto late = handshake(hub, 3);
    hub.receive(3, identity(late, 3, "Third"));
    const auto later = drain(hub, 3);
    require(later.front().find(" FO") == std::string::npos, "A later login received a disabled FO extension");
}

void plain_notice_preference() {
    using namespace dc24h::hub;
    LoginLimits limits;
    limits.welcome_text.reset();
    const std::string notice = "Przed\n+--------+\n| Café |\n|   |\n| adcs://example.org  |\n+--------+\n"
        "┌────┐\n│ Dalej │\n└────┘\n+---+\n| incomplete |";
    const std::string plain = "Przed\nCafé\n\nadcs://example.org\nDalej\n+---+\n| incomplete |";
    limits.motd_text = notice;
    const MessageAction rule{.command = "+board", .definition = notice, .description = {}, .sender = {},
        .flags = inline_text | broadcast | optional_broadcast};
    limits.hub_profile.message_actions = std::make_shared<const MessageActions>(MessageActions{{rule.command, {rule, {}}}});
    LoginHub hub(limits);
    std::array<std::string, 3> sid{};
    const auto raw = std::get<SharedHubMessageFrame>(make_hub_message(notice))->wire();
    const auto readable = std::get<SharedHubMessageFrame>(make_hub_message(plain))->wire();
    for (unsigned id = 1; id <= sid.size(); ++id) {
        sid[id - 1] = handshake(hub, id);
        hub.receive(id, identity(sid[id - 1], id, "Guest" + std::to_string(id)));
        const auto welcome = drain(hub, id);
        require(welcome.back() == raw, "A new session did not start in standard display mode");
    }
    (void)drain(hub, 1);
    (void)drain(hub, 2);
    const auto command = [&](unsigned id, std::string_view text) {
        hub.receive(id, parse("BMSG " + sid[id - 1] + " " + std::string(text)));
    };
    for (const auto id : {1U, 2U}) {
        command(id, R"(!hubinfo\sdisplay\splain)");
        require(drain(hub, id).front().find("Plain\\stext") != std::string::npos, "Display setting was not acknowledged");
    }
    command(1, R"(!hubinfo\smotd)");
    require(drain(hub, 1) == std::vector<std::string>{readable}, "Plain MOTD dropped text or failed to remove a complete box");
    command(1, R"(!hubinfo\snotices\spreview\s+board)");
    const auto preview_line = drain(hub, 1).front();
    const auto preview = parse(std::string_view(preview_line).substr(0, preview_line.size() - 1));
    require(preview.parameters.front() == "Announcement preview\n" + plain, "Announcement preview did not use the session preference");

    command(3, "+board");
    const auto variant = hub.output_for_write(1);
    require(variant == readable && variant.data() == hub.output_for_write(2).data() && hub.output(3) == raw,
        "Broadcast variants were not isolated or the plain encoding was copied");
    for (const auto id : {1U, 2U, 3U}) { (void)drain(hub, id); }
    command(2, R"(!hubinfo\sdisplay\sstandard)");
    (void)drain(hub, 2);
    command(2, R"(!hubinfo\smotd)");
    require(drain(hub, 2) == std::vector<std::string>{raw}, "Returning to the standard display failed");
    command(3, R"(+---+\n|\sPeer\s|\n+---+)");
    require(drain(hub, 1) == std::vector<std::string>{"BMSG " + sid[2] + " +---+\\n|\\sPeer\\s|\\n+---+\n"},
        "The notice formatter modified a user's chat message");
}

void localized_greeting_boundary() {
    LoginLimits limits;
    limits.hub_profile.name = "Café";
    auto language = std::make_shared<dc24h::hub::LanguagePack>();
    // Both the translation and the nickname are NFC. Their concatenation is not.
    language->messages.emplace(dc24h::chat::default_welcome_message, "Welcome <user-login>\u0301 to <hub-name>");
    limits.hub_profile.language_pack = std::move(language);
    LoginHub hub(limits);
    const auto sid = handshake(hub, 1);
    hub.receive(1, identity(sid, 1, "Zoe"));
    const auto lines = drain(hub, 1);
    require(hub.ready(1) && lines.size() == 7 && lines[1].starts_with("BINF " + sid) &&
            lines[2] == "IMSG Welcome\\sZoe\\sto\\sCafé\n" &&
            lines[3].starts_with("IMSG Software:") && lines.back().starts_with("IMSG Share:"),
            "An invalid rendered translation should fall back to the default greeting");
}

void inf_diagnostics() {
    LoginHub hub;
    const auto expect = [&](LoginHub::Id id, std::string_view code, std::string_view field) {
        const auto frames = drain(hub, id);
        require(frames.size() == 2 && frames.back().starts_with("IQUI "), "INF diagnostic lost terminal ordering");
        const auto status = parse(std::string_view(frames.front()).substr(0, frames.front().size() - 1));
        require(status.kind == Command::sta && status.parameters.size() == 3 &&
                status.parameters[0] == code && status.parameters[2] == field, "Wrong INF status or diagnostic field");
        hub.disconnect(id, false);
    };
    const auto missing = handshake(hub, 1);
    hub.receive(1, parse("BINF " + missing + " NIMissing"));
    expect(1, "243", "FMID");

    const auto invalid = handshake(hub, 2);
    auto invalid_info = identity(invalid, 2, "Guest");
    invalid_info.parameters.push_back("U4unknown");
    hub.receive(2, invalid_info);
    expect(2, "243", "FBU4");

    const auto mapped = handshake(hub, 3, "::ffff:127.0.0.1");
    auto mapped_info = identity(mapped, 3, "Mapped");
    mapped_info.parameters[3] = "I4127.0.0.2";
    hub.receive(3, mapped_info);
    expect(3, "246", "I4127.0.0.1");

    const auto v6 = handshake(hub, 4, "2001:0DB8:0:0:0:0:0:1");
    auto v6_info = identity(v6, 4, "IPv6");
    v6_info.parameters[3] = "I6::";
    hub.receive(4, v6_info);
    drain(hub, 4);
    require(hub.ready(4), "IPv6 login fixture failed");
    hub.receive(4, parse("BINF " + v6 + " I62001:db8::2"));
    expect(4, "246", "I62001:db8::1");
}

void private_network_diagnostics() {
    LoginLimits limits;
    limits.command_bot = true;
    limits.welcome_text.reset();
    LoginHub hub(limits);

    const auto v4 = handshake(hub, 1, "192.0.2.10");
    auto info4 = identity(v4, 1, "ActiveIPv4");
    info4.parameters.insert(info4.parameters.end(), {"SUTCP4,UDP4", "U4411"});
    hub.receive(1, info4);
    drain(hub, 1);

    const auto v6 = handshake(hub, 2, "2001:db8::1", dc24h::users::Transport::adcs);
    auto info6 = identity(v6, 2, "IPv6");
    info6.parameters[3] = "I6::";
    info6.parameters.insert(info6.parameters.end(), {"SUUDP6", "U6511"});
    hub.receive(2, info6);
    drain(hub, 1);
    drain(hub, 2);
    require(hub.ready(1) && hub.ready(2), "Network diagnostic login fixtures did not reach ready state");

    const auto check = [&](LoginHub::Id id, const std::string& sid,
                           std::initializer_list<std::string_view> expected) {
        const auto frames = drain(hub, id);
        require(frames.size() == 1, "Expected one private network diagnostic");
        const auto reply = parse(std::string_view(frames.front()).substr(0, frames.front().size() - 1));
        require(reply.type == MessageType::direct && reply.source == "7777" && reply.target == sid,
                "Network diagnostic destination was not private");
        for (const auto field : expected) {
            require(reply.parameters[0].find(field) != std::string::npos, "Missing or incorrect network diagnostic field");
        }
        require(hub.output(id == 1 ? 2 : 1).empty(), "Network diagnostic reached another user");
    };
    hub.receive(1, parse("BMSG " + v4 + R"( !hubinfo\snetwork)"));
    check(1, v4, {"Observed IP: 192.0.2.10", "Address family: IPv4", "Connection protocol: ADC",
                  "Client TCP mode: Active", "Declared UDP port: 411", "Search reply path: UDP 411",
                  "External reachability: Unverified"});
    hub.receive(2, parse("DMSG " + v6 + R"( 7777 !hubinfo\snetwork)"));
    check(2, v6, {"Observed IP: 2001:db8::1", "Address family: IPv6", "Connection protocol: ADCS",
                  "Client TCP mode: Passive", "Declared UDP port: 511", "Search reply path: UDP 511"});

    hub.receive(2, parse("BINF " + v6 + " I6 SU"));
    drain(hub, 1);
    drain(hub, 2);
    hub.receive(2, parse("BMSG " + v6 + R"( !hubinfo\snetwork)"));
    check(2, v6, {"Observed IP: 2001:db8::1", "Client TCP mode: Passive",
                  "Declared UDP port: 511", "Search reply path: Through the hub"});

    hub.receive(1, parse("BMSG " + v4 + R"( !hubinfo\snetwork\sIPv6)"));
    check(1, v4, {"!hubinfo [motd | limits | session | network"});
}
