void raw_challenges(const Suite& suite) {
    const Config config(suite.options, suite.database.config(), suite.key);
    Hub hub(suite.options, config, true);
    Peer observer(hub, config, false);
    observer.login("GuestObserver", 99);
    std::string previous;
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        Peer peer(hub, config);
        const auto nonce = peer.challenge();
        if (attempt == 0) {
            peer.answer(nonce, wrong_password);
            peer.refused();
        } else if (attempt == 1) {
            peer.send("HPAS " + previous);
            peer.refused();
        } else {
            peer.answer(nonce);
            peer.finish();
            joined(observer, peer);
            const auto chat = "BMSG " + peer.sid + " AuthenticatedChat";
            peer.send(chat);
            expect_equal(peer.line(), chat);
            expect_equal(observer.line(), chat);
            peer.send("BINF " + peer.sid + " NIRenamedAccount");
            peer.refused();
            expect_equal(observer.line(), "IQUI " + peer.sid);
        }
        // A correct response for one challenge must fail on the next connection.
        previous = response(nonce);
    }
    for (const auto& [nick, seed, secure] : {std::tuple{"DisabledADC", 8U, true},
                                             {"MissingADC", 9U, true}, {"RegisteredADC", 7U, false}}) {
        Peer peer(hub, config, secure);
        peer.refused(peer.identify(nick, seed));
    }
    hub.stop();
    expect_equal(count(hub.log(), "event=login_ready"), 2U);
    excludes(hub.log(), {password, "HPAS", "IGPA", "AuthenticatedChat", "DC24HADC1", "$dc24h-scrypt$"});
}

void shared_owner(const Suite& suite) {
    const Config config(suite.options, suite.database.config(), suite.key);
    Hub hub(suite.options, config, true);
    for (const auto seed : {101U, 102U}) {
        Peer peer(hub, config);
        peer.authenticate("SessionOwner", seed, password);
        peer.send("BINF " + peer.sid + " NIRenamed");
        peer.refused();
    }
    Peer wrong(hub, config);
    wrong.answer(wrong.challenge("SessionOwner", 103), "Wrong owner password!");
    wrong.refused();
    Peer plain(hub, config, false);
    plain.refused(plain.identify("SessionOwner", 104));
    hub.stop();
}

void verified_identity(const Suite& suite) {
    constexpr auto sql = "SELECT account_id,nickname,cid,created_at FROM dc24h.dc24h_account_identities ORDER BY account_id;";
    const auto before = suite.database.sql(sql);
    const auto [pid, cid] = identity_pair(105);
    const auto [other_pid, other_cid] = identity_pair(106);

    const Config config(suite.options, suite.database.config(), suite.key);
    {
        Hub hub(suite.options, config, true);
        for (const bool secure : {false, true}) {
            for (const auto* nick : {"UnregisteredGuest", "RegisteredADC", "SessionRegistered", "DisabledADC",
                                     "VipADC", "ModeratorADC", "OperatorADC", "AdministratorADC",
                                     "OwnerADC", "SessionOwner"}) {
                Peer peer(hub, config, secure);
                peer.handshake();
                peer.send("BINF " + peer.sid + " NI" + nick + " ID" + other_cid + " PD" + pid + " I40.0.0.0");
                peer.refused(peer.line(), "ISTA 227 ");
            }
        }
        hub.stop();
        excludes(hub.log(), {pid, cid, other_pid, other_cid});
    }

    // Invalid identities should not consume the positive cases' attempt budgets.
    Hub hub(suite.options, config, true);
    for (const auto* nick : {"RegisteredADC", "SessionRegistered"}) {
        Peer wrong(hub, config);
        wrong.answer(wrong.challenge(nick, 107), wrong_password);
        wrong.refused();
        for (const auto seed : {105U, 106U}) {
            Peer peer(hub, config);
            peer.authenticate(nick, seed);
            peer.send("BINF " + peer.sid + " NIRenamed");
            peer.refused();
        }
    }
    hub.stop();
    expect_equal(suite.database.sql(sql), before);
    excludes(hub.log(), {pid, cid, other_pid, other_cid});
}

fs::path set_profile(const Config& config, std::string_view name, std::string_view description = "Direct Connect") {
    const auto profile = config.directory.path / "profile.ini";
    write_private_file(profile, "name=" + std::string(name) + "\ndescription=" + std::string(description) + "\ntopic=\n");
    config.append("\n[hub]\nprofile_file=profile.ini\n");
    return profile;
}

fs::path set_hublist(const Config& config) {
    const auto hublist = config.directory.path / "hublist.ini";
    write_private_file(hublist, "[hublist]\nenabled=off\n");
    config.append("\n[hublist]\nsettings_file=hublist.ini\n");
    return hublist;
}

void user_limits(const Suite& suite) {
    Config config(suite.options, suite.database.config(), suite.key, true,
                        "[users]\nmax_users=3\nmax_users_0=1\nmax_users_6=1\n");
    set_profile(config, "Limits Hub");
    config.enable_api();
    Hub hub(suite.options, config);
    Peer guest(hub, config, false);
    guest.login("LimitGuest", 81);
    const auto first_usage = guest.command("!hubinfo capacity");
    includes(first_usage, R"(Hub\suser\sslots\sreserved:\s1\s/\s3)");
    includes(first_usage, R"(Role\sslots\sreserved:\s1\s/\s1)");
    includes(first_usage, R"(Available\sslots\sfor\syour\srole:\s0)");
    constexpr auto role_limit = R"(ISTA 211 Hub\suser\slimit\sfor\sthis\srole\sreached)";
    constexpr auto global_limit = R"(ISTA 211 Hub\suser\slimit\sreached)";
    const auto refused = [](Peer& peer, const std::string& reply, const char* expected) {
        expect_equal(reply, expected);
        const auto fields = split(peer.line(), " ");
        require(fields.size() >= 2 && fields[0] == "IQUI" && fields[1] == peer.sid);
        peer.terminal();
    };

    Peer another_guest(hub, config);
    refused(another_guest, another_guest.identify("AnotherGuest", 82), role_limit);
    Peer owner(hub, config);
    const auto owner_info = owner.authenticate("OwnerADC", 16);
    expect_equal(guest.line(), owner_info);
    Peer another_owner(hub, config);
    another_owner.answer(another_owner.challenge("SessionOwner", 101), password);
    refused(another_owner, another_owner.line(), role_limit);

    Peer administrator(hub, config);
    const auto pending = administrator.challenge("AdministratorADC", 13);
    Peer vip(hub, config);
    const auto vip_info = vip.authenticate("VipADC", 14);
    for (auto* peer : {&guest, &owner}) {
        expect_equal(peer->line(), vip_info);
    }
    administrator.answer(pending);
    refused(administrator, administrator.line(), global_limit);
    owner.close();
    for (auto* peer : {&guest, &vip}) {
        expect_equal(peer->line(), "IQUI " + owner.sid);
    }
    Peer replacement(hub, config);
    const auto replacement_info = replacement.authenticate("SessionOwner", 101, password);
    for (auto* peer : {&guest, &vip}) {
        expect_equal(peer->line(), replacement_info);
    }
    expect_equal(replacement.command("!webadmin get users.max_users"), "users.max_users=3");
    expect_equal(replacement.command("!webadmin get users.max_users_0"), "users.max_users_0=1");
    expect_equal(replacement.command("!webadmin set users.max_users 0"), invalid_value);
    expect_equal(replacement.command("!webadmin set users.max_users 4"), R"(Saved\susers.max_users)");
    includes(vip.command("!hubinfo capacity"), R"(Available\sslots\sfor\syour\srole:\s1)");
    Peer still_blocked(hub, config);
    refused(still_blocked, still_blocked.identify("AnotherGuest", 82), role_limit);
    expect_equal(replacement.command("!webadmin set users.max_users_0 2"), R"(Saved\susers.max_users_0)");
    Peer newcomer(hub, config);
    newcomer.login("AnotherGuest", 82);
    for (auto* peer : {&guest, &vip, &replacement}) {
        joined(*peer, newcomer);
    }
    expect_equal(replacement.command("!webadmin set users.max_users 2"), R"(Saved\susers.max_users)");
    includes(newcomer.command("!hubinfo"), R"(Users:\s4\s/\s2)");
    const auto lowered = newcomer.command("!hubinfo capacity");
    includes(lowered, R"(Hub\suser\sslots\sreserved:\s4\s/\s2)");
    includes(lowered, R"(Available\sslots\sfor\syour\srole:\s0)");
    Peer blocked(hub, config, false);
    refused(blocked, blocked.identify("GlobalLimit", 83), global_limit);
    expect_equal(replacement.command("!webadmin set users.max_users default"), R"(Saved\susers.max_users)");
    expect_equal(replacement.command("!webadmin get users.max_users"), "users.max_users=3");
    expect_equal(replacement.command("!webadmin set users.max_users_0  default"), R"(Saved\susers.max_users_0)");
    expect_equal(replacement.command("!webadmin get users.max_users_0"), "users.max_users_0=1");
    const auto denials = config.api().at("user_capacity").at("denials");
    expect_equal(denials.at("global").at("total"), "2");
    expect_equal(denials.at("roles").at("guest").at("total"), "2");
    expect_equal(denials.at("roles").at("owner").at("total"), "1");
    expect_equal(denials.at("roles").at("administrator").at("total"), "0");
    expect_equal(denials.at("role_changes").at("total"), "0");
    hub.stop();
}

void pinger(const Suite& suite) {
    Config config(suite.options, suite.database.config(), suite.key, true,
                        "[hub]\nname=Pinger Hub\n[users]\nmax_sessions=2\nmax_users=1\nmin_share=1024\n"
                        "[hublist.identity]\naddress=adcs://hub.example.test:1512\nowner=Test Owner\n", 8);
    config.enable_api();
    Hub hub(suite.options, config, true);
    Peer member(hub, config);
    member.login("ListedGuest", 81, welcome, 1024);
    Peer ordinary(hub, config);
    includes(ordinary.identify("OwnerADC", 16), "ISTA 211 ");
    ordinary.close();
    const auto sessions_in_use = [&] { return config.api().at("user_capacity").at("sessions").at("reserved"); };
    hub.wait_for([&] { return sessions_in_use() == 1; });
    Peer refused(hub, config);
    refused.answer(refused.challenge("PingerADC", 19), "Wrong fixture password!");
    refused.refused();
    hub.wait_for([&] { return sessions_in_use() == 1; });
    Peer pinger_peer(hub, config);
    pinger_peer.answer(pinger_peer.challenge("PingerADC", 19));
    const auto info = pinger_peer.line();
    starts(info, "IINF ");
    const auto fields = split(info, " ");
    for (const auto* field : {R"(NIPinger\sHub)", "HHadcs://hub.example.test:1512", R"(OWTest\sOwner)",
                              "UC1", "MC1", "SS1024", "MS1024", "APdc24h.eu"}) {
        has_field(fields, field);
    }
    pinger_peer.terminal();
    includes(member.command("!hubinfo"), R"(Users:\s1\s/\s1)");
    hub.wait_for([&] { return sessions_in_use() == 1; });
    Peer occupied(hub, config, false);
    occupied.handshake();
    hub.wait_for([&] { return sessions_in_use() == 2; });
    const auto blocked_pinger = Socket::tcp(hub.port(true), nullptr);
    expect_equal(blocked_pinger.read_all(), "");
    hub.wait_for([&] { return config.api().at("user_capacity").at("denials").at("sessions").at("total") == "1"; });
    const auto denials = config.api().at("user_capacity").at("denials");
    expect_equal(denials.at("global").at("total"), "1");
    require(std::ranges::all_of(denials.at("roles"), [](const auto& role) { return role.at("total") == "0"; }),
        "Pinger or a password refusal was counted as a role denial");
    hub.stop();
}

void roster_roles(const Suite& suite) {
    const Config config(suite.options, suite.database.config(), suite.key);
    Hub hub(suite.options, config, true);
    Peer guest(hub, config);
    const auto guest_frames = guest.login("RosterGuest", 81);
    const auto guest_fields = split(guest_frames.at(guest_frames.size() - 2), " ");
    require(std::ranges::none_of(guest_fields, [](const auto& field) { return field.starts_with("CT"); }));
    has_field(guest_fields, R"(DEHello\sworld)");

    const std::string lock = "🔒";
    std::vector<std::unique_ptr<Peer>> accounts;
    std::vector<Peer*> observers{&guest};
    std::map<std::string, std::string> types;
    for (const auto& [nick, seed, flags] : {std::tuple{"RegisteredADC", 7U, "2"}, {"VipADC", 14U, "2"},
                                             {"ModeratorADC", 12U, "6"}, {"OperatorADC", 15U, "6"},
                                             {"AdministratorADC", 13U, "14"}, {"OwnerADC", 16U, "22"}}) {
        auto peer = std::make_unique<Peer>(hub, config);
        const auto info = peer->authenticate(nick, seed);
        const auto fields = split(info, " ");
        has_field(fields, std::string("NI") + nick);
        const auto type = std::string("CT") + flags;
        has_field(fields, type);
        expect_equal(std::ranges::count_if(fields, [](const auto& field) { return field.starts_with("CT"); }), 1);
        has_field(fields, "DE" + (std::string_view(flags) == "2" ? lock + R"(\s)" : "") + R"(Hello\sworld)");
        for (auto* earlier : observers) {
            expect_equal(earlier->line(), info);
        }
        types.emplace(peer->sid, type);
        observers.push_back(peer.get());
        accounts.push_back(std::move(peer));
    }
    auto& registered = *accounts.front();
    const auto prefix = "BINF " + registered.sid + " ";
    for (const auto& [update, expected] : {std::pair{R"(CT1 DENew\sdescription)", "CT3 DE" + lock + R"(\sNew\sdescription)"},
                                           {"CT DE", "CT2 DE" + lock}}) {
        registered.send(prefix + update);
        for (auto* observer : observers) {
            expect_equal(observer->line(), prefix + expected);
        }
    }

    Peer newcomer(hub, config);
    const auto frames = newcomer.login("RosterNewcomer", 82);
    std::map<std::string, std::vector<std::string>> profiles;
    for (const auto& frame : frames) {
        if (frame.starts_with("BINF ")) {
            const auto fields = split(frame, " ");
            profiles.emplace(fields.at(1), fields);
        }
    }
    for (const auto& [sid, type] : types) {
        has_field(profiles.at(sid), type);
    }
    has_field(profiles.at(registered.sid), "DE" + lock);
    hub.stop();
}

void public_role_policy(const Suite& suite) {
    Config config(suite.options, suite.database.config(), suite.key, false, "[roles]\nvip_permissions=users.kick,audit.read\n");
    config.enable_api();
    Hub hub(suite.options, config, true);
    for (const auto& [nick, seed, secure] : {std::tuple{"VipADC", 14U, false},
                                             {"OperatorADC", 15U, true}, {"OwnerADC", 16U, true}}) {
        Peer peer(hub, config, secure);
        peer.authenticate(nick, seed);
    }
    const auto roles = config.api().at("configuration").at("roles");
    std::vector<std::string> keys;
    std::map<std::string, Json> permissions;
    for (const auto& role : roles.at("catalog")) {
        const auto key = role.at("key").get<std::string>();
        keys.push_back(key);
        permissions.emplace(key, role.at("permissions"));
    }
    expect_equal(keys, std::vector<std::string>{"guest", "registered", "vip", "moderator", "operator", "administrator", "owner"});
    has_field(permissions.at("vip"), "users.kick");
    absent_field(permissions.at("operator"), "accounts.manage");
    has_field(permissions.at("owner"), "roles.manage");
    std::set<std::string> implemented;
    for (const auto& operation : roles.at("operations")) {
        expect_equal(operation.at("implemented"), true);
        implemented.insert(operation.at("key").get<std::string>());
    }
    for (const auto* operation : {"roles.manage", "users.ban", "users.mute", "audit.read", "configuration.manage", "hub.manage"}) {
        has_field(implemented, operation);
    }
    hub.stop();
}

std::string pick_prefix(const std::vector<std::string>& replies, std::string_view prefix) {
    const auto match = std::ranges::find_if(replies, [&](const auto& reply) { return reply.starts_with(prefix); });
    require(match != replies.end(), "Missing expected reply");
    return *match;
}

void direct(Peer& peer, const std::string& command, const std::string& wire = "EMSG", std::string flags = {}) {
    if (flags.empty()) {
        flags = " PM" + peer.sid;
    }
    peer.send(wire + " " + peer.sid + " " + peer.bot_sid + " " + replaced(command, " ", R"(\s)") + flags);
}
