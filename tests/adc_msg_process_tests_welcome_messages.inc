void welcome_order_and_reconnect(const std::string& binary, const std::string& openssl) {
    Hub hub(binary, openssl, {}, true);
    auto watcher = hub.peer(false);
    watcher.login("SystemObserver", 1);
    constexpr std::string_view expected = R"(IMSG Welcome\sSystemUser\sto\sdc24h.eu)";
    for (const bool encrypted : {false, true}) {
        auto peer = hub.peer(encrypted);
        peer.handshake(true);
        peer.send(peer.identity("SystemUser", adc_identity(2)));
        const auto roster = peer.read_roster();
        for (std::size_t i = 1; i < roster.size(); ++i) {
            require(roster[i].starts_with("BINF "), "Welcome interrupted the roster");
        }
        require(peer.read_welcome("SystemUser").front() == expected, "Invalid system welcome");
        expect_prefix(watcher, "BINF " + peer.sid + ' ');
        const auto fence = "BMSG " + peer.sid + " SystemFence";
        peer.send(fence);
        expect_line(peer, fence);
        expect_line(watcher, fence);

        peer.send("IMSG SystemSpoofSecret PM" + peer.sid + " ME1");
        const auto terminal = peer.drain_until_closed();
        require(terminal.starts_with("ISTA 240 "), "Hub accepted a client-origin IMSG");
        check_welcome_privacy(terminal);
        expect_line(watcher, "IQUI " + peer.sid);

        std::string replacement_sid;
        {
            auto replacement = hub.peer(encrypted);
            const auto frames = replacement.login("SystemUser", 2);
            require(frames[frames.size() - 5] == expected && std::count(frames.begin(), frames.end(), expected) == 1,
                    "Expected one welcome after reconnecting");
            require(peer.sid != replacement.sid, "Reconnect reused the old SID");
            replacement_sid = replacement.sid;
            expect_prefix(watcher, "BINF " + replacement_sid + ' ');
        }
        expect_line(watcher, "IQUI " + replacement_sid);
    }
    check_welcome_privacy(hub.status().dump());
    check_welcome_privacy(hub.stop());
}

void welcome_hub_name_and_share(const std::string& binary, const std::string& openssl) {
    constexpr std::string_view hub_name = "Europe Północ";
    Hub hub(binary, openssl, "[hub]\nname=" + std::string(hub_name) + '\n');
    auto first = hub.peer(false);
    auto frames = first.login("FirstShare", 1, {.hub_name = hub_name, .share = 512});
    require(frames.front().find(R"( NIEurope\sPółnoc )") != std::string::npos, "Hub INF lacks the configured name");
    require(frames[frames.size() - 2] == R"(IMSG Users:\s1)" && frames.back() == R"(IMSG Share:\s512\sB)",
            "Unexpected summary for the first peer");
    first.send("BMSG " + first.sid + R"( !hubinfo\ssession)");
    const auto adc_session = first.bot_reply();
    require(adc_session.starts_with(R"(Username:\sFirstShare\nRole:\sguest\nConnection\sprotocol:\sADC\nHub\sTLS:\sNo\n)"),
            "Missing ADC session details");
    require(adc_session.ends_with(R"(Declared\sfiles:\sNo\sdata\nDeclared\sslots:\sNo\sdata)"),
            "Unexpected undeclared session values");

    std::this_thread::sleep_for(1100ms);
    std::string second_sid;
    {
        auto second = hub.peer(true);
        frames = second.login("SecondShare", 2, {.fragmented = true, .hub_name = hub_name, .share = 1536});
        require(frames[frames.size() - 3] != R"(IMSG Uptime:\s0\sseconds)", "Hub uptime did not advance");
        require(frames[frames.size() - 2] == R"(IMSG Users:\s2)" && frames.back() == R"(IMSG Share:\s2.00\sKiB)",
                "Unexpected summary after the second peer joined");
        second_sid = second.sid;
        expect_prefix(first, "BINF " + second_sid + ' ');
        second.send("DMSG " + second.sid + ' ' + second.bot_sid() + R"( !hubinfo\ssession)");
        const auto adcs_session = second.bot_reply();
        require(adcs_session.starts_with(R"(Username:\sSecondShare\nRole:\sguest\nConnection\sprotocol:\sADCS\nHub\sTLS:\sTLSv)"),
                "Missing ADCS session details");
        require(adcs_session.find(R"(\nSession\sduration:\s)") != std::string::npos, "Missing session duration");
        require(!first.has_buffered_input() && !first.input_ready(80ms), "Session details reached another connection");
        const auto update = "BINF " + first.sid + " SS2048";
        first.send(update);
        expect_line(first, update);
        expect_line(second, update);
        const auto files = "BINF " + first.sid + " SF7";
        first.send(files);
        expect_line(first, files);
        expect_line(second, files);
    }
    expect_line(first, "IQUI " + second_sid);
    first.send("BMSG " + first.sid + R"( !hubinfo\speaks)");
    require(first.bot_reply() ==
        R"(Online\susers:\s1\nPeak\sonline\susers:\s2\nShare:\s2.00\sKiB\nPeak\sshare:\s3.50\sKiB\nTotal\sdeclared\sfiles:\s7)",
        "Current share or per-instance records did not follow connection changes");

    auto third = hub.peer(false);
    frames = third.login("ThirdShare", 3, {.hub_name = hub_name, .share = 1024});
    require(frames[frames.size() - 2] == R"(IMSG Users:\s2)" && frames.back() == R"(IMSG Share:\s3.00\sKiB)",
            "Unexpected summary after share update and disconnect");
    third.send("DMSG " + third.sid + ' ' + third.bot_sid() + " !hubinfo");
    require(third.bot_reply().starts_with(R"(Hub:\sEurope\sPółnoc)"), "Unexpected hub bot reply");
    hub.stop();
}
