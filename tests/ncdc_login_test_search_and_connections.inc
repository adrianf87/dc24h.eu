void LoginScenario::index_share() {
    const auto share = directory_.path / "shared";
    const auto subdirectory = share / directory_probe;
    fs::create_directories(subdirectory);
    const auto file = share / "FeatureRoutingProbe.txt";
    const auto nested_file = subdirectory / "sample.txt";
    write_private_file(file, "Feature routing interoperability probe.\n");
    write_private_file(nested_file, directory_sample);
    ncdc_.command("/share FeatureShare " + share.string());
    const auto database = directory_.path / "session/db.sqlite3";
    ncdc_.wait([&] { return share_indexed(database, file) && share_indexed(database, nested_file); },
               10s, "ncdc did not index its share");
    // Trigger an INF delta immediately instead of waiting for the share timer.
    ncdc_.command("/hset description dc24hFeatureIndexReady");
    for (unsigned index = 0; index < 12; ++index) {
        const auto delta = read();
        require(delta.starts_with("BINF " + replacement_sid_ + ' '), "Unexpected INF during share indexing");
        if (delta.find("DEdc24hFeatureIndexReady") != delta.npos) {
            return;
        }
    }
    throw std::runtime_error("ncdc did not publish the indexed share update");
}

void LoginScenario::search() {
    if (options_.has("--search-security")) {
        ncdc_.command("/search -hub SecurityDeniedSecret");
        ncdc_.input("\x1b" "2");
        ncdc_.expect_text("Search operation not permitted");
        echo(presence("DESecurityDeniedFence"));
        ncdc_.command("/say SecurityRecoveryProbe");
        const auto recovered = read();
        require(recovered.starts_with("BMSG " + replacement_sid_ + ' '), "Client could not chat after search denial");
        contains(recovered, "SecurityRecoveryProbe");
        return;
    }
    const auto before = hub_.status()["network"]["adc_frames"].get<unsigned>();
    const bool tth = options_.has("--tth");
    ncdc_.command(tth ? "/search -hub -tth " + test_tth : "/search -hub -ge 1K -t archive SearchCoreSecret");
    snapshot([&](const Json& status) { return status["network"]["adc_frames"] > before; });
    ncdc_.expect_text(tth ? test_tth : "SearchCoreSecret");
    const auto routed = read();
    require(routed.starts_with("BSCH " + replacement_sid_ + ' ') || routed.starts_with("FSCH " + replacement_sid_ + ' '),
            "Observer did not receive ncdc search");
    require(field(routed, "KY").empty(), "Observer without SUDP received an SUDP key");
    if (tth) {
        require(field(routed, "TR") == test_tth, "Observer received a different ncdc TTH");
        require(!std::regex_search(routed, std::regex(" (?:AN|NO|EX|GE|LE|EQ|TY)")),
                "Observer received extra criteria in a hash-only ncdc search");
    } else {
        require(field(routed, "AN") == "SearchCoreSecret" && field(routed, "GE") == "1024",
                "Observer received different ncdc search terms or minimum size");
        require(std::regex_search(routed, std::regex(" EX(?:7z|7Z|zip|ZIP)")),
                "Observer did not receive the ncdc archive extension filter");
    }
    if (options_.features()) {
        const auto token = field(routed, "TO");
        const auto result = incoming("DRES") + "FN/ResultProbe/SearchCoreSecretNcdcResultProbe.zip SI2048 SL1 TR" +
                            test_tth + (token.empty() ? "" : " TO" + token);
        observer_->send(result);
        ncdc_.expect_text("NcdcResultProbe.zip");
        if (options_.encrypted()) {
            excludes(proxy_.captured(false), "NcdcResultProbe");
        } else {
            capture_contains(false, result + '\n');
        }
    }
    ncdc_.input("\x1b" "2"); // Return to the hub tab from the search results.
    excludes(ncdc_.screen(), "Search routing not implemented");
    if (!options_.encrypted() && routed.starts_with("BSCH ")) {
        capture_contains(false, routed + '\n');
    }
    const auto wire = proxy_.captured(true);
    if (options_.encrypted()) {
        expect_private_values_absent(wire, {"SearchCoreSecret", test_tth});
    } else {
        const std::regex frame("[BF]SCH " + replacement_sid_ + R"( [^\n]*\n)");
        std::smatch found;
        require(std::regex_search(wire, found, frame), "ncdc did not emit a search frame");
        require(found.str() == routed + '\n', "Observer received a changed ncdc search frame");
    }
    if (options_.features()) {
        feature_search();
    }
    if (options_.has("--active-passive")) {
        active_passive_search();
    }
}

void LoginScenario::feature_search() {
    const auto public_features = field(replacement_join_, "SU");
    require(feature(public_features, "ADC0") && !feature(public_features, "TCP4"), "ncdc was not passive");
    const auto query = [&](std::string_view selector, std::string_view token) {
        return "FSCH " + observer_->sid + ' ' + std::string(selector) +
            " ANFeatureRoutingProbe EXtxt TO" + std::string(token);
    };
    const auto expect_result = [&](std::string_view selector, std::string_view token) {
        const auto frame = query(selector, token);
        observer_->send(frame);
        const auto result = read();
        require(result.starts_with(outgoing("DRES")), "ncdc did not reply to a routed feature search");
        contains(result, "/FeatureShare/FeatureRoutingProbe.txt");
        require(field(result, "TO") == token, "Feature result token changed");
        require(std::regex_match(field(result, "TR"), tiger_id), "Invalid feature result TTH");
        if (options_.encrypted()) {
            excludes(proxy_.captured(true), "FeatureRoutingProbe");
            excludes(proxy_.captured(false), "FeatureRoutingProbe");
        } else {
            capture_contains(true, result + '\n');
            capture_contains(false, frame + '\n');
        }
    };
    expect_result("-TCP4", "FeatureRoutingProbeToken");

    if (options_.has("--feature")) {
        const auto directory_token = escape_adc("FeatureDirectoryProbe opaque token");
        observer_->send("FSCH " + observer_->sid + " -TCP4 ANFeatureDirectoryProbe TY2 TO" + directory_token);
        const auto directory_result = read();
        require(directory_result.starts_with(outgoing("DRES")), "ncdc did not send a directory result");
        require(field(directory_result, "FN") == "/FeatureShare/" + escape_adc(directory_probe) + '/' &&
                number(field(directory_result, "SI")) == directory_sample.size() &&
                field(directory_result, "TO") == directory_token && field(directory_result, "TR").empty(),
                "Directory result lost its name, size or token, or contained a file TTH");
        (void)number(field(directory_result, "SL"));
        if (options_.encrypted()) {
            excludes(proxy_.captured(true), "FeatureDirectoryProbe");
            excludes(proxy_.captured(false), "FeatureDirectoryProbe");
        } else {
            capture_contains(true, directory_result + '\n');
        }

        (void)activate();
        const auto before = hub_.status().at("search").at("statistics");
        constexpr std::string_view token = "FeatureRoutingProbeActive";
        const auto excluded = query("-TCP4", token);
        observer_->send(excluded);
        echo(presence("SU"));
        const auto after = snapshot([&](const Json& status) {
            return status.at("search").at("statistics").at("queries_routed") ==
                before.at("queries_routed").get<std::uint64_t>() + 1;
        }).at("search").at("statistics");
        require(after.at("query_queued") == before.at("query_queued") &&
                after.at("tracked_searches") == before.at("tracked_searches"),
                "The negative selector queued a search after ncdc advertised TCP4");

        expect_result("+TCP4", token);
        if (!options_.encrypted()) {
            excludes(proxy_.captured(false), excluded + '\n');
        }
    }
    echo(presence("DEFeatureRoutingFence"));
}

void LoginScenario::active_passive_search() {
    const auto receiver = reserve_active_port(SOCK_DGRAM);
    set_socket_timeout(receiver.reservation, 3s);
    const auto port = std::to_string(receiver.number);
    observer_->send(presence("SUUDP4 I40.0.0.0 U4" + port));
    expect(presence("SUUDP4 I4127.0.0.1 U4" + port));
    const auto query = "FSCH " + observer_->sid + " -UDP4 ANFeatureRoutingProbe EXtxt TO";
    const auto expect_udp = [&](const std::string& token) {
        observer_->send(query + token);
        std::array<char, 16384> packet{};
        const auto received = ::recv(receiver.reservation.get(), packet.data(), packet.size(), 0);
        require(received > 0, "Passive ncdc did not send a UDP result");
        const std::string result(packet.data(), static_cast<std::size_t>(received));
        require(result.starts_with("URES " + cid_ + ' '), "Unexpected UDP result sender");
        require(field(result, "TO") == token, "Unexpected UDP result token");
        contains(result, "/FeatureShare/FeatureRoutingProbe.txt");
        require(std::regex_search(result, std::regex(R"( TR[A-Z2-7]{39}(?: |\n))")), "Invalid UDP result TTH");
    };
    const auto expect_hub = [&](const std::string& token) {
        observer_->send(query + token);
        const auto fallback = read();
        require(fallback.starts_with(outgoing("DRES")), "Passive ncdc did not fall back to hub delivery");
        require(field(fallback, "TO") == token, "Unexpected hub result token");
    };
    expect_udp("ActivePassiveUdpToken");
    echo(presence("DEActivePassiveUdpFence"));
    observer_->send(presence("I4"));
    const auto canceled = read();
    expect_hub("ActivePassiveAddressCanceledToken");
    require(canceled == presence("I4 U40"), "The address cancellation did not disable public UDP");
    observer_->send(presence("I40.0.0.0"));
    expect(presence("I4127.0.0.1 U4" + port));
    expect_udp("ActivePassiveAddressRestoredToken");
    echo(presence("U40"));
    expect_hub("ActivePassiveHubToken");

    ncdc_.command("/set sudp_policy disabled");
    const auto udp_port = activate().second;
    ncdc_.command("/search -hub -ge 1K -t archive ActivePassiveNcdcSecret");
    const auto actual = read();
    contains(actual, "ANActivePassiveNcdcSecret");
    const auto token = field(actual, "TO");
    require(!token.empty(), "Active ncdc query omitted its token");
    const auto reply = "URES " + adc_identity(99).cid +
                       " FN/ActivePassiveNcdcSecretUdpProbe.zip SI2048 SL1 TR" + test_tth + " TO" + token + '\n';
    const auto destination = ipv4_loopback_endpoint(udp_port);
    require(::sendto(receiver.reservation.get(), reply.data(), reply.size(), 0,
                     reinterpret_cast<const sockaddr*>(&destination), sizeof(destination)) ==
            static_cast<ssize_t>(reply.size()), "Cannot send result to active ncdc UDP port");
    ncdc_.expect_text("ActivePassiveNcdcSecretUdpProbe.zip");
    ncdc_.input("\x1b" "2");
    excludes(proxy_.captured(false), "ActivePassiveNcdcSecretUdpProbe");
}

std::pair<unsigned, unsigned> LoginScenario::activate() {
    const auto tcp = reserve_active_port(SOCK_STREAM, options_.has("--port-scope-conflict"));
    const auto udp = reserve_active_port(SOCK_DGRAM, options_.has("--port-scope-conflict"));
    ncdc_.input("/hset local_address 127.0.0.1\r/hset active_ip 127.0.0.1\r/hset active_port " +
                std::to_string(tcp.number) + "\r/hset active_udp_port " + std::to_string(udp.number) + "\r/hset active true\r");
    std::map<std::string, std::string> advertised;
    for (unsigned index = 0; index < 12; ++index) {
        const auto delta = words(read());
        require(delta.size() >= 3 && delta[0] == "BINF" && delta[1] == replacement_sid_,
                "Unexpected ncdc frame while activating reserved ports");
        for (auto part = delta.begin() + 2; part != delta.end(); ++part) {
            advertised[part->substr(0, 2)] = part->substr(2);
        }
        const auto& declared = advertised["SU"];
        if (feature(declared, "TCP4") && feature(declared, "UDP4") && advertised["I4"] == "127.0.0.1" &&
            advertised["U4"] == std::to_string(udp.number)) {
            return {tcp.number, udp.number};
        }
    }
    throw std::runtime_error("ncdc did not publish its reserved active endpoints");
}

TlsContext LoginScenario::peer_context(bool server) const {
    return ncdc_tls_context(server, hub_.cert(), hub_.key(), directory_.path / "session/cert/client.crt");
}

void LoginScenario::receive_ctm(const std::string& token, unsigned port, bool expect_get) {
    auto context = options_.peer_tls() ? peer_context(false) : TlsContext(nullptr, SSL_CTX_free);
    NcdcPeerStream peer(connect_ipv4_loopback(port), options_.peer_tls() ? &context : nullptr);
    peer.write("CSUP ADBASE ADTIGR\n");
    require(peer.line().starts_with("CSUP "), "Active ncdc peer omitted CSUP");
    peer.write("CINF ID" + adc_identity(99).cid + " TO" + token + '\n');
    const auto inf = peer.line();
    require(inf.starts_with("CINF "), "Active ncdc peer omitted CINF");
    if (expect_get) {
        contains(inf, "ID" + cid_);
        require(peer.line().starts_with("CGET "), "Active ncdc did not request the file list");
    }
}

void LoginScenario::passive_request() {
    ncdc_.input("/open dc24h_login\r/browse ListObserver\r");
    const auto request = read();
    const auto parts = words(request);
    require(request.starts_with(outgoing("DRCM")) && parts.size() == 5 && parts[3] == protocol_ && !parts[4].empty(),
            "Invalid passive ncdc reverse-connect request");
    const auto listener = listen_loopback();
    observer_->send(incoming("DCTM") + protocol_ + ' ' + std::to_string(ipv4_socket_port(listener)) + ' ' + parts[4]);
    auto context = options_.peer_tls() ? peer_context(true) : TlsContext(nullptr, SSL_CTX_free);
    NcdcPeerStream peer(accept_loopback(listener), options_.peer_tls() ? &context : nullptr, true);
    require(peer.line().starts_with("CSUP "), "Passive ncdc peer omitted CSUP");
    peer.write("CSUP ADBASE ADTIGR\n");
    auto inf = peer.line();
    // An initiating ncdc can send the hub referrer before the peer identity.
    for (unsigned index = 0; index < 4 && !inf.starts_with("CINF "); ++index) {
        require(inf.starts_with("CSTA 000 "), "Unexpected passive ncdc peer frame");
        inf = peer.line();
    }
    require(inf.starts_with("CINF "), "Passive ncdc peer omitted CINF");
    contains(inf, "ID" + cid_);
    contains(inf, "TO" + parts[4]);
    peer.write("CINF ID" + adc_identity(99).cid + '\n');
    require(peer.line().starts_with("CGET "), "Passive ncdc did not request the file list");
}

void LoginScenario::reverse_connections() {
    passive_request();
    if (options_.has("--terminal-pressure")) {
        ncdc_.fill_output();
        ncdc_.command("/help");
        std::this_thread::sleep_for(200ms); // Let the client start its blocked redraw.
    }
    const auto port = activate().first;
    echo(presence(options_.peer_tls() ? "SUADCS" : "SU"));
    std::string token = "RcmNcdcIncomingPrivate";
    if (options_.has("--transfer-tokens")) {
        std::string decoded = R"( TokenNcdcPrivate Żółw \😀 )";
        decoded.resize(127, 'T');
        decoded += ' ';
        require(decoded.size() == 128, "Invalid boundary token size");
        token = escape_adc(decoded);
    }
    observer_->send(incoming("DRCM") + protocol_ + ' ' + token);
    const auto reply = read();
    const auto parts = words(reply);
    require(reply.starts_with(outgoing("DCTM") + protocol_ + ' ') && parts.size() == 6 &&
            number(parts[4]) == port && parts[5] == token, "ncdc changed the requested RCM endpoint or token");
    receive_ctm(token, port);
    echo("BMSG " + observer_->sid + " RcmNcdcHandshakeRecovery");
    ncdc_.expect_text("RcmNcdcHandshakeRecovery");
    excludes(hub_.log(), token);
    if (options_.has("--transfer-tokens")) {
        echo(presence(options_.peer_tls() ? "SUTCP4,ADCS" : "SUTCP4"));
        observer_->send(incoming("DCTM") + "future/1.0 1515 " + token);
        expect(outgoing("DSTA") + R"(141 Unknown\sprotocol PRfuture/1.0 TO)" + token);
        excludes(hub_.log(), "TokenNcdcPrivate");
    }
}

void LoginScenario::capabilities() {
    ncdc_.command("/hset active false");
    bool passive = false;
    for (unsigned index = 0; index < 12; ++index) {
        const auto delta = read();
        require(delta.starts_with("BINF " + replacement_sid_ + ' '), "Unexpected ncdc capability delta");
        const auto parts = words(delta);
        const auto declared = std::find_if(parts.begin() + 2, parts.end(), [](const auto& value) {
            return value.starts_with("SU");
        });
        if (declared != parts.end() && !feature(declared->substr(2), "TCP4")) {
            passive = true;
            break;
        }
    }
    require(passive, "ncdc did not cancel its TCP4 declaration");
    const auto request = incoming("DRCM") + protocol_ + " CapabilityNcdcPrivate";
    observer_->send(request);
    expect(R"(ISTA 100 RCM\srequires\spassive\ssender\sand\sactive\srecipient FCDRCM)");
    const auto port = activate().first;
    observer_->send(request);
    expect(outgoing("DCTM") + protocol_ + ' ' + std::to_string(port) + " CapabilityNcdcPrivate");
    receive_ctm("CapabilityNcdcPrivate", port);
    echo("BMSG " + observer_->sid + " CapabilityNcdcRecovery");
    ncdc_.expect_text("CapabilityNcdcRecovery");
    excludes(hub_.log(), "CapabilityNcdcPrivate");
}
