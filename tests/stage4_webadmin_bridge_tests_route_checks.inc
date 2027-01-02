void live_routes() {
    const Fixture fixture;
    const auto& [socket, token] = fixture.paths.live;
    write_private_file(token, live_token + '\n');
    const Upstream upstream(socket);
    for (const std::string probe : {"status", "users", "health", "ready"}) {
        fixture.expect("/api/v1/stage4/hub/" + probe, 200);
        check_request(upstream.seen().back(), "GET", "/api/v1/" + probe, live_token);
    }
    for (const auto& [suffix, body] : std::array{
        std::pair{"hublist/entry", std::string("action=add&slot=12&field=entry&value=")},
        std::pair{"hublist/limit", std::string("max_entries=12")},
        std::pair{"hub/language", "operation=hub.language.get&session_digest=" + owner},
        std::pair{"hub/messages", "operation=hub.messages.list&session_digest=" + owner},
        std::pair{"hub/welcome", "operation=hub.welcome.get&role=operator&session_digest=" + owner},
        std::pair{"hub/share-limits", std::string("scope=global&min_share=0&max_share=4096")},
        std::pair{"hub/user-limits", std::string("scope=guest&max_users=10")}}) {
        const auto route = std::string("/api/v1/stage4/") + suffix;
        fixture.expect(route, 200, "POST", {{"Content-Type", form_type}}, body);
        check_request(upstream.seen().back(), "POST", route, live_token);
        fixture.expect(route, 404);
    }
    fixture.expect("/api/v1/stage4/hub/status", 404, "POST");
    fixture.expect("/api/v1/stage4/hub/restart", 404);
    require(::chmod(token.c_str(), 0644) == 0, "Cannot set unsafe fixture token mode");
    fixture.expect("/api/v1/stage4/hub/status", 503);
    fixture.expect("/api/v1/status", 200);
    check_request(fixture.upstream.seen().back(), "GET", "/api/v1/status", auth_token);
}

void peer_and_credentials() {
    const Fixture fixture(::geteuid() + 1);
    require(fixture.request("GET", "/api/v1/status").status == 0, "Bridge accepted an unexpected Unix peer");
    require(fixture.upstream.seen().empty(), "Wrong Unix peer reached upstream");
    const auto refused = [&] {
        try {
            (void)checked_hub_credentials(fixture.paths.authority, ::geteuid());
        } catch (const std::exception&) {
            return true;
        }
        return false;
    };
    require(::chmod(fixture.token_file.c_str(), 0644) == 0, "Cannot set unsafe fixture token mode");
    require(refused(), "Bridge accepted an exposed token");
    fs::remove(fixture.token_file);
    fs::create_symlink(fixture.paths.authority.socket, fixture.token_file);
    require(refused(), "Bridge followed a token symlink");
}

std::string archive(const std::string& edition, long long epoch, std::string_view inner = {}) {
    const TestDirectory directory("dc24h-maxmind-archive");
    const auto name = edition + "_20261204";
    fs::create_directory(directory.path / name);
    const auto member = name + '/' + (inner.empty() ? edition : std::string(inner)) + ".mmdb";
    write_private_file(directory.path / member, dc24h::test::fixture_database(edition, static_cast<std::uint64_t>(epoch)));
    const auto output = directory.path / "fixture.tar.gz";
    const auto result = capture({"/usr/bin/tar", "-czf", output.string(), "-C", directory.path.string(), member});
    require(result.status == 0, result.err);
    return read_file(output);
}
