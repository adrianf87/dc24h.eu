Arguments problems(const std::string& text) {
    Arguments errors;
    if (text.starts_with("\xef\xbb\xbf") || text.find("\xef\xbf\xbd") != text.npos) {
        errors.push_back("encoding");
    }
    auto parsed = parse_unit(text);
    const auto check = [](const Settings& section, const std::string& key, const std::string& expected) {
        const auto item = section.find(key);
        return item != section.end() && item->second == expected;
    };
    for (const auto& [key, expected] : required) {
        if (!check(parsed["Service"], key, expected)) {
            errors.push_back(key);
        }
    }
    const auto& unit = parsed["Unit"];
    if (!check(unit, "StartLimitIntervalSec", "60") || !check(unit, "StartLimitBurst", "5")) {
        errors.push_back("start limit");
    }
    if (!check(unit, "Conflicts", "dc24h-twilight.service") ||
        !check(unit, "After", "dc24h-twilight.service network-online.target") ||
        !check(unit, "AssertPathExists", "/etc/dc24h/dc24h-unit-migration-approved")) {
        errors.push_back("old/new systemd migration guard");
    }
    if (!check(parsed["Install"], "WantedBy", "multi-user.target")) {
        errors.push_back("install target");
    }
    for (const auto* phrase : forbidden) {
        if (text.find(phrase) != text.npos) {
            errors.emplace_back(phrase);
        }
    }
    return errors;
}

std::string checked_capture(const Arguments& args, std::chrono::milliseconds timeout = 15s) {
    const auto result = capture(args, timeout);
    require(result.status == 0, args.front() + " failed: " + result.out + result.err);
    return result.out;
}

bool live_systemd() {
    const auto result = capture({"/usr/bin/systemctl", "show", "-p", "Version", "--value"}, 15s);
    return result.status == 0 && !trim(result.out).empty();
}

std::optional<Arguments> host_prefix() {
    if (env_is("GITHUB_ACTIONS", "true") && env_is("RUNNER_ENVIRONMENT", "github-hosted") &&
        os_release_value("ID") == "ubuntu" && ::access("/usr/bin/sudo", X_OK) == 0) {
        const auto result = capture({"/usr/bin/sudo", "-n", "id", "-u"}, 10s);
        if (result.status == 0 && trim(result.out) == "0") {
            return Arguments{"/usr/bin/sudo", "-n", "--"};
        }
    }
    if (::geteuid() == 0 && !env_is("GITHUB_ACTIONS", "true")) {
        return Arguments{};
    }
    return std::nullopt;
}

void check_absent(const Arguments& prefix, const fs::path& path, const auto& invoke) {
    const auto result = invoke(append(prefix, {"/usr/bin/find", path.parent_path().string(), "-mindepth", "1",
        "-maxdepth", "1", "-name", path.filename().string(), "-print", "-quit"}));
    require(result.status == 0, "Could not verify fixture path " + path.string() + ": " + result.err);
    require(result.out.empty(), "Unexpected fixture path " + path.string());
}

void protected_path_regression() {
    const fs::path path = "/root/dc24h-write-test";
    const Arguments sudo{"/usr/bin/sudo", "-n", "--"};
    const Arguments expected{"/usr/bin/sudo", "-n", "--", "/usr/bin/find", "/root", "-mindepth", "1", "-maxdepth",
                             "1", "-name", "dc24h-write-test", "-print", "-quit"};
    const auto run = [&](CapturedCommand reply) {
        check_absent(sudo, path, [&](const Arguments& args) {
            require(args == expected, "Unexpected privileged path check");
            return reply;
        });
    };
    run({0, "", ""});
    for (const auto& [response, error] : std::array{
        std::pair{CapturedCommand{0, path.string() + '\n', ""}, "Unexpected fixture path"},
        std::pair{CapturedCommand{1, "", "Permission denied"}, "Permission denied"}}) {
        try {
            run(response);
            throw std::runtime_error("Expected a fixture path check failure");
        } catch (const std::runtime_error& failure) {
            contains(failure.what(), error);
        }
    }
}

void shipped_unit(const std::string& text) {
    const auto errors = problems(text);
    require(errors.empty(), errors.empty() ? "" : errors.front());
    require(!problems(replace(text, "User=dc24h", "User=root")).empty(), "Root unit was accepted");
    for (const auto* guard : {"Conflicts=dc24h-twilight.service",
                             "AssertPathExists=/etc/dc24h/dc24h-unit-migration-approved"}) {
        const auto weakened = problems(replace(text, guard, ""));
        require(std::find(weakened.begin(), weakened.end(), "old/new systemd migration guard") != weakened.end(),
                "A weakened migration guard was accepted");
    }
}

void offline_sysusers(const std::string& binary, const std::string& text, const fs::path& spec,
                      const Arguments& verifier_prefix) {
    const TestDirectory directory("dc24h-systemd");
    const auto unit = directory.path / "dc24h.service";
    const auto private_etc = directory.path / "root/etc";
    const auto fixture = replace(text, "ExecStart=/usr/local/bin/dc24h ", "ExecStart=" + binary + ' ');
    contains(fixture, "--config /etc/dc24h/dc24h.ini");
    write_private_file(unit, fixture);
    const auto verified = capture(append(verifier_prefix,
        {"/usr/bin/systemd-analyze", "--man=no", "--generators=no", "verify", unit.string()}), 15s);
    require(verified.status == 0, verified.err);
    excludes(verified.err, "Failed");

    fs::create_directories(private_etc);
    const auto before = read_file("/etc/passwd");
    require(before.find("\ndc24h:") == before.npos && !before.starts_with("dc24h:"), "Fixture host already has dc24h user");
    require(!fs::exists("/etc/systemd/system/dc24h.service") && !fs::exists("/etc/systemd/system/dc24h-twilight.service"),
            "Fixture host already has a dc24h unit");
    fs::copy_file("/etc/passwd", private_etc / "passwd");
    fs::copy_file("/etc/group", private_etc / "group");
    require(trim(read_file(spec)).ends_with("u dc24h - \"dc24h hub\" /var/lib/dc24h /usr/sbin/nologin"),
            "Unexpected shipped sysusers declaration");
    checked_capture({"/usr/bin/systemd-sysusers", "--root=" + private_etc.parent_path().string(), spec.string()});
    const auto after = read_file(private_etc / "passwd");
    require(std::regex_search(after, std::regex(R"((^|\n)dc24h:[^:\n]*:[1-9][0-9]*:[^:\n]*:[^:\n]*:/var/lib/dc24h:[^:\n]*nologin(\n|$))")),
            "Private sysusers account is missing or unsafe");
    require(read_file("/etc/passwd") == before, "System passwd changed during private sysusers provisioning");
}

struct Cleanup {
    std::function<void()> operation;
    ~Cleanup() {
        try {
            operation();
        } catch (const std::exception& error) {
            std::cerr << "Systemd cleanup failed: " << error.what() << '\n';
        }
    }
};
