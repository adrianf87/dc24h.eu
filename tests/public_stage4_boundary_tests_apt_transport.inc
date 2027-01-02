std::vector<std::string> call_order(const Json& history) {
    std::vector<std::string> order;
    for (const auto& call : history) {
        order.push_back(call.at(0).get<std::string>());
    }
    return order;
}

std::pair<CapturedCommand, Json> run_hosted_apt(const fs::path& root, const fs::path& binary,
    const std::optional<std::string>& original, std::string_view codename, const Json& indexes,
    const Json& downloads = {0}) {
    AptFixture fixture(root, binary, codename);
    if (original) {
        write_private_file(fixture.source, *original);
    }
    auto [result, calls] = fixture.run(true, indexes, {0}, downloads);
    if (original) {
        require(read_file(fixture.source) == *original, "APT modified the runner's Ubuntu sources");
    } else {
        require(!fs::exists(fixture.source), "APT created a runner source file");
    }
    for (const auto& call : calls) {
        require(!fs::exists(call.at(1).get<std::string>()), "Temporary APT source was not cleaned up");
        const auto args = call.at(3).get<Arguments>();
        require(std::ranges::find(args, "Dir::Etc::sourceparts=-") != args.end(), "APT enabled other source files");
    }
    return {std::move(result), std::move(calls)};
}

void same_sources(const Json& calls, std::size_t selected_probe) {
    const auto& probe = calls.at(selected_probe);
    for (auto index = selected_probe + 1; index < calls.size(); ++index) {
        const auto& call = calls.at(index);
        require(probe.at(1) == call.at(1) && probe.at(2) == call.at(2), "APT selected inconsistent sources");
    }
}

void apt_uses_https(const fs::path& root, const fs::path& binary) {
    const std::string original =
        "Types: deb\nURIs: mirror+file:/etc/apt/apt-mirrors.txt http://us-east-1.ec2.archive.ubuntu.com/ubuntu/\n"
        "Suites: noble noble-updates\nComponents: main universe\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n"
        "\nTypes: deb\nURIs: http://security.ubuntu.com/ubuntu\nSuites: noble-security\n"
        "Components: main\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n";
    const auto [result, calls] = run_hosted_apt(root, binary, original, "noble", {"Packages"}, {100, 0});
    result.expect(0);
    require(call_order(calls) == Arguments{"indextargets", "update", "download", "download", "install"},
            "Unexpected hosted APT order");
    same_sources(calls, 0);
    const auto update = calls.at(1).at(3).get<Arguments>();
    require(std::ranges::find(update, "APT::Update::Error-Mode=any") != update.end(), "APT update can use stale indexes");
    for (auto index = std::size_t{2}; index < calls.size(); ++index) {
        const auto args = calls.at(index).at(3).get<Arguments>();
        require(std::ranges::find(args, "APT::Update::Error-Mode=any") == args.end(), "Unexpected APT install option");
    }

    auto expected = original;
    replace_all(expected, "mirror+file:/etc/apt/apt-mirrors.txt", "https://archive.ubuntu.com/ubuntu/");
    replace_all(expected, "http://us-east-1.ec2.archive.ubuntu.com/ubuntu/", "https://archive.ubuntu.com/ubuntu/");
    replace_all(expected, "http://security.ubuntu.com/ubuntu", "https://security.ubuntu.com/ubuntu/");
    require(calls.at(1).at(2) == expected, "APT did not normalize the runner URLs to HTTPS");
}
