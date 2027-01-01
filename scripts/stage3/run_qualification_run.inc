struct Options {
    Options(int argc, char** argv) {
        for (int i = 2; i < argc; i += 2) {
            require(i + 1 < argc && std::string_view(argv[i]).starts_with("--") &&
                    values.emplace(argv[i], argv[i + 1]).second, "Invalid Stage III command options");
        }
    }


    std::string optional(const char* key, std::string backup) {
        const auto found = values.find(key);
        return found == values.end() ? std::move(backup) : take(found);
    }

    std::string required(const char* key) {
        const auto found = values.find(key);
        require(found != values.end() && !found->second.empty(), "Missing Stage III command option");
        return take(found);
    }

    void done() const { require(values.empty(), "Unknown Stage III command option"); }

private:
    std::string take(std::map<std::string, std::string>::iterator found) {
        return std::move(values.extract(found).mapped());
    }

    std::map<std::string, std::string> values;
};

int run(std::string group, Options options) {
    require(cases().contains(group), "Unknown Stage III group");
    const auto sha = options.required("--sha");
    const auto image = options.required("--image");
    const auto output = fs::absolute(options.required("--output"));
    const auto build = fs::absolute(options.optional("--build", "build/stage3"));
    const auto binary = fs::absolute(options.optional("--binary", "build/stage3/dc24h"));
    const auto sudo_result = options.optional("--sudo-result", "unavailable");
    const auto parallel = options.optional("--parallel", "2");
    options.done();
    int jobs = 0;
    const auto parsed = std::from_chars(parallel.data(), parallel.data() + parallel.size(), jobs);
    require(parsed.ec == std::errc{} && parsed.ptr == parallel.data() + parallel.size() && jobs > 0,
            "Expected a positive build and CTest parallelism");
    require(image == "local" || ubuntu_image(image), "Unknown Stage III runner image");

    invalidate_credentials();
    Suite suite(std::move(group), output, sha, image);
    bool failed = false;
    try {
        const TestDirectory work("stage3-private");
        if (suite.group == "extended" || std::ranges::find(public_groups, suite.group) != public_groups.end()) {
            if (!public_authorized(suite.group, image, sha, environment) || hosted_image() != image) {
                throw Blocked("OWNER, runner, ref, approval or exact source SHA guard failed");
            }
            run_public(suite);
        } else if (suite.group == "offline") {
            offline(suite, build, work.path, parallel);
        } else if (suite.group == "sandbox") {
            sandbox(suite, sudo_result, work.path);
        } else {
            run_fixture(suite, image == "local" ? binary : verified_binary(suite, binary), work.path);
        }
    } catch (const std::exception&) {
        failed = true;
    }
    suite.finish(failed);
    std::cout << read_file(output / "summary.log");
    return suite.passed() ? 0 : 1;
}
