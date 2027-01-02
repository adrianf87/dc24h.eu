Options options(std::span<char*> arguments) {
    Options result;
    Args positional;
    bool scheme_seen = false;
    for (std::size_t index = 0; index < arguments.size(); ++index) {
        const std::string_view argument = arguments[index];
        const auto value = [&] {
            if (++index >= arguments.size() || std::string_view(arguments[index]).starts_with("--")) {
                throw std::invalid_argument(usage);
            }
            return std::string(arguments[index]);
        };
        if (argument == "--source" && result.source.empty()) {
            result.source = value();
        } else if (argument == "--manifest-out" && result.manifest.empty()) {
            result.manifest = value();
        } else if (argument == "--hub-home" && !result.hub_home) {
            result.hub_home = value();
        } else if (argument == "--scheme" && !scheme_seen) {
            result.scheme = value();
            scheme_seen = true;
        } else if (argument == "--prepared" && !result.prepared) {
            result.prepared = true;
        } else if (argument.starts_with("--")) {
            throw std::invalid_argument(usage);
        } else {
            positional.emplace_back(argument);
        }
    }
    const auto custom = positional.size() == 7;
    if (::geteuid() != 0 || result.source.empty() || (positional.size() != 3 && !custom) ||
        (result.scheme != "https" && !(result.scheme == "http" && custom))) {
        throw std::invalid_argument(usage);
    }
    result.source = fs::canonical(result.source);
    result.node = fs::canonical(positional[0]) / "bin/node";
    result.build = fs::canonical(positional[1]);
    result.port = positional[2];
    if (custom) {
        std::copy(positional.begin() + 3, positional.end(), result.endpoints.begin());
    }
    return result;
}

class CommandError : public std::runtime_error {
public:
    CommandError(const std::string& command, int result)
        : std::runtime_error(command + " failed with exit status " + std::to_string(result)), status(result) {}
    int status;
};

class SpawnActions {
public:
    SpawnActions() {
        if (::posix_spawn_file_actions_init(&value) != 0) {
            throw std::runtime_error("Cannot initialize installer command");
        }
    }
    ~SpawnActions() { ::posix_spawn_file_actions_destroy(&value); }
    SpawnActions(const SpawnActions&) = delete;
    SpawnActions& operator=(const SpawnActions&) = delete;
    posix_spawn_file_actions_t value{};
};

void run(Args command, const fs::path& cwd = {}, std::string_view input = {}) {
    SpawnActions actions;
    const auto close = [](std::FILE* file) { (void)std::fclose(file); };
    std::unique_ptr<std::FILE, decltype(close)> data(nullptr, close);
    if (!input.empty()) {
        data.reset(std::tmpfile());
        if (!data || std::fwrite(input.data(), 1, input.size(), data.get()) != input.size() ||
            std::fflush(data.get()) != 0 || std::fseek(data.get(), 0, SEEK_SET) != 0 ||
            ::posix_spawn_file_actions_adddup2(&actions.value, ::fileno(data.get()), STDIN_FILENO) != 0 ||
            ::posix_spawn_file_actions_addclose(&actions.value, ::fileno(data.get())) != 0) {
            throw std::runtime_error("Cannot prepare installer command input");
        }
    }
    if (!cwd.empty() && ::posix_spawn_file_actions_addchdir_np(&actions.value, cwd.c_str()) != 0) {
        throw std::runtime_error("Cannot set installer command working directory");
    }
    std::vector<char*> argv;
    for (auto& argument : command) {
        argv.push_back(argument.data());
    }
    argv.push_back(nullptr);
    pid_t pid{};
    const auto error = ::posix_spawnp(&pid, argv.front(), &actions.value, nullptr, argv.data(), environ);
    if (error != 0) {
        throw std::system_error(error, std::generic_category(), command.front());
    }
    int status{};
    pid_t waited{};
    do {
        waited = ::waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited != pid) {
        throw std::runtime_error("Cannot wait for " + command.front());
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        throw CommandError(command.front(), WIFSIGNALED(status) ? 128 + WTERMSIG(status) : WEXITSTATUS(status));
    }
}

void apache_site(const Options& config, std::string mode) {
    Args command{config.node, "--input-type=module", "-", config.source, config.port, std::move(mode)};
    command.insert(command.end(), config.endpoints.begin(), config.endpoints.end());
    command.push_back(config.scheme);
    run(std::move(command), {}, apache_site_js);
}

void check_units() {
    for (const auto& unit : installation_units()) {
        const auto state = operations::command({"systemctl", "show", "-p", "ActiveState", "--value", unit});
        if (!state) {
            throw std::invalid_argument("Cannot read the state of " + unit);
        }
        if (*state != "inactive") {
            throw std::invalid_argument("Stop " + unit + " before installing replacement programs");
        }
    }
    check_remote_gateway_stopped();
}

bool env_equals(const char* key, std::string_view value) {
    const auto* supplied = std::getenv(key);
    return supplied && supplied == value;
}

const fs::path& apparmor_policy() {
    static const fs::path policy("/etc/apparmor.d/local/usr.bin.msmtp");
    return policy;
}

bool includes_line(const fs::path& path, const std::string& expected) {
    std::ifstream input(path);
    for (std::string line; std::getline(input, line);) {
        if (line == expected) {
            return true;
        }
    }
    return false;
}

void configure_msmtp_apparmor(const std::string& rule) {
    std::cout << "Stage IV: reviewing optional msmtp AppArmor profile\n";
    if (env_equals("GITHUB_ACTIONS", "true") && env_equals("RUNNER_ENVIRONMENT", "github-hosted")) {
        std::cout << "Stage IV: hosted CI: no host AppArmor policy changes\n";
        return;
    }
    if (!fs::is_regular_file(msmtp_profile) || ::access(apparmor_parser, X_OK) != 0) {
        return;
    }
    run({"install", "-d", "-m", "0755", "/etc/apparmor.d/local"});
    const auto& policy = apparmor_policy();
    struct stat status{};
    if (::lstat(policy.c_str(), &status) == 0) {
        if (!S_ISREG(status.st_mode) || status.st_uid != 0) {
            throw std::invalid_argument("Unsafe local msmtp AppArmor policy");
        }
    } else if (errno != ENOENT) {
        throw std::system_error(errno, std::generic_category(), "Cannot inspect local msmtp AppArmor policy");
    }
    if (!includes_line(policy, rule)) {
        std::ofstream output(policy, std::ios::app);
        output.exceptions(std::ios::badbit | std::ios::failbit);
        output << '\n' << rule << '\n';
        output.close();
    }
    reload_msmtp_profile();
    std::cout << "Stage IV: msmtp AppArmor policy installed\n";
}

void add_file(json& manifest, const char* component, const fs::path& destination, const fs::path& source) {
    manifest.push_back({{"component", component}, {"installed_path", destination.string()},
        {"source_path", source.string()}, {"is_secret", false}});
}

json webadmin_package(const fs::path& source) {
    std::ifstream input(source / "webadmin/package.json");
    return input ? json::parse(input) : json::object();
}

bool has_webadmin_script(const fs::path& source, const char* name) {
    const auto package = webadmin_package(source);
    const auto scripts = package.find("scripts");
    return scripts != package.end() && scripts->contains(name);
}
