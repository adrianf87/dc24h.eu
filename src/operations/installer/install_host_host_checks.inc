std::string utc_timestamp(const char* format) {
    const auto now = std::time(nullptr);
    std::tm utc{};
    std::array<char, 64> result{};
    require(::gmtime_r(&now, &utc) && std::strftime(result.data(), result.size(), format, &utc) > 0,
            "Cannot format installer timestamp");
    return result.data();
}

void handle_install_signals() {
    struct sigaction action{};
    action.sa_handler = interrupt;
    ::sigemptyset(&action.sa_mask);
    require(::sigaction(SIGINT, &action, nullptr) == 0 && ::sigaction(SIGTERM, &action, nullptr) == 0,
            "Cannot set installer interruption handler");
}

void check_interrupted() {
    require(!interruption || recovering, "Installation interrupted.");
}

void recover_from_interrupt() {
    // Rollback runs to completion even after the deployment has been interrupted.
    recovering = true;
}

CommandResult execute_command(Strings args, const CommandOptions& options) {
    check_interrupted();
    require(!args.empty(), "Missing installer command");
    const auto program = executable(args.front(), options.path);
    if (program.empty()) {
        return {127, {}};
    }
    const FileDescriptor null(::open("/dev/null", O_RDWR | O_CLOEXEC));
    require(static_cast<bool>(null), "Cannot open /dev/null");
    const auto input = options.input.empty() ? FileDescriptor{} : storage::private_input(options.input);
    const AnonymousStream output(options.capture);
    auto path = "PATH=" + options.path;
    char locale[] = "LANG=C.UTF-8";
    std::array<char*, 3> environment{path.data(), locale, nullptr};
    std::vector<char*> argv;
    for (auto& arg : args) {
        require(arg.find('\0') == arg.npos, "Invalid installer command argument");
        argv.push_back(arg.data());
    }
    argv.push_back(nullptr);

    const auto pid = ::fork();
    require(pid >= 0, "Cannot launch installer command");
    if (pid == 0) {
        // Keep a foreground command group local to this operation, so an
        // interrupted build or SMTP check cannot leave background children.
        if (::setpgid(0, 0) != 0 ||
            ::dup2(input ? input.get() : null.get(), STDIN_FILENO) < 0 ||
            ((options.capture || options.quiet) && ::dup2(options.capture ? output.fd() : null.get(), STDOUT_FILENO) < 0) ||
            (options.quiet && ::dup2(null.get(), STDERR_FILENO) < 0) ||
            (!options.cwd.empty() && ::chdir(options.cwd.c_str()) != 0)) {
            ::_exit(126);
        }
        if (options.umask) {
            ::umask(*options.umask);
        }
        ::execve(program.c_str(), argv.data(), environment.data());
        ::_exit(127);
    }
    (void)::setpgid(pid, pid);

    int status{};
    const auto deadline = std::chrono::steady_clock::now() + options.timeout;
    for (;;) {
        const auto result = ::waitpid(pid, &status, WNOHANG);
        if (result == pid) {
            break;
        }
        require(result == 0 || errno == EINTR, "Cannot wait for installer command");
        const bool expired = options.timeout.count() > 0 && std::chrono::steady_clock::now() >= deadline;
        if (expired || (options.interruptible && interruption && !recovering)) {
            (void)::kill(-pid, SIGKILL);
            (void)::kill(pid, SIGKILL);
            while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
            check_interrupted();
            return {124, {}};
        }
        std::this_thread::sleep_for(10ms);
    }
    check_interrupted();
    return {WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status), output.read()};
}

std::string run(Strings args, const CommandOptions& options) {
    const auto name = fs::path(args.front()).filename().string();
    const auto result = execute_command(std::move(args), options);
    require(result.status == 0, "Installation failed while running " + name +
        " (exit " + std::to_string(result.status) + ").");
    return result.output;
}

std::string capture(Strings args) {
    CommandOptions options;
    options.capture = true;
    return run(std::move(args), options);
}

bool has_tool(std::string_view name) {
    return !executable(std::string(name), CommandOptions{}.path).empty();
}

void require_install_host(std::string_view root_message) {
    require(::geteuid() == 0, root_message);
    std::istringstream release(read_file("/etc/os-release"));
    for (std::string line; std::getline(release, line);) {
        if (line == "ID=debian" || line == "ID=ubuntu" || line == "ID=\"debian\"" || line == "ID=\"ubuntu\"") {
            return;
        }
    }
    throw upgrade::Error("The installer requires Debian or Ubuntu with systemd.");
}

bool bullseye_host() {
    std::istringstream release(read_file("/etc/os-release"));
    bool debian = false;
    bool version_11 = false;
    for (std::string line; std::getline(release, line);) {
        debian |= line == "ID=debian" || line == "ID=\"debian\"";
        version_11 |= line == "VERSION_ID=11" || line == "VERSION_ID=\"11\"";
    }
    return debian && version_11;
}

bool package_installed(const std::string& package) {
    CommandOptions options;
    options.capture = options.quiet = true;
    const auto result = execute_command({"dpkg-query", "-W", "-f=${db:Status-Status}", package}, options);
    return result.status == 0 && result.output == "installed";
}

Strings missing_packages(std::optional<bool> auto_install) {
    Strings dependencies{"build-essential", "libgcrypt20-dev", "libutf8proc-dev", "libmariadb-dev",
        "libcurl4-openssl-dev", "libmaxminddb-dev", "libarchive-dev", "zlib1g-dev",
        "msmtp", "ca-certificates", "openssl", "iproute2"};
    if (bullseye_host()) {
        dependencies.insert(dependencies.end(), {"clang-19", "libc++-19-dev", "libc++abi-19-dev"});
    } else {
        dependencies.insert(dependencies.end(), {"cmake", "libssl-dev", "nlohmann-json3-dev"});
    }
    const std::vector<std::pair<std::string, Strings>> groups{
        {"Apache2", {"apache2"}},
        {"MariaDB", {"mariadb-server", "mariadb-client"}},
        {"Build and runtime dependencies", std::move(dependencies)}
    };
    Strings approved;
    for (const auto& [group, packages] : groups) {
        Strings missing;
        std::ranges::remove_copy_if(packages, std::back_inserter(missing), package_installed);
        if (missing.empty()) {
            continue;
        }
        std::cout << "Missing packages for " << group;
        for (const auto& name : missing) {
            std::cout << ' ' << name;
        }
        std::cout << '\n';
        require(auto_install ? *auto_install : confirm("Install these packages"), "Required packages were declined.");
        approved.insert(approved.end(), missing.begin(), missing.end());
    }
    return approved;
}
