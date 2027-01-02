Fd& Fd::operator=(Fd&& other) noexcept {
    Fd incoming(std::move(other));
    std::swap(value_, incoming.value_);
    return *this;
}

TestDirectory::TestDirectory(std::string_view prefix) {
    auto pattern = (fs::temp_directory_path() / (std::string(prefix) + "-XXXXXX")).string();
    const char* created = ::mkdtemp(pattern.data());
    require(created != nullptr, "Cannot create private test directory");
    path = created;
}

TestDirectory::~TestDirectory() {
    std::error_code ignored;
    fs::remove_all(path, ignored);
}

Child::Child(std::vector<std::string> arguments, const fs::path& output) {
    const Fd log(::open(output.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600));
    const Fd input(::open("/dev/null", O_RDONLY | O_CLOEXEC));
    start(std::move(arguments), input.get(), log.get(), log.get(), {}, false, {});
}

Child::Child(std::vector<std::string> arguments, int input, int output, int error,
             const std::vector<std::string>& environment, bool new_session, const fs::path& cwd) {
    start(std::move(arguments), input, output, error, environment, new_session, cwd);
}

void Child::start(std::vector<std::string> arguments, int input, int output, int error,
                  const std::vector<std::string>& environment, bool new_session, const fs::path& cwd) {
    require(input >= 0 && output >= 0 && error >= 0, "Cannot open child process streams");
    std::vector<char*> argv;
    for (auto& argument : arguments) {
        argv.push_back(argument.data());
    }
    argv.push_back(nullptr);

    pid_ = ::fork();
    require(pid_ >= 0, "Cannot fork test process");
    if (pid_ == 0) {
        ::signal(SIGPIPE, SIG_DFL);
        if ((!cwd.empty() && ::chdir(cwd.c_str()) != 0) ||
            (new_session && ::setsid() < 0) || ::dup2(input, STDIN_FILENO) < 0 ||
            ::dup2(output, STDOUT_FILENO) < 0 || ::dup2(error, STDERR_FILENO) < 0) {
            ::_exit(126);
        }
        for (const auto& setting : environment) {
            const auto equals = setting.find('=');
            if (::setenv(setting.substr(0, equals).c_str(), setting.c_str() + equals + 1, 1) != 0) {
                ::_exit(126);
            }
        }
        ::execv(argv.front(), argv.data());
        ::_exit(127);
    }
}

Child::~Child() {
    if (pid_ > 0) {
        ::kill(pid_, SIGKILL);
        while (::waitpid(pid_, nullptr, 0) < 0 && errno == EINTR) {}
    }
}

std::optional<int> Child::poll() {
    if (status_) {
        return status_;
    }
    int status = 0;
    pid_t result;
    do {
        result = ::waitpid(pid_, &status, WNOHANG);
    } while (result < 0 && errno == EINTR);
    require(result >= 0, "Cannot wait for test process");
    if (result != 0) {
        pid_ = -1;
        status_ = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
    }
    return status_;
}

void Child::signal(int number, std::string_view description) const {
    require(pid_ > 0 && ::kill(pid_, number) == 0, "Cannot signal " + std::string(description));
}

int Child::wait(std::chrono::milliseconds timeout, std::string_view description) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    do {
        if (const auto status = poll()) {
            return *status;
        }
        std::this_thread::sleep_for(20ms);
    } while (std::chrono::steady_clock::now() < deadline);
    throw ChildTimeout(std::string(description) + " timed out");
}

void Child::stop(std::string_view description) {
    signal(SIGTERM, description);
    require(wait(15s, description) == 0, std::string(description) + " shutdown failed");
}

void run_command(std::vector<std::string> arguments, const fs::path& log,
                 std::string_view description, std::chrono::seconds timeout) {
    Child child(std::move(arguments), log);
    const int status = child.wait(timeout, description);
    require(status == 0, std::string(description) + " failed (exit status " + std::to_string(status) + ")");
}

std::string read_file(const fs::path& path) {
    std::ifstream input(path, std::ios::binary);
    require(input.is_open(), "Cannot read test file " + path.filename().string());
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

std::string os_release_value(std::string_view key) {
    std::ifstream input(fs::exists("/etc/os-release") ? "/etc/os-release" : "/usr/lib/os-release");
    const auto prefix = std::string(key) + '=';
    for (std::string line; std::getline(input, line);) {
        if (line.starts_with(prefix)) {
            auto value = line.substr(prefix.size());
            if (value.size() >= 2 && (value.front() == '"' || value.front() == '\'') &&
                value.front() == value.back()) {
                return value.substr(1, value.size() - 2);
            }
            return value;
        }
    }
    return {};
}
