const fs::path bootstrap = "/etc/dc24h/stage4-webadmin-bootstrap-ci.env";
const fs::path state = "/etc/dc24h/stage4-test";
const fs::path link_path = "/etc/dc24h/stage4-webadmin-bootstrap-ci-link.env";
const fs::path invalid = "/etc/dc24h/stage4-webadmin-bootstrap-ci-invalid.env";
constexpr auto database = "dc24h_stage4_test";
constexpr auto admin_email = "owner-fixture@example.test";
constexpr auto init_program = "/usr/local/sbin/dc24h-stage4-init";

struct ScratchDirectory {
    fs::path path;
    explicit ScratchDirectory(const fs::path& prefix) {
        // The Stage IV bootstrap accepts lowercase path components for MariaDB sockets.
        for (int attempt = 0; attempt < 4; ++attempt) {
            path = prefix.string() + '-' + random_token().substr(0, 16);
            if (::mkdir(path.c_str(), 0700) == 0) {
                return;
            }
            require(errno == EEXIST, "Cannot create isolated fixture directory");
        }
        require(false, "Cannot allocate a unique Stage IV fixture directory");
    }
    ~ScratchDirectory() {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }
    ScratchDirectory(const ScratchDirectory&) = delete;
    ScratchDirectory& operator=(const ScratchDirectory&) = delete;
};

bool present(const fs::path& path) {
    return fs::symlink_status(path).type() != fs::file_type::not_found;
}

bool identical(const fs::path& left, const fs::path& right) {
    std::set<fs::path> expected, observed;
    for (const auto& entry : fs::recursive_directory_iterator(left)) {
        const auto relative = entry.path().lexically_relative(left);
        const auto other = right / relative;
        const auto kind = entry.symlink_status().type();
        if (kind != fs::symlink_status(other).type() ||
            (kind == fs::file_type::regular && read_file(entry.path()) != read_file(other)) ||
            (kind != fs::file_type::regular && kind != fs::file_type::directory)) {
            return false;
        }
        expected.insert(relative);
    }
    for (const auto& entry : fs::recursive_directory_iterator(right)) {
        observed.insert(entry.path().lexically_relative(right));
    }
    return expected == observed;
}

void new_private_file(const fs::path& path, std::string_view contents) {
    const dc24h::storage::FileDescriptor file(::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
    require(static_cast<bool>(file), "Cannot create private Stage IV fixture file");
    try {
        dc24h::storage::write_new_file(file, contents);
    } catch (...) {
        (void)::unlink(path.c_str());
        throw;
    }
}

std::string replace_field(const std::string& config, std::string_view field, std::string_view value) {
    const std::string prefix = std::string(field) + '=';
    const std::regex setting("^" + prefix + ".*$", std::regex::multiline);
    std::smatch match;
    require(std::regex_search(config, match, setting), "Missing Stage IV fixture template field");
    return match.prefix().str() + prefix + std::string(value) + match.suffix().str();
}

void stop(std::unique_ptr<Child>& process) noexcept {
    try {
        if (process && !process->poll()) {
            process->stop("Stage IV fixture process");
        }
    } catch (const std::exception&) {
        // Child still kills and reaps a process that failed to stop.
    }
    process.reset();
}
