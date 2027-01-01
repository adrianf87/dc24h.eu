bool ProtectedLogFiles::permits(const struct stat& status) const noexcept {
    const auto identity = storage::identity(status);
    if (std::ranges::find(identities, identity) != identities.end()) { return false; }
    for (const auto& path : paths) {
        struct stat current{};
        if (::stat(path.c_str(), &current) == 0) {
            if (storage::identity(current) == identity) { return false; }
        } else if (errno != ENOENT && errno != ENOTDIR) { return false; }
    }
    return true;
}

LogFile::LogFile(const std::string& path, const ProtectedLogFiles& protection, bool json,
                 const LogFile* text, int other_fd)
    : protection_(protection), other_output_(inode_of(other_fd)), json_(json) {
    namespace fs = std::filesystem;
    const auto valid = [](std::string_view value) {
        return !value.empty() && value.size() < PATH_MAX &&
            text::valid_configuration_text(value, text::ConfigurationText::path);
    };
    if (!valid(path)) { throw std::invalid_argument("Configuration path contains invalid UTF-8 or formatting characters"); }
    std::error_code error;
    const auto absolute = fs::absolute(path, error);
    if (error || !valid(absolute.string())) { throw std::invalid_argument("Cannot resolve configured path"); }
    leaf_ = absolute.filename().string();
    if (leaf_.empty() || leaf_ == "." || leaf_ == "..") { throw std::invalid_argument("Configuration path must name a file"); }
    backup_ = leaf_ + log_backup_suffix;
    directory_path_ = absolute.parent_path().string();
    directory_ = storage::FileDescriptor(::open(directory_path_.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
    if (!directory_) { fail(Error::system, errno); }
    const auto identity = inode_of(directory_.get());
    if (!identity) { fail(Error::system, errno); }
    directory_identity_ = *identity;
    if (text && text->directory_identity_ == directory_identity_ &&
        (leaf_ == text->leaf_ || leaf_ == text->backup_ || backup_ == text->leaf_)) {
        fail(Error::collision);
    }
    const auto backup_status = check_backup();
    if (backup_status != Error::none) { fail(backup_status, errno); }
    auto result = open(false);
    if (!result.file) { fail(result.error, result.system_error); }
    incomplete_ = result.incomplete;
    file_ = std::move(result.file);
    // Managed paths already have distinct names and forbid hard links.
    // Their old inode numbers can be reused after rotation.
    if (text) { other_output_.reset(); }
}
