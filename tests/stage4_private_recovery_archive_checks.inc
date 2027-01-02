bool safe_actor(std::string_view actor) {
    return !actor.empty() && actor.size() <= 19 && actor.front() >= '1' && actor.front() <= '9' &&
           actor.find_first_not_of("0123456789") == actor.npos &&
           (actor.size() < 19 || actor <= "9223372036854775807");
}

bool fields(const Json& object, std::initializer_list<std::string_view> keys) {
    return object.is_object() && object.size() == keys.size() &&
           std::all_of(keys.begin(), keys.end(), [&](auto key) { return object.contains(std::string(key)); });
}

bool schema_one(const Json& value) {
    return value.is_object() && value.contains("schema") && value.at("schema").is_number_integer() &&
           value.at("schema") == 1;
}

bool timestamp(std::string_view value, bool audit = false) {
    static const std::regex manifest_pattern(R"(([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})\+00:00)");
    static const std::regex audit_pattern(R"(([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})\.[0-9]{3}Z)");
    std::match_results<std::string_view::const_iterator> match;
    if (value.size() != (audit ? 24U : 25U) ||
        !std::regex_match(value.begin(), value.end(), match, audit ? audit_pattern : manifest_pattern)) {
        return false;
    }
    const auto year = std::stoi(match[1].str());
    const std::chrono::year_month_day date{std::chrono::year(year), std::chrono::month(static_cast<unsigned>(std::stoi(match[2].str()))),
                                          std::chrono::day(static_cast<unsigned>(std::stoi(match[3].str())))};
    return year > 0 && date.ok() && std::stoi(match[4].str()) < 24 && std::stoi(match[5].str()) < 60 &&
           std::stoi(match[6].str()) < 60;
}

std::string utc_now() {
    const auto time = std::time(nullptr);
    std::tm utc{};
    std::array<char, 32> result{};
    require(::gmtime_r(&time, &utc) && std::strftime(result.data(), result.size(), "%Y-%m-%dT%H:%M:%S+00:00", &utc),
            "Cannot format archive timestamp");
    return result.data();
}

bool canonical_identifier(std::string_view value) {
    constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    if (value.size() < 20 || value.size() > 1400 || value.find_first_not_of(alphabet) != value.npos) {
        return false;
    }
    const auto tail = alphabet.find(value.back());
    switch (value.size() % 4) {
        case 0: return true;
        case 2: return (tail & 15) == 0;
        case 3: return (tail & 3) == 0;
        default: return false;
    }
}

void validate_passkeys(const Json& document) {
    constexpr std::string_view invalid = "<>";
    static const std::regex rp_pattern(R"([a-z0-9]+(?:[.-][a-z0-9]+)*)");
    static const std::set<std::string_view> valid_transports{"ble", "cable", "hybrid", "internal", "nfc", "smart-card", "usb"};
    constexpr auto failure = "Invalid private passkey catalog";
    require(fields(document, {"schema", "rpID", "users", "credentials"}), failure);
    const auto rp = string_value(document.at("rpID"));
    const auto& users = document.at("users");
    const auto& credentials = document.at("credentials");
    require(rp.size() <= 253 && std::regex_match(rp.begin(), rp.end(), rp_pattern) &&
            users.is_array() && users.size() <= 64 && credentials.is_array() && credentials.size() <= 256, failure);
    std::map<std::string_view, std::string_view> actors;
    std::set<std::string_view> handles, ids;
    for (const auto& user : users) {
        require(fields(user, {"actor", "handle", "epoch"}), failure);
        const auto actor = string_value(user.at("actor"));
        const auto handle = string_value(user.at("handle"));
        require(safe_actor(actor) && canonical_identifier(handle) && safe_integer(user.at("epoch")) &&
                actors.emplace(actor, handle).second && handles.insert(handle).second, failure);
    }
    for (const auto& item : credentials) {
        require(fields(item, {"actor", "id", "userHandle", "publicKey", "counter", "deviceType", "backedUp",
                              "transports", "name", "createdAt", "lastUsedAt", "revokedAt"}), failure);
        const auto actor = string_value(item.at("actor"));
        const auto id = string_value(item.at("id"));
        const auto& type = item.at("deviceType");
        const auto& backed_up = item.at("backedUp");
        const auto name = string_value(item.at("name"));
        const auto& transports = item.at("transports");
        // JSON guarantees UTF-8. Supplementary characters use two code units
        // in the WebAdmin passkey store's JavaScript string length check.
        const auto name_length = std::count_if(name.begin(), name.end(), [](unsigned char ch) { return (ch & 0xc0) != 0x80; }) +
            std::count_if(name.begin(), name.end(), [](unsigned char ch) { return ch >= 0xf0; });
        require(actors.contains(actor) && item.at("userHandle") == actors.at(actor) && canonical_identifier(id) &&
                ids.insert(id).second && canonical_identifier(string_value(item.at("publicKey"))) && safe_integer(item.at("counter")) &&
                (type == "singleDevice" || type == "multiDevice") && backed_up.is_boolean() &&
                !(type == "singleDevice" && backed_up == true) && transports.is_array() && transports.size() <= 7 &&
                name_length <= 64 && name.find_first_of(invalid) == name.npos &&
                std::none_of(name.begin(), name.end(), [](unsigned char ch) { return ch < 32 || ch == 127; }) &&
                safe_integer(item.at("createdAt")) && (item.at("lastUsedAt").is_null() || safe_integer(item.at("lastUsedAt"))) &&
                (item.at("revokedAt").is_null() || safe_integer(item.at("revokedAt"))), failure);
        std::set<std::string_view> unique;
        for (const auto& transport : transports) {
            const auto value = string_value(transport);
            require(valid_transports.contains(value) && unique.insert(value).second, failure);
        }
    }
}

template<typename Check>
void json_lines(std::string_view content, const Check& check) {
    while (!content.empty()) {
        const auto newline = content.find('\n');
        require(newline != content.npos, "Truncated private ledger");
        check(Json::parse(content.substr(0, newline)));
        content.remove_prefix(newline + 1);
    }
}

bool same_inode(const struct stat& left, const struct stat& right) {
    return left.st_dev == right.st_dev && left.st_ino == right.st_ino;
}

bool private_type(const struct stat& state, bool directory) {
    return state.st_uid == ::geteuid() && !(state.st_mode & 0077) &&
           (directory ? S_ISDIR(state.st_mode) : S_ISREG(state.st_mode) && state.st_nlink == 1);
}

void separate_destination(const fs::path& source, const fs::path& target) {
    require(source.is_absolute() && target.is_absolute() && target.has_filename(), "Absolute recovery paths required");
    const auto relative = fs::weakly_canonical(target).lexically_relative(fs::canonical(source));
    require(relative.empty() || *relative.begin() == "..", "Recovery destination must be separate from its source");
    require(target == target.lexically_normal(), "Noncanonical recovery destination");
}

fs::path fd_path(int fd) { return "/proc/self/fd/" + std::to_string(fd); }

std::set<std::string> directory_names(int fd) {
    std::set<std::string> names;
    for (const auto& item : fs::directory_iterator(fd_path(fd))) {
        names.insert(item.path().filename().string());
    }
    return names;
}

class FreshArchive {
public:
    explicit FreshArchive(const fs::path& path)
        : parent_(open_private_directory(path.parent_path())), name_(path.filename()) {
        require(::mkdirat(parent_.get(), name_.c_str(), 0700) == 0, "Cannot exclusively create private archive");
        dir_ = Fd(::openat(parent_.get(), name_.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    }

    ~FreshArchive() {
        if (complete_) {
            return;
        }
        try {
            struct stat opened{}, current{};
            if (::fstat(dir_.get(), &opened) != 0 ||
                ::fstatat(parent_.get(), name_.c_str(), &current, AT_SYMLINK_NOFOLLOW) != 0 ||
                !private_type(current, true) || !same_inode(opened, current)) {
                return;
            }
            const auto children = directory_names(dir_.get());
            for (const auto& child : children) {
                struct stat state{};
                if (!created_.contains(child) || ::fstatat(dir_.get(), child.c_str(), &state, AT_SYMLINK_NOFOLLOW) != 0 ||
                    !private_type(state, false) || !same_inode(state, created_.at(child))) {
                    return;
                }
            }
            for (const auto& child : children) {
                ::unlinkat(dir_.get(), child.c_str(), 0);
            }
            if (::unlinkat(parent_.get(), name_.c_str(), AT_REMOVEDIR) == 0) {
                ::fsync(parent_.get());
            }
        } catch (const std::exception&) {
            // Preserve uncertain output and report the original copy failure.
        }
    }

    int fd() const { return dir_.get(); }

    void write(std::string_view name, std::string_view bytes) {
        const std::string file(name);
        create_private(fd(), file, bytes);
        struct stat identity{};
        require(::fstatat(fd(), file.c_str(), &identity, AT_SYMLINK_NOFOLLOW) == 0 && private_type(identity, false),
                "Cannot verify private archive output");
        created_.emplace(file, identity);
    }

    void finish(const fs::path& path) {
        const auto named = open_private_directory(path);
        struct stat opened{}, current{};
        require(::fstat(fd(), &opened) == 0 && ::fstat(named.get(), &current) == 0 && same_inode(opened, current) &&
                ::fsync(fd()) == 0 && ::fsync(parent_.get()) == 0, "Cannot finalize private archive");
        complete_ = true;
    }

private:
    Fd parent_, dir_;
    fs::path name_;
    std::map<std::string, struct stat> created_;
    bool complete_ = false;
};

Json archive_info(std::string_view content) {
    return {{"bytes", content.size()}, {"sha256", sha256(content)}};
}
