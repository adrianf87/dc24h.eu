#include "stage4_private_recovery.hpp"

#include "beta_private_files.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cmath>
#include <ctime>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <regex>
#include <set>
#include <sys/stat.h>
#include <unistd.h>

namespace beta_test {
namespace {

constexpr auto max_safe_integer = 9007199254740991LL;
constexpr auto max_dump = 20ULL * 1024 * 1024 * 1024;

struct PrivatePayload {
    std::string bytes;
    ~PrivatePayload() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
};

bool safe_integer(const Json& value) {
    return value.is_number_integer() && value >= 0 && value <= max_safe_integer;
}

std::string_view string_value(const Json& value) {
    require(value.is_string(), "Expected string in private metadata");
    return value.get_ref<const std::string&>();
}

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

Json inspect_payloads(int fd, const Json* expected = nullptr) {
    Json files = Json::object();
    for (const auto& [name, maximum] : private_recovery_files) {
        const PrivatePayload payload{read_private(fd, name, maximum, name.ends_with(".jsonl"))};
        validate_private_store(name, payload.bytes);
        const auto description = archive_info(payload.bytes);
        if (expected) {
            const auto& item = member(*expected, name);
            require(fields(item, {"bytes", "sha256"}) && safe_integer(item.at("bytes")) &&
                    description == item, "Corrupt private backup or restored payload");
        }
        files[std::string(name)] = description;
    }
    return files;
}

void exact_contents(int fd, bool with_manifest) {
    std::set<std::string> expected;
    for (const auto& [name, maximum] : private_recovery_files) {
        expected.emplace(name);
    }
    if (with_manifest) {
        expected.emplace(private_manifest);
    }
    require(directory_names(fd) == expected, "Incomplete or unexpected private archive contents");
}

Json verified_manifest(int fd) {
    exact_contents(fd, true);
    auto manifest = Json::parse(read_private(fd, private_manifest, 4096));
    require(fields(manifest, {"schema", "created_utc", "files"}) && schema_one(manifest) &&
            timestamp(string_value(manifest.at("created_utc"))) && manifest.at("files").is_object() &&
            manifest.at("files").size() == private_recovery_files.size(), "Invalid private backup manifest");
    inspect_payloads(fd, &manifest.at("files"));
    return manifest;
}

std::size_t copy_private_state(const fs::path& source, const fs::path& destination, bool snapshot,
                               const PrivateCopyCheckpoint& checkpoint) {
    const auto original = open_private_directory(source);
    separate_destination(source, destination);
    const auto files = snapshot ? inspect_payloads(original.get()) : verified_manifest(original.get()).at("files");
    FreshArchive archive(destination);
    for (const auto& [name, maximum] : private_recovery_files) {
        if (checkpoint) {
            checkpoint(name);
        }
        const PrivatePayload payload{read_private(original.get(), name, maximum, name.ends_with(".jsonl"))};
        require(archive_info(payload.bytes) == member(files, name), "Private source changed after preflight");
        archive.write(name, payload.bytes);
    }
    if (snapshot) {
        archive.write(private_manifest, Json{{"schema", 1}, {"files", files}, {"created_utc", utc_now()}}.dump() + '\n');
    }
    if (checkpoint) {
        checkpoint({});
    }
    exact_contents(archive.fd(), snapshot);
    if (snapshot) {
        require(verified_manifest(archive.fd()).at("files") == files, "Private snapshot manifest changed during copy");
        inspect_payloads(original.get(), &files);
    } else {
        inspect_payloads(archive.fd(), &files);
        require(verified_manifest(original.get()).at("files") == files, "Private backup changed during restore");
    }
    const auto named = open_private_directory(source);
    struct stat pinned{}, current{};
    require(::fstat(original.get(), &pinned) == 0 && ::fstat(named.get(), &current) == 0 &&
            same_inode(pinned, current), "Private source directory changed");
    archive.finish(destination);
    return private_recovery_files.size();
}

Json hashed_private_file(const fs::path& path, std::uint64_t maximum, const std::function<void(int)>& scan = {}) {
    const auto directory = open_private_directory(path.parent_path());
    const auto leaf = path.filename();
    require(leaf != "." && leaf != ".." && !leaf.empty(), "Invalid recovery input name");
    const Fd file(::openat(directory.get(), leaf.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    struct stat before{};
    require(::fstat(file.get(), &before) == 0 && private_type(before, false) && before.st_size > 0 &&
            static_cast<std::uint64_t>(before.st_size) <= maximum, "Unsafe recovery input file");
    const auto digest = [&] {
        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        require(context && EVP_DigestInit_ex(context.get(), EVP_sha256(), nullptr) == 1, "Cannot hash recovery input");
        PrivatePayload payload{std::string(65536, '\0')};
        off_t total = 0;
        for (;;) {
            const auto count = ::pread(file.get(), payload.bytes.data(), payload.bytes.size(), total);
            if (count < 0 && errno == EINTR) {
                continue;
            }
            require(count >= 0 && total + count <= before.st_size, "Recovery input size changed during hashing");
            if (count == 0) {
                break;
            }
            require(EVP_DigestUpdate(context.get(), payload.bytes.data(), static_cast<std::size_t>(count)) == 1,
                    "Cannot hash recovery input");
            total += count;
        }
        std::array<unsigned char, 32> checksum{};
        unsigned length = 0;
        require(total == before.st_size && EVP_DigestFinal_ex(context.get(), checksum.data(), &length) == 1 &&
                length == checksum.size(), "Recovery input size changed during hashing");
        std::string hex;
        for (const unsigned char byte : checksum) {
            hex += "0123456789abcdef"[byte >> 4];
            hex += "0123456789abcdef"[byte & 15];
        }
        return hex;
    };
    const auto hash = digest();
    if (scan) {
        scan(file.get());
    }
    struct stat current{};
    require(hash == digest() && ::fstatat(directory.get(), leaf.c_str(), &current, AT_SYMLINK_NOFOLLOW) == 0 &&
            private_type(current, false) && same_inode(before, current) && current.st_size == before.st_size &&
            current.st_ctim.tv_sec == before.st_ctim.tv_sec && current.st_ctim.tv_nsec == before.st_ctim.tv_nsec,
            "Recovery input changed during hashing");
    return {{"size", before.st_size}, {"sha256", hash}};
}
} // namespace

std::size_t validate_private_audit(std::string_view content) {
    std::string previous(64, '0');
    std::size_t sequence = 0;
    json_lines(content, [&](const Json& row) {
        ++sequence;
        require(fields(row, {"schema", "sequence", "previous", "event", "at", "digest"}) && schema_one(row) &&
                row.at("sequence").is_number_integer() && row.at("sequence") == sequence && row.at("previous") == previous,
                "Invalid audit sequence");
        const auto event = string_value(row.at("event"));
        const auto at = string_value(row.at("at"));
        require(std::find(private_audit_events.begin(), private_audit_events.end(), event) != private_audit_events.end() &&
                timestamp(at, true), "Invalid audit event or timestamp");
        previous = sha256(Json::array({1, sequence, previous, event, at}).dump());
        require(row.at("digest") == previous, "Audit digest mismatch");
    });
    return sequence;
}

void validate_private_store(std::string_view name, std::string_view content) {
    if (name == "audit.jsonl") {
        (void)validate_private_audit(content);
        return;
    }
    if (name == "replay.jsonl") {
        json_lines(content, [](const Json& row) {
            require((fields(row, {"actor", "step"}) || fields(row, {"actor", "step", "nonce"})) &&
                    safe_actor(string_value(row.at("actor"))) && safe_integer(row.at("step")) &&
                    (!row.contains("nonce") || hex_string(string_value(row.at("nonce")), 32)), "Invalid replay ledger");
        });
        return;
    }
    const auto document = Json::parse(content);
    require(schema_one(document), "Invalid private state format");
    if (name == "mfa.json") {
        const auto& accounts = member(document, "accounts");
        require(fields(document, {"schema", "accounts"}) && accounts.is_object() && !accounts.empty() &&
                accounts.size() <= 64, "Invalid private MFA catalog");
        std::set<std::string_view> seeds;
        for (auto item = accounts.begin(); item != accounts.end(); ++item) {
            const auto seed = string_value(item.value());
            require(safe_actor(item.key()) && seed.size() >= 32 && seed.size() <= 64 && seed.size() % 8 == 0 &&
                    seed.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") == seed.npos && seeds.insert(seed).second,
                    "Invalid private MFA catalog");
        }
    } else if (name == "passkeys.json") {
        validate_passkeys(document);
    } else {
        require(name == "rate-limits.json", "Unknown private store");
        (void)limiter_buckets(document);
    }
}

Json verify_private_snapshot(const fs::path& source) {
    const auto directory = open_private_directory(source);
    return verified_manifest(directory.get());
}

std::size_t snapshot_private_state(const fs::path& source, const fs::path& destination, const PrivateCopyCheckpoint& checkpoint) {
    return copy_private_state(source, destination, true, checkpoint);
}

std::size_t restore_private_state(const fs::path& source, const fs::path& destination, const PrivateCopyCheckpoint& checkpoint) {
    return copy_private_state(source, destination, false, checkpoint);
}

Json private_recovery_command(const std::vector<std::string>& arguments) {
    const auto require_argument = [](bool condition, const char* message) {
        if (!condition) {
            throw std::invalid_argument(message);
        }
    };
    require_argument(!arguments.empty(), "Expected snapshot, verify or restore");
    const auto& action = arguments.front();
    require_argument(action == "snapshot" || action == "verify" || action == "restore", "Invalid private recovery action");
    std::set<std::string> flags;
    std::map<std::string, fs::path> paths;
    for (auto next = arguments.begin() + 1; next != arguments.end();) {
        const auto name = *next++;
        if (name == "--source" || name == "--destination") {
            require_argument(next != arguments.end() && !next->empty() && paths.emplace(name, *next).second,
                             "Invalid recovery path option");
            ++next;
        } else {
            require_argument((name == "--ack-isolated" || name == "--ack-stopped") && flags.insert(name).second,
                             "Invalid private recovery option");
        }
    }
    require_argument(flags.contains("--ack-isolated") && (action == "verify" || flags.contains("--ack-stopped")),
                     "Explicit isolated pilot and stopped gateway acknowledgment required");
    require_argument(paths.contains("--source") && (action != "verify") == paths.contains("--destination"),
                     "A source is required; snapshot and restore also require a destination");
    const auto started = std::chrono::steady_clock::now();
    if (action == "snapshot") {
        snapshot_private_state(paths.at("--source"), paths.at("--destination"));
    } else if (action == "restore") {
        restore_private_state(paths.at("--source"), paths.at("--destination"));
    } else {
        (void)verify_private_snapshot(paths.at("--source"));
    }
    const double seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count();
    return {{"schema", 1}, {"action", action}, {"verified_files", private_recovery_files.size()},
            {"elapsed_seconds", std::round(seconds * 1000) / 1000}, {"target_recovery_completed", false}};
}

Json verify_recovery_pair(const fs::path& dump, const fs::path& snapshot, const fs::path& manifest,
                          std::optional<std::string_view> sha, const std::function<void(int)>& scan_dump) {
    const auto pair_directory = open_private_directory(manifest.parent_path());
    const auto raw = read_private(pair_directory.get(), manifest.filename(), 4096);
    const auto pair = Json::parse(raw);
    require(fields(pair, {"schema", "created_utc", "commit_sha", "mariadb_dump", "private_manifest"}) &&
            schema_one(pair) && timestamp(string_value(pair.at("created_utc"))) &&
            hex_string(string_value(pair.at("commit_sha")), 40), "Malformed paired recovery manifest");
    if (sha) {
        require(pair.at("commit_sha") == *sha, "Recovery pair belongs to a different source commit");
    }
    for (const auto* key : {"mariadb_dump", "private_manifest"}) {
        const auto& record = pair.at(key);
        require(fields(record, {"size", "sha256"}) && record.at("size").is_number_integer() && record.at("size") > 0 &&
                hex_string(string_value(record.at("sha256")), 64), "Invalid paired hash metadata");
    }
    const auto snapshot_manifest = snapshot / private_manifest;
    const auto before = hashed_private_file(snapshot_manifest, 4096);
    require(before == pair.at("private_manifest") && hashed_private_file(dump, max_dump, scan_dump) == pair.at("mariadb_dump"),
            "MariaDB/private-state recovery pair mismatch");
    (void)verify_private_snapshot(snapshot);
    require(hashed_private_file(snapshot_manifest, 4096) == before &&
            read_private(pair_directory.get(), manifest.filename(), 4096) == raw, "Recovery manifest changed during verification");
    return {{"schema", 1}, {"verified_files", private_recovery_files.size() + 1}, {"commit_sha", pair.at("commit_sha")},
            {"pair_hash", sha256(raw)}, {"mariadb_restored", false}, {"rpo_rto_measured", false}};
}

Json create_recovery_pair(const fs::path& dump, const fs::path& snapshot, const fs::path& directory,
                          std::string_view sha) {
    require(hex_string(sha, 40), "Exact 40-character git commit SHA required");
    separate_destination(snapshot, directory);
    (void)verify_private_snapshot(snapshot);
    const auto output = open_private_directory(directory);
    // Finish input validation before constructing JSON, including refusal paths on Ubuntu 22.04.
    const auto sql_hash = hashed_private_file(dump, max_dump);
    const auto snapshot_hash = hashed_private_file(snapshot / private_manifest, 4096);
    const auto created_at = utc_now();
    const Json pair{{"schema", 1}, {"created_utc", created_at}, {"commit_sha", sha},
                    {"mariadb_dump", sql_hash}, {"private_manifest", snapshot_hash}};
    create_private(output.get(), recovery_pair_manifest, pair.dump() + '\n');
    require(::fsync(output.get()) == 0, "Cannot sync recovery pair manifest");
    return verify_recovery_pair(dump, snapshot, directory / recovery_pair_manifest, sha);
}
} // namespace beta_test
