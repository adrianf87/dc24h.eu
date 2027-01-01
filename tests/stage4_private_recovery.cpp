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

#include "stage4_private_recovery_archive_checks.inc"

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
