#include "beta_recovery_support.hpp"
#include "beta_private_files.hpp"
#include "dc24h/version.hpp"
#include "stage4_private_recovery.hpp"

#include <openssl/crypto.h>

#include <array>
#include <cerrno>
#include <charconv>
#include <csignal>
#include <fcntl.h>
#include <set>
#include <sstream>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace beta_test {
namespace {

constexpr auto max_dump = 16 * 1024 * 1024;

std::array<Fd, 2> make_pipe() {
    int descriptors[2]{};
    require(::pipe2(descriptors, O_CLOEXEC) == 0, "Cannot open fixture protocol pipe");
    return {Fd(descriptors[0]), Fd(descriptors[1])};
}

std::vector<std::string> sql_client(const MariaDb& database, std::string program) {
    return {std::move(program), "--no-defaults", "--skip-ssl", "--protocol=socket",
            "--socket=" + database.socket.string(), "--user=root"};
}

bool actor_id(std::string_view actor) {
    std::int64_t id = 0;
    const auto [end, error] = std::from_chars(actor.data(), actor.data() + actor.size(), id);
    return !actor.empty() && actor.front() >= '1' && actor.front() <= '9' &&
           end == actor.data() + actor.size() && error == std::errc{} && id > 0;
}

Json describe(std::string_view contents) {
    return {{"size", contents.size()}, {"sha256", sha256(contents)}};
}

Json inspect_stores(const fs::path& directory, const fs::path& copy_to = {}) {
    const auto source = open_private_directory(directory);
    const auto target = copy_to.empty() ? Fd{} : open_private_directory(copy_to);
    Json files = Json::object();
    for (const auto& [name, maximum] : private_recovery_files) {
        const auto payload = read_private(source.get(), name, maximum, name.ends_with(".jsonl"));
        validate_private_store(name, payload);
        if (name == "passkeys.json") {
            require(Json::parse(payload).at("rpID") == "localhost", "Invalid isolated passkey relying party");
        }
        files[std::string(name)] = describe(payload);
        if (target.get() >= 0) {
            create_private(target.get(), name, payload);
        }
    }
    return files;
}

std::string private_contents(const fs::path& path, std::size_t max, bool allow_empty = false) {
    const auto directory = open_private_directory(path.parent_path());
    return read_private(directory.get(), path.filename(), max, allow_empty);
}

} // namespace

Session::Session(std::vector<std::string> args, const std::vector<std::string>& env, const fs::path& cwd,
                 bool interactive) {
    args.at(0) = tool(args.at(0));
    require(!args[0].empty(), "Cannot locate fixture session executable");
    if (!cwd.empty()) {
        args.insert(args.begin(), {"/usr/bin/env", "-C", cwd.string()});
    }
    const Fd null(::open("/dev/null", O_RDWR | O_CLOEXEC));
    if (interactive) {
        auto in = make_pipe();
        auto out = make_pipe();
        child_ = std::make_unique<Child>(std::move(args), in[0].get(), out[1].get(), null.get(), env, true);
        input_ = std::move(in[1]);
        output_ = std::move(out[0]);
    } else {
        child_ = std::make_unique<Child>(std::move(args), null.get(), null.get(), null.get(), env, true);
    }
    group_ = child_->pid();
}

Session::~Session() {
    ::kill(-group_, SIGTERM);
    try {
        (void)child_->wait(5s, "Stopping fixture session");
    } catch (const std::exception&) {
        ::kill(-group_, SIGKILL);
    }
}

void Session::send(std::string_view data) { write_all(input_.get(), data); }

std::string Session::receive(std::chrono::seconds timeout) { return read_line(output_.get(), timeout); }

#include "beta_recovery_support_database_fixture.inc"

Json RecoveryPair::preflight(const fs::path& migrations, const fs::path& sql_target, const fs::path& private_target,
                             const std::function<void()>& after_sql_check,
                             const std::function<void()>& during_sql_read) const {
    check_recovery_destinations({dump_, snapshot_, manifest_.parent_path()}, sql_target, private_target);
    verify_pair();
    const auto source = open_private_directory(dump_.parent_path());
    const auto dump = read_private(source.get(), dump_.filename(), max_dump, false, during_sql_read);
    const auto rows = sql_migration_rows(dump, migration_identities(migrations));
    require(rows == version_, "Unexpected matched schema migration version");
    if (after_sql_check) {
        after_sql_check();
    }
    verify_pair();
    return {{"schema", 1}, {"source_sha", source_sha_}, {"verified_components", private_recovery_files.size() + 1},
            {"pair_sha256", sha256(private_contents(manifest_, 4096))}, {"fresh_targets_checked", 2},
            {"sql_export_applied_migration_rows", rows}, {"sql_export_shape_checked", true},
            {"sql_export_migration_identity_checked", true}, {"schema_v11_verified_after_import", false},
            {"writers_quiescent_verified", false}, {"restore_performed", false}, {"destructive_changes", false}};
}

void RecoveryPair::verify_pair() const {
    require(Json::parse(private_contents(manifest_, 4096)) == captured_ &&
            describe(private_contents(dump_, max_dump)) == captured_.at("mariadb_dump"),
            "Matched rollback pair failed integrity checks");
    verify(snapshot_);
}

void RecoveryPair::verify(const fs::path& directory) const {
    require(inspect_stores(directory) == captured_.at("private_files"), "Recovered gateway files differ from capture");
}

void RecoveryPair::restore_private(const fs::path& destination) const {
    verify_pair();
    private_directory(destination);
    require(inspect_stores(snapshot_, destination) == captured_.at("private_files"), "Matched private restore lost state");
}

void RecoveryPair::restore(const MariaDb& database, const fs::path& destination) const {
    require(database.sql("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='dc24h'") == "0",
            "Matched recovery requires an empty database");
    restore_private(destination);
    auto client = sql_client(database, "mariadb");
    client.push_back("dc24h");
    checked(std::move(client), 45s, {}, dump_);
    require(database.sql("SELECT MAX(version) FROM dc24h.dc24h_schema_migrations") == std::to_string(version_),
            "Recovered DB migration version mismatch");
    verify(destination);
}

void initialize_recovery_ledger(const fs::path& path) {
    const auto directory = open_private_directory(path.parent_path());
    create_private(directory.get(), path.filename(), "");
}

std::string sign_recovery_pair(const fs::path& manifest, const fs::path& key_path, const fs::path& authentication) {
    const auto key = private_contents(key_path, 32);
    require(key.size() == 32, "Offline recovery key must be 256 bits");
    const auto key_id = sha256(key).substr(0, 32);
    const auto raw = private_contents(manifest, 4096);
    const auto domain = std::string("dc24h-beta08-offline-pair-v1") + '\0';
    const auto directory = open_private_directory(authentication.parent_path());
    const Json tag{{"schema", 1}, {"algorithm", "HMAC-SHA256"}, {"key_id", key_id},
                   {"pair_sha256", sha256(raw)}, {"mac", hmac_sha256(key, domain + raw)}};
    create_private(directory.get(), authentication.filename(), tag.dump() + "\n");
    return key_id;
}

void RecoveryPair::authenticate(const fs::path& trust) {
    private_directory(trust);
    const auto directory = open_private_directory(trust);
    create_private(directory.get(), "key", hex_bytes(random_token()));
    initialize_recovery_ledger(trust / "accepted");
    key_id_ = sign_recovery_pair(manifest_, trust / "key", authentication_);
}

void RecoveryPair::accept(const fs::path& trust, bool consume,
                          const std::function<void(bool appended)>& ledger_checkpoint) const {
    (void)accept_detached(authentication_, trust / "key", key_id_, trust / "accepted", consume, ledger_checkpoint);
}

Json RecoveryPair::accept_detached(const fs::path& authentication, const fs::path& key_path, std::string_view key_id,
                                   const fs::path& ledger_path, bool consume,
                                   const std::function<void(bool appended)>& ledger_checkpoint) const {
    require(hex_string(key_id, 32), "Independent offline trust anchor ID required");
    const auto pair = private_contents(manifest_, 4096);
    verify_pair();
    const auto key = private_contents(key_path, 32);
    const auto auth = Json::parse(private_contents(authentication, 4096));
    const auto valid_hex = [&](const char* name, std::size_t length) {
        return auth.contains(name) && auth[name].is_string() && hex_string(auth[name].get_ref<const std::string&>(), length);
    };
    require(auth.is_object() && auth.size() == 5 && member(auth, "schema").is_number_integer() && auth["schema"] == 1 &&
            member(auth, "algorithm") == "HMAC-SHA256" && valid_hex("key_id", 32) &&
            valid_hex("pair_sha256", 64) && valid_hex("mac", 64), "Invalid authenticated recovery format");
    const auto digest = sha256(pair);
    require(auth["pair_sha256"] == digest, "Authenticated pair digest mismatch");
    const auto domain = std::string("dc24h-beta08-offline-pair-v1") + '\0';
    const auto expected = hmac_sha256(key, domain + pair);
    const auto& mac = auth["mac"].get_ref<const std::string&>();
    require(key.size() == 32 && sha256(key).substr(0, 32) == key_id && auth["key_id"] == key_id &&
            CRYPTO_memcmp(mac.data(), expected.data(), expected.size()) == 0, "Unknown-key or invalid authenticated recovery pair");
    require(private_contents(manifest_, 4096) == pair, "Recovery manifest changed during verification");
    const auto directory = open_private_directory(ledger_path.parent_path());
    const Fd ledger(::openat(directory.get(), ledger_path.filename().c_str(), O_RDWR | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    struct stat pinned{}, current{};
    require(ledger.get() >= 0 && ::flock(ledger.get(), LOCK_EX) == 0 && ::fstat(ledger.get(), &pinned) == 0,
            "Could not lock recovery acceptance ledger");
    const auto raw = read_open_private(ledger, directory.get(), ledger_path.filename(), 1048576, true);
    require(raw.empty() || raw.ends_with('\n'), "Invalid recovery acceptance ledger");
    std::istringstream entries(raw);
    std::set<std::string> seen;
    for (std::string entry; std::getline(entries, entry);) {
        require(hex_string(entry, 64) && seen.insert(entry).second, "Invalid recovery acceptance ledger");
    }
    require(!seen.contains(digest), "Recovery pair already accepted");
    const auto same_ledger = [&] {
        return ::fstatat(directory.get(), ledger_path.filename().c_str(), &current, AT_SYMLINK_NOFOLLOW) == 0 &&
               current.st_ino == pinned.st_ino && current.st_dev == pinned.st_dev;
    };
    if (ledger_checkpoint) {
        ledger_checkpoint(false);
    }
    require(same_ledger(), "Recovery acceptance ledger replaced");
    if (consume) {
        require(raw.size() + 65 <= 1048576, "Recovery acceptance ledger is full");
        write_all(ledger.get(), digest + '\n');
        if (ledger_checkpoint) {
            ledger_checkpoint(true);
        }
        require(::fsync(ledger.get()) == 0, "Could not sync recovery acceptance ledger");
        require(same_ledger(), "Recovery acceptance ledger replaced during append");
    }
    return {{"schema", 1}, {"source_sha", source_sha_}, {"verified_components", private_recovery_files.size() + 1},
            {"authenticated", true}, {"key_id", key_id}, {"anti_reuse_recorded", consume}, {"restore_performed", false}};
}

void make_gateway_fixture(const fs::path& directory) {
    private_directory(directory);
    constexpr std::int64_t clock = 1763856000000;
    const std::string actor = "7";
    const std::string handle(32, 'Q'), zero(64, '0');
    save(directory / "mfa.json", {{"schema", 1}, {"accounts", {{actor, std::string(32, 'A')}}}});
    save(directory / "passkeys.json", {{"schema", 1}, {"rpID", "localhost"},
        {"users", Json::array({Json{{"actor", actor}, {"handle", handle}, {"epoch", 2}}})},
        {"credentials", Json::array({Json{{"actor", actor}, {"id", std::string(32, 'D')}, {"userHandle", handle},
            {"publicKey", std::string(40, 'P')}, {"counter", 4}, {"deviceType", "singleDevice"}, {"backedUp", false},
            {"transports", Json::array({"internal"})}, {"name", "Revoked CI fixture"}, {"createdAt", clock - 1000},
            {"lastUsedAt", clock - 500}, {"revokedAt", clock}}})}});
    save(directory / "rate-limits.json", {{"schema", 1}, {"buckets", Json::array({
        Json{{"key", zero}, {"count", 3}, {"starts", clock}}})}});
    write_private_file(directory / "replay.jsonl", Json{{"actor", actor}, {"step", 1234}}.dump() + '\n');
    constexpr auto at = "2026-11-23T00:00:00.000Z";
    constexpr auto event = "passkey_revoked";
    const auto digest = sha256(Json::array({1, 1, zero, event, at}).dump());
    write_private_file(directory / "audit.jsonl", Json{{"schema", 1}, {"sequence", 1}, {"previous", zero},
        {"event", event}, {"at", at}, {"digest", digest}}.dump() + '\n');
}

void seed_rollback_account(const MariaDb& database, std::string_view name) {
    require(name == "ci-prior-version" || name == "ci-dpkg" || name == "ci-recovery" || name == "ci-rollback",
            "Unsupported rollback fixture account");
    database.sql("INSERT INTO dc24h.dc24h_accounts (id,name,role,status,created_at,updated_at,revision) "
                 "VALUES (7,'" + std::string(name) + "','owner','active',1,2,2);"
                 "INSERT INTO dc24h.dc24h_account_credentials (account_id,verifier,created_at) "
                 "VALUES (7,UNHEX('00FF61'),2);");
}

void verify_rollback(const MariaDb& database, const fs::path& restored, const RecoveryPair& pair,
                     const fs::path& binary, const fs::path& config, int version) {
    require(database.sql("SELECT HEX(c.verifier),a.role,a.status,a.revision FROM dc24h.dc24h_accounts a "
                         "JOIN dc24h.dc24h_account_credentials c ON c.account_id=a.id WHERE a.id=7") ==
            "00FF61\towner\tactive\t2", "Recovered credential and grant state mismatch");
    require(database.sql("SELECT MAX(version) FROM dc24h.dc24h_schema_migrations") == std::to_string(version),
            "Recovered DB migration version mismatch");
    verify_database_status(binary, config, version);
    pair.verify(restored);
    const auto passkeys = Json::parse(private_contents(restored / "passkeys.json", 1024 * 1024));
    require(passkeys.at("users").at(0).at("epoch") == 2 &&
            !passkeys.at("credentials").at(0).at("revokedAt").is_null(), "Recovered passkey revocation was lost");
}

std::chrono::milliseconds restored_login_budget(const Json& catalog, std::string_view token,
                                                std::string_view actor, std::int64_t now) {
    require(hex_string(token, 64) && actor_id(actor) && now >= 0, "Invalid restored login-budget state");
    const auto key = hex_bytes(token);
    const auto& buckets = limiter_buckets(catalog);
    auto deadline = now;
    for (const auto& [name, limit] : std::array<std::pair<std::string, int>, 2>{
             std::pair{"login:global", 12}, std::pair{"login:" + std::string(actor), 4}}) {
        const auto digest = hmac_sha256(key, name);
        const Json* match = nullptr;
        for (const auto& entry : buckets) {
            if (entry.at("key") == digest) {
                match = &entry;
            }
        }
        require(match, "Restored private login-budget continuity missing");
        const auto starts = match->at("starts").get<std::int64_t>();
        require(starts <= now, "Invalid restored login-budget window");
        if (match->at("count") >= limit && now - starts < 60000) {
            deadline = std::max(deadline, starts + 60000);
        }
    }
    return std::chrono::milliseconds(deadline == now ? 0 : deadline - now + 1500);
}
} // namespace beta_test
