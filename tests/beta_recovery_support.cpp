#include "beta_recovery_support.hpp"
#include "beta_private_files.hpp"
#include "dc24h/version.hpp"

#include <openssl/crypto.h>

#include <array>
#include <charconv>
#include <csignal>
#include <fcntl.h>
#include <regex>
#include <set>
#include <sstream>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace beta_test {
namespace {

constexpr auto max_dump = 16 * 1024 * 1024;
constexpr std::array stores{std::pair{"mfa.json", 16384}, std::pair{"replay.jsonl", 1024 * 1024},
    std::pair{"audit.jsonl", 8 * 1024 * 1024}, std::pair{"passkeys.json", 1024 * 1024},
    std::pair{"rate-limits.json", 65536}};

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

void validate_store(std::string_view name, const std::string& data) {
    if (name == "replay.jsonl" || name == "audit.jsonl") {
        require(data.ends_with('\n'), "Truncated private journal");
        std::istringstream input(data);
        std::string previous(64, '0');
        std::size_t sequence = 1;
        for (std::string line; std::getline(input, line);) {
            const auto row = Json::parse(line);
            if (name == "replay.jsonl") {
                require(row.is_object() && (row.size() == 2 || row.size() == 3) &&
                        member(row, "actor").is_string() && actor_id(row.at("actor").get<std::string>()) &&
                        member(row, "step").is_number_integer() && row.at("step") >= 0 &&
                        row.at("step") <= 9007199254740991LL &&
                        (row.size() == 2 || (member(row, "nonce").is_string() &&
                         hex_string(row.at("nonce").get<std::string>(), 32))), "Invalid MFA replay journal");
            } else {
                require(row.is_object() && row.size() == 6 && member(row, "schema").is_number_integer() &&
                        row.at("schema") == 1 && member(row, "sequence").is_number_integer() &&
                        row.at("sequence") == sequence && member(row, "previous") == previous &&
                        member(row, "event").is_string() && member(row, "at").is_string(), "Broken gateway audit chain");
                const auto digest = sha256(Json::array({1, sequence, previous, row.at("event"), row.at("at")}).dump());
                require(member(row, "digest") == digest, "Broken gateway audit digest");
                previous = digest;
                ++sequence;
            }
        }
        return;
    }
    const auto catalog = Json::parse(data);
    require(catalog.is_object() && member(catalog, "schema").is_number_integer() &&
            catalog.at("schema") == 1, "Invalid private store schema");
    if (name == "rate-limits.json") {
        (void)limiter_buckets(catalog);
    } else if (name == "mfa.json") {
        const auto& accounts = member(catalog, "accounts");
        require(catalog.size() == 2 && accounts.is_object() && !accounts.empty() && accounts.size() <= 64,
                "Invalid synthetic MFA catalog");
        static const std::regex seed("[A-Z2-7]{32}([A-Z2-7]{8}){0,4}");
        std::set<std::string> distinct;
        for (const auto& [actor, value] : accounts.items()) {
            require(actor_id(actor) && value.is_string() && std::regex_match(value.get<std::string>(), seed) &&
                    distinct.insert(value.get<std::string>()).second, "Invalid synthetic MFA account");
        }
    } else {
        require(catalog.size() == 4 && member(catalog, "rpID") == "localhost" &&
                member(catalog, "credentials").is_array() && member(catalog, "users").is_array() &&
                catalog.at("credentials").size() <= 256 && catalog.at("users").size() <= 64,
                "Invalid synthetic passkey store");
    }
}

Json describe(std::string_view contents) {
    return {{"size", contents.size()}, {"sha256", sha256(contents)}};
}

Json inspect_stores(const fs::path& directory, const fs::path& copy_to = {}) {
    const auto source = open_private_directory(directory);
    const auto target = copy_to.empty() ? Fd{} : open_private_directory(copy_to);
    Json files = Json::object();
    for (const auto& [name, maximum] : stores) {
        const auto payload = read_private(source.get(), name, static_cast<std::size_t>(maximum));
        validate_store(name, payload);
        files[name] = describe(payload);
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

void verify_sql_history(const std::string& dump, const fs::path& migrations, int version) {
    const auto catalog = Json::parse(read_file(migrations / "manifest.json")).at("migrations");
    require(catalog.is_array() && catalog.size() >= static_cast<std::size_t>(version), "Missing trusted migration catalog");
    std::map<int, std::pair<std::string, std::string>> expected;
    for (int i = 1; i <= version; ++i) {
        const auto& row = catalog.at(static_cast<std::size_t>(i - 1));
        require(row.at("version") == i, "Invalid trusted migration catalog");
        const auto& files = row.at("files");
        require(files.is_array() && !files.empty(), "Invalid trusted migration catalog");
        std::string payload;
        for (const auto& file : files) {
            const auto name = file.get<std::string>();
            require(fs::path(name).filename() == name && fs::path(name).extension() == ".sql",
                    "Invalid migration filename");
            const auto sql = read_file(migrations / name);
            require(!sql.empty() && sql.size() <= 65536, "Invalid migration source");
            if (files.size() > 1) {
                payload += std::to_string(sql.size()) + ':';
            }
            payload += sql;
        }
        expected.emplace(i, std::pair{row.at("name").get<std::string>(), sha256(payload)});
    }

    const std::regex prefix(R"(^INSERT INTO `dc24h_schema_migrations` VALUES\b)");
    const std::regex entry(R"(\(\s*([1-9][0-9]*)\s*,\s*'([a-z0-9_]+)'\s*,\s*'([0-9a-f]{64})'\s*,\s*'[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?'\s*,\s*'applied'\s*\))");
    std::istringstream sql(dump);
    int declarations = 0;
    for (std::string line; std::getline(sql, line);) {
        line = trim(line);
        declarations += line.starts_with("CREATE TABLE `dc24h_schema_migrations` (");
        std::smatch instruction;
        if (!std::regex_search(line, instruction, prefix)) {
            continue;
        }
        auto values = trim(instruction.suffix().str());
        while (!values.ends_with(';')) {
            require(std::getline(sql, line) && values.size() + line.size() <= 65535,
                    "Incomplete migration SQL export");
            values += ' ' + trim(line);
        }
        require(values.size() <= 65536, "Oversized migration SQL export");
        std::size_t cursor = 0;
        for (std::sregex_iterator it(values.begin(), values.end(), entry), end; it != end; ++it) {
            const auto offset = static_cast<std::size_t>(it->position());
            require(trim(std::string_view(values).substr(cursor, offset - cursor)) == (cursor == 0 ? "" : ","),
                    "Malformed migration SQL separator");
            const auto identity = expected.find(std::stoi((*it)[1].str()));
            require(identity != expected.end() && identity->second == std::pair{(*it)[2].str(), (*it)[3].str()},
                    "Unexpected or duplicate migration identity");
            expected.erase(identity);
            cursor = offset + static_cast<std::size_t>(it->length());
        }
        require(cursor > 0 && trim(std::string_view(values).substr(cursor)) == ";", "Malformed migration SQL export");
    }
    require(declarations == 1 && expected.empty(), "Incomplete matched schema migration export");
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

MariaDbTools recovery_database_tools() {
    MariaDbTools commands{tool("mariadb-install-db"), tool("mariadbd"), tool("mariadb"), tool("mariadb-admin")};
    require(!commands.install.empty() && !commands.daemon.empty() && !commands.client.empty() &&
            !commands.admin.empty() && !tool("mariadb-dump").empty(), "MariaDB fixture tools unavailable");
    return commands;
}

fs::path database_config(const MariaDb& database) {
    const auto path = database.directory.path / "hub.ini";
    write_private_file(path, "[network]\nlisten=127.0.0.1:0\n" + database.config());
    return path;
}

void migrate(const fs::path& binary, const fs::path& config) {
    checked({binary.string(), "--config", config.string(), "--migrate-database"}, 30s);
}

void verify_database_status(const fs::path& binary, const fs::path& config, int version) {
    const auto schema = std::to_string(version);
    const auto result = checked({binary.string(), "--config", config.string(), "--database-status"}, 30s);
    require(result.find("version=" + schema + " latest=" + schema + " pending=0 dirty=no") != result.npos,
            "C++ binary did not accept the recovered database schema");
}

std::string program_version(const fs::path& binary) {
    return trim(checked({binary.string(), "--version"}, 30s));
}

std::string current_version() {
    return "dc24h.eu " + std::string(dc24h::release_name) + " (" + std::string(dc24h::version) + ")";
}

void verify_checkout(const fs::path& historical) {
    require(trim(checked({"git", "-C", historical.string(), "rev-parse", "HEAD"}, 10s)) == previous_sha,
            "Historical checkout provenance is not pinned");
}

void report_if_requested(std::string_view name, const Json& value) {
    const auto directory = environment("DC24H_VM_REPORT_DIR");
    if (!directory.empty()) {
        require(fs::is_directory(directory), "Expected isolated evidence directory is missing");
        save(fs::path(directory) / name, value);
    }
}

std::string hex_bytes(std::string_view input) {
    require(input.size() % 2 == 0 && hex_string(input, input.size()), "Invalid fixture hex encoding");
    std::string bytes;
    for (std::size_t i = 0; i < input.size(); i += 2) {
        unsigned int byte = 0;
        (void)std::from_chars(input.data() + i, input.data() + i + 2, byte, 16);
        bytes += static_cast<char>(byte);
    }
    return bytes;
}

RecoveryPair::RecoveryPair(const fs::path& root, const MariaDb& database, const fs::path& gateway,
                           const fs::path& migrations, std::string sha, int version)
    : dump_(root / "checkpoint.sql"), snapshot_(root / "snapshot"), manifest_(root / "recovery-pair.json"),
      authentication_(root / "recovery-auth.json"), source_sha_(std::move(sha)), version_(version) {
    require(hex_string(source_sha_, 40), "Exact source SHA required");
    auto client = sql_client(database, "mariadb");
    client.insert(client.end(), {"--batch", "--skip-column-names", "--unbuffered"});
    Session lock(std::move(client), {}, {}, true);
    lock.send("FLUSH TABLES WITH READ LOCK;\nSELECT 'CI_LOCKED';\n");
    require(lock.receive(10s) == "CI_LOCKED" && !lock.child().poll(), "Cannot acquire isolated MariaDB read lock");
    const auto before = inspect_stores(gateway);
    auto dump = sql_client(database, "mariadb-dump");
    dump.insert(dump.end(), {"--single-transaction", "--quick", "--skip-lock-tables", "--hex-blob", "dc24h"});
    checked(std::move(dump), 45s, {}, {}, dump_);
    const auto payload = private_contents(dump_, max_dump);
    verify_sql_history(payload, migrations, version_);
    private_directory(snapshot_);
    const auto snapshot = inspect_stores(gateway, snapshot_);
    require(before == snapshot && inspect_stores(gateway) == before,
            "Private files changed during the stopped-writer capture");
    captured_ = {{"schema", 1}, {"commit_sha", source_sha_}, {"migration_rows", version_},
                 {"mariadb_dump", describe(payload)}, {"private_files", snapshot}};
    save(manifest_, captured_);
    verify_pair();
    lock.send("UNLOCK TABLES;\nquit\n");
    require(lock.child().wait(5s, "MariaDB read lock release") == 0, "Cannot release MariaDB snapshot lock");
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

void RecoveryPair::restore(const MariaDb& database, const fs::path& destination) const {
    require(database.sql("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='dc24h'") == "0",
            "Matched recovery requires an empty database");
    verify_pair();
    private_directory(destination);
    require(inspect_stores(snapshot_, destination) == captured_.at("private_files"), "Matched private restore lost state");
    auto client = sql_client(database, "mariadb");
    client.push_back("dc24h");
    checked(std::move(client), 45s, {}, dump_);
    require(database.sql("SELECT MAX(version) FROM dc24h.dc24h_schema_migrations") == std::to_string(version_),
            "Recovered DB migration version mismatch");
    verify(destination);
}

void RecoveryPair::authenticate(const fs::path& trust) {
    private_directory(trust);
    const auto key = hex_bytes(random_token());
    const auto directory = open_private_directory(trust);
    create_private(directory.get(), "key", key);
    create_private(directory.get(), "accepted", "");
    key_id_ = sha256(key).substr(0, 32);
    const auto raw = private_contents(manifest_, 4096);
    const auto domain = std::string("dc24h-beta08-offline-pair-v1") + '\0';
    save(authentication_, {{"schema", 1}, {"algorithm", "HMAC-SHA256"}, {"key_id", key_id_},
                            {"pair_sha256", sha256(raw)}, {"mac", hmac_sha256(key, domain + raw)}});
}

void RecoveryPair::accept(const fs::path& trust, bool consume) const {
    verify_pair();
    const auto key = private_contents(trust / "key", 32);
    const auto pair = private_contents(manifest_, 4096);
    const auto auth = Json::parse(private_contents(authentication_, 4096));
    const auto domain = std::string("dc24h-beta08-offline-pair-v1") + '\0';
    const auto expected = hmac_sha256(key, domain + pair);
    const auto digest = sha256(pair);
    const auto mac = auth.at("mac").get<std::string>();
    require(key.size() == 32 && hex_string(key_id_, 32) && sha256(key).substr(0, 32) == key_id_ &&
            auth.at("schema") == 1 && auth.at("algorithm") == "HMAC-SHA256" &&
            auth.at("key_id") == key_id_ && auth.at("pair_sha256") == digest &&
            mac.size() == expected.size() && CRYPTO_memcmp(mac.data(), expected.data(), expected.size()) == 0,
            "Detached rollback authentication failed");
    const auto directory = open_private_directory(trust);
    const Fd ledger(::openat(directory.get(), "accepted", O_RDWR | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    struct stat pinned{}, current{};
    require(ledger.get() >= 0 && ::flock(ledger.get(), LOCK_EX) == 0 && ::fstat(ledger.get(), &pinned) == 0,
            "Could not lock recovery acceptance ledger");
    const auto raw = read_private(directory.get(), "accepted", 1048576, true);
    require(raw.empty() || raw.ends_with('\n'), "Invalid recovery acceptance ledger");
    std::istringstream entries(raw);
    std::set<std::string> seen;
    for (std::string entry; std::getline(entries, entry);) {
        require(hex_string(entry, 64) && seen.insert(entry).second, "Invalid recovery acceptance ledger");
    }
    require(!seen.contains(digest), "Recovery pair already accepted");
    require(::fstatat(directory.get(), "accepted", &current, AT_SYMLINK_NOFOLLOW) == 0 &&
            current.st_ino == pinned.st_ino && current.st_dev == pinned.st_dev,
            "Recovery acceptance ledger changed");
    if (consume) {
        require(raw.size() + 65 <= 1048576, "Recovery acceptance ledger is full");
        write_all(ledger.get(), digest + '\n');
        require(::fsync(ledger.get()) == 0, "Could not sync recovery acceptance ledger");
    }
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
    require(name == "ci-prior-version" || name == "ci-dpkg", "Unsupported rollback fixture account");
    database.sql("INSERT INTO dc24h.dc24h_accounts (id,name,role,status,created_at,updated_at,revision) "
                 "VALUES (7,'" + std::string(name) + "','owner','active',1,2,2);"
                 "INSERT INTO dc24h.dc24h_account_credentials (account_id,verifier,created_at) "
                 "VALUES (7,UNHEX('00FF61'),2);");
}

void verify_rollback(const MariaDb& database, const fs::path& restored, const RecoveryPair& pair,
                     const fs::path& binary, const fs::path& config) {
    require(database.sql("SELECT HEX(c.verifier),a.role,a.status,a.revision FROM dc24h.dc24h_accounts a "
                         "JOIN dc24h.dc24h_account_credentials c ON c.account_id=a.id WHERE a.id=7") ==
            "00FF61\towner\tactive\t2", "Recovered credential and grant state mismatch");
    require(database.sql("SELECT MAX(version) FROM dc24h.dc24h_schema_migrations") == "11",
            "Recovered DB migration version mismatch");
    verify_database_status(binary, config, 11);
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
