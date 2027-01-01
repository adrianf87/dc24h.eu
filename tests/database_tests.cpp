#include "dc24h/database/database.hpp"
#include "../src/database/backup/destination.hpp"

#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <cerrno>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <source_location>
#include <thread>

namespace {
ino_t changed_inode{};
const char* parent_to_move{};
const char* moved_parent{};
bool rename_flag_unsupported{};
bool staging_removal_failed{};
std::size_t directory_sync_calls{};
bool directory_sync_failed{};

ssize_t change_during_read(int fd, ssize_t count) {
    struct stat status{};
    if (count > 0 && changed_inode != 0 && ::fstat(fd, &status) == 0 && status.st_ino == changed_inode) {
        const auto result = parent_to_move ? ::rename(parent_to_move, moved_parent) : ::fchmod(fd, 0640);
        if (result == 0) { changed_inode = 0; }
    }
    return count;
}
}

extern "C" ssize_t __real_read(int, void*, size_t);
extern "C" ssize_t __real___read_chk(int, void*, size_t, size_t);
extern "C" ssize_t __wrap_read(int fd, void* buffer, size_t size) {
    return change_during_read(fd, __real_read(fd, buffer, size));
}
extern "C" ssize_t __wrap___read_chk(int fd, void* buffer, size_t size, size_t capacity) {
    return change_during_read(fd, __real___read_chk(fd, buffer, size, capacity));
}

extern "C" int __real_renameat2(int, const char*, int, const char*, unsigned int);
extern "C" int __wrap_renameat2(int from, const char* source, int to, const char* destination, unsigned int flags) {
    if (rename_flag_unsupported) {
        rename_flag_unsupported = false;
        errno = EOPNOTSUPP;
        return -1;
    }
    return __real_renameat2(from, source, to, destination, flags);
}

extern "C" int __real_unlinkat(int, const char*, int);
extern "C" int __wrap_unlinkat(int dir, const char* name, int flags) {
    if (staging_removal_failed && std::string_view(name).starts_with(".dc24h-backup-")) {
        staging_removal_failed = false;
        errno = EIO;
        return -1;
    }
    return __real_unlinkat(dir, name, flags);
}

extern "C" int __real_fsync(int);
extern "C" int __wrap_fsync(int fd) {
    struct stat state{};
    if (::fstat(fd, &state) == 0 && S_ISDIR(state.st_mode)) {
        ++directory_sync_calls;
        if (directory_sync_failed) {
            directory_sync_failed = false;
            errno = EIO;
            return -1;
        }
    }
    return __real_fsync(fd);
}

namespace {
void require(bool condition, std::source_location location = std::source_location::current()) {
    if (!condition) { throw std::runtime_error("Database assertion failed at line " + std::to_string(location.line())); }
}
void rejects(const std::function<void()>& action, std::string_view diagnostic = {},
             std::source_location location = std::source_location::current()) {
    try { action(); }
    catch (const std::exception& error) {
        require(diagnostic.empty() || diagnostic == error.what(), location);
        return;
    }
    require(false, location);
}

void backup_publication(const std::filesystem::path& directory) {
    namespace fs = std::filesystem;
    using dc24h::database::backup_detail::Destination;
    using dc24h::database::backup_detail::read_private_backup;
    require(fs::create_directory(directory));
    const auto target = directory / "archive.bk";
    constexpr std::string_view contents = "isolated backup fixture";
    {
        Destination interrupted(target.string());
        interrupted.emit(contents.data(), contents.size());
        require(!fs::exists(target));
    }
    require(fs::is_empty(directory));
    {
        Destination competing(target.string());
        competing.emit(contents.data(), contents.size());
        competing.finish();
        require(!fs::exists(target));
        std::ofstream(target) << "operator file";
        const auto syncs = directory_sync_calls;
        rename_flag_unsupported = true;
        rejects([&] { competing.publish(); }, "Database backup refused");
        require(!rename_flag_unsupported && directory_sync_calls == syncs);
    }
    require(std::distance(fs::directory_iterator(directory), fs::directory_iterator{}) == 1);
    {
        std::ifstream existing(target);
        std::string line;
        require(std::getline(existing, line) && line == "operator file");
    }
    require(fs::remove(target));
    Destination complete(target.string());
    complete.emit(contents.data(), contents.size());
    complete.finish();
    complete.publish();
    require(read_private_backup(target.string()) == contents);

    const auto fallback_target = directory / "fallback.bk";
    {
        Destination fallback(fallback_target.string());
        fallback.emit(contents.data(), contents.size());
        rename_flag_unsupported = true;
        directory_sync_failed = true;
        fallback.finish();
        rejects([&] { fallback.publish(); }, "Database backup published but directory sync failed");
        require(!rename_flag_unsupported && !directory_sync_failed);
    }
    require(read_private_backup(fallback_target.string()) == contents);

    const auto slow_cleanup_target = directory / "cleanup.bk";
    const auto syncs = directory_sync_calls;
    {
        Destination fallback(slow_cleanup_target.string());
        fallback.emit(contents.data(), contents.size());
        fallback.finish();
        rename_flag_unsupported = true;
        staging_removal_failed = true;
        rejects([&] { fallback.publish(); }, "Database backup published but temporary name removal failed");
        require(!rename_flag_unsupported && !staging_removal_failed);
        require(directory_sync_calls == syncs + 1);
        require(fs::hard_link_count(slow_cleanup_target) == 2);
    }
    require(directory_sync_calls == syncs + 2);
    require(fs::hard_link_count(slow_cleanup_target) == 1);
    require(read_private_backup(slow_cleanup_target.string()) == contents);
    require(std::distance(fs::directory_iterator(directory), fs::directory_iterator{}) == 3);
}

void unit() {
    using namespace dc24h::database;
    Options options;
    validate(options);
    options.enabled = true;
    rejects([&] { validate(options); });
    options.password_file = "private.password";
    validate(options);
    options.socket.clear();
    rejects([&] { validate(options); });
    options.host = "127.0.0.1";
    options.port = 3306;
    validate(options);
    options.port = 0;
    rejects([&] { validate(options); });
    options.port = 65536;
    rejects([&] { validate(options); });
    options.host.clear();
    options.port = 3306;
    options.socket = "/" + std::string(sizeof(sockaddr_un::sun_path) - 2, 'x');
    validate(options);
    options.socket.push_back('x');
    rejects([&] { validate(options); });
    options.socket = "/tmp/db.sock";
    for (const auto value : {"", "db-name", "db`name", "db;DROP", "db/name"}) {
        options.name = value; rejects([&] { validate(options); });
    }
    options.name = "dc24h";
    for (const auto value : {0U, 61U}) { options.timeout = value; rejects([&] { validate(options); }); }
    options.timeout = 60; validate(options);
    char path[] = "/tmp/dc24h-db-unit-XXXXXX";
    require(::mkdtemp(path) != nullptr);
    const auto dir = std::filesystem::path(path);
    struct Cleanup { std::filesystem::path dir; ~Cleanup() { std::filesystem::remove_all(dir); } } cleanup{dir};
    backup_publication(dir / "publication");
    const auto password = dir / "password";
    const auto write = [&](const std::string& content) {
        std::ofstream stream(password, std::ios::binary); stream << content; stream.close();
        require(::chmod(password.c_str(), 0600) == 0);
    };
    write("example secret'\\\r\n");
    require(read_password(password.string()) == "example secret'\\");
    for (const auto& value : {std::string(), std::string("x\0y", 3), std::string("x\ny"), std::string(4097, 'x')}) {
        write(value); rejects([&] { (void)read_password(password.string()); });
    }
    write(std::string(4096, 'x')); require(read_password(password.string()).size() == 4096);
    require(::chmod(password.c_str(), 0640) == 0);
    rejects([&] { (void)read_password(password.string()); });
    require(::chmod(password.c_str(), 0400) == 0);
    require(read_password(password.string()).size() == 4096);
    struct stat state{};
    require(::stat(password.c_str(), &state) == 0);
    changed_inode = state.st_ino;
    rejects([&] { (void)read_password(password.string()); });
    require(changed_inode == 0);
    require(::chmod(password.c_str(), 0600) == 0);

    const auto parent = dir / "private";
    require(::mkdir(parent.c_str(), 0700) == 0);
    std::filesystem::copy_file(password, parent / "password");
    const auto alias = dir / "alias";
    std::filesystem::create_directory_symlink(parent, alias);
    rejects([&] { (void)read_password((alias / "password").string()); });
    const auto nested_password = parent / "password";
    require(read_password(nested_password.string()).size() == 4096);
    require(::stat(nested_password.c_str(), &state) == 0);
    const auto moved = dir / "moved";
    changed_inode = state.st_ino;
    parent_to_move = parent.c_str();
    moved_parent = moved.c_str();
    rejects([&] { (void)read_password(nested_password.string()); });
    require(changed_inode == 0);
    parent_to_move = moved_parent = nullptr;
    std::filesystem::rename(moved, parent);
    require(::chmod(parent.c_str(), 0777) == 0);
    rejects([&] { (void)read_password((parent / "password").string()); });
    const auto link = dir / "link";
    std::filesystem::create_symlink(password, link);
    rejects([&] { (void)read_password(link.string()); });
    std::filesystem::remove(link); std::filesystem::create_hard_link(password, link);
    rejects([&] { (void)read_password(password.string()); });
    rejects([&] { (void)read_password(dir.string()); });
    const auto fifo = dir / "fifo"; require(::mkfifo(fifo.c_str(), 0600) == 0);
    rejects([&] { (void)read_password(fifo.string()); });
}
void integration(char* argv[]) {
    using namespace dc24h::database;
    Options options;
    options.enabled = true; options.socket = argv[1]; options.password_file = argv[2];
    Connection connection(options);
    connection.ping();
    const auto dir = std::filesystem::path(argv[2]).parent_path();
    const auto early = dir / "backup-before-schema.bk";
    rejects([&] { (void)backup(connection, early.string()); });
    require(!std::filesystem::exists(early));
    const std::string hostile = "zażółć' OR 1=1; -- \\";
    require(connection.scalar("SELECT ?", {hostile}) == hostile);
    require(connection.scalar("SELECT NULL") == std::nullopt);
    require(connection.scalar("SELECT REPEAT('a', 4096)")->size() == 4096);
    rejects([&] { (void)connection.scalar("SELECT REPEAT('a', 4097)"); });
    rejects([&] { (void)connection.scalar("SELECT 1, 2"); });
    rejects([&] { (void)connection.scalar("SELECT 1 WHERE FALSE"); });
    rejects([&] { (void)connection.scalar("SELECT 1 UNION ALL SELECT 2"); });
    rejects([&] { (void)connection.scalar("SELECT ?"); });
    rejects([&] { connection.execute("INVALID SQL WITH PRIVATE TOKEN"); });
    require(connection.scalar("SELECT 42") == "42");
    // Closing failed/oversized results leaves the same connection usable.
    Connection rival(options);
    const std::string lock_sql = "CONCAT('dc24h:', LEFT(SHA2(DATABASE(), 256), 52))";
    require(rival.scalar("SELECT GET_LOCK(" + lock_sql + ", 0)") == "1");
    rejects([&] { (void)migrate(connection); });
    require(rival.scalar("SELECT RELEASE_LOCK(" + lock_sql + ")") == "1");
    require(migrate(connection) == migration_catalog().size());
    require(migrate(connection) == 0);
    connection.execute("UPDATE dc24h_schema_migrations SET checksum = ? WHERE version=1", {std::string(64, '0')});
    rejects([&] { (void)migrate(connection); });
    connection.execute("UPDATE dc24h_schema_migrations SET checksum = ? WHERE version=1", {std::string(migration_catalog()[0].checksum)});
    require(migrate(connection) == 0);
    connection.execute("UPDATE dc24h_schema_migrations SET version = 99 WHERE version=2");
    rejects([&] { (void)migrate(connection); });
    connection.execute("UPDATE dc24h_schema_migrations SET version = 2 WHERE version=99");
    require(migrate(connection) == 0);
    const auto locked = dir / "backup-locked.bk";
    require(rival.scalar("SELECT GET_LOCK(" + lock_sql + ", 0)") == "1");
    rejects([&] { (void)backup(connection, locked.string()); });
    require(!std::filesystem::exists(locked));
    require(rival.scalar("SELECT RELEASE_LOCK(" + lock_sql + ")") == "1");
    {
        auto open = connection.transaction();
        const auto blocked = dir / "backup-open.bk";
        rejects([&] { (void)backup(connection, blocked.string()); });
        require(!std::filesystem::exists(blocked));
        open.rollback();
    }
    std::exception_ptr thread_error;
    std::thread worker([&] {
        try {
            (void)backup(connection, (dir / "backup-thread.bk").string());
            thread_error = std::make_exception_ptr(std::runtime_error("wrong thread accepted"));
        } catch (const Error& error) {
            if (error.kind() != ErrorKind::wrong_thread) { thread_error = std::current_exception(); }
        } catch (...) { thread_error = std::current_exception(); }
    });
    worker.join();
    if (thread_error) { std::rethrow_exception(thread_error); }
    require(!std::filesystem::exists(dir / "backup-thread.bk"));
    const Bytes account_name{'b','a','c','k','u','p','-','u','s','e','r'};
    const Bytes verifier{0x00, 0xff, 0x61};
    require(connection.execute_prepared(
        "INSERT INTO dc24h_accounts (id,name,role,status,created_at,updated_at,revision) VALUES (?,?,?,?,?,?,?)",
        {std::int64_t{7}, account_name, Bytes{'r','e','g','i','s','t','e','r','e','d'}, Bytes{'a','c','t','i','v','e'},
         std::int64_t{1}, std::int64_t{1}, std::int64_t{1}}).affected_rows == 1);
    require(connection.execute_prepared(
        "INSERT INTO dc24h_account_credentials (account_id,verifier,created_at) VALUES (?,?,?)",
        {std::int64_t{7}, verifier, std::int64_t{1}}).affected_rows == 1);
    connection.execute("SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED");
    {
        auto snapshot = connection.transaction(Snapshot::consistent);
        rival.execute("UPDATE dc24h_accounts SET revision=2 WHERE id=7");
        require(connection.scalar("SELECT revision FROM dc24h_accounts WHERE id=7") == "1");
        snapshot.rollback();
        require(connection.scalar("SELECT revision FROM dc24h_accounts WHERE id=7") == "2");
    }
    const auto snap = dir / "backup-roundtrip.bk";
    const auto report = backup(connection, snap.string());
    require(report.rows == migration_catalog().size() + 2 && report.bytes > 32 &&
            report.bytes == std::filesystem::file_size(snap));
    struct stat state{};
    require(::stat(snap.c_str(), &state) == 0 && (state.st_mode & 0777) == 0600 && state.st_nlink == 1);
    const auto body = [&] {
        std::ifstream stream(snap, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>());
    }();
    const auto secret = read_password(argv[2]);
    require(body.find(secret) == std::string::npos);
    require(body.find(std::string(account_name.begin(), account_name.end())) != std::string::npos);
    require(body.find(std::string(verifier.begin(), verifier.end())) != std::string::npos);
    require(connection.scalar("SELECT IS_FREE_LOCK(" + lock_sql + ")") == "1");
    require(!connection.in_transaction());
    const auto duplicate = dir / "backup-existing.bk";
    std::filesystem::copy_file(snap, duplicate);
    const auto preserved = body;
    rejects([&] { (void)backup(connection, duplicate.string()); });
    require(std::filesystem::file_size(duplicate) == preserved.size());
    const auto link = dir / "backup-link.bk";
    std::filesystem::create_symlink(snap, link);
    rejects([&] { (void)backup(connection, link.string()); });
    require(std::filesystem::file_size(snap) == preserved.size());
    connection.execute("DELETE FROM dc24h_account_credentials");
    connection.execute("DELETE FROM dc24h_accounts");
    const auto drifted = dir / "backup-drifted.bk";
    const auto redirects = "ALTER TABLE dc24h_moderation_redirects ";
    require(connection.scalar("SELECT COUNT(*) FROM dc24h_moderation_redirects") == "0");
    connection.execute(std::string(redirects) + "CHANGE COLUMN label drifted_label VARBINARY(64) NOT NULL");
    rejects([&] { (void)backup(connection, drifted.string()); });
    require(!std::filesystem::exists(drifted));
    rejects([&] { (void)restore(connection, snap.string()); });
    require(connection.scalar("SELECT COUNT(*) FROM dc24h_accounts") == "0");
    connection.execute(std::string(redirects) + "CHANGE COLUMN drifted_label label VARBINARY(64) NOT NULL");
    auto damaged = preserved;
    damaged.back() = static_cast<char>(static_cast<unsigned char>(damaged.back()) ^ 0x01);
    const auto bad = dir / "backup-damaged.bk";
    { std::ofstream stream(bad, std::ios::binary); stream << damaged; }
    require(::chmod(bad.c_str(), 0600) == 0);
    rejects([&] { (void)restore(connection, bad.string()); });
    require(connection.scalar("SELECT COUNT(*) FROM dc24h_accounts") == "0");
    require(::chmod(snap.c_str(), 0640) == 0);
    rejects([&] { (void)restore(connection, snap.string()); });
    require(::chmod(snap.c_str(), 0600) == 0);
    const auto restored = restore(connection, snap.string());
    require(restored.rows == 2);
    const auto stored = connection.query("SELECT verifier FROM dc24h_account_credentials WHERE account_id=7");
    require(stored.rows.size() == 1 && stored.rows[0][0] && *stored.rows[0][0] == std::string(verifier.begin(), verifier.end()));
    rejects([&] { (void)restore(connection, snap.string()); });
    require(connection.scalar("SELECT COUNT(*) FROM dc24h_accounts") == "1");
    const auto next = connection.execute_prepared(
        "INSERT INTO dc24h_accounts (name,role,status,created_at,updated_at) VALUES (?,?,?,?,?)",
        {Bytes{'n','e','x','t'}, Bytes{'r','e','g','i','s','t','e','r','e','d'}, Bytes{'d','i','s','a','b','l','e','d'}, std::int64_t{2}, std::int64_t{2}});
    require(next.insert_id == 8 && next.affected_rows == 1);
    connection.execute("DELETE FROM dc24h_account_credentials");
    connection.execute("DELETE FROM dc24h_accounts");
    require(connection.scalar("SELECT COUNT(*) FROM dc24h_accounts") == "0");
    require(!connection.in_transaction());
    connection.ping();
    std::filesystem::remove(snap);
    std::filesystem::remove(duplicate);
    std::filesystem::remove(link);
    std::filesystem::remove(bad);

}
}
int main(int argc, char* argv[]) {
    try {
        if (argc == 1) { unit(); }
        else if (argc == 3) { integration(argv); }
        else { throw std::runtime_error("Invalid test arguments"); }
        std::cout << "Database checks passed\n";
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n'; return 1;
    }
}
