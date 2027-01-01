#include "dc24h/logging/logger.hpp"
#include "dc24h/logging/stderr_sink.hpp"
#include "dc24h/storage/file.hpp"
#include <pwd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <cerrno>
#include <cstdarg>
#include <unistd.h>
#include <utf8proc.h>
#include <algorithm>
#include <chrono>
#include <new>
#include <atomic>
#include <thread>
#include <vector>
#include <regex>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>

namespace {
// Tests drive the same I/O workers as the hub. Only the fault controls are
// shared across fork. The write wrapper must remain safe in the child.
struct WriteFaults {
    std::atomic<bool> fail{};
    std::atomic<bool> stall{};
    std::atomic<bool> stalled{};
    std::atomic<bool> fail_text_creation{};
    std::atomic<bool> delay_diagnostic_setup{};
    dc24h::storage::FileIdentity stall_target{};
    dc24h::storage::FileIdentity write_target{};
    std::atomic<unsigned> next_step{};
    std::atomic<unsigned> step_count{};
    std::array<int, 16> steps{};
};
static_assert(std::atomic<unsigned>::is_always_lock_free && std::atomic<bool>::is_always_lock_free);

WriteFaults& shared_faults() {
    void* memory = ::mmap(nullptr, sizeof(WriteFaults), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (memory == MAP_FAILED) { std::abort(); }
    return *new (memory) WriteFaults;
}

WriteFaults& faults = shared_faults();
constexpr int disconnect_writer = std::numeric_limits<int>::min();
std::atomic<bool> move_credential_before_open{false};

int apply_diagnostic_setup_delay(int result, const struct stat* status) {
    if (result == 0 && faults.delay_diagnostic_setup.load() &&
        dc24h::storage::identity(*status) == faults.write_target && faults.delay_diagnostic_setup.exchange(false)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(40));
    }
    return result;
}
}

extern "C" int __real_fstat(int fd, struct stat* status);
extern "C" int __wrap_fstat(int fd, struct stat* status) {
    return apply_diagnostic_setup_delay(__real_fstat(fd, status), status);
}

#if defined(__GLIBC__)
#if !__GLIBC_PREREQ(2, 33)
// Older glibc headers inline fstat as a call to __fxstat in optimized builds.
extern "C" int __real___fxstat(int version, int fd, struct stat* status);
extern "C" int __wrap___fxstat(int version, int fd, struct stat* status) {
    return apply_diagnostic_setup_delay(__real___fxstat(version, fd, status), status);
}
#endif
#endif

extern "C" ssize_t __real_write(int, const void*, size_t);
extern "C" ssize_t __wrap_write(int fd, const void* data, size_t bytes) {
    struct stat status{};
    if (::fstat(fd, &status) == 0) {
        const auto identity = dc24h::storage::identity(status);
        if (faults.stall.load() && identity == faults.stall_target) {
            faults.stalled.store(true);
            const timespec delay{0, 1000000};
            while (faults.stall.load()) { (void)::nanosleep(&delay, nullptr); }
        }
        if (faults.fail.load() && identity == faults.write_target) { errno = ENOSPC; return -1; }
        if (const auto count = faults.step_count.load(); count > 0 && identity == faults.write_target) {
            const auto index = faults.next_step.fetch_add(1);
            if (index < count) {
                const auto step = faults.steps[index];
                if (step == disconnect_writer) { ::_exit(1); }
                if (step < 0) { errno = -step; return -1; }
                if (step == 0) { return 0; }
                bytes = std::min(bytes, static_cast<std::size_t>(step));
            }
        }
    }
    return __real_write(fd, data, bytes);
}

extern "C" int __real_openat(int, const char*, int, ...);
extern "C" int __wrap_openat(int directory, const char* name, int flags, ...) {
    if ((flags & O_CREAT) == 0) { return __real_openat(directory, name, flags); }
    if (std::string_view(name) == "race.log" && move_credential_before_open.exchange(false)) {
        if (::renameat(directory, "fixture.credential", directory, name) != 0) { std::abort(); }
    }
    if (std::string_view(name) == "rotate.log" && faults.fail_text_creation.load()) {
        errno = ENOSPC;
        return -1;
    }
    va_list arguments;
    va_start(arguments, flags);
    const auto mode = va_arg(arguments, int);
    va_end(arguments);
    return __real_openat(directory, name, flags, mode);
}

namespace {
namespace fs = std::filesystem;
using Event = dc24h::logging::ConnectionEvent;
using Language = dc24h::i18n::Language;
void require(bool condition, const char* message) {
    if (!condition) { throw std::runtime_error(message); }
}
struct Fixture {
    fs::path dir;
    Fixture() {
        char name[] = "/tmp/dc24h-logging-XXXXXX";
        const char* path = ::mkdtemp(name);
        require(path != nullptr, "mkdtemp failed");
        dir = path;
    }
    ~Fixture() { std::error_code ec; fs::remove_all(dir, ec); }
    std::string contents(std::string_view name) const {
        std::ifstream file(dir / std::string(name), std::ios::binary);
        return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
    }
};
std::size_t occurrences(const std::string& text, std::string_view value) {
    std::size_t count = 0;
    for (std::size_t at = text.find(value); at != std::string::npos;
         at = text.find(value, at + value.size())) { ++count; }
    return count;
}
struct stat stat_path(const fs::path& path) {
    struct stat state{};
    require(::stat(path.c_str(), &state) == 0, "missing fault injection file");
    return state;
}

#include "logging_tests_io_fault_fixtures.inc"

#include "logging_tests_rotation_and_queue.inc"

void text_rotation_reopens_only_owned_paths() {
    using namespace dc24h::logging;
    Fixture f;
    const auto text = f.dir / "rotate.log";
    const auto backup = f.dir / "rotate.log.1";
    const auto credential = f.dir / "credential";
    seed_private_file(text, "PREVIOUS\n");
    seed_private_file(backup, "OLDER\n");
    seed_private_file(credential, "PRIVATE\n");
    {
        Logger logger({.file_path = text.string(), .protected_paths = {credential.string()}});
        // Grow the file while the logger is idle to exercise the exact size boundary cheaply.
        fs::resize_file(text, managed_log_limit - 1);
        fs::remove(backup);
        fs::create_symlink(credential, backup);
        logger.info("UNSAFE_BACKUP");
        logger.flush();
        require(fs::is_symlink(backup) && fs::file_size(text) == managed_log_limit - 1,
                "unsafe backup was replaced or the file exceeded its limit");
        fs::remove(backup);
        seed_private_file(backup, "OLDER\n");

        faults.fail_text_creation.store(true);
        logger.info("NO_SPACE");
        logger.flush();
        faults.fail_text_creation.store(false);
        require(!fs::exists(text) && fs::file_size(backup) == managed_log_limit - 1,
                "failed reopen lost the previous active file");

        fs::create_symlink(credential, text);
        logger.info("UNSAFE_REOPEN");
        logger.flush();
        require(fs::is_symlink(text) && f.contents("credential") == "PRIVATE\n", "reopen touched a protected path");
        fs::remove(text);
        logger.info("AFTER_REOPEN");
        logger.flush();
        require((stat_path(text).st_mode & 0777) == 0600 && (stat_path(backup).st_mode & 0777) == 0600 &&
            stat_path(text).st_nlink == 1 && stat_path(backup).st_nlink == 1,
            "rotated log permissions or link count changed");
        require(f.contents("rotate.log").find("AFTER_REOPEN") != std::string::npos &&
            fs::file_size(backup) == managed_log_limit - 1 &&
            logger.sink_snapshot().text.write_failed_total == 3, "text rotation did not recover after ENOSPC");
        fs::resize_file(text, managed_log_limit);
        logger.info("SECOND_ROTATION");
        logger.flush();
        require(fs::file_size(backup) == managed_log_limit &&
            f.contents("rotate.log").find("SECOND_ROTATION") != std::string::npos, "second rotation failed");
        std::ifstream previous(backup);
        std::string first;
        std::getline(previous, first);
        require(first.find("AFTER_REOPEN") != std::string::npos, "rotation kept more than one historical generation");
    }
}

void fatal_diagnostic_retries_short_writes() {
    using namespace dc24h::logging;
    constexpr std::string_view expected = "fatal Żółć\n";
    for (const bool regular : {false, true}) {
        Fixture f;
        int pipe[2]{};
        require(::pipe2(pipe, O_CLOEXEC | O_NONBLOCK) == 0, "could not create diagnostic pipe");
        const dc24h::storage::FileDescriptor read_end(pipe[0]), write_end(pipe[1]);
        const dc24h::storage::FileDescriptor file(::open((f.dir / "stderr.log").c_str(),
                                                       O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        require(static_cast<bool>(file), "could not create diagnostic file");
        const int target = regular ? file.get() : write_end.get();
        const ScopedStderr stderr_redirect(target);
        struct stat status{};
        require(::fstat(target, &status) == 0, "could not inspect diagnostic output");
        inject_write_steps(status, {7, -EINTR, -EAGAIN, 1});
        faults.delay_diagnostic_setup.store(regular);
        write_diagnostic_to_stderr(expected);
        if (regular) {
            require(!faults.delay_diagnostic_setup.load(), "diagnostic setup delay was not exercised");
            require(f.contents("stderr.log") == expected, "fatal regular-file writes did not resume at the short-write offset");
        } else {
            char buffer[128]{};
            const auto count = ::read(read_end.get(), buffer, sizeof(buffer));
            require(count == static_cast<ssize_t>(expected.size()) && std::string_view(buffer, expected.size()) == expected,
                    "fatal pipe writes did not resume at the short-write offset");
        }
    }

    {
        int pipe[2]{};
        require(::pipe2(pipe, O_CLOEXEC | O_NONBLOCK) == 0, "could not create broken diagnostic pipe");
        const dc24h::storage::FileDescriptor writer(pipe[1]);
        ::close(pipe[0]);
        const ScopedStderr stderr_redirect(writer.get());
        const auto start = std::chrono::steady_clock::now();
        write_diagnostic_to_stderr(expected); // Real EPIPE with default SIGPIPE disposition.
        require(std::chrono::steady_clock::now() - start < std::chrono::milliseconds(150),
                "broken stderr held up fatal diagnostics");
    }

    {
        int pipe[2]{};
        require(::pipe2(pipe, O_CLOEXEC | O_NONBLOCK) == 0, "could not create full diagnostic pipe");
        const dc24h::storage::FileDescriptor read_end(pipe[0]), writer(pipe[1]);
        char fill[4096]{};
        while (::write(writer.get(), fill, sizeof(fill)) > 0) {}
        require(errno == EAGAIN, "could not fill diagnostic pipe");
        const ScopedStderr stderr_redirect(writer.get());
        const auto start = std::chrono::steady_clock::now();
        write_diagnostic_to_stderr(expected);
        require(std::chrono::steady_clock::now() - start < std::chrono::milliseconds(150),
                "backpressured stderr held up fatal diagnostics");
    }
}

#include "logging_tests_protected_files.inc"

}
int main() {
    if (dc24h::i18n::translate("Users stopped; online=0", dc24h::i18n::Language::pl) !=
        "Użytkownicy zakończeni; online=0") { return 1; }
    try {
        severity_and_sanitization();
        levels();
        peer_events_and_budget();
        unicode_bounds_and_single_records();
        window_rollover_and_polish();
        concurrent_peer_budget();
        severity_reserves_and_sink_isolation();
        json_queue_reserves_capacity_for_lifecycle_records();
        connection_log_rotates_with_one_writer();
        connection_log_refuses_changed_rotation_paths();
        text_io_accounting_and_recovery();
        text_eagain_on_stderr_is_retried();
        json_io_failure_counts_partial_and_unavailable_records();
        shutdown_accounts_for_pending_records();
        suppression_reports_survive_congestion_and_idle_windows();
        write_failure_keeps_suppression_totals();
        reports_a_second_outage_after_the_warning_interval();
        disconnected_writer_accounts_for_chat_suppression();
        text_writer_survives_blocked_json_and_json_failure();
        text_rotation_reopens_only_owned_paths();
        fatal_diagnostic_retries_short_writes();
        protected_inode_is_refused_after_a_name_change();
        chat_budget_levels_and_localization();
        private_file_and_security_records();
        std::cout << "Logging levels, sanitization, connection events and rate budget OK\n";
    } catch (const std::exception& error) {
        std::cerr << "FAIL: " << error.what() << '\n';
        return EXIT_FAILURE;
    }
}
