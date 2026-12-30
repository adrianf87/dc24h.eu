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

void inject_write_steps(const struct stat& state, std::initializer_list<int> steps) {
    require(steps.size() <= faults.steps.size(), "too many fault injection steps");
    faults.step_count.store(0);
    faults.write_target = dc24h::storage::identity(state);
    std::ranges::copy(steps, faults.steps.begin());
    faults.next_step.store(0);
    faults.step_count.store(static_cast<unsigned>(steps.size()));
}

void inject_write_steps(const fs::path& path, std::initializer_list<int> steps) {
    inject_write_steps(stat_path(path), steps);
}

template <class Predicate>
void eventually(Predicate done, const char* message) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (!done() && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    require(done(), message);
}

struct BlockWrites {
    explicit BlockWrites(const fs::path& path) {
        faults.stall_target = dc24h::storage::identity(stat_path(path));
        faults.stalled.store(false);
        faults.stall.store(true);
    }
    ~BlockWrites() { resume(); }
    void reached() const {
        eventually([] { return faults.stalled.load(); }, "writer did not reach the blocked sink");
    }
    void resume() const { faults.stall.store(false); }
};

struct ScopedStderr {
    explicit ScopedStderr(int fd) : saved(::fcntl(STDERR_FILENO, F_DUPFD_CLOEXEC, 3)) {
        require(static_cast<bool>(saved) && ::dup2(fd, STDERR_FILENO) >= 0, "could not redirect stderr");
    }
    ~ScopedStderr() { (void)::dup2(saved.get(), STDERR_FILENO); }
    dc24h::storage::FileDescriptor saved;
};

void severity_and_sanitization() {
    Fixture f;
    const auto name = (f.dir / "events.log").string();
    {
        dc24h::logging::Logger logger({dc24h::logging::Level::info, name, Language::us, false});
        logger.info("Startup successful");
        logger.warning("Memory pressure\nFAKE_EVENT");
        logger.error("Test error");
        logger.info(std::string(2000, 'X'));
        logger.connection(Event::accepted, 1, false);
    }
    const auto result = f.contents("events.log");
    require(result.find("[INFO] Startup successful") != std::string::npos, "missing info");
    require(result.find("[WARN] Memory pressure?FAKE_EVENT") != std::string::npos,
            "newline injection not sanitized");
    require(result.find("[ERROR] Test error") != std::string::npos, "missing error");
    require(result.find("...[truncated]") != std::string::npos, "line length not limited");
    require(result.find("Connection id=") == std::string::npos, "connection event not opt-in");
    require(occurrences(result, "FAKE_EVENT") == 1, "log injection produced multiple records");
    struct stat state{};
    require(::stat(name.c_str(), &state) == 0, "log missing");
    require((state.st_mode & 0777) == 0600, "new file must have 0600 permissions");
}
void levels() {
    Fixture f;
    {
        dc24h::logging::Logger logger({dc24h::logging::Level::warning,
                                      (f.dir / "warning.log").string(), Language::us, true});
        logger.info("SKIP_INFO");
        logger.connection(Event::accepted, 11, false);
        logger.warning("KEEP_WARN");
        logger.error("KEEP_ERROR");
    }
    const auto warning = f.contents("warning.log");
    require(warning.find("KEEP_WARN") != std::string::npos, "warning not emitted");
    require(warning.find("KEEP_ERROR") != std::string::npos, "error not emitted");
    require(warning.find("SKIP_INFO") == std::string::npos, "info not suppressed");
    require(warning.find("Connection id=") == std::string::npos, "peer log bypassed level");
    {
        dc24h::logging::Logger logger({dc24h::logging::Level::error,
                                      (f.dir / "error.log").string(), Language::us, false});
        logger.warning("SKIP_WARN");
        logger.error("KEEP_ERROR");
    }
    const auto error = f.contents("error.log");
    require(error.find("SKIP_WARN") == std::string::npos, "warning not suppressed");
    require(error.find("KEEP_ERROR") != std::string::npos, "error not emitted");
    {
        dc24h::logging::Logger logger({dc24h::logging::Level::off,
                                      (f.dir / "off.log").string(), Language::us, true});
        logger.info("SKIP");
        logger.warning("SKIP");
        logger.error("SKIP");
        logger.connection(Event::accepted, 2, true);
    }
    require(f.contents("off.log").empty(), "off level emitted output");
}
void peer_events_and_budget() {
    Fixture f;
    {
        dc24h::logging::Logger logger({dc24h::logging::Level::info,
                                      (f.dir / "peers.log").string(), Language::us, true});
        require(logger.connection_enabled(), "connection logger disabled");
        for (std::uint64_t i = 0; i < 120; ++i) {
            logger.connection(Event::accepted, i, (i % 2) != 0);
        }
        logger.connection(Event::peer_closed, 121, true);
    }
    const auto result = f.contents("peers.log");
    require(occurrences(result, "event=accepted") == 64, "rate limit count mismatch");
    require(result.find("transport=ADCS") != std::string::npos, "encrypted event missing");
    require(result.find("transport=ADC") != std::string::npos, "plain event missing");
    require(result.find("[WARN] Connection log events suppressed=57") != std::string::npos,
            "dropped event summary missing");
    require(result.find("event=peer_closed") == std::string::npos, "budget bypassed");
}
void unicode_bounds_and_single_records() {
    Fixture f;
    {
        dc24h::logging::Logger logger({dc24h::logging::Level::info, (f.dir / "unicode.log").string()});
        logger.info(std::string("CTRL\n\r\t\x1b\x7f\0", 10));
        logger.info("Unicode Cześć 😀");
        logger.info("Unicode format: \xc2\x85\xe2\x80\xa8\xe2\x80\xa9\xe2\x80\xae");
        logger.info("Invalid \xff\xc0\xaf");
        logger.info(std::string(1024, 'A'));
        std::string emoji;
        for (int i = 0; i < 300; ++i) { emoji += "😀"; }
        logger.info(emoji);
        logger.info(std::string(1024 * 1024, 'X'));
    }
    const auto data = f.contents("unicode.log");
    require(occurrences(data, "\n") == 7, "message generated an extra/missing record");
    require(data.find("Cześć 😀") != std::string::npos, "Unicode text was damaged");
    require(data.find("Unicode format: ????") != std::string::npos, "Unicode controls not removed");
    require(data.find("Invalid ???") != std::string::npos, "invalid encoding not sanitized");
    require(occurrences(data, "...[truncated]") == 2, "truncation boundary wrong");
    std::ifstream input(f.dir / "unicode.log");
    std::string line;
    const std::regex prefix("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z \\[INFO\\] ");
    while (std::getline(input, line)) {
        std::smatch matched;
        require(std::regex_search(line, matched, prefix), "missing UTC severity prefix");
        require(line.size() - matched.length() <= 1024, "sanitized body exceeds 1024 bytes");
        for (std::size_t i = 0; i < line.size();) {
            utf8proc_int32_t cp{};
            const auto count = utf8proc_iterate(reinterpret_cast<const utf8proc_uint8_t*>(line.data() + i),
                static_cast<utf8proc_ssize_t>(line.size() - i), &cp);
            require(count > 0, "record contains invalid or truncated UTF-8");
            const auto category = utf8proc_category(cp);
            require(category != UTF8PROC_CATEGORY_CC && category != UTF8PROC_CATEGORY_CF &&
                    category != UTF8PROC_CATEGORY_ZL && category != UTF8PROC_CATEGORY_ZP,
                    "record contains a Unicode control/separator");
            i += static_cast<std::size_t>(count);
        }
    }
}

void window_rollover_and_polish() {
    Fixture f;
    {
        dc24h::logging::Logger logger({dc24h::logging::Level::info,
                                      (f.dir / "window.log").string(), Language::pl, true});
        for (std::uint64_t i = 0; i < 65; ++i) { logger.connection(Event::accepted, i, false); }
        std::this_thread::sleep_for(std::chrono::milliseconds(1100));
        logger.connection(Event::tls_ready, 100, true);
        logger.warning("Network idle connection closed");
        logger.warning("Security negotiation limit reached; connection closed");
        logger.warning("Security identity verification limit reached; connection closed");
    }
    const auto data = f.contents("window.log");
    require(occurrences(data, "event=accepted") == 64, "wrong first-window budget");
    require(occurrences(data, "event=tls_ready") == 1, "new window did not admit events");
    require(occurrences(data, "suppressed=1") == 1, "rollover/destructor duplicated the summary");
    require(data.find("Limit negocjacji przekroczony") != std::string::npos &&
            data.find("Limit weryfikacji tożsamości przekroczony") != std::string::npos, "Negotiation warnings not localized");
    require(data.find("Połączenie id=") != std::string::npos, "connection prefix not localized");
    require(data.find("[WARN] Zamknięto bezczynne połączenie") != std::string::npos,
            "warning not localized");
}

void concurrent_peer_budget() {
    Fixture f;
    {
        dc24h::logging::Logger logger({dc24h::logging::Level::info,
                                      (f.dir / "threads.log").string(), Language::us, true});
        std::vector<std::jthread> writers;
        for (int thread = 0; thread < 4; ++thread) {
            writers.emplace_back([&logger, thread] {
                for (int i = 0; i < 30; ++i) {
                    logger.connection(Event::accepted, static_cast<std::uint64_t>(thread * 30 + i), false);
                }
            });
        }
    }
    const auto data = f.contents("threads.log");
    require(occurrences(data, "event=accepted") == 64, "concurrent callers bypassed rate budget");
    require(occurrences(data, "suppressed=56") == 1, "concurrent suppression count was lost");
    require(occurrences(data, "\n") == 65, "concurrent records interleaved");
}

void chat_budget_levels_and_localization() {
    Fixture f;
    for (const auto level : {dc24h::logging::Level::info, dc24h::logging::Level::warning,
                             dc24h::logging::Level::error, dc24h::logging::Level::off}) {
        const auto name="chat"+std::to_string(static_cast<int>(level))+".log";
        {
            dc24h::logging::Logger logger({level,(f.dir/name).string(),Language::us,true,true});
            logger.chat_event(static_cast<dc24h::chat::Event>(999));
            std::vector<std::jthread> threads;
            for (int thread=0;thread<4;++thread) {
                threads.emplace_back([&logger] {
                    for (int i=0;i<30;++i) { logger.chat_event(dc24h::chat::Event::private_dispatch); }
                });
            }
            for (auto& thread:threads) { thread.join(); }
            logger.connection(Event::accepted,1,false); // Independent budget.
        }
        const auto text=f.contents(name);
        if (level==dc24h::logging::Level::info) {
            require(occurrences(text,"Chat event=private_dispatch")==32,"Concurrent chat budget bypassed");
            require(occurrences(text,"Chat log events suppressed=88")==1,"Chat suppression count missing");
            require(occurrences(text,"event=accepted")==1,"Chat consumed connection budget");
        } else { require(text.empty(),"Chat logging bypassed severity"); }
    }
    {
        dc24h::logging::Logger logger({dc24h::logging::Level::info,(f.dir/"default.log").string()});
        logger.chat_event(dc24h::chat::Event::rejected);
    }
    require(f.contents("default.log").empty(),"Chat logging not opt-in");
    {
        dc24h::logging::Logger logger({dc24h::logging::Level::info,(f.dir/"chat-pl.log").string(),Language::pl,false,true});
        for (int i=0;i<33;++i) { logger.chat_event(dc24h::chat::Event::rejected); }
        std::this_thread::sleep_for(std::chrono::milliseconds(1100));
        logger.chat_event(dc24h::chat::Event::public_dispatch);
    }
    {
        dc24h::logging::Logger logger({dc24h::logging::Level::info,(f.dir/"failed.log").string(),Language::us,false,true});
        inject_write_steps(f.dir / "failed.log", {});
        faults.fail.store(true);
        logger.chat_event(dc24h::chat::Event::private_dispatch);
        logger.flush(); // The async worker must observe ENOSPC before recovery.
        faults.fail.store(false);
        logger.chat_event(dc24h::chat::Event::public_dispatch);
    }
    require(f.contents("failed.log").find("Chat event=public_dispatch")!=std::string::npos &&
        f.contents("failed.log").find("private_dispatch")==std::string::npos,"Log sink failure stopped subsequent events");
    const auto pl=f.contents("chat-pl.log");
    require(occurrences(pl,"Czat zdarzenie=rejected")==32 && occurrences(pl,"Czat zdarzenie=public_dispatch")==1 &&
        occurrences(pl,"Pominięte zdarzenia logu czatu=1")==1,"Chat localization/window rollover differs");
}

void severity_reserves_and_sink_isolation() {
    using namespace dc24h::logging;
    Fixture f;
    const auto text = f.dir / "backpressure.log";
    const auto json = f.dir / "events.jsonl";
    Logger logger({.file_path = text.string(), .connection_json_path = json.string()});
    const BlockWrites block(text);
    logger.info("FIRST_RECORD");
    block.reached();

    for (int i = 0; i < 230; ++i) { logger.info("INFO_BURST"); }
    for (int i = 0; i < 19; ++i) { logger.warning("WARN_BURST"); }
    for (int i = 0; i < 20; ++i) { logger.error("ERROR_BURST"); }
    for (int i = 0; i < 512; ++i) { logger.event_json(JsonCategory::adc, "traffic"); }
    logger.event_json(JsonCategory::hub, "still_running");
    eventually([&] { return logger.sink_snapshot().json.written_total == 513; },
               "blocked text output starved JSON");
    const auto saturated = logger.sink_snapshot().text;
    require(saturated.queue_dropped_total == 13 && saturated.queue_dropped_by_level.info == 6 &&
        saturated.queue_dropped_by_level.warning == 3 && saturated.queue_dropped_by_level.error == 4 &&
        saturated.written_total == 0, "text queue did not preserve severity capacity or count exact losses");

    block.resume();
    logger.flush();
    const auto data = f.contents("backpressure.log");
    require(data.find("FIRST_RECORD") != std::string::npos, "initial log record was lost");
    require(data.find("Log queue records dropped=13 info=6 warn=3 error=4") != std::string::npos,
            "severity-specific losses were not reported");
    require(occurrences(data, "INFO_BURST") == 224 && occurrences(data, "WARN_BURST") == 16 &&
        occurrences(data, "ERROR_BURST") == 16, "queue retained the wrong records");
    require(data.find("INFO_BURST") < data.find("WARN_BURST") && data.find("WARN_BURST") < data.find("ERROR_BURST"),
            "admitted records lost FIFO order");
    require(logger.sink_snapshot().text.write_failed_total == 0 &&
        f.contents("events.jsonl").find(R"("event":"still_running")") != std::string::npos,
        "a healthy output lost records");
}

void json_queue_reserves_capacity_for_lifecycle_records() {
    using namespace dc24h::logging;
    Fixture f;
    {
        Options options;
        options.level = Level::off;
        options.connection_json_path = (f.dir / "connections.jsonl").string();
        Logger logger(options);
        const BlockWrites block(options.connection_json_path);
        logger.event_json(JsonCategory::hub, "hub_ready");
        block.reached();

        for (int i = 0; i < 2048; ++i) { logger.event_json(JsonCategory::adc, "adc_received"); }
        logger.connection_json("peer_closed", ConnectionDetails{.id = 42});
        logger.event_json(JsonCategory::admin, "hub_command_result", {{"outcome", "completed"}});
        block.resume();
        logger.flush();
        const auto snapshot = logger.sink_snapshot().json;
        require(snapshot.queue_dropped_total == 256 && snapshot.write_failed_total == 0,
            "JSON queue overflow was counted as an output failure");
    }
    const auto data = f.contents("connections.jsonl");
    require(data.find("\"event\":\"hub_ready\"") != std::string::npos, "JSON sink was disabled by text log level");
    require(occurrences(data, "\"event\":\"adc_received\"") == 1792, "traffic consumed reserved JSON capacity");
    require(data.find("\"event\":\"peer_closed\"") != std::string::npos, "JSON queue lost a close event under traffic load");
    require(data.find("\"event\":\"hub_command_result\"") != std::string::npos, "JSON queue lost an administrative event under traffic load");
    require(occurrences(data, "\"event\":\"records_dropped\"") == 1 && data.find("\"count\":256") != std::string::npos,
            "JSON dropped-record count differs");
}

void seed_private_file(const fs::path& path, std::string_view data) {
    std::ofstream stream(path, std::ios::binary);
    stream << data;
    stream.close();
    require(static_cast<bool>(stream) && ::chmod(path.c_str(), 0600) == 0, "cannot seed private log");
}

constexpr auto managed_log_limit = 16 * 1024 * 1024;

void connection_log_rotates_with_one_writer() {
    using namespace dc24h::logging;
    Fixture f;
    const auto json = f.dir / "connections.jsonl";
    const auto backup = f.dir / "connections.jsonl.1";
    seed_private_file(json, "PREVIOUS\n");
    {
        std::fstream file(json, std::ios::in | std::ios::out | std::ios::binary);
        file.seekp(managed_log_limit - 1);
        file.put('\n');
        require(file.good(), "could not seed complete log at rotation boundary");
    }
    seed_private_file(backup, "OLDER\n");
    const Options options{.file_path = (f.dir / "text.log").string(), .connection_json_path = json.string()};
    {
        Logger logger(options);
        require(logger.connection_json_enabled(), "private connection log refused");
        logger.event_json(JsonCategory::hub, "hub_ready");
        logger.flush();
        {
            auto second = options;
            second.file_path = (f.dir / "second.log").string();
            Logger other(second);
            require(!other.connection_json_enabled(), "second connection log writer acquired an active file");
        }
        logger.event_json(JsonCategory::hub, "hub_stopped");
    }
    const auto records = f.contents("connections.jsonl");
    require(records.find("\"event\":\"hub_ready\"") != std::string::npos &&
        records.find("\"event\":\"hub_stopped\"") != std::string::npos, "rotation lost new connection events");
    std::ifstream old(backup);
    std::string first;
    std::getline(old, first);
    require(first == "PREVIOUS" && fs::file_size(backup) == managed_log_limit, "rotation did not retain the previous log");
    require(f.contents("second.log").find("[WARN] Connection JSON sink unavailable at startup") != std::string::npos,
        "second JSON writer failure was not logged");
}

void connection_log_refuses_changed_rotation_paths() {
    using namespace dc24h::logging;
    for (const bool replace_active : {false, true}) {
        Fixture f;
        const auto json = f.dir / "connections.jsonl";
        const auto backup = f.dir / "connections.jsonl.1";
        const auto untouched = f.dir / "untouched";
        seed_private_file(json, "ACTIVE\n");
        seed_private_file(untouched, "KEEP\n");
        const auto level = replace_active ? Level::warning : Level::off;
        {
            Logger logger({.level = level, .file_path = (f.dir / "text.log").string(),
                           .connection_json_path = json.string()});
            require(logger.connection_json_enabled(), "connection log not opened");
            fs::resize_file(json, managed_log_limit);
            if (replace_active) {
                fs::rename(json, f.dir / "moved");
                seed_private_file(json, "REPLACEMENT\n");
            } else {
                fs::create_symlink(untouched, backup);
            }
            logger.event_json(JsonCategory::hub, "hub_ready");
            logger.flush();
            require(!logger.connection_json_enabled(), "rotation continued with a changed destination");
        }
        require(f.contents("untouched") == "KEEP\n", "rotation modified unrelated data");
        const auto text = f.contents("text.log");
        if (replace_active) {
            require(f.contents("connections.jsonl") == "REPLACEMENT\n" && !fs::exists(backup),
                "rotation moved a replacement file");
            require(text.find("[WARN] Connection JSON sink disabled after I/O error") != std::string::npos,
                "rotation error omitted the formatted warning");
        } else {
            require(fs::is_symlink(backup) && fs::file_size(json) == managed_log_limit,
                "rotation overwrote an unsafe backup path");
            require(text.empty(), "disabled text logger emitted a rotation warning");
        }
    }
}

void text_io_accounting_and_recovery() {
    using namespace dc24h::logging;
    Fixture f;
    const auto path = f.dir / "text.log";
    seed_private_file(path, "PREVIOUS\n");
    Logger logger({.file_path = path.string()});
    for (const int step : {-ENOSPC, -EDQUOT, -EIO, 0}) {
        const auto before = logger.sink_snapshot().text;
        inject_write_steps(path, {step});
        logger.info("LOST");
        logger.flush();
        const auto after = logger.sink_snapshot().text;
        require(after.state == SinkState::degraded && after.write_failed_total == before.write_failed_total + 1,
            "text sink did not count a failed write");
        require(after.partial_records_total == 0 && after.written_total == 0,
            "unwritten records were counted as partial or complete");
    }

    inject_write_steps(path, {-EINTR, 10});
    logger.info("RECOVERED");
    logger.flush();
    const auto complete = logger.sink_snapshot().text;
    require(complete.state == SinkState::healthy && complete.written_total == 1 &&
        complete.write_failed_total == 4 && complete.partial_records_total == 0, "short write or EINTR was counted as loss");
    inject_write_steps(path, {8, -EIO});
    logger.info("TRUNCATED");
    logger.flush();
    const auto partial = logger.sink_snapshot().text;
    require(partial.write_failed_total == 5 && partial.partial_records_total == 1 && partial.written_total == 1,
        "partial text record was not accounted once");
    logger.info("NEXT");
    logger.flush();
    const auto data = f.contents("text.log");
    require(data.starts_with("PREVIOUS\n") && data.find("[INFO] RECOVERED\n") != std::string::npos &&
        data.find("[INFO] NEXT\n") != std::string::npos && data.find("TRUNCATED") == std::string::npos,
        "append recovery overwrote or replayed a record");
    require(occurrences(data, "\n") == 4, "a partial record was not separated from the next record");
}

void text_eagain_on_stderr_is_retried() {
    using namespace dc24h::logging;
    int pipe[2]{};
    require(::pipe2(pipe, O_CLOEXEC) == 0, "could not create stderr test pipe");
    const dc24h::storage::FileDescriptor read_end(pipe[0]), write_end(pipe[1]);
    const ScopedStderr stderr_redirect(write_end.get());
    struct stat status{};
    require(::fstat(write_end.get(), &status) == 0, "could not inspect pipe");
    Logger logger;
    inject_write_steps(status, {-EAGAIN});
    logger.info("PIPE_RECOVERY");
    logger.flush();
    const auto snapshot = logger.sink_snapshot().text;
    require(snapshot.written_total == 1 && snapshot.write_failed_total == 0, "retryable stderr write was lost");
}

void json_io_failure_counts_partial_and_unavailable_records() {
    using namespace dc24h::logging;
    Fixture f;
    const auto json = f.dir / "connections.jsonl";
    const Options options{.level = Level::off, .file_path = (f.dir / "text.log").string(),
                          .connection_json_path = json.string()};
    {
        Logger logger(options);
        require(logger.sink_snapshot().text.state == SinkState::disabled, "off text sink has an active state");
        require(logger.sink_snapshot().json.state == SinkState::healthy, "JSON sink did not open");
        const BlockWrites block(json);
        inject_write_steps(json, {12, -EIO});
        logger.event_json(JsonCategory::hub, "partial");
        block.reached();
        logger.event_json(JsonCategory::hub, "already_queued");
        block.resume();
        logger.flush();
        logger.event_json(JsonCategory::hub, "offered_after_failure");
        const auto snapshot = logger.sink_snapshot().json;
        require(snapshot.state == SinkState::unavailable && !logger.connection_json_enabled(), "faulted JSON sink remained active");
        require(snapshot.written_total == 0 && snapshot.write_failed_total == 1 && snapshot.partial_records_total == 1 &&
            snapshot.unavailable_dropped_total == 2 && snapshot.queue_dropped_total == 0,
            "JSON failure did not account for the partial and skipped records");
    }
    const auto before = f.contents("connections.jsonl");
    require(before.size() == 12 && !before.ends_with('\n'), "partial JSON record was discarded or completed incorrectly");
    {
        Logger reopened(options);
        require(reopened.sink_snapshot().json.state == SinkState::unavailable, "incomplete JSON tail was accepted at startup");
        reopened.event_json(JsonCategory::hub, "after_restart");
    }
    require(f.contents("connections.jsonl") == before && f.contents("text.log").empty(),
        "reopening the JSON log modified the incomplete tail or bypassed text off");
}

void shutdown_accounts_for_pending_records() {
    using namespace dc24h::logging;
    using namespace std::chrono_literals;
    for (const bool recovers : {true, false}) {
        Fixture f;
        const auto path = f.dir / "text.log";
        Logger logger({.file_path = path.string(), .connections = true, .chat = true});
        const BlockWrites block(path);
        logger.info("ACTIVE");
        block.reached();
        for (int i = 0; i < 70; ++i) {
            logger.connection(Event::kicked, static_cast<std::uint64_t>(i), false);
            logger.chat_event(dc24h::chat::Event::rejected);
        }
        std::jthread unblock;
        if (recovers) { unblock = std::jthread([&] { std::this_thread::sleep_for(150ms); block.resume(); }); }
        const auto start = std::chrono::steady_clock::now();
        logger.stop();
        const auto elapsed = std::chrono::steady_clock::now() - start;
        const auto stats = logger.sink_snapshot();
        require(elapsed < 1500ms, "a blocked log write held up logger stop");
        constexpr auto records = 1U + 64U + 32U + 32U;
        // A blocked dispatcher never enqueues the three pending summaries.
        require(stats.text.written_total == (recovers ? records + 3 : 0) &&
            stats.text.shutdown_dropped_total == (recovers ? 0 : records) &&
            stats.text.queue_dropped_total == 0 && stats.text.write_failed_total == 0,
            "shutdown did not account for queued and in-flight records");
        const auto check = [recovers](const SuppressionSnapshot& summary, std::uint64_t suppressed) {
            require(summary.suppressed_total == suppressed && summary.reported_total == (recovers ? suppressed : 0) &&
                summary.undelivered_total == (recovers ? 0 : suppressed), "shutdown lost rate-limit counts");
        };
        check(stats.connection, 6);
        check(stats.security, 38);
        check(stats.chat, 38);
    }
}

void suppression_reports_survive_congestion_and_idle_windows() {
    using namespace dc24h::logging;
    using namespace std::chrono_literals;
    for (const bool congested : {false, true}) {
        Fixture f;
        const auto text = f.dir / "budget.log";
        Logger logger({.file_path = text.string(), .connections = true, .chat = true});
        std::optional<BlockWrites> block;
        if (congested) {
            block.emplace(text);
            logger.info("ACTIVE");
            block->reached();
            for (int i = 0; i < 256; ++i) { logger.error("FILL"); }
        }
        for (int i = 0; i < 80; ++i) { logger.connection(Event::kicked, static_cast<std::uint64_t>(i), true); }
        for (int i = 0; i < 50; ++i) { logger.chat_event(dc24h::chat::Event::rejected); }
        const auto totals = logger.sink_snapshot();
        require(totals.connection.suppressed_total == 16 && totals.security.suppressed_total == 48 &&
            totals.chat.suppressed_total == 18, "suppression totals depend on record delivery");
        if (block) {
            std::this_thread::sleep_for(1100ms);
            logger.connection(Event::kicked, 100, true);
            logger.chat_event(dc24h::chat::Event::public_dispatch);
            block->resume();
        }
        eventually([&] {
            const auto stats = logger.sink_snapshot();
            return stats.connection.reported_total == 16 && stats.security.reported_total == 48 &&
                stats.chat.reported_total == 18;
        }, "expired rate budgets did not report while idle or after congestion");
        logger.stop();
        const auto log = f.contents("budget.log");
        require(occurrences(log, "Connection log events suppressed=16") == 1 &&
            occurrences(log, "Suppressed security records=48") == 1 &&
            occurrences(log, "Chat log events suppressed=18") == 1, "suppression reports were lost or duplicated");
    }
}

void write_failure_keeps_suppression_totals() {
    using namespace dc24h::logging;
    Fixture f;
    const auto text = f.dir / "budget.log";
    Logger logger({.file_path = text.string(), .connections = true, .chat = true});
    for (int i = 0; i < 65; ++i) { logger.connection(Event::kicked, static_cast<std::uint64_t>(i), true); }
    for (int i = 0; i < 34; ++i) { logger.chat_event(dc24h::chat::Event::rejected); }
    logger.flush();
    inject_write_steps(text, {-ENOSPC, -ENOSPC, -ENOSPC});
    logger.stop();
    const auto stats = logger.sink_snapshot();
    require(stats.text.write_failed_total == 3 && stats.connection.suppressed_total == 1 &&
        stats.security.suppressed_total == 33 && stats.chat.suppressed_total == 2 &&
        stats.connection.undelivered_total == 1 && stats.security.undelivered_total == 33 &&
        stats.chat.undelivered_total == 2 && stats.chat.reported_total == 0 &&
        stats.security.reported_total == 0 && stats.connection.reported_total == 0,
        "an ENOSPC summary loss erased or duplicated the suppressed events");
}

void reports_a_second_outage_after_the_warning_interval() {
    using namespace dc24h::logging;
    using namespace std::chrono_literals;
    Fixture fixture;
    const auto text = fixture.dir / "text.log";
    Logger logger({.file_path = text.string(), .connection_json_path = (fixture.dir / "events.jsonl").string()});
    const auto fail_write = [&] {
        inject_write_steps(text, {-ENOSPC});
        logger.info("Write during outage");
        logger.flush();
        require(logger.sink_snapshot().text.state == SinkState::degraded, "Text sink did not report degraded state");
    };
    const auto reports = [&] { return occurrences(fixture.contents("events.jsonl"), "text_sink_degraded"); };
    fail_write();
    require(reports() == 1, "First text outage was not reported");
    const auto warning_interval = std::chrono::steady_clock::now() + 5s;
    logger.info("Write after recovery");
    logger.flush();
    require(logger.sink_snapshot().text.state == SinkState::healthy, "Text sink did not recover");
    fail_write();
    std::this_thread::sleep_until(warning_interval);
    fail_write();
    require(reports() == 2, "Continued text outage after recovery was not reported");
}

void disconnected_writer_accounts_for_chat_suppression() {
    using namespace dc24h::logging;
    Fixture fixture;
    const auto path = fixture.dir / "chat.log";
    Logger logger({.file_path = path.string(), .chat = true});
    const BlockWrites block(path);
    logger.info("ACTIVE");
    block.reached();
    for (int i = 0; i < 33; ++i) { logger.chat_event(dc24h::chat::Event::rejected); }
    inject_write_steps(path, {disconnect_writer});
    block.resume();
    logger.flush();
    const auto disconnected = logger.sink_snapshot();
    require(disconnected.text.state == SinkState::unavailable &&
        disconnected.chat.suppressed_total == 1 && disconnected.chat.undelivered_total == 1,
        "A permanently disconnected writer retained a pending chat summary");

    for (int i = 0; i < 33; ++i) { logger.chat_event(dc24h::chat::Event::rejected); }
    const auto degraded = logger.sink_snapshot().chat;
    require(degraded.suppressed_total > 1 && degraded.undelivered_total == degraded.suppressed_total &&
        degraded.reported_total == 0, "Chat suppression after disconnection waited for shutdown");
    logger.stop();
    require(logger.sink_snapshot().chat.undelivered_total == degraded.undelivered_total,
        "Shutdown counted a disconnected chat summary again");
}

void text_writer_survives_blocked_json_and_json_failure() {
    using namespace dc24h::logging;
    Fixture f;
    const auto text = f.dir / "text.log";
    const auto json = f.dir / "events.jsonl";
    Logger logger({.file_path = text.string(), .connection_json_path = json.string()});
    const BlockWrites block(json);
    inject_write_steps(json, {-EIO});
    logger.event_json(JsonCategory::hub, "blocked");
    block.reached();
    logger.info("TEXT_DURING_JSON_STALL");
    eventually([&] { return logger.sink_snapshot().text.written_total == 1; }, "blocked JSON starved text");
    block.resume();
    logger.flush();
    logger.info("TEXT_AFTER_JSON_FAILURE");
    logger.flush();
    const auto data = f.contents("text.log");
    require(data.find("TEXT_DURING_JSON_STALL") != std::string::npos &&
        data.find("TEXT_AFTER_JSON_FAILURE") != std::string::npos &&
        logger.sink_snapshot().json.state == SinkState::unavailable,
        "a failed JSON writer interfered with text");
}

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

void protected_inode_is_refused_after_a_name_change() {
    using namespace dc24h::logging;
    Fixture f;
    for (int attempt = 0; attempt < 4; ++attempt) {
        const auto protected_path = f.dir / "fixture.credential";
        const auto log = f.dir / "race.log";
        seed_private_file(protected_path, "DO NOT APPEND\n");
        move_credential_before_open.store(true);
        bool refused = false;
        try {
            Logger logger({.file_path = log.string(), .protected_paths = {protected_path.string()}});
            logger.info("UNEXPECTED");
        } catch (const std::runtime_error& error) {
            refused = std::string_view(error.what()) == "Log file cannot target configuration or credential files";
        }
        require(!move_credential_before_open.load() && refused, "a protected file was opened after its name changed");
        require(f.contents("race.log") == "DO NOT APPEND\n", "a protected file was modified");
        // A best-effort stderr write can still close its descriptors in another thread.
        // Check the files and directory opened by this fixture.
        for (const auto& descriptor : fs::directory_iterator("/proc/self/fd")) {
            std::error_code error;
            const auto target = fs::read_symlink(descriptor.path(), error);
            require(error || (target != f.dir && target.parent_path() != f.dir),
                    "a failed log open leaked a descriptor");
        }
        fs::remove(log);
    }
}

void private_file_and_security_records() {
    Fixture f;
    {
        const auto previous = ::umask(0377);
        try {
            dc24h::logging::Logger logger({dc24h::logging::Level::info, (f.dir / "umask.log").string()});
            logger.info("writable");
        } catch (...) {
            ::umask(previous);
            throw;
        }
        ::umask(previous);
    }
    struct stat created{};
    require(::stat((f.dir / "umask.log").c_str(), &created) == 0, "umask log missing");
    require((created.st_mode & 0777) == 0600, "restrictive umask left the new log unwritable");
    require(f.contents("umask.log").find("writable") != std::string::npos, "new private log was not written");

    const auto kept = f.dir / "kept.log";
    {
        std::ofstream seed(kept);
        seed << "kept\n";
    }
    require(::chmod(kept.c_str(), 0600) == 0, "chmod 0600 failed");
    {
        dc24h::logging::Logger logger({dc24h::logging::Level::info, kept.string(), Language::us, false});
        logger.connection(Event::accepted, 4, false);
        logger.connection(Event::banned, 4, true);
    }
    const auto kept_text = f.contents("kept.log");
    require(kept_text.rfind("kept\n", 0) == 0, "existing private log was replaced");
    require(kept_text.find("[WARN] Security record=banned") != std::string::npos, "security record missing");
    require(kept_text.find("Connection id=") == std::string::npos, "connection logging no longer opt-in");
    require(kept_text.find("id=") == std::string::npos, "security record includes a connection id");
    struct stat kept_state{};
    require(::stat(kept.c_str(), &kept_state) == 0 && (kept_state.st_mode & 0777) == 0600,
            "existing private mode was changed");

    const auto open = f.dir / "open.log";
    {
        std::ofstream seed(open);
        seed << "earlier\n";
    }
    require(::chmod(open.c_str(), 0644) == 0, "chmod 0644 failed");
    bool refused = false;
    try {
        dc24h::logging::Logger logger({dc24h::logging::Level::info, open.string()});
    } catch (const std::runtime_error& error) {
        refused = std::string(error.what()) == "Configured log file must be private";
    }
    require(refused, "group-readable log was accepted");
    require(f.contents("open.log") == "earlier\n", "refused log was modified");

    if (::geteuid() == 0) {
        const auto foreign = f.dir / "foreign.log";
        {
            std::ofstream seed(foreign);
            seed << "owner\n";
        }
        require(::chmod(foreign.c_str(), 0600) == 0, "chmod foreign failed");
        const passwd* nobody = ::getpwnam("nobody");
        require(nobody != nullptr, "nobody account missing");
        require(::chown(foreign.c_str(), nobody->pw_uid, nobody->pw_gid) == 0, "chown failed");
        bool foreign_refused = false;
        try {
            dc24h::logging::Logger logger({dc24h::logging::Level::info, foreign.string()});
        } catch (const std::runtime_error& error) {
            foreign_refused = std::string(error.what()) == "Configured log file must be private";
        }
        require(foreign_refused, "another owner's private log was accepted");
        require(::chown(foreign.c_str(), ::geteuid(), ::getegid()) == 0, "restore owner failed");
    }

    const auto linked = f.dir / "linked.log";
    {
        std::ofstream seed(linked);
    }
    require(::chmod(linked.c_str(), 0600) == 0, "chmod linked failed");
    require(::link(linked.c_str(), (f.dir / "alias.log").c_str()) == 0, "link failed");
    bool linked_refused = false;
    try {
        dc24h::logging::Logger logger({dc24h::logging::Level::info, linked.string()});
    } catch (const std::runtime_error& error) {
        linked_refused = std::string(error.what()) ==
            "Configured log destination must be a regular file with one link";
    }
    require(linked_refused, "hard-linked log was accepted");

    {
        dc24h::logging::Logger logger({dc24h::logging::Level::info,
                                      (f.dir / "budget.log").string(), Language::pl, true});
        for (int i = 0; i < 40; ++i) {
            logger.connection(Event::kicked, static_cast<std::uint64_t>(i), false);
        }
    }
    const auto budget = f.contents("budget.log");
    require(occurrences(budget, "Zapis bezpieczeństwa=kicked") == 32, "security budget mismatch");
    require(occurrences(budget, "Pominięte zapisy bezpieczeństwa=8") == 1, "security suppression mismatch");
    require(occurrences(budget, "event=kicked") == 40, "security budget capped connection records");
    std::size_t security_lines = 0;
    for (std::size_t at = 0; at < budget.size();) {
        const auto end = budget.find('\n', at);
        const auto line = budget.substr(at, end == std::string::npos ? std::string::npos : end - at);
        if (line.find("Zapis bezpieczeństwa=") != std::string::npos) {
            ++security_lines;
            require(line.find("id=") == std::string::npos, "localized security record includes an id");
            require(line.find("transport=") == std::string::npos, "localized security record includes a transport");
        }
        if (end == std::string::npos) { break; }
        at = end + 1;
    }
    require(security_lines == 32, "security lines were not counted");

    {
        dc24h::logging::Logger logger({dc24h::logging::Level::error,
                                      (f.dir / "quiet.log").string(), Language::us, false});
        logger.connection(Event::banned, 1, false);
        logger.error("KEEP");
    }
    const auto quiet = f.contents("quiet.log");
    require(quiet.find("Security record=") == std::string::npos, "error level recorded a security event");
    require(quiet.find("[ERROR] KEEP") != std::string::npos, "error level dropped errors");
    {
        dc24h::logging::Logger logger({dc24h::logging::Level::off,
                                      (f.dir / "silent.log").string(), Language::us, true});
        logger.connection(Event::banned, 1, false);
    }
    require(f.contents("silent.log").empty(), "off level recorded a security event");
    {
        dc24h::logging::Logger logger({dc24h::logging::Level::warning,
                                      (f.dir / "warn-only.log").string(), Language::us, true});
        logger.connection(Event::login_rejected, 3, true);
        logger.connection(Event::accepted, 3, false);
    }
    const auto warn = f.contents("warn-only.log");
    require(warn.find("[WARN] Security record=login_rejected") != std::string::npos,
            "warning level omitted the security record");
    require(warn.find("Connection id=") == std::string::npos, "warning level emitted connection info");
    require(warn.find("[INFO]") == std::string::npos, "warning level emitted info");
}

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
