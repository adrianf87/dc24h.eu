#include "adc_authentication_process_fixture.hpp"

#include <sqlite3.h>

#include <fcntl.h>
#include <poll.h>
#include <pty.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cctype>

namespace adc_process_test {
namespace {

class TerminalClient {
public:
    TerminalClient(const std::string& ncdc, const fs::path& folder) {
        int master = -1;
        int slave = -1;
        const winsize window{30, 140, 0, 0};
        require(::openpty(&master, &slave, nullptr, nullptr, &window) == 0, "Cannot open ncdc pseudo-terminal");
        master_ = Fd(master);
        const Fd terminal(slave);
        require(::fcntl(master, F_SETFD, FD_CLOEXEC) == 0 && ::fcntl(slave, F_SETFD, FD_CLOEXEC) == 0,
                "Cannot configure ncdc pseudo-terminal");
        child_ = std::make_unique<Child>(std::vector<std::string>{ncdc, "-c", folder.string(), "-n"},
                                         slave, slave, slave,
                                         std::vector<std::string>{"TERM=xterm", "LC_ALL=C.UTF-8"}, true);
        wait_text("welcome");
    }

    std::size_t mark() const { return screen_.size(); }

    void command(const std::string& command) {
        const auto line = command + '\r';
        std::string_view remaining(line);
        while (!remaining.empty()) {
            const auto sent = ::write(master_.get(), remaining.data(), remaining.size());
            if (sent < 0 && errno == EINTR) {
                continue;
            }
            require(sent > 0, "Cannot write to ncdc pseudo-terminal");
            remaining.remove_prefix(static_cast<std::size_t>(sent));
        }
    }

    void poll() {
        pollfd input{master_.get(), POLLIN, 0};
        const int ready = ::poll(&input, 1, 30);
        require(ready >= 0 || errno == EINTR, "Cannot poll ncdc pseudo-terminal");
        if (ready > 0 && (input.revents & POLLIN) != 0) {
            std::array<char, 8192> chunk{};
            const auto size = ::read(master_.get(), chunk.data(), chunk.size());
            require(size >= 0 || errno == EIO || errno == EINTR, "Cannot read ncdc pseudo-terminal");
            if (size > 0) {
                screen_.append(chunk.data(), static_cast<std::size_t>(size));
            }
        }
        require(screen_.size() < 4 * 1024 * 1024, "ncdc screen exceeded its bound");
    }

    void wait(const std::function<bool()>& condition) {
        const auto deadline = std::chrono::steady_clock::now() + 8s;
        while (!condition()) {
            require(!child_->poll(), "ncdc exited before its expected state");
            require(std::chrono::steady_clock::now() < deadline, "ncdc authentication timed out");
            // Terminal output may contain passwords typed into the fixture.
            poll();
        }
    }

    void wait_text(std::string_view marker, std::size_t from = 0) {
        wait([&] {
            auto text = screen_.substr(from);
            std::ranges::transform(text, text.begin(), [](unsigned char ch) {
                return static_cast<char>(std::tolower(ch));
            });
            return text.find(marker) != text.npos;
        });
    }

    void quit() {
        command("/quit");
        expect_equal(child_->wait(3s, "ncdc quit"), 0);
    }

private:
    Fd master_;
    std::unique_ptr<Child> child_;
    std::string screen_;
};

void seed_identity(const fs::path& folder) {
    sqlite3* raw = nullptr;
    const auto status = sqlite3_open_v2((folder / "db.sqlite3").c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr);
    const std::unique_ptr<sqlite3, decltype(&sqlite3_close)> database(raw, sqlite3_close);
    require(status == SQLITE_OK, "Cannot open disposable ncdc SQLite database");
    const auto [pid, cid] = identity_pair(7);
    const auto sql = "BEGIN; UPDATE vars SET value=CASE name WHEN 'pid' THEN '" + pid + "' WHEN 'cid' THEN '" +
                     cid + "' ELSE 'RegisteredADC' END WHERE hub=0 AND name IN ('pid','cid','nick'); COMMIT;";
    require(sqlite3_exec(database.get(), sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK &&
            sqlite3_changes(database.get()) == 3, "Cannot seed disposable ncdc identity");
}

void wait_chat(TerminalClient& client, Peer& observer, std::string_view marker, std::string_view forbidden = {}) {
    // Read without blocking terminal draining. The observer may also receive roster changes.
    observer.timeout(50ms);
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    for (;;) {
        require(std::chrono::steady_clock::now() < deadline, "Authenticated ncdc chat missing");
        client.poll();
        if (auto message = observer.try_line()) {
            if (!forbidden.empty()) {
                excludes(*message, {forbidden});
            }
            if (message->find(marker) != message->npos) {
                break;
            }
        }
    }
    observer.timeout(3s);
}

} // namespace

void exercise_ncdc(const Options& options, std::string_view database, const fs::path& key, NcdcScenario scenario) {
    for (const bool secure : {true, false}) {
        Config config(options, database, key, secure);
        Hub hub(options, config, true);
        const auto session = config.directory.path / "ncdc";
        {
            TerminalClient initialized(options.ncdc, session);
            initialized.quit();
        }
        seed_identity(session);
        TerminalClient client(options.ncdc, session);
        Peer observer(hub, config, false);
        observer.login("NcdcObserver", 101);

        const auto scheme = secure ? "adcs" : "adc";
        auto start = client.mark();
        client.command(std::string("/open authenticated ") + scheme + "://127.0.0.1:" +
                       std::to_string(hub.port(secure)) + "/");
        client.wait_text("password", start);
        start = client.mark();
        client.command("/password Wrong ADC password!");
        client.wait_text("authentication failed", start);
        start = client.mark();
        client.command("/reconnect");
        client.wait_text("password", start);
        client.command("/password " + password);
        client.wait([&] { return count(hub.log(), "event=login_ready") == 2; });
        client.wait_text("authentication ready.");
        starts(observer.line(), "BINF ");
        client.command("NcdcAuthenticatedChat");
        wait_chat(client, observer, "NcdcAuthenticatedChat");

        if (scenario == NcdcScenario::kick) {
            Peer moderator(hub, config, secure);
            moderator.authenticate("ModeratorADC", 12);
            start = client.mark();
            moderator.chat("+kick RegisteredADC NcdcKickNotice");
            client.wait_text("ncdckicknotice", start);
            client.wait([&] { return hub.log().find("event=kicked") != std::string::npos; });
        }
        if (scenario == NcdcScenario::mute) {
            Peer moderator(hub, config, secure);
            moderator.authenticate("ModeratorADC", 12);
            start = client.mark();
            starts(moderator.command("+mute RegisteredADC"), R"(ISTA 000 User\smuted)");
            client.command("NcdcMutedMessage");
            client.wait_text("chat is muted", start);
            start = client.mark();
            starts(moderator.command("+unmute RegisteredADC"), R"(ISTA 000 User\sunmuted)");
            client.command("NcdcUnmutedMessage");
            client.wait_text("ncdcunmutedmessage", start);
            wait_chat(client, observer, "NcdcUnmutedMessage", "NcdcMutedMessage");
        }
        client.quit();
        hub.stop();
        excludes(hub.log(), {password, "HPAS", "IGPA", "NcdcAuthenticatedChat"});
    }
}

} // namespace adc_process_test
