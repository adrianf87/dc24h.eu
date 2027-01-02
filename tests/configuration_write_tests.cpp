#include "dc24h/configuration/configuration.hpp"
#include "dc24h/configuration/hub_profile.hpp"
#include "dc24h/configuration/hublist.hpp"
#include "dc24h/configuration/message_actions.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <exception>
#include <filesystem>
#include <fstream>
#include <cstdlib>
#include <iostream>
#include <iterator>
#include <source_location>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {
namespace fs = std::filesystem;
void require(bool value, std::source_location loc = std::source_location::current()) {
    if (!value) { throw std::runtime_error("Configuration write assertion at line " + std::to_string(loc.line())); }
}
template <class F> void rejects(F&& action) {
    bool rejected = false;
    try { action(); } catch (const std::exception&) { rejected = true; }
    require(rejected);
}
struct PrivateDirectory {
    fs::path path, ini;
    PrivateDirectory() {
        auto pattern = (fs::temp_directory_path() / "dc24h-write-XXXXXX").string();
        std::vector<char> chars(pattern.begin(),pattern.end());chars.push_back('\0');
        require(::mkdtemp(chars.data()) != nullptr);
        path = chars.data();
        ini = path / "hub.ini";
        const int fd = ::open(ini.c_str(),O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,0600);
        require(fd >= 0);(void)::close(fd);
    }
    ~PrivateDirectory() { std::error_code ignored;fs::remove_all(path,ignored); }
    void put(std::string_view bytes) const {
        std::ofstream out(ini,std::ios::binary | std::ios::trunc);out << bytes;require(out.good());
    }
};
std::string contents(const fs::path& path) {
    std::ifstream in(path,std::ios::binary);
    require(in.good());
    return {std::istreambuf_iterator<char>(in),std::istreambuf_iterator<char>()};
}
mode_t mode(const fs::path& path) {
    struct stat state{};require(::stat(path.c_str(),&state)==0);return state.st_mode & 0777;
}

void read_during_writes() {
    using namespace dc24h::configuration;
    constexpr int first = 128;
    constexpr int last = 224;
    const PrivateDirectory file;
    file.put("[network]\nmax_connections=128\n");
    const Review review(load_file(file.ini.string()));
    std::exception_ptr read_error;
    std::jthread reader([&](std::stop_token stop) {
        try {
            do {
                const auto snapshot = review.read();
                const int value = std::stoi(snapshot.saved[0].value);
                require(value >= first && value <= last);
            } while (!stop.stop_requested());
        } catch (...) {
            read_error = std::current_exception();
        }
    });
    for (int value = first + 1; value <= last; ++value) {
        const auto snapshot = review.read();
        (void)review.write_candidate(snapshot.revision, {{"network_max_connections", std::to_string(value)}});
    }
    reader.request_stop();
    reader.join();
    if (read_error) { std::rethrow_exception(read_error); }
    require(review.read().saved[0].value == std::to_string(last));
}

void message_action_generations_survive_profile_edits() {
    using namespace dc24h;
    using namespace dc24h::configuration;
    const PrivateDirectory temp;
    temp.put("[hub]\nprofile_file=profile.ini\n");
    const int fd = ::open((temp.path / "profile.ini").c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    require(fd >= 0);
    constexpr std::string_view saved_profile = "name=Schedule Fixture\ndescription=Direct Connect\ntopic=\n";
    const auto written = ::write(fd, saved_profile.data(), saved_profile.size());
    (void)::close(fd);
    require(written == static_cast<ssize_t>(saved_profile.size()));
    const auto settings = load_file(temp.ini.string());
    HubProfile profile(settings);
    Hublist hublist(settings);
    hub::MessageAction rule{.command = "+schedule", .definition = "Notice", .description = {}, .sender = {},
        .flags = hub::inline_text | hub::broadcast, .interval_seconds = 10};
    const auto revision = [&] { return message_actions_revision(profile.get()->message_actions.get()); };
    const auto source = [&] { return profile.get()->message_actions->at(rule.command); };
    profile.set_message_action(rule.command, rule, revision(), true);
    const auto initial = source();
    require(initial.lifetime_generation != 0 && initial.schedule_generation != 0);

    rule.description = "Edited note";
    profile.set_message_action(rule.command, rule, revision());
    require(source().schedule_generation == initial.schedule_generation);

    profile.set_message_action_paused(rule.command, true, revision());
    const auto paused = source();
    require(paused.rule.is_paused() && paused.schedule_generation != initial.schedule_generation);
    profile.set_message_action_paused(rule.command, false, revision());
    const auto resumed = source();
    require(resumed.rule == rule && resumed.schedule_generation != initial.schedule_generation &&
        resumed.schedule_generation != paused.schedule_generation && resumed.lifetime_generation == initial.lifetime_generation);
    profile.set_message_action_paused(rule.command, false, revision());
    require(source() == resumed);
    const auto original_revision = revision();
    rule.schedule_window = hub::parse_message_schedule_window("22:00-02:00@FR,SA");
    profile.set_message_action(rule.command, rule, revision());
    const auto windowed = source();
    require(windowed.rule == rule && windowed.lifetime_generation == resumed.lifetime_generation &&
        windowed.schedule_generation != resumed.schedule_generation && original_revision != revision());
    reload_hub_files(settings, profile, hublist);
    require(source() == windowed);

    profile.set_message_action(rule.command, std::nullopt, revision());
    profile.set_message_action(rule.command, rule, revision(), true);
    require(source().lifetime_generation != resumed.lifetime_generation);
}
}

int main() {
    try {
        using namespace dc24h::configuration;
        message_action_generations_survive_profile_edits();
        PrivateDirectory temp;
        const std::string original = "[network]\nmax_connections = 128\nidle_timeout=120\n"
            "[logging]\nlevel=info\n[general]\nlanguage=us\n# unmodified comment\n";
        temp.put(original);
        const auto initial = load_file(temp.ini.string());
        Review review(initial);
        const auto before = review.read();
        rejects([&] { (void)review.write_candidate(before.revision,{{"network_max_connections","0"}}); });
        rejects([&] { (void)review.write_candidate(before.revision,{{"network_max_connections","150"},
            {"network_max_connections","160"}}); });
        require(contents(temp.ini)==original);
        const auto updated = review.write_candidate(before.revision,{{"network_max_connections","256"},
            {"logging_level","warning"}});
        const auto changed = review.read();
        require(changed.revision==updated && !changed.matches_active);
        require(changed.saved[0].value=="256" && changed.saved[2].value=="warning");
        require(contents(temp.ini).find("# unmodified comment")!=std::string::npos);
        const fs::path backup=temp.ini.string()+".dc24h.bak";
        require(contents(backup)==original && mode(backup)==0600 && mode(temp.ini)==0600);
        const auto saved = contents(temp.ini);
        rejects([&] { (void)review.write_candidate(updated, {{"network_max_connections", "0256"}}); });
        require(contents(temp.ini) == saved && contents(backup) == original);
        rejects([&] { (void)review.write_candidate(before.revision,{{"network_max_connections","300"}}); });
        const auto restored=review.restore_backup(updated);
        require(restored==before.revision && contents(temp.ini)==original);
        require(contents(temp.ini.string()+".dc24h.undo").find("max_connections = 256")!=std::string::npos);
        require(mode(temp.ini.string()+".dc24h.undo")==0600);
        rejects([&] { (void)review.restore_backup(updated); });
        // Restoring an already-active backup must not clobber the sole undo
        // generation; the caller may still need it to recover the last edit.
        const auto undo_before=contents(temp.ini.string()+".dc24h.undo");
        bool already_restored=false;
        try { (void)review.restore_backup(restored); }
        catch (const StaleReview&) { already_restored=true; }
        require(already_restored);
        require(contents(temp.ini.string()+".dc24h.undo")==undo_before);
        require(contents(temp.ini)==original);
        // An unchanged field in a mixed proposal keeps its original formatting.
        fs::path mixed_ini = temp.path / "mixed.ini";
        fs::copy_file(temp.ini, mixed_ini);
        Review mixed(load_file(mixed_ini.string()));
        (void)mixed.write_candidate(mixed.read().revision, {{"logging_level", "info"}, {"network_max_connections", "300"}});
        require(contents(mixed_ini).find("\nlevel=info\n") != std::string::npos);

        const PrivateDirectory formatted_file;
        const std::string formatted = "\xEF\xBB\xBF[network]\r\n\tmax_connections\t=\t128 \t\r\n"
            "\r\n# Log section follows\r\n[logging]\r\nlevel=info";
        formatted_file.put(formatted);
        Review formatted_review(load_file(formatted_file.ini.string()));
        const auto formatted_before = formatted_review.read();
        const auto formatted_after = formatted_review.write_candidate(formatted_before.revision,
            {{"network_max_connections", "256"}, {"network_idle_timeout", "12"},
             {"logging_level", "warning"}, {"general_language", "pl"}});
        require(contents(formatted_file.ini) == "\xEF\xBB\xBF[network]\r\n\tmax_connections\t=\t256 \t\r\n"
            "idle_timeout = 12\r\n\r\n# Log section follows\r\n[logging]\r\nlevel=warning\r\n[general]\r\nlanguage = pl");
        require(formatted_review.restore_backup(formatted_after) == formatted_before.revision);
        require(contents(formatted_file.ini) == formatted);

        const PrivateDirectory repeated_file;
        repeated_file.put("[network]\nmax_connections=128\n[logging]\nlevel=info\n[network]");
        Review repeated(load_file(repeated_file.ini.string()));
        (void)repeated.write_candidate(repeated.read().revision, {{"network_idle_timeout", "20"}});
        require(contents(repeated_file.ini) == "[network]\nmax_connections=128\n[logging]\nlevel=info\n[network]\nidle_timeout = 20");

        const PrivateDirectory line_limit;
        std::string long_line = "\tlevel = off";
        long_line.resize(4095, ' ');
        line_limit.put("[logging]\r\n" + long_line + "\r\n# Keep this comment\r\n");
        Review line_review(load_file(line_limit.ini.string()));
        (void)line_review.write_candidate(line_review.read().revision, {{"logging_level", "warning"}});
        require(contents(line_limit.ini) == "[logging]\r\nlevel=warning\r\n# Keep this comment\r\n");

        const PrivateDirectory size_limit;
        const std::string padded = "[logging]\nlevel=off        \n";
        std::string comments;
        while (padded.size() + comments.size() < 65536) {
            const auto length = std::min<std::size_t>(4096, 65536 - padded.size() - comments.size());
            if (length == 1) { comments += '\n'; break; }
            comments += "#" + std::string(length - 2, 'x') + "\n";
        }
        size_limit.put(padded + comments);
        Review size_review(load_file(size_limit.ini.string()));
        (void)size_review.write_candidate(size_review.read().revision, {{"logging_level", "warning"}});
        require(contents(size_limit.ini) == "[logging]\nlevel=warning\n" + comments);

        require(::chmod(temp.ini.c_str(),0666)==0);
        rejects([&] { (void)review.write_candidate(restored,{{"network_idle_timeout","160"}}); });
        require(::chmod(temp.ini.c_str(),0600)==0);
        require(::chmod(temp.path.c_str(),0777)==0);
        rejects([&] { (void)review.write_candidate(restored,{{"network_idle_timeout","160"}}); });
        require(::chmod(temp.path.c_str(),0700)==0);
        fs::remove(backup);
        require(::symlink("/etc/passwd",backup.c_str())==0);
        rejects([&] { (void)review.restore_backup(restored); });
        rejects([&] { (void)review.write_candidate(restored,{{"network_idle_timeout","160"}}); });
        require(contents(temp.ini)==original);
        read_during_writes();
        std::cout << "Configuration atomic write/restore checks passed\n";
        return 0;
    } catch (const std::exception& error) { std::cerr << error.what() << '\n';return 1; }
}
