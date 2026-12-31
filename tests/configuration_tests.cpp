#include "dc24h/configuration/configuration.hpp"
#include "dc24h/i18n/messages.hpp"
#include "dc24h/logging/logger.hpp"
#include "dc24h/security/moderation.hpp"

#include <unistd.h>
#include <sys/stat.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
#include <thread>

namespace {
namespace fs = std::filesystem;
void require(bool value, const char* name) {
    if (!value) { throw std::runtime_error(name); }
}
template<class F> void invalid(F function) {
    bool rejected = false;
    try { function(); }
    catch (const std::invalid_argument&) { rejected = true; }
    require(rejected, "invalid configuration was accepted");
}
struct Fixture {
    fs::path dir;
    Fixture() {
        char buffer[] = "/tmp/dc24h-conf-XXXXXX";
        const char* path = ::mkdtemp(buffer);
        require(path != nullptr, "mkdtemp failed");
        dir = path;
    }
    ~Fixture() { std::error_code ec; fs::remove_all(dir, ec); }
    fs::path write(std::string_view content, std::string_view name = "hub.ini") {
        const auto target = dir / std::string(name);
        std::ofstream stream(target, std::ios::binary);
        stream << content;
        require(static_cast<bool>(stream), "Cannot write fixture");
        return target;
    }
};
void load_and_override() {
    Fixture fx;
    const auto path = fx.write(
        "[network]\nlisten = 127.0.0.1:411\nlisten = [::1]:0\n"
        "adcs_listen = 127.0.0.1:1512\nmax_connections = 42\nidle_timeout = 6\noutput_per_client_bytes = 1048576\n"
        "[tls]\ncertificate = certs/chain.pem\nprivate_key = certs/secret.key\n"
        "[logging]\nlevel = error\nfile = logs/hub.log\nchat = on\n");
    const auto loaded = dc24h::configuration::load_file(path.string());
    require(loaded.network.listeners.size() == 2, "Plain listeners missing");
    require(loaded.network.tls_listeners.size() == 1, "TLS listener missing");
    require(loaded.network.listeners[0].port == 411, "Listen port invalid");
    require(loaded.network.max_connections == 42, "Connection limit invalid");
    require(loaded.network.output_per_client_bytes == 1048576, "Per-client output budget invalid");
    require(loaded.network.idle_timeout.count() == 6, "Timeout invalid");
    require(loaded.network.tls_certificate == (fx.dir / "certs/chain.pem").string(),
            "Relative certificate path not resolved against INI directory");
    require(loaded.logging.chat, "INI chat logging missing");
    require(loaded.logging.level == dc24h::logging::Level::error, "Log level invalid");
    require(loaded.logging.file_path == (fx.dir / "logs/hub.log").string(),
            "Relative log path not resolved against INI directory");

    auto str = path.string();
    std::vector<std::string> options{"dc24h", "--max-connections", "19", "--config", str,
                                      "--listen", "127.0.0.1:0", "--log-file", "-",
                                      "--log-level", "info", "--log-chat", "off"};
    std::vector<char*> argv;
    for (auto& item : options) { argv.push_back(item.data()); }
    const auto parsed = dc24h::configuration::parse_arguments(
        static_cast<int>(argv.size()), argv.data());
    require(parsed.settings.network.listeners.size() == 1, "CLI listeners did not replace file listeners");
    require(parsed.settings.network.listeners.front().port == 0, "CLI listener port invalid");
    require(parsed.settings.network.max_connections == 19, "CLI does not win over configuration");
    require(parsed.settings.logging.file_path.empty(), "CLI stderr override failed");
    require(!parsed.settings.logging.chat, "CLI chat logging override missing");
    require(parsed.settings.logging.level == dc24h::logging::Level::info, "CLI log level override failed");
}

void invalid_configs() {
    Fixture fx;
    for (const auto& content : {
        "[network]\nlisten = localhost:411\n",
        "[network]\nlisten = [127.0.0.1]:411\n",
        "[network]\nlisten = [::ffff:127.0.0.1]:411\n",
        "[network]\nlisten = 127.0.0.1:65536\n",
        "[network]\nlisten = 127.0.0.1:2\nlisten = 127.0.0.1:2\n",
        "[network]\nmax_connections = 0\n",
        "[network]\nidle_timeout = 86401\n",
        "[logging]\nlevel = debug\n",
        "[logging]\nchat = yes\n",
        "[logging]\nchat = on\nchat = off\n",
        "[logging]\nlevel = info\nlevel = error\n",
        "[unknown]\nkey = value\n",
        "[tls]\nunknown = value\n",
        "[network]\nlisten = none\n",
        "[network]\nlisten = none\nlisten = 127.0.0.1:1\n",
        "[network]\nlisten = 127.0.0.1:1\nlisten = none\n",
        "[network]\nlisten = 127.0.0.1:1\nadcs_listen = 127.0.0.1:1\n",
        "[network]\nadcs_listen = 127.0.0.1:1\n",
    }) {
        const auto path = fx.write(content);
        // load_file deliberately parses fields; merged validity is checked separately.
        invalid([&] {
            const auto parsed = dc24h::configuration::load_file(path.string());
            dc24h::configuration::validate(parsed);
        });
    }
    const auto oversized = fx.write(std::string(65537, 'x'));
    invalid([&] { (void)dc24h::configuration::load_file(oversized.string()); });
    const auto good = fx.write("[network]\nlisten = 127.0.0.1:0\n");
    const auto symlink = fx.dir / "linked.ini";
    fs::create_symlink(good, symlink);
    invalid([&] { (void)dc24h::configuration::load_file(symlink.string()); });
}

dc24h::configuration::CommandLine parse(std::vector<std::string> options) {
    std::vector<char*> argv;
    for (auto& option : options) { argv.push_back(option.data()); }
    return dc24h::configuration::parse_arguments(static_cast<int>(argv.size()), argv.data());
}

void boundaries_and_precedence() {
    Fixture fx;
    const auto bom = fx.write("\xEF\xBB\xBF[general]\r\nlanguage=pl\r\n[network]\r\nlisten=127.0.0.1:0");
    auto settings = dc24h::configuration::load_file(bom.string());
    dc24h::configuration::validate(settings);
    require(settings.logging.language == dc24h::i18n::Language::pl, "File language missing");
    auto parsed = parse({"dc24h", "--language", "us", "--config", bom.string(), "--check-config"});
    require(parsed.settings.logging.language == dc24h::i18n::Language::us, "CLI language lost to file");
    std::string maximum;
    for (int i = 0; i < 16; ++i) { maximum += "#" + std::string(4094, 'x') + "\n"; }
    require(maximum.size() == 65536, "Invalid boundary fixture");
    (void)dc24h::configuration::load_file(fx.write(maximum).string());
    (void)dc24h::configuration::load_file(fx.write("#" + std::string(4095, 'x')).string());
    for (const auto& content : {std::string("#") + std::string(4096, 'x'), std::string("#\xff"),
                                std::string("#x\0y", 4), std::string("#a\rb\n"), std::string("#a\r"),
                                std::string("#\xc2\x85"), std::string("#\xe2\x80\xa8")}) {
        invalid([&] { (void)dc24h::configuration::load_file(fx.write(content).string()); });
    }
    invalid([&] { (void)parse({"dc24h", "--config", bom.string(), "--config", bom.string()}); });
    const auto incomplete = fx.write("[network]\nadcs_listen=127.0.0.1:0\n[tls]\ncertificate=chain.pem\n");
    parsed = parse({"dc24h", "--config", incomplete.string(), "--tls-key", "key.pem"});
    require(parsed.settings.network.listeners.empty(), "TLS-only file exposed plaintext");
    require(parsed.settings.network.tls_private_key == "key.pem", "CLI path must stay relative to cwd");
    parsed = parse({"dc24h", "--adcs-listen", "127.0.0.1:0", "--tls-cert", "cert.pem", "--tls-key", "key.pem"});
    require(parsed.settings.network.listeners.empty(), "TLS-only CLI exposed plaintext");
    const auto duplicate = fx.write("[network]\nlisten=[::1]:411\nlisten=[0:0:0:0:0:0:0:1]:411\n");
    invalid([&] { (void)parse({"dc24h", "--config", duplicate.string()}); });
    invalid([&] { (void)parse({"dc24h", "--listen", "0.0.0.0:411", "--listen", "127.0.0.1:411"}); });
    invalid([&] {
        (void)parse({"dc24h", "--listen", "[::1]:1511", "--adcs-listen", "[0:0:0:0:0:0:0:0]:1511",
                     "--tls-cert", "cert.pem", "--tls-key", "key.pem"});
    });
    (void)parse({"dc24h", "--listen", "0.0.0.0:411", "--listen", "[::]:411"});
    (void)parse({"dc24h", "--listen", "127.0.0.1:411", "--listen", "127.0.0.2:411"});
    (void)parse({"dc24h", "--listen", "0.0.0.0:0", "--listen", "127.0.0.1:0"});
    invalid([&] { (void)parse({"dc24h", "--listen", "none", "--check-config"}); });
    invalid([&] { (void)parse({"dc24h", "--listen", "127.0.0.1:0", "--log-file", "--check-config"}); });
    invalid([&] { (void)parse({"dc24h", "--tls-cert", std::string(4096, 'x')}); });
    std::vector<std::string> too_many{"dc24h"};
    for (int i = 0; i < 16; ++i) { too_many.insert(too_many.end(), {"--listen", "127.0.0.1:0"}); }
    require(parse(too_many).settings.network.listeners.size() == 16, "Valid ephemeral listen list rejected");
    too_many.insert(too_many.end(), {"--adcs-listen", "127.0.0.1:0", "--tls-cert", "cert.pem", "--tls-key", "key.pem"});
    invalid([&] { (void)parse(too_many); });
}

void paths_follow_the_resolved_ini_directory() {
    Fixture fx;
    const auto real = fx.dir / "real";
    fs::create_directories(real / "nested");
    fs::create_directory_symlink(real / "nested", fx.dir / "alias");
    const auto path = fx.write("[logging]\nfile=logs/hub.log\n", "real/hub.ini");
    const auto settings = dc24h::configuration::load_file((fx.dir / "alias/../hub.ini").string());
    require(settings.source_file == path.string(), "Configuration used the wrong parent directory");
    require(settings.logging.file_path == (real / "logs/hub.log").string(), "Relative log path used the wrong directory");
}

void unicode_configuration_fields() {
    Fixture fixture;
    const std::string message = "Witaj 👩‍💻 پ\u200cیوسته \u2067שלום\u2069 \u200btekst";
    fixture.write(message + "\r\n", "motd");
    const auto path = fixture.write("\xef\xbb\xbf# \u2067שלום\u2069\r\n[chat]\r\nwelcome_message=" +
        message + "\r\nmotd_file=motd\r\n");
    const auto settings = dc24h::configuration::load_file(path.string());
    dc24h::configuration::validate(settings);
    require(settings.network.chat.welcome_message == message && settings.network.chat.motd == message + "\n",
        "Unicode welcome and MOTD were changed");
    for (const auto* bad : {"# embedded\ufeffBOM\n", "# \u202aembedding\u202c\n",
                            "[chat]\nwelcome_message=\u202eoverride\n",
                            "[database]\nuser=tech\u200bname\n",
                            "[database]\nuser=tech\u2067name\u2069\n",
                            "[net\u200bwork]\nlisten=127.0.0.1:0\n"}) {
        fixture.write(bad);
        invalid([&] { (void)dc24h::configuration::load_file(path.string()); });
    }
}

void user_limits() {
    Fixture fx;
    require(dc24h::i18n::help(dc24h::i18n::Language::us).find("--max-users")!=std::string_view::npos &&
        dc24h::i18n::help(dc24h::i18n::Language::pl).find("--max-sessions")!=std::string_view::npos,
        "User limit CLI help missing");
    require(dc24h::i18n::translate("User session limit reached; excess peer rejected",dc24h::i18n::Language::pl)==
        "Osiągnięto limit sesji użytkowników; nadmiarowy klient odrzucony","Session limit warning lacks Polish translation");
    const auto path=fx.write("[network]\nmax_connections=8\n[users]\nmax_sessions=4\nmax_users=2\n"
        "max_users_0=1\nmax_users_1=0\nmax_users_2=3\nmax_users_3=4\nmax_users_4=5\nmax_users_5=6\nmax_users_6=65535\n");
    const std::array<std::size_t, dc24h::accounts::role_catalog.size()> by_rank{1, 0, 3, 4, 5, 6, 65535};
    auto parsed=parse({"dc24h","--config",path.string(),"--check-config"});
    require(parsed.settings.network.users==dc24h::users::Limits{4,2,by_rank},"INI user limits missing");
    parsed=parse({"dc24h","--max-users","1","--config",path.string(),"--max-sessions","3"});
    require(parsed.settings.network.users==dc24h::users::Limits{3,1,by_rank},"CLI user limits did not override INI");
    require(parsed.settings.network.users.bounded_by(2)==dc24h::users::Limits{2,1,by_rank},"Bounding discarded role limits");
    parsed=parse({"dc24h","--max-connections","1","--max-sessions","65535","--max-users","65535"});
    require(parsed.settings.network.users.bounded_by(parsed.settings.network.max_connections)==dc24h::users::Limits{1,1},
        "Effective limits raised lower network ceiling");
    for (const auto* key : {"max_sessions","max_users"}) {
        for (const auto* value : {"0","65536","-1","+1","1x","18446744073709551616",""}) {
            const auto bad=fx.write("[users]\n"+std::string(key)+"="+value+"\n");
            invalid([&] { (void)parse({"dc24h","--config",bad.string()}); });
        }
        const auto duplicate=fx.write("[users]\n"+std::string(key)+"=1\n"+key+"=2\n");
        invalid([&] { (void)parse({"dc24h","--config",duplicate.string()}); });
    }
    for (const auto* option : {"--max-users","--max-sessions"}) {
        invalid([&] { (void)parse({"dc24h",option}); });
        for (const auto* value : {"0","65536","-1","+1","1x","18446744073709551616"}) {
            invalid([&] { (void)parse({"dc24h",option,value}); });
        }
    }
    for (const auto* entry : {"max_users_7=1", "max_users_00=1", "max_users_owner=1", "max_users_6=65536",
                             "max_users_0=-1", "max_users_1=", "max_users_2=1x", "max_users=default",
                             "max_users_0=default", "max_users_6=0\nmax_users_6=1"}) {
        const auto bad = fx.write("[users]\n" + std::string(entry) + '\n');
        invalid([&] { (void)parse({"dc24h", "--config", bad.string()}); });
    }
    dc24h::configuration::Settings settings;
    settings.network.users.max_users=0;
    invalid([&] { dc24h::configuration::validate(settings); });
    settings.network.users={65536,1};
    invalid([&] { dc24h::configuration::validate(settings); });
    settings.network.users={4,2};
    settings.network.users.max_users_by_rank.back()=65536;
    invalid([&] { dc24h::configuration::validate(settings); });
    for (const auto* bytes : {"0", "127", "16777217"}) {
        const auto bad = fx.write("[network]\noutput_per_client_bytes=" + std::string(bytes) + '\n');
        invalid([&] { (void)parse({"dc24h", "--config", bad.string()}); });
    }
}

void command_line_user_ceiling() {
    Fixture fixture;
    const auto ini = fixture.write("[network]\nmax_connections=8\n[users]\nmax_sessions=6\nmax_users=4\n"
                                   "[hub]\nprofile_file=profile.ini\n");
    const auto profile_path = fixture.write("name=Test Hub\ndescription=Direct Connect\ntopic=\nusers.max_users=5\n"
                                            "users.max_users_0=3\n", "profile.ini");
    require(::chmod(profile_path.c_str(), 0600) == 0, "Cannot set private fixture profile permissions");
    const auto settings = parse({"dc24h", "--config", ini.string(), "--max-users", "2"}).settings;
    dc24h::configuration::HubProfile profile(settings);
    auto current = profile.get();
    require(current->user_capacity->global.value() == 2 && current->user_capacity->global.saved == 5,
            "Saved profile exceeded the CLI ceiling");
    require(current->user_capacity->by_rank[0].value() == 3, "CLI global ceiling changed the saved role limit");
    require(current->user_limit_revision == 0, "Startup user limit revision changed");

    const auto first = profile.edit([](dc24h::hub::Profile& next) { next.user_capacity->global.saved = 1; });
    require(first->user_capacity->global.value() == 1 && first->user_limit_revision == 1,
        "A lower live limit did not advance the revision");
    invalid([&] { profile.edit([](dc24h::hub::Profile& next) { next.user_capacity->global.saved = 65536; }); });
    profile.edit([](dc24h::hub::Profile& next) { next.user_capacity->global.saved = 6; });
    require(profile.get()->user_capacity->global.value() == 2 && profile.get()->user_limit_revision == 2,
        "The rejected edit advanced the revision or a live edit exceeded the CLI ceiling");
    const auto unrelated = profile.edit([](dc24h::hub::Profile& next) { next.topic = "New topic"; });
    require(unrelated->user_limit_revision == 2, "An unrelated profile write changed the user limit revision");
    dc24h::configuration::Hublist hublist(settings);
    dc24h::configuration::reload_hub_files(settings, profile, hublist);
    require(profile.get()->user_capacity->global.value() == 2 && profile.get()->user_limit_revision == 2,
        "Reload lost the CLI ceiling or changed the revision for identical limits");
    fixture.write("name=Test Hub\ndescription=Direct Connect\ntopic=\nusers.max_users=6\n"
                  "users.max_users_0=2\n", "profile.ini");
    dc24h::configuration::reload_hub_files(settings, profile, hublist);
    require(profile.get()->user_capacity->by_rank[0].value() == 2 && profile.get()->user_limit_revision == 3,
        "Reload did not advance the revision for a changed role cap");

    const auto without_cli = parse({"dc24h", "--config", ini.string()}).settings;
    const dc24h::configuration::HubProfile reopened(without_cli);
    require(reopened.get()->user_capacity->global.value() == 6 && reopened.get()->user_limit_revision == 0,
        "Restart lost the saved limit or reused a runtime revision");
}

void reload_language_pack() {
    using namespace dc24h::configuration;
    Fixture fixture;
    require(fs::create_directories(fixture.dir / "language/pl"), "Cannot create language directory");
    const auto catalog = fixture.write("Topic\tTemat\n", "language/pl/messages.tsv");
    const auto ini = fixture.write("[hub]\nprofile_file=profile.ini\n");
    fixture.write("name=Test Hub\ndescription=Direct Connect\ntopic=Test\nlanguage=pl\n", "profile.ini");
    const auto settings = load_file(ini.string());
    HubProfile profile(settings);
    Hublist hublist(settings);
    const auto before = profile.get();
    require(before->language_code() == "pl" && before->message("Topic") == "Temat",
        "Startup language pack missing");
    reload_hub_files(settings, profile, hublist);
    require(profile.get() == before, "Reload published a profile with identical settings and translations");

    fixture.write("name=Test Hub\ndescription=New description\ntopic=Test\nlanguage=pl\n", "profile.ini");
    reload_hub_files(settings, profile, hublist);
    const auto changed = profile.get();
    require(changed->description == "New description" && changed->language_pack == before->language_pack,
        "Profile reload replaced an unchanged translation pack");

    fixture.write("Topic\tBieżący temat\n", "language/pl/messages.tsv");
    reload_hub_files(settings, profile, hublist);
    require(profile.get()->message("Topic") == "Bieżący temat", "Reload ignored updated translations");
    require(changed->message("Topic") == "Temat", "Reload modified previous profile snapshot");

    require(fs::remove(catalog), "Cannot remove language pack fixture");
    reload_hub_files(settings, profile, hublist);
    require(profile.get()->language_code() == "us" && profile.get()->message("Topic") == "Topic",
        "Removed translation catalog did not fall back to US English");
}

void saved_profiles_with_bom() {
    using namespace dc24h::configuration;
    Fixture fixture;
    const auto full = fixture.write("\xEF\xBB\xBFname=Test Hub\r\ndescription=Direct Connect\r\ntopic=Test",
        "profile.ini");
    const auto legacy = fixture.write("\xEF\xBB\xBFTest Hub\r\n", "hub-name.txt");
    Settings settings;
    settings.hub_profile_file = full.string();
    const HubProfile profile(settings);
    require(profile.get()->name == "Test Hub" && profile.get()->topic == "Test", "UTF-8 BOM changed the saved profile");
    settings.hub_profile_file.clear();
    settings.hub_name_file = legacy.string();
    const HubProfile name(settings);
    require(name.get()->name == "Test Hub", "UTF-8 BOM changed the legacy hub name");

    fixture.write("Test \xEF\xBB\xBFHub\r\n", "hub-name.txt");
    invalid([&] { (void)HubProfile(settings); });
}

void logger_file() {
    Fixture fx;
    const auto path = fx.dir / "events.log";
    {
        dc24h::logging::Logger log({dc24h::logging::Level::error, path.string()});
        log.info("NEVER_EMIT");
        log.error("SAMPLE_ERROR");
    }
    struct stat s{};
    require(::stat(path.c_str(), &s) == 0, "log does not exist");
    require((s.st_mode & 0777) == 0600, "new log file must be private");
    {
        std::ifstream input(path);
        std::string value((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
        require(value.find("SAMPLE_ERROR") != std::string::npos, "log severity not emitted");
        require(value.find("NEVER_EMIT") == std::string::npos, "filtered INFO was emitted");
    }
    {
        dc24h::logging::Logger log({dc24h::logging::Level::off, path.string()});
        log.info("OFF_INFO"); log.error("OFF_ERROR");
    }
    {
        dc24h::logging::Logger log({dc24h::logging::Level::info, path.string()});
        std::vector<std::jthread> writers;
        for (int writer = 0; writer < 4; ++writer) {
            writers.emplace_back([&log, writer] {
                for (int i = 0; i < 20; ++i) { log.info("THREAD_" + std::to_string(writer) + "_" + std::to_string(i)); }
            });
        }
    }
    {
        std::ifstream input(path);
        std::string line;
        int lines = 0;
        while (std::getline(input, line)) {
            require(line.find("OFF_") == std::string::npos, "Off logger emitted a message");
            require(line.find("[ERROR] SAMPLE_ERROR") != std::string::npos ||
                    line.find("[INFO] THREAD_") != std::string::npos, "Log lines interleaved");
            ++lines;
        }
        require(lines == 81, "Append/concurrent logging lost records");
    }
    const auto symlink = fx.dir / "linked.log";
    fs::create_symlink(path, symlink);
    bool blocked = false;
    try { dc24h::logging::Logger log({dc24h::logging::Level::info, symlink.string()}); }
    catch (const std::exception&) { blocked = true; }
    require(blocked, "symlink output must be rejected");
}
void configuration_diagnostics() {
    const std::pair<const char*, const char*> catalog[] = {
        {"Invalid transfer anti-flood limits", "Niepoprawne limity anti-flood transferów"},
        {"Configure only one hub profile file", "Skonfiguruj tylko jeden plik profilu huba"},
        {"Hub profile must use a separate file", "Profil huba wymaga oddzielnego pliku"},
        {"Hublist settings must use a separate file", "Ustawienia listy hubów wymagają oddzielnego pliku"},
        {"Choose one hublist registration format", "Wybierz jeden format rejestracji listy hubów"},
        {"Unexpected section in hublist settings", "Nieoczekiwana sekcja w ustawieniach listy hubów"},
        {"Invalid saved hub language code", "Nieprawidłowy zapisany kod języka huba"},
        {"Duplicate saved user limit key", "Powtórzony zapisany klucz limitu użytkowników"},
        {"Invalid saved user limit key", "Nieprawidłowy zapisany klucz limitu użytkowników"},
        {"Invalid share size", "Nieprawidłowy rozmiar udostępniania"},
        {"Invalid share size unit", "Nieprawidłowa jednostka rozmiaru udostępniania"},
        {"Share size is out of range", "Rozmiar udostępniania jest poza zakresem"},
        {"Invalid user limit", "Nieprawidłowy limit użytkowników"},
        {"Missing user limit", "Brak limitu użytkowników"},
        {"Invalid hublist website", "Nieprawidłowa witryna listy hubów"},
        {"Invalid hublist schedule or public address", "Nieprawidłowy harmonogram listy hubów lub adres publiczny"},
        {"Invalid hublist public metadata", "Nieprawidłowe publiczne metadane listy hubów"},
        {"Invalid hublist entry address", "Nieprawidłowy adres wpisu listy hubów"},
        {"Invalid or duplicate hublist target", "Nieprawidłowy lub powtórzony cel listy hubów"},
        {"Remove hublist entries above the new limit first", "Najpierw usuń wpisy listy hubów powyżej nowego limitu"},
        {"Invalid hublist port", "Nieprawidłowy port listy hubów"},
        {"Missing hublist address", "Brak adresu wpisu listy hubów"},
        {"Cannot read private credential file", "Nie można odczytać prywatnego pliku danych dostępowych"},
    };
    for (const auto& [english, polish] : catalog) {
        require(dc24h::i18n::is_diagnostic(english), "Configuration validation error is missing from the diagnostic catalog");
        require(dc24h::i18n::translate(english, dc24h::i18n::Language::pl) == polish,
                "Configuration validation error lacks a Polish translation");
    }
}
void transfer_limits() {
    require(dc24h::i18n::is_diagnostic("Invalid transfer anti-flood limits"),
        "Transfer limit errors are missing from the diagnostic catalog");
    require(dc24h::i18n::translate("Invalid transfer anti-flood limits", dc24h::i18n::Language::pl) ==
        "Niepoprawne limity anti-flood transferów",
        "Transfer limit error lacks Polish translation");
    Fixture fx;
    const auto path = fx.write("[transfers]\nrequest_rate=7\nrequest_burst=40\nrequest_byte_rate=70000\n"
        "request_byte_burst=131072\nincoming_rate=11\nincoming_burst=50\n"
        "incoming_byte_rate=200000\nincoming_byte_burst=262144\n");
    const auto loaded = parse({"dc24h", "--config", path.string(), "--check-config"}).settings.network.transfers.flood;
    require(loaded.requests.rate == 7 && loaded.requests.burst == 40 && loaded.requests.byte_rate == 70000 &&
        loaded.requests.byte_burst == 131072 && loaded.incoming.rate == 11 && loaded.incoming.burst == 50 &&
        loaded.incoming.byte_rate == 200000 && loaded.incoming.byte_burst == 262144, "INI transfer limits not propagated");
    const auto too_small = fx.write("[transfers]\nrequest_byte_burst=16383\n");
    invalid([&] { (void)parse({"dc24h", "--config", too_small.string(), "--check-config"}); });
    const auto incoming_small = fx.write("[transfers]\nincoming_byte_burst=16383\n");
    invalid([&] { (void)parse({"dc24h", "--config", incoming_small.string(), "--check-config"}); });
}
void search_limits() {
    require(dc24h::i18n::is_diagnostic("Invalid search anti-flood limits") &&
        dc24h::i18n::is_diagnostic("Invalid search token limits"),
        "Search limit errors are missing from the diagnostic catalog");
    require(dc24h::i18n::translate("Invalid search anti-flood limits", dc24h::i18n::Language::pl) ==
        "Niepoprawne limity anti-flood wyszukiwania" &&
        dc24h::i18n::translate("Invalid search token limits", dc24h::i18n::Language::pl) ==
        "Niepoprawne limity okien tokenów wyszukiwania",
        "Search limit errors lack Polish translations");
    Fixture fx;
    const auto path = fx.write("[search]\nqueries_enabled=off\nguest_results=off\nrequire_result_token=on\n"
        "max_active_searches=16\nmax_active_per_user=2\nsearch_lifetime_seconds=7\n"
        "query_rate=11\nquery_burst=33\nquery_byte_rate=32768\nquery_byte_burst=131072\n"
        "result_rate=64\nresult_burst=128\nresult_byte_rate=262144\nresult_byte_burst=1048576\n");
    const auto loaded = parse({"dc24h", "--config", path.string(), "--check-config"}).settings.network.search;
    require(!loaded.queries_enabled && loaded.results_enabled && loaded.guests.queries && !loaded.guests.results &&
        loaded.require_result_token && loaded.tokens.total == 16 && loaded.tokens.per_owner == 2 &&
        loaded.tokens.lifetime == std::chrono::seconds{7} && loaded.queries.rate == 11 && loaded.queries.burst == 33 &&
        loaded.queries.byte_rate == 32768 && loaded.queries.byte_burst == 131072 && loaded.results.rate == 64 &&
        loaded.results.burst == 128 && loaded.results.byte_rate == 262144 && loaded.results.byte_burst == 1048576,
        "INI search settings not propagated");
    const auto omitted = fx.write("[network]\nlisten=127.0.0.1:0\n", "defaults.ini");
    const auto defaults = parse({"dc24h", "--config", omitted.string(), "--check-config"}).settings.network.search;
    require(defaults.queries_enabled && defaults.results_enabled && defaults.guests.queries && defaults.guests.results &&
        !defaults.require_result_token && defaults.tokens.total == 4096 && defaults.tokens.per_owner == 8 &&
        defaults.tokens.lifetime == std::chrono::seconds{60} && defaults.queries.rate == 10 && defaults.queries.burst == 32 &&
        defaults.queries.byte_rate == 32768 && defaults.queries.byte_burst == 131072 && defaults.results.rate == 64 &&
        defaults.results.burst == 128 && defaults.results.byte_rate == 262144 && defaults.results.byte_burst == 1048576,
        "Omitted [search] keys lost documented defaults");
    for (const auto* rejected : {"query_byte_burst=16383", "result_byte_burst=16383",
         "max_active_searches=1\nmax_active_per_user=2", "search_lifetime_seconds=3601"}) {
        const auto bad = fx.write(std::string("[search]\n") + rejected + "\n", "bad-search.ini");
        const auto name = bad.string();
        invalid([&] { (void)parse({"dc24h", "--config", name, "--check-config"}); });
    }
}
void chat_limits() {
    Fixture fx;
    require(dc24h::i18n::translate("Invalid chat policy",dc24h::i18n::Language::pl) == "Niepoprawna polityka czatu" &&
        dc24h::i18n::translate("Invalid chat welcome message",dc24h::i18n::Language::pl) == "Niepoprawna wiadomość powitalna czatu", "Chat settings errors lack Polish translations");
    require(dc24h::i18n::translate("Invalid chat anti-flood limits",dc24h::i18n::Language::pl) ==
        "Niepoprawne limity anti-flood czatu", "Chat limit error lacks Polish translation");
    const auto path=fx.write("[chat]\nmax_messages_per_second=7\nmessage_burst=12\nmax_bytes_per_second=65536\nbyte_burst=262144\n");
    const auto settings=parse({"dc24h","--config",path.string(),"--check-config"}).settings;
    require(settings.network.chat.flood.messages_per_second == 7 && settings.network.chat.flood.message_burst == 12 &&
        settings.network.chat.flood.bytes_per_second == 65536 && settings.network.chat.flood.byte_burst == 262144, "INI chat limits not propagated");
    for (const auto key : {"max_messages_per_second","message_burst","max_bytes_per_second","byte_burst"}) {
        for (const auto value : {"0","-1","+1","18446744073709551616","999999999",""}) {
            const auto bad=fx.write("[chat]\n"+std::string(key)+"="+value+"\n");
            invalid([&] { (void)parse({"dc24h","--config",bad.string()}); });
        }
        const auto duplicate=fx.write("[chat]\n"+std::string(key)+"=16384\n"+key+"=16384\n");
        invalid([&] { (void)parse({"dc24h","--config",duplicate.string()}); });
    }
    const auto too_small=fx.write("[chat]\nbyte_burst=16383\n");
    invalid([&] { (void)parse({"dc24h","--config",too_small.string()}); });
    const auto policy=fx.write("[chat]\nmax_text_bytes=512\npublic_enabled=off\nprivate_enabled=on\nactions_enabled=off\nwelcome_enabled=on\nwelcome_message=Witaj Żółw PMAAAA ME1\\n\n");
    const auto configured=parse({"dc24h","--config",policy.string(),"--check-config"}).settings.network.chat;
    require(configured.policy.max_text_bytes == 512 && !configured.policy.public_enabled && configured.policy.private_enabled &&
        !configured.policy.actions_enabled && configured.welcome_enabled && configured.welcome_message == "Witaj Żółw PMAAAA ME1\\n", "Chat policy/welcome INI not preserved");
    for (const auto key : {"public_enabled","private_enabled","actions_enabled","welcome_enabled"}) {
        for (const auto value : {"","true","false","1","ON"}) {
            const auto bad=fx.write("[chat]\n"+std::string(key)+"="+value+"\n");
            invalid([&] { (void)parse({"dc24h","--config",bad.string()}); });
        }
        const auto duplicate=fx.write("[chat]\n"+std::string(key)+"=on\n"+key+"=off\n");
        invalid([&] { (void)parse({"dc24h","--config",duplicate.string()}); });
    }
    for (const auto value : {"0","16385","-1","18446744073709551616"}) {
        const auto bad=fx.write("[chat]\nmax_text_bytes="+std::string(value)+"\n");
        invalid([&] { (void)parse({"dc24h","--config",bad.string()}); });
    }
    for (const auto& value : {std::string(),std::string("e\xcc\x81"),std::string(4097,'x')}) {
        const auto bad=fx.write("[chat]\nwelcome_message="+value+"\n");
        invalid([&] { (void)parse({"dc24h","--config",bad.string()}); });
    }
    const auto no_welcome=fx.write("[chat]\nwelcome_enabled=off\nwelcome_message=\n");
    require(!parse({"dc24h","--config",no_welcome.string()}).settings.network.chat.welcome_enabled, "Explicitly disabled empty welcome refused");
}
void chat_welcome_ini_bounds() {
    Fixture fx;
    std::string unicode;
    for (int i=0; i<1024; ++i) { unicode += "😀"; }
    for (const auto& welcome : {std::string(4081,'x'),std::string(4096,'x'),unicode}) {
        for (const auto ending : {"\n","\r\n",""}) {
            const auto path=fx.write("[chat]\nwelcome_message="+welcome+ending);
            require(parse({"dc24h","--config",path.string(),"--check-config"}).settings.network.chat.welcome_message == welcome,
                "Full-size welcome rejected or changed by INI line accounting");
        }
    }
    // The extended physical-line cap includes whitespace, the key and optional CR.
    const std::string maximum_line=std::string(4077,' ')+"welcome_message = "+std::string(4096,'x')+'\r';
    require(maximum_line.size() == 8192,"Invalid welcome line boundary fixture");
    const auto path=fx.write("[chat]\n"+maximum_line+'\n');
    require(parse({"dc24h","--config",path.string()}).settings.network.chat.welcome_message == std::string(4096,'x'),
        "Padded maximum welcome line rejected");
    for (const auto& content : {
            "[chat]\n "+maximum_line+'\n',
            "[chat]\nwelcome_message="+std::string(4097,'x')+'\n',
            "[chat]\nwelcome_enabled=off\nwelcome_message="+std::string(4097,'x')+'\n',
            "[chat]\nwelcome_message_extra="+std::string(4096,'x')+'\n',
            "[logging]\nwelcome_message="+std::string(4096,'x')+'\n',
            "[chat]\n#"+std::string(4096,'x')+'\n',
            "[chat]\n"+std::string(4097,' ')+'\n',
            "[chat]\nwelcome_message="+unicode+"\nwelcome_message=Duplicate\n"}) {
        const auto bad=fx.write(content);
        invalid([&] { (void)parse({"dc24h","--config",bad.string()}); });
    }
}
} // namespace

int main() {
    try {
        {
            dc24h::configuration::Settings settings;
            require(settings.network.idle_timeout.count()==600, "Application idle default differs");
            auto defaults=dc24h::configuration::public_settings(settings);
            require(defaults.connect_timeout_seconds==5&&defaults.read_timeout_seconds==5&&defaults.require_tls,"Safe defaults differ");
            settings.database.timeout=8;settings.database.read_timeout=2;settings.database.write_timeout=9;
            settings.database.name="PrivateDatabaseName";settings.database.user="PrivateDatabaseUser";
            settings.database.socket="/tmp/private-database.sock";settings.database.password_file="private-password-file";
            settings.authentication.key_file="private-adc-file";
            const auto safe=dc24h::configuration::public_settings(settings);
            require(safe.connect_timeout_seconds==8&&safe.read_timeout_seconds==2&&safe.write_timeout_seconds==9,"Timeout inheritance differs");
            const auto text=dc24h::api::configuration_json(safe);
            require(text.find("Private")==std::string::npos&&text.find("private-")==std::string::npos,"Public settings leak paths/credentials");
            auto tcp_settings = settings;
            tcp_settings.database.socket.clear();
            tcp_settings.database.host = "private-database.example";
            auto tcp = dc24h::configuration::public_settings(tcp_settings);
            tcp.administrative_services = false;
            tcp.ban_management = false;
            const auto limited = dc24h::api::configuration_json(tcp);
            require(text.find(R"("transport":"unix")") != std::string::npos &&
                limited.find(R"("transport":"tcp")") != std::string::npos, "Wrong database transport projection");
            require(limited.find("private-database.example") == std::string::npos, "Public settings leak the database host");
            require(limited.find(R"("key":"users.kick","implemented":true)") != std::string::npos &&
                limited.find(R"("key":"users.ban","implemented":false)") != std::string::npos &&
                limited.find(R"("key":"accounts.manage","implemented":false)") != std::string::npos,
                "Read-only hub advertises unavailable moderation or account services");
            std::string moderation="\"moderation\":[";
            bool first_rule=true;
            for(auto operation:dc24h::security::moderation_catalog){
                const auto rule=dc24h::security::moderation_rule(operation);
                if(!first_rule){moderation+=',';}first_rule=false;
                moderation+="{\"operation\":\"";moderation+=dc24h::security::moderation_operation_key(operation);
                moderation+="\",\"permission\":\"";moderation+=dc24h::security::permission_key(rule.permission);
                moderation+="\",\"subject\":\"";moderation+=dc24h::security::moderation_subject_key(rule.subject);
                moderation+="\",\"target\":\"";moderation+=dc24h::security::moderation_target_key(rule.target);
                moderation+="\",\"guest_target\":";moderation+=rule.guest_target?"true":"false";
                moderation+=",\"forbid_self\":";moderation+=rule.forbid_self?"true":"false";
                moderation+=",\"vip_delegable\":";moderation+=rule.vip_delegable?"true":"false";
                moderation+=",\"requires_blocks\":";moderation+=rule.requires_blocks?"true":"false";
                moderation+='}';
            }
            moderation+="]";
            require(text.find(moderation)!=std::string::npos,"Public moderation rules differ");
            for(auto capacity:{std::size_t{0},std::size_t{4097}}){settings.authentication.max_accounts=capacity;invalid([&]{dc24h::configuration::validate(settings);});}
            settings.authentication.max_accounts=4096;
            settings.authentication.enabled=true;invalid([&]{dc24h::configuration::validate(settings);});
            settings.database.enabled=true;settings.authentication.require_tls=false;dc24h::configuration::validate(settings);
            invalid([&]{(void)dc24h::configuration::public_settings(settings,true);});
            settings.authentication.enabled=false;
            require(dc24h::configuration::public_settings(settings,true).maintenance,"Maintenance mode missing");
        }
        {
            Fixture fixture;const auto path=fixture.write("[roles]\nvip_permissions=users.kick,audit.read\n");
            const auto loaded=dc24h::configuration::load_file(path.string());
            require(dc24h::security::allows(dc24h::accounts::Role::vip,dc24h::security::Permission::revoke_sessions,loaded.network.roles),"VIP configuration lost");
            for(const auto text:{"vip_permissions=accounts.manage","vip_permissions=*","vip_permissions=users.kick,users.kick","vip_permissions=none\nvip_permissions=none"}){
                fixture.write(std::string("[roles]\n")+text+"\n");invalid([&]{(void)dc24h::configuration::load_file(path.string());});
            }
        }
        load_and_override();
        invalid_configs();
        boundaries_and_precedence();
        paths_follow_the_resolved_ini_directory();
        unicode_configuration_fields();
        user_limits();
        command_line_user_ceiling();
        reload_language_pack();
        saved_profiles_with_bom();
        configuration_diagnostics();
        transfer_limits();
        search_limits();
        chat_limits();
        chat_welcome_ini_bounds();
        logger_file();
        std::cout << "Configuration parsing, CLI overrides, limits and safe logging OK\n";
    } catch (const std::exception& e) {
        std::cerr << "FAIL: " << e.what() << '\n';
        return 1;
    }
}
