#include "dc24h/configuration/configuration.hpp"
#include "dc24h/i18n/messages.hpp"
#include "dc24h/logging/logger.hpp"
#include "dc24h/security/moderation.hpp"
#include "dc24h/security/roles.hpp"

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

#include "configuration_tests_command_line_and_limits.inc"
#include "configuration_tests_role_welcomes.inc"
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
    for (const auto option : {"guest_slow_mode=on", "guest_slow_mode=Observe", "guest_slow_mode_seconds=0",
                              "guest_slow_mode_seconds=301", "guest_slow_mode=off\nguest_slow_mode=enforce"}) {
        const auto bad = fx.write(std::string("[chat]\n") + option + '\n');
        invalid([&] { (void)parse({"dc24h", "--config", bad.string(), "--check-config"}); });
    }
}

void failover_addresses() {
    using namespace dc24h::configuration;
    Fixture fixture;
    const auto load = [&](std::string_view addresses, std::string_view extra = {}) {
        const auto path = fixture.write("[hub]\nfailover_addresses = " + std::string(addresses) + '\n' + std::string(extra));
        return parse({"dc24h", "--config", path.string(), "--check-config"}).settings;
    };
    const auto valid = load("adcs://backup.example:1512, adcs://[2001:db8::1]:443/");
    require(valid.hub_profile.failover_addresses.wire_value() == "adcs://backup.example:1512,adcs://[2001:db8::1]:443/",
        "Failover endpoint order or wire format changed");
    require(load("").hub_profile.failover_addresses.wire_value().empty(), "Empty failover setting should disable publication");
    for (const auto text : {"adc://backup.example", "https://backup.example", "adcs://user@backup.example",
         "adcs://backup.example#fragment", "adcs://backup.example:0", "adcs://backup.example,",
         "adcs://backup.example,adcs://Backup.example:1511/", "adcs://[2001:db8::1],adcs://[2001:db8:0::1]:1511",
         "adcs://a,adcs://b,adcs://c,adcs://d,adcs://e,adcs://f"}) {
        invalid([&] { (void)load(text); });
    }
    invalid([&] { (void)load("adcs://BACKUP.example:1512/", "[hublist.identity]\naddress=adcs://backup.example:1512\n"); });

    auto active = valid;
    active.hublist_file = fixture.write("[hublist]\nenabled=off\n", "hublist.ini").string();
    HubProfile profile(active);
    Hublist hublist(active);
    invalid([&] { hublist.edit([](auto& settings) { settings.address = "adcs://backup.example:1512"; }); });
    require(hublist.get()->address.empty(), "A rejected hublist edit replaced the primary address");
    active.hub_profile.failover_addresses = {};
    reload_hub_files(active, profile, hublist);
    hublist.edit([](auto& settings) { settings.address = "adcs://backup.example:1512"; });
    require(hublist.get()->address == "adcs://backup.example:1512" &&
        profile.get()->failover_addresses.wire_value().empty(), "Removed failover target still blocked a later address edit");
    active.hub_profile.failover_addresses = valid.hub_profile.failover_addresses;
    invalid([&] { reload_hub_files(active, profile, hublist); });
    require(profile.get()->failover_addresses.wire_value().empty(), "Failed reload published a conflicting failover list");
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
        saved_role_welcomes();
        hublist_external_edits();
        configuration_diagnostics();
        transfer_limits();
        search_limits();
        chat_limits();
        failover_addresses();
        chat_welcome_ini_bounds();
        logger_file();
        std::cout << "Configuration parsing, CLI overrides, limits and safe logging OK\n";
    } catch (const std::exception& e) {
        std::cerr << "FAIL: " << e.what() << '\n';
        return 1;
    }
}
