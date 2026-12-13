#include "beta_test_support.hpp"
#include "process_test_command.hpp"

namespace {
using namespace beta_test;

void check_defaults(const std::string& binary) {
    const auto plain = capture({binary, "--show-configuration"});
    plain.expect(0);
    require(plain.err.empty());
    const auto data = Json::parse(plain.out);
    require(data.at("database") == Json{{"enabled", false}, {"transport", "unix"}, {"timeout_seconds", 5},
        {"connect_timeout_seconds", 5}, {"read_timeout_seconds", 5}, {"write_timeout_seconds", 5}});
    require(data.at("mode") == "hub");
    require(data.at("authentication").at("enabled") == false);
    require(data.at("authentication").at("require_tls") == true);
    const auto polish = capture({binary, "--show-configuration", "--language", "pl"});
    polish.expect(0);
    require(Json::parse(polish.out) == data);
    contains(capture({binary, "--language", "pl", "--help"}).out, "--show-configuration");
}

void check_pure_query(const std::string& binary) {
    const TestDirectory directory("dc24h-policy");
    const auto ini = directory.path / "hub.ini";
    write_private_file(ini,
        "[network]\nlisten=none\nadcs_listen=127.0.0.1:0\n"
        "[database]\nenabled=on\nsocket=missing-private-db.sock\nname=PrivateDatabase\nuser=PrivateUser\n"
        "password_file=missing-password\ntimeout=8\nread_timeout=2\nwrite_timeout=9\n"
        "[authentication]\nenabled=on\nkey_file=missing-adc-key\nrequire_tls=on\nmax_accounts=77\n"
        "attempts_per_ip=19\nattempts_per_account=7\nattempts_per_second=91\nattempt_window_seconds=45\n"
        "max_tracked_attempt_ips=100\nmax_tracked_attempt_accounts=200\n"
        "[tls]\ncertificate=missing-certificate\nprivate_key=missing-tls-key\n[logging]\nfile=unused.log\n");
    const Arguments base{binary, "--config", ini.string()};
    const auto result = capture(append(base, {"--show-configuration"}));
    result.expect(0);
    require(result.err.empty());
    require(std::distance(fs::directory_iterator(directory.path), fs::directory_iterator{}) == 1 &&
            fs::is_regular_file(ini) && !fs::exists(directory.path / "unused.log"));
    const auto data = Json::parse(result.out);
    require(data.at("database").at("connect_timeout_seconds") == 8);
    require(data.at("database").at("read_timeout_seconds") == 2);
    require(data.at("database").at("write_timeout_seconds") == 9);
    require(data.at("authentication").at("max_accounts") == 77);
    require(data.at("authentication").at("attempts_per_ip") == 19);
    excludes(result.out, directory.path.string());
    for (const auto* secret : {"PrivateDatabase", "PrivateUser", "missing-", "password_file", "key_file", "socket_path"}) {
        excludes(result.out, secret);
    }
    capture(append(base, {"--check-config"})).expect(2);
    for (const auto* other : {"--check-config", "--check-database", "--migrate-database", "--database-status",
                             "--backup-database", "--restore-database", "--help", "--version"}) {
        capture(append(base, {"--show-configuration", other})).expect(2);
    }
}

void check_invalid_policy(const std::string& binary) {
    const TestDirectory directory("dc24h-policy-invalid");
    const auto ini = directory.path / "hub.ini";
    for (const auto* text : {"[authentication]\nenabled=off\nmax_accounts=0\n",
                            "[authentication]\nenabled=off\nmax_accounts=4097\n",
                            "[authentication]\nenabled=off\nrequire_tls=yes\n",
                            "[authentication]\npassword=Private\n",
                            "[database]\nenabled=off\nread_timeout=0\n",
                            "[database]\npassword=Private\n", "[database]\ntimeout=3\ntimeout=4\n"}) {
        write_private_file(ini, text);
        const auto result = capture({binary, "--config", ini.string(), "--show-configuration"});
        result.expect(2);
        require(result.out.empty());
        excludes(result.err, "Private");
        excludes(result.err, directory.path.string());
    }
}
} // namespace

int main(int argc, char** argv) {
    return beta_test::test_main([&] {
        process_test::require(argc == 2, "Usage: configuration_policy_process_tests HUB");
        check_defaults(argv[1]);
        check_pure_query(argv[1]);
        check_invalid_policy(argv[1]);
    });
}
