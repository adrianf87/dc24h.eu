#include "process_test_support.hpp"

#include "dc24h/accounts/management.hpp"

#include <gcrypt.h>
#include <nlohmann/json.hpp>
#include <openssl/ssl.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#ifdef DC24H_TEST_NCDC
#include <poll.h>
#include "ncdc_terminal_client.hpp"
#include <sqlite3.h>
#endif

#include <algorithm>
#include <array>
#include <cerrno>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <functional>
#include <initializer_list>
#include <iostream>
#include <map>
#include <regex>
#include <set>
#include <thread>
#include <tuple>
#include <utility>

namespace {

using namespace process_test;
using Json = nlohmann::json;
using Form = std::map<std::string, std::string>;

const std::string password = "ADC wire password 42!";
const std::string owner_password = "Account ownership password 42!";
const std::string welcome = R"(IMSG Authentication\sready.)";

// Avoid putting untrusted protocol replies, credentials or private paths in test output.
template<class Actual, class Expected>
void expect_equal(const Actual& actual, const Expected& expected,
                  std::source_location where = std::source_location::current()) {
    require(actual == expected, "Unexpected value", where);
}

using TigerDigest = std::array<std::uint8_t, 24>;
constexpr std::string_view base32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

std::string encode_base32(const TigerDigest& bytes) {
    std::string output;
    std::uint32_t bits = 0;
    unsigned available = 0;
    for (const auto byte : bytes) {
        bits = (bits << 8U) | byte;
        available += 8;
        while (available >= 5) {
            available -= 5;
            output += base32[(bits >> available) & 31U];
        }
    }
    output += base32[(bits << (5U - available)) & 31U];
    return output;
}

TigerDigest decode_nonce(std::string_view nonce) {
    require(nonce.size() == 39, "Invalid GPA nonce length");
    TigerDigest bytes{};
    std::uint32_t bits = 0;
    unsigned available = 0;
    std::size_t index = 0;
    for (const auto ch : nonce) {
        const auto digit = base32.find(ch);
        require(digit != base32.npos, "Invalid GPA base32 digit");
        bits = (bits << 5U) | static_cast<std::uint32_t>(digit);
        available += 5;
        if (available >= 8) {
            available -= 8;
            bytes[index++] = static_cast<std::uint8_t>(bits >> available);
        }
    }
    require((bits & 7U) == 0, "Invalid GPA base32 padding bits");
    return bytes;
}

TigerDigest tiger(const auto& bytes) {
    require(gcry_check_version(nullptr) != nullptr && gcry_md_test_algo(GCRY_MD_TIGER1) == 0,
            "Tiger unavailable in the test client");
    TigerDigest digest{};
    // Keep wire expectations independent of the hub's PID/CID and PAS implementation.
    gcry_md_hash_buffer(GCRY_MD_TIGER1, digest.data(), bytes.data(), bytes.size());
    return digest;
}

Fd socket_fd(int family) {
    return Fd(::socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0));
}

sockaddr_in ipv4(unsigned port, const char* address = "127.0.0.1") {
    sockaddr_in endpoint{};
    endpoint.sin_family = AF_INET;
    endpoint.sin_port = htons(static_cast<uint16_t>(port));
    require(::inet_pton(AF_INET, address, &endpoint.sin_addr) == 1, "Invalid loopback address");
    return endpoint;
}

sockaddr_un unix_address(const fs::path& path) {
    sockaddr_un endpoint{};
    endpoint.sun_family = AF_UNIX;
    require(path.native().size() < sizeof(endpoint.sun_path), "Unix fixture socket path too long");
    std::memcpy(endpoint.sun_path, path.c_str(), path.native().size() + 1);
    return endpoint;
}

bool timed_out() { return errno == EAGAIN || errno == EWOULDBLOCK; }

#include "adc_authentication_process_tests_configuration.inc"

Hub::Hub(const Options& options, const Config& config, bool log_connections,
         const std::vector<std::string>& environment, bool pause_restart)
    : directory_("dc24h-hub"), log_file_(directory_.path / "hub.log"), output_file_(directory_.path / "hub.out") {
    const Fd out(::open(output_file_.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0600));
    const Fd err(::open(log_file_.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0600));
    Fd input;
    if (pause_restart) {
        std::array<int, 2> descriptors{};
        require(::pipe2(descriptors.data(), O_CLOEXEC) == 0, "Cannot create restart control pipe");
        input = Fd(descriptors[0]);
        pause_input_ = Fd(descriptors[1]);
    } else {
        input = Fd(::open("/dev/null", O_RDONLY | O_CLOEXEC));
    }
    std::vector<std::string> arguments{pause_restart ? options.core_fixture : options.hub,
                                       "--config", config.ini.string()};
    if (log_connections) {
        arguments.insert(arguments.end(), {"--log-connections", "on"});
    }
    child_ = std::make_unique<Child>(std::move(arguments), input.get(), out.get(), err.get(), environment);
    wait_for([&] { return count(log(), "Network listening on ") == 1 && count(log(), "ADCS listening on ") == 1 &&
                          (config.token.empty() || fs::is_socket(config.api_socket)); });
}

std::string Hub::log() const { return read_file(log_file_).substr(log_start_); }

void Hub::wait_for(const std::function<bool()>& condition) {
    const auto deadline = std::chrono::steady_clock::now() + 8s;
    while (!condition()) {
        require(!child_->poll(), "Fixture hub exited before the expected event");
        require(std::chrono::steady_clock::now() < deadline, "Fixture hub did not reach the expected event");
        std::this_thread::sleep_for(15ms);
    }
}

unsigned Hub::port(bool secure) const {
    const std::regex pattern(secure ? R"(ADCS listening on 127\.0\.0\.1:([0-9]+))"
                                    : R"(Network listening on 127\.0\.0\.1:([0-9]+))");
    const auto current = log();
    std::smatch match;
    require(std::regex_search(current, match, pattern), "No matching fixture TCP listener");
    return static_cast<unsigned>(std::stoul(match[1].str()));
}

#include "adc_authentication_process_tests_hub_and_peers.inc"

#include "adc_authentication_process_tests_credential_reconnect.inc"

std::string decode_form_field(std::string_view field) {
    std::string decoded;
    for (std::size_t i = 0; i < field.size(); ++i) {
        const char ch = field[i];
        if (ch == '%') {
            require(field.size() - i >= 3, "Incomplete escaped form byte");
            unsigned byte = 0;
            const auto* end = field.data() + i + 3;
            const auto parsed = std::from_chars(end - 2, end, byte, 16);
            require(parsed.ec == std::errc{} && parsed.ptr == end, "Invalid escaped form byte");
            decoded += static_cast<char>(byte);
            i += 2;
        } else {
            decoded += ch == '+' ? ' ' : ch;
        }
    }
    return decoded;
}

#include "adc_authentication_process_tests_host_settings.inc"
#include "adc_authentication_process_tests_role_welcomes.inc"
#include "adc_authentication_process_tests_message_actions.inc"

#include "adc_authentication_process_tests_reload_and_stage4_kicks.inc"

#include "adc_authentication_process_tests_live_moderation.inc"

void attempt_bounds(const Suite& suite) {
    const TestDirectory directory("dc24h-auth-limits");
    const auto ini = directory.path / "hub.ini";
    const auto log = directory.path / "check.log";
    for (const auto* setting : {"attempts_per_ip=0", "attempts_per_ip=100001", "attempts_per_account=0",
            "attempts_per_account=100001", "attempts_per_second=0", "attempts_per_second=100001",
            "attempt_window_seconds=0", "attempt_window_seconds=3601", "max_tracked_attempt_ips=0",
            "max_tracked_attempt_ips=65537", "max_tracked_attempt_accounts=0", "max_tracked_attempt_accounts=65537",
            "attempts_per_ip=-1", "attempts_per_account=no", "attempts_per_ip=2\nattempts_per_ip=3"}) {
        write_private_file(ini, std::string("[authentication]\n") + setting + "\n");
        require(check_config(suite.options, ini, log) == 2, setting);
    }
    write_private_file(ini, "[authentication]\nattempts_per_ip=100000\nattempts_per_account=100000\n"
                       "attempts_per_second=100000\nattempt_window_seconds=3600\n"
                       "max_tracked_attempt_ips=65536\nmax_tracked_attempt_accounts=65536\n");
    expect_equal(check_config(suite.options, ini, log), 0);
}

#include "adc_authentication_process_tests_revocation_and_expiry.inc"

void wrong_key(const Suite& suite) {
    {
        const Config config(suite.options, suite.database.config(), suite.key.string() + ".wrong");
        const auto log = config.directory.path / "startup.log";
        Child invalid({suite.options.hub, "--config", config.ini.string()}, log);
        require(invalid.wait(5s, "Hub startup with wrong key") != 0);
        excludes(read_file(log), {"Network listening on", suite.key.string()});
    }
    const Config config(suite.options, suite.database.config(), suite.key);
    const auto original = read_file(config.ini);
    const auto log = config.directory.path / "check.log";
    expect_equal(check_config(suite.options, config.ini, log), 0);
    const auto malformed = config.directory.path / "malformed.key";
    const auto base = suite.database.directory.path / "hub.ini";
    write_private_file(malformed, std::string(64, 'z'));
    for (const auto& path : {config.directory.path / "missing.key", base, malformed}) {
        write_private_file(config.ini, replaced(original, suite.key.string(), path.string()));
        expect_equal(check_config(suite.options, config.ini, log), 2);
        excludes(read_file(log), {path.string()});
    }
    write_private_file(config.ini, original);
    const auto invalid = config.directory.path / "invalid.ini";
    for (const auto* settings : {"[authentication]\nenabled=on\n",
                                "[authentication]\nenabled=on\nkey_file=missing.key\nrequire_tls=off\n"}) {
        write_private_file(invalid, std::string("[network]\nlisten=127.0.0.1:0\n") + settings);
        expect_equal(check_config(suite.options, invalid, log), 2);
    }
}

std::string session_migration(const Options& options, std::string_view filename) {
    return replaced(read_file(options.source / "database" / "stage4" / filename), "\n@@\n", ";\n");
}

#include "adc_authentication_process_tests_suite_registration.inc"

void run_management(const Suite& suite, const std::string& seeder) {
    const auto db_password = fixture_database_password(suite.database);
    suite.database.sql("CREATE USER 'management_limited'@'localhost' IDENTIFIED BY '" + db_password + "';" R"SQL(
        GRANT SELECT ON dc24h.* TO 'management_limited'@'localhost';
        GRANT UPDATE ON dc24h.dc24h_accounts TO 'management_limited'@'localhost';
        GRANT INSERT,UPDATE ON dc24h.dc24h_account_credentials TO 'management_limited'@'localhost';
    )SQL");
    const auto log = suite.database.directory.path / "seed.log";
    run_command({seeder, suite.database.socket.string(), suite.database.password_file.string(), suite.key.string()},
                log, "Account management fixture", 150s);
    excludes(read_file(log), {"Management original password", "Management replacement password", "Management reset password",
                              "$dc24h-scrypt$", db_password, "Access denied", suite.database.directory.path.string()});
    ncdc(suite, NcdcScenario::login);
}

} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 13, "Expected test binaries, fixture tools, source directory and mode");
        ::signal(SIGPIPE, SIG_IGN);
        const Options options{argv[1], argv[2], argv[3], argv[4], argv[5], argv[12]};
        const MariaDbTools tools{argv[6], argv[7], argv[8], argv[9]};
        const std::string_view mode = argv[11];
        require(mode == "adc" || mode == "live" || mode == "management" || mode == "messages", "Unknown process test mode");
        MariaDb database(tools);
        const auto base = database.directory.path / "hub.ini";
        write_private_file(base, "[network]\nlisten=127.0.0.1:0\n" + database.config());
        run_command({options.hub, "--config", base.string(), "--migrate-database"},
                    database.directory.path / "migrate.log", "Hub database migration");
        const auto key = database.directory.path / "adc.key";
        write_private_file(key, replaced(std::string(32, 'x'), "x", mode == "adc" || mode == "messages" ? "01" : "02") + "\n");
        const Suite suite{options, database, key};
        if (mode != "management") {
            run_adc(suite, argv[10], mode);
        } else {
            run_management(suite, argv[10]);
        }
        database.stop();
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
