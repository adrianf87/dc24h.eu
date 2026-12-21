#include "adc_process_test_peer.hpp"
#include "beta_test_support.hpp"
#include "process_test_command.hpp"

#include <csignal>
#include <poll.h>
#include <regex>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>

namespace {
using namespace beta_test;

class Fixture {
public:
    Fixture(std::string binary, std::string openssl)
        : binary_(std::move(binary)), openssl_(std::move(openssl)) {}

    const TestDirectory directory{"dc24h-config"};
    const fs::path ini = directory.path / "dc24h.ini";
    const fs::path cert = directory.path / "certificate.pem";
    const fs::path key = directory.path / "private.pem";

    void config(std::string_view contents) const { write_private_file(ini, contents); }

    CapturedCommand cli(const Arguments& args, const Arguments& env = {}) const {
        return capture(append({binary_}, args), 5s, directory.path, env);
    }

    CapturedCommand check(const Arguments& extra = {}, const Arguments& env = {}) const {
        return cli(append({"--config", ini.string(), "--check-config"}, extra), env);
    }

    void serve(const Arguments& args, const std::function<void(Child&, const CommandStreams&)>& test) const {
        const CommandStreams streams;
        Child child(append({binary_}, args), streams.in.get(), streams.out.get(), streams.err.get(),
                    {}, false, directory.path);
        test(child, streams);
    }

    void credentials() const {
        create_loopback_certificate(openssl_, cert, key, directory.path / "cert.log");
    }

private:
    const std::string binary_, openssl_;
};

constexpr auto loopback = "Network listening on 127.0.0.1:";

void basic_settings(const Fixture& f) {
    f.config("[network]\nlisten = 127.0.0.1:0\nmax_connections = 4\n[logging]\nlevel = info\n");
    const auto checked = f.check({"--max-connections", "2"});
    checked.expect(0);
    contains(checked.out, "Configuration OK");
    excludes(checked.err, "Core running");

    f.config("[network]\nlisten=127.0.0.1:0\nidle_timeout=0\n");
    f.check().expect(0);
    const auto idle = [&](Arguments args, std::string_view expected) {
        f.serve(args, [&](Child& hub, const CommandStreams& streams) {
            wait_hub_listener(hub, streams.error_path(), loopback);
            contains(streams.errors(), expected);
            hub.stop("Idle configuration fixture");
        });
    };
    idle({"--listen", "127.0.0.1:0"}, "idle_timeout_seconds=600");
    idle({"--listen", "127.0.0.1:0", "--idle-timeout", "600"}, "idle_timeout_seconds=600");
    idle({"--config", f.ini.string(), "--idle-timeout", "86400"}, "idle_timeout_seconds=86400");
    idle({"--idle-timeout", "0"}, "idle_timeout_seconds=0");
    for (const std::string invalid : {"-1", "+0", "00", "1.5", "86401", "99999999999999999"}) {
        f.config("[network]\nidle_timeout=" + invalid + '\n');
        f.check().expect(2);
    }

    f.cli({"--config", "missing.ini"}).expect(2);
    f.config("[logging]\nlevel = debug\n");
    f.check().expect(2);
    f.config("[logging]\nfile = missing-directory/log.txt\n");
    const auto startup = f.cli({"--config", f.ini.string(), "--listen", "127.0.0.1:0"});
    startup.expect(1);
    contains(startup.err, "Startup failure");
    excludes(startup.err, "Network listening");

    const auto missing = f.cli({"--listen", "127.0.0.1:0", "--log-file", "--check-config"});
    missing.expect(2);
    contains(missing.err, "Missing option value");
    require(!fs::exists(f.directory.path / "--check-config"));
    const auto polish = f.cli({"--max-connections", "--language", "pl"});
    polish.expect(2);
    contains(polish.err, "Brak wartości opcji");
    f.config("[network]\nlisten=127.0.0.1:0\n");
    fs::rename(f.ini, f.directory.path / "--hub.ini");
    f.cli({"--config", "./--hub.ini", "--log-file", "./--hub.log", "--check-config"}).expect(0);
    require(!fs::exists(f.directory.path / "--hub.log"));
}

void command_line_user_ceiling(const Fixture& f) {
    f.config("[network]\nlisten=127.0.0.1:0\nmax_connections=4\n"
             "[users]\nmax_sessions=3\nmax_users=3\n[hub]\nprofile_file=profile.ini\n");
    write_private_file(f.directory.path / "profile.ini",
                       "name=Limits Hub\ndescription=Direct Connect\ntopic=\nusers.max_users=2\n");
    f.serve({"--config", f.ini.string(), "--max-users", "1"}, [&](Child& hub, const CommandStreams& streams) {
        const auto port = wait_hub_listener(hub, streams.error_path(), loopback);
        contains(streams.errors(), "max_connections=4 max_sessions=3 max_users=1 ");
        AdcPeer member(connect_ipv4_loopback(port));
        member.login("Member", 1, {.hub_name = "Limits Hub"});
        AdcPeer rejected(connect_ipv4_loopback(port));
        rejected.handshake();
        rejected.send(rejected.identity("Rejected", adc_identity(2)));
        require(rejected.line() == R"(ISTA 211 Hub\suser\slimit\sreached)", "Expected user capacity refusal before welcome");
        require(rejected.line().starts_with("IQUI " + rejected.sid + ' '), "Expected own quit after refusal");
        rejected.expect_eof();
        hub.stop("User limit configuration fixture");
    });
}

void utf8_paths(const Fixture& f) {
    for (const std::string invalid : {"\xf0\x9f\x90", "\xc0\xaf", "\x80", "\x1b", "\u0085", "\u009f",
                                    "\u2028", "\u2029", "\u202e", "\u2066", "\u2069", "\u200b", "\ufeff"}) {
        const auto path = "fixture" + invalid + ".log";
        f.config("[logging]\nfile=" + path + '\n');
        f.check().expect(2);
        f.cli({"--check-config", "--log-file", path}).expect(2);
        for (const std::string name : {"DC24H_CONNECTION_LOG", "DC24H_WEBADMIN_AUTH_SOCKET",
                                      "DC24H_WEBADMIN_AUTH_TOKEN_FILE"}) {
            const auto checked = f.cli({"--check-config"}, {name + '=' + path});
            checked.expect(2);
            excludes(checked.err, "fixture");
        }
    }
    f.cli({"--check-config", "--log-file", std::string(4096, 'a')}).expect(2);

    const std::string nfc = "zażółć 👩\u200d💻.log";
    const std::string nfd = "zaz\u0307o\u0301łc\u0301 👩\u200d💻.log";
    f.config("\ufeff# Komentarz \u2067שלום\u2069\n[logging]\nfile=" + nfc + '\n');
    write_private_file(f.directory.path / nfc, "");
    write_private_file(f.directory.path / nfd, "");
    f.check({}, {"DC24H_CONNECTION_LOG=" + nfd}).expect(0);
    unsigned logs = 0;
    for (const auto& entry : fs::directory_iterator(f.directory.path)) {
        logs += entry.path().extension() == ".log";
    }
    require(logs == 2, "NFC/NFD log paths must remain distinct");

    const auto raw = f.directory.path / "fixture-\xff";
    fs::create_directory(raw);
    write_private_file(raw / "hub.ini", "[general]\nlanguage=us\n");
    fs::create_directory_symlink(raw, f.directory.path / "visible");
    const auto alias = f.cli({"--config", "visible/hub.ini", "--check-config"});
    alias.expect(2);
    excludes(alias.err, "fixture-");
}

void transport_and_logs(const Fixture& f) {
    const auto log = f.directory.path / "server.log";
    f.config("[network]\nlisten = 127.0.0.1:0\nmax_connections = 8\nidle_timeout = 10\n"
             "[logging]\nlevel = info\nfile = server.log\n");
    f.serve({"--config", f.ini.string()}, [&](Child& hub, const CommandStreams& streams) {
        const auto deadline = std::chrono::steady_clock::now() + 4s;
        while (!fs::exists(log)) {
            require(!hub.poll() && std::chrono::steady_clock::now() < deadline, "Missing network log");
            std::this_thread::sleep_for(20ms);
        }
        AdcPeer peer(connect_ipv4_loopback(wait_hub_listener(hub, log, loopback)));
        peer.send("HSUP ADBASE ADTIGR");
        require(::shutdown(peer.socket(), SHUT_WR) == 0);
        require(std::regex_match(peer.drain_until_closed(), std::regex("ISUP ADBASE ADTIGR\nISID [A-Z2-7]{4}\n")));
        hub.signal(SIGTERM, "Configuration fixture");
        const auto result = streams.wait(hub, 3s);
        result.expect(0);
        require(result.out.empty() && result.err.empty());
        require(fs::status(log).permissions() == (fs::perms::owner_read | fs::perms::owner_write));
        const auto report = read_file(log);
        contains(report, "Core stopped");
        contains(report, "ADC stopped; frames=1");
    });

    f.config("[network]\nlisten=127.0.0.1:0\n[logging]\nlevel=error\nfile=stderr\n");
    f.serve({"--config", f.ini.string()}, [](Child& hub, const CommandStreams& streams) {
        std::this_thread::sleep_for(200ms);
        require(!hub.poll());
        hub.signal(SIGTERM, "Quiet hub");
        const auto result = streams.wait(hub, 3s);
        result.expect(0);
        require(result.out.empty() && result.err.empty());
    });

    const auto occupied = bind_ipv4_loopback();
    require(::listen(occupied.get(), 1) == 0);
    f.config("[network]\nlisten=127.0.0.1:" + std::to_string(ipv4_socket_port(occupied)) +
             "\n[logging]\nfile=not-created.log\n");
    const auto checked = f.check();
    checked.expect(0);
    require(checked.err.empty() && !fs::exists(f.directory.path / "not-created.log"));

    f.config("[network]\nlisten=127.0.0.1:0\nmax_connections=8\nidle_timeout=20\n");
    f.serve({"--max-connections", "1", "--config", f.ini.string(), "--idle-timeout", "1"},
            [](Child& hub, const CommandStreams& streams) {
        const auto port = wait_hub_listener(hub, streams.error_path(), loopback);
        AdcPeer first(connect_ipv4_loopback(port));
        pollfd waiting{first.socket(), POLLIN, 0};
        require(::poll(&waiting, 1, 100) == 0, "First client should stay connected");
        AdcPeer excess(connect_ipv4_loopback(port));
        require(excess.drain_until_closed().empty(), "Excess connection was accepted");
        first.drain_until_closed();
        AdcPeer next(connect_ipv4_loopback(port));
        next.send("HSUP ADBASE");
        require(::shutdown(next.socket(), SHUT_WR) == 0);
        next.drain_until_closed();
        hub.stop("Connection limits fixture");
        contains(streams.errors(), "accepted=2 rejected=1");
    });
}

void tls_and_file_aliases(const Fixture& f) {
    f.credentials();
    f.config("[network]\nadcs_listen=127.0.0.1:0\n[tls]\ncertificate=certificate.pem\n");
    f.check({"--tls-key", f.key.string()}).expect(0);
    f.serve({"--config", f.ini.string(), "--tls-key", f.key.string()},
            [&](Child& hub, const CommandStreams& streams) {
        const auto port = wait_hub_listener(hub, streams.error_path(), "ADCS listening on 127.0.0.1:");
        const auto context = trust_loopback_certificate(f.cert);
        AdcPeer peer(connect_ipv4_loopback(port), &context);
        peer.send("HSUP ADBASE");
        peer.finish_tls();
        hub.stop("TLS configuration fixture");
        excludes(streams.errors(), loopback);
        contains(streams.errors(), "handshakes=1 incomplete=0");
    });
    write_private_file(f.cert, "INVALID_CERTIFICATE_SECRET");
    const auto invalid = f.check({"--tls-key", f.key.string()});
    invalid.expect(2);
    excludes(invalid.err, "INVALID_CERTIFICATE_SECRET");

    fs::remove(f.cert);
    fs::remove(f.key);
    f.credentials();
    f.config("[network]\nadcs_listen=127.0.0.1:0\n[tls]\ncertificate=certificate.pem\nprivate_key=private.pem\n");
    const auto key_alias = f.directory.path / "key-alias";
    const auto alias = f.directory.path / "alias";
    fs::create_hard_link(f.key, key_alias);
    fs::create_directory_symlink(f.directory.path, alias);
    for (const auto& target : {f.ini, f.cert, f.key, key_alias, alias / "private.pem"}) {
        const auto before = read_file(target);
        f.cli({"--config", f.ini.string(), "--log-file", target.string()}).expect(2);
        require(read_file(target) == before);
    }
    const auto plain = f.directory.path / "plain-data";
    write_private_file(plain, "KEEP_ME");
    fs::create_hard_link(plain, f.directory.path / "plain-link");
    f.cli({"--listen", "127.0.0.1:0", "--log-file", "plain-link"}).expect(1);
    require(read_file(plain) == "KEEP_ME");
}

void private_paths(const Fixture& f) {
    f.config("[chat]\nmotd_file=missing-directory/motd\n");
    for (const auto* target : {"missing-directory/motd", "dc24h.ini.dc24h.bak",
                               "dc24h.ini.dc24h.undo", ".dc24h.ini.dc24h.lock"}) {
        f.check({"--log-file", target}).expect(2);
        require(!fs::exists(f.directory.path / target));
    }
    f.check({"--log-file", "invalid-directory/"}).expect(2);

    const auto private_file = f.directory.path / "events.jsonl.1";
    const auto json_log = f.directory.path / "events.jsonl";
    write_private_file(private_file, "PRIVATE_CREDENTIAL\n");
    f.config("[database]\npassword_file=events.jsonl.1\n");
    for (const auto& path : {f.ini, private_file, json_log}) {
        const Arguments env{"DC24H_CONNECTION_LOG=" + path.string()};
        for (const auto& extra : {Arguments{}, Arguments{"--check-config"}}) {
            const auto result = f.cli(append({"--config", f.ini.string()}, extra), env);
            result.expect(2);
            excludes(result.err, "PRIVATE_CREDENTIAL");
        }
    }
    require(!fs::exists(json_log) && read_file(private_file) == "PRIVATE_CREDENTIAL\n");
    f.check({"--log-file", json_log.string()}).expect(2);
    require(read_file(private_file) == "PRIVATE_CREDENTIAL\n");
    const Arguments env{"DC24H_CONNECTION_LOG=diagnostics/connections.jsonl"};
    for (const auto* target : {"diagnostics/connections.jsonl", "diagnostics/connections.jsonl.1"}) {
        f.check({"--log-file", (f.directory.path / target).string()}, env).expect(2);
    }
    f.check({"--log-file", "diagnostics/hub.log"},
            {"DC24H_CONNECTION_LOG=" + (f.directory.path / "diagnostics/hub.log.1").string()}).expect(2);
    f.check({}, env).expect(0);
    require(!fs::exists(f.directory.path / "diagnostics"));

    const auto secret = f.directory.path / "credential";
    write_private_file(secret, "PRIVATE_MOTD\n");
    fs::create_hard_link(secret, f.directory.path / "motd");
    f.config("[chat]\nmotd_file=motd\n[database]\npassword_file=credential\n");
    const auto motd = f.check();
    motd.expect(2);
    excludes(motd.err, "PRIVATE_MOTD");

    const auto backup = f.directory.path / "dc24h.ini.dc24h.bak";
    write_private_file(backup, "PRIVATE_DATABASE\n");
    f.config("[database]\npassword_file=dc24h.ini.dc24h.bak\n");
    const auto editor = f.check();
    editor.expect(2);
    contains(editor.err, "Configuration lock, backup and undo paths are reserved");
    require(read_file(backup) == "PRIVATE_DATABASE\n");
}

void invalid_types_and_diagnostics(const Fixture& f) {
    const auto fifo = f.directory.path / "pipe";
    const auto symlink = f.directory.path / "linked.ini";
    require(::mkfifo(fifo.c_str(), 0600) == 0);
    f.config("[network]\nlisten=127.0.0.1:0\n");
    fs::create_symlink(f.ini, symlink);
    for (const auto& path : {fifo, symlink, f.directory.path}) {
        f.cli({"--config", path.string(), "--check-config"}).expect(2);
        const auto result = f.cli({"--listen", "127.0.0.1:0", "--log-file", path.string()});
        result.expect(1);
        excludes(result.err, "Network listening");
    }

    f.config("[logging]\nlevel=SECRET_UNTRUSTED_VALUE\n");
    const auto invalid = f.check();
    invalid.expect(2);
    contains(invalid.err, "line 2");
    excludes(invalid.err, "SECRET_UNTRUSTED_VALUE");
    f.config("[general]\nlanguage=pl\n");
    const auto polish = f.check();
    polish.expect(0);
    contains(polish.out, "Konfiguracja poprawna");
    const auto english = f.cli({"--language", "us", "--config", f.ini.string(), "--check-config"});
    english.expect(0);
    contains(english.out, "Configuration OK");
}
} // namespace

int main(int argc, char** argv) {
    return beta_test::test_main([&] {
        process_test::require(argc == 3, "Usage: configuration_process_tests HUB OPENSSL");
        basic_settings(Fixture(argv[1], argv[2]));
        command_line_user_ceiling(Fixture(argv[1], argv[2]));
        utf8_paths(Fixture(argv[1], argv[2]));
        transport_and_logs(Fixture(argv[1], argv[2]));
        tls_and_file_aliases(Fixture(argv[1], argv[2]));
        private_paths(Fixture(argv[1], argv[2]));
        invalid_types_and_diagnostics(Fixture(argv[1], argv[2]));
    });
}
