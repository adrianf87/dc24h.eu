#include "api_support.hpp"
#include "chat_process_test_support.hpp"
#include "dc24h/version.hpp"
#include "process_test_command.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <regex>
#include <set>
#include <sstream>
#include <thread>

namespace {
using namespace chat_process_test;
using Json = nlohmann::json;

std::size_t count_text(std::string_view text, std::string_view part) {
    std::size_t count = 0;
    for (std::size_t at = 0; (at = text.find(part, at)) != text.npos; at += part.size()) {
        ++count;
    }
    return count;
}

std::string banner() {
    return "[INFO] Starting dc24h.eu " + std::string(dc24h::release_name) + " (" + std::string(dc24h::version) + ")";
}

Json events(const fs::path& path, bool complete_only = false) {
    Json result = Json::array();
    if (complete_only && !fs::exists(path)) {
        return result;
    }
    auto content = read_file(path);
    if (complete_only) {
        const auto end = content.rfind('\n');
        content.resize(end == content.npos ? 0 : end + 1);
    }
    std::istringstream input(content);
    for (std::string line; std::getline(input, line);) {
        result.push_back(Json::parse(line));
    }
    return result;
}

bool matches(const Json& row, std::string_view event, const Json& fields) {
    if (row.at("event") != event) {
        return false;
    }
    for (const auto& [key, value] : fields.items()) {
        if (!row.contains(key) || row.at(key) != value) {
            return false;
        }
    }
    return true;
}

#include "logging_process_tests_fixture_and_log_scenarios.inc"

void LoggingTests::tls_events() const {
    LoggedHub hub;
    const auto cert = hub.directory.path / "certificate.pem";
    const auto key = hub.directory.path / "private.pem";
    create_loopback_certificate(openssl_, cert, key, hub.directory.path / "openssl.log");
    hub.start({binary_, "--listen", "127.0.0.1:0", "--adcs-listen", "127.0.0.1:0",
               "--tls-cert", cert.string(), "--tls-key", key.string(), "--idle-timeout", "1",
               "--log-connections", "on"}, true);
    const auto port = wait_hub_listener(*hub.child, hub.streams->error_path(), "ADCS listening on 127.0.0.1:");
    unsigned probe_port;
    {
        AdcPeer probe(connect_ipv4_loopback(port));
        probe_port = local_port(probe);
        half_close(probe);
        probe.expect_eof();
    }
    {
        AdcPeer bad(connect_ipv4_loopback(port));
        bad.write("NOT_TLS_SECRET_MARKER\n");
        const auto alert = bad.drain_until_closed();
        require(alert.empty() || (alert.size() == 7 && alert.starts_with("\x15\x03") &&
            static_cast<unsigned char>(alert[2]) <= 4 && alert.substr(3, 3) == std::string("\x00\x02\x02", 3) &&
            alert[6] != 0), "Expected EOF or a fatal TLS alert");
    }
    {
        AdcPeer stalled(connect_ipv4_loopback(port));
        stalled.expect_eof();
    }
    {
        AdcPeer incomplete(connect_ipv4_loopback(port));
        incomplete.write("\x16\x03");
        incomplete.expect_eof();
    }
    const auto context = trust_loopback_certificate(cert);
    require(SSL_CTX_set_min_proto_version(context.get(), TLS1_3_VERSION) == 1);
    {
        AdcPeer rejected(connect_ipv4_loopback(port), &context);
        rejected.send("HPAS PRIVATE_HASH_DO_NOT_LOG");
        require(rejected.drain_until_closed(false).starts_with("ISTA "));
        rejected.finish_tls();
    }
    {
        AdcPeer healthy(connect_ipv4_loopback(port), &context);
        healthy.write("\n");
        healthy.finish_tls();
    }
    const auto log = hub.stop();
    for (const auto* event : {"tls_handshake_failed", "handshake_timeout", "tls_ready", "login_rejected", "tls_closed"}) {
        contains(log, std::string("event=") + event);
    }
    contains(log, "[WARN] ADCS handshake timed out");
    contains(log, "[WARN] ADCS handshake failed");
    expect_private_values_absent(log, {"NOT_TLS_SECRET_MARKER", "PRIVATE_HASH_DO_NOT_LOG"});

    const auto rows = events(hub.json);
    event_row(rows, "handshake_timeout", {{"tls_timeout_stage", "no_tls_bytes_read"}, {"transport_received_bytes", 0},
        {"terminal_cause", "handshake_timeout"}, {"tls_ready", false}, {"tls_close_notify_sent", false}});
    const auto incomplete = event_row(rows, "handshake_timeout", {{"tls_timeout_stage", "handshake_incomplete"},
                                                                   {"tls_ready", false}});
    require(incomplete.at("transport_received_bytes") > Json(0));
    event_row(rows, "peer_closed", {{"peer_port", probe_port}, {"transport_received_bytes", 0},
                                   {"tls_handshake_calls", 0}, {"terminal_cause", "peer_closed"}});
    const auto failed = event_row(rows, "tls_handshake_failed",
        {{"tls_error_kind", "protocol"}, {"terminal_cause", "tls_handshake_failed"}});
    require(failed.at("transport_received_bytes") > Json(0) && failed.at("tls_error") > Json(0));
    const auto ready = std::find_if(rows.begin(), rows.end(), [](const auto& row) { return row.at("event") == "tls_ready"; });
    require(ready != rows.end() && ready->at("tls_ready") == true && ready->at("transport_received_bytes") > Json(0));
    require(ready->at("tls_version").get<std::string>().starts_with("TLS"));
    const auto rejected = event_row(rows, "login_rejected",
        {{"terminal_cause", "protocol_rejected"}, {"tls_close_notify_sent", true}, {"tls_close_notify_received", true}});
    const auto adc_status = rejected.at("adc_status").get<unsigned>();
    require(adc_status > 0 && adc_status <= 999);
    auto code = std::to_string(adc_status);
    code.insert(0, 3 - code.size(), '0');
    require(has_event(rows, "adc_received", {{"command", "PAS"}, {"transport", "ADCS"}}));
    require(has_event(rows, "adc_sent", {{"adc_status_code", code}, {"connection_id", rejected.at("connection_id")}}));
    expect_private_values_absent(read_file(hub.json), {"NOT_TLS_SECRET_MARKER", "PRIVATE_HASH_DO_NOT_LOG"});
    const std::regex private_event(R"(Connection id=[0-9]+ transport=(ADC|ADCS) event=[a-z_]+$)");
    std::istringstream lines(log);
    for (std::string line; std::getline(lines, line);) {
        if (line.find("Connection id=") != line.npos) {
            require(std::regex_search(line, private_event));
            excludes(line, "127.0.0.1");
        }
    }
}

void LoggingTests::tls_close() const {
    LoggedHub hub;
    const auto cert = hub.directory.path / "certificate.pem";
    const auto key = hub.directory.path / "private.pem";
    create_loopback_certificate(openssl_, cert, key, hub.directory.path / "openssl.log");
    hub.start({binary_, "--listen", "127.0.0.1:0", "--adcs-listen", "127.0.0.1:0",
               "--tls-cert", cert.string(), "--tls-key", key.string()}, true);
    const auto port = wait_hub_listener(*hub.child, hub.streams->error_path(), "ADCS listening on 127.0.0.1:");
    auto observer = hub.peer();
    observer.login("CloseObserver", 3);
    for (const int version : {TLS1_2_VERSION, TLS1_3_VERSION}) {
        const auto context = trust_loopback_certificate(cert);
        require(SSL_CTX_set_min_proto_version(context.get(), version) == 1 &&
                SSL_CTX_set_max_proto_version(context.get(), version) == 1);
        AdcPeer peer(connect_ipv4_loopback(port), &context);
        peer.login("ClosePeer", 4);
        expect_prefix(observer, "BINF " + peer.sid + ' ');
        peer.finish_tls();
        expect_line(observer, "IQUI " + peer.sid);
    }
    hub.stop();
    std::vector<std::string> versions;
    for (const auto& row : events(hub.json)) {
        if (row.at("event") == "tls_closed") {
            versions.push_back(row.at("tls_version").get<std::string>());
            require(row.at("login_ready") == true && row.at("tls_close_notify_sent") == true &&
                    row.at("tls_close_notify_received") == true && row.at("terminal_cause") == "tls_closed");
        }
    }
    require(versions == std::vector<std::string>{"TLSv1.2", "TLSv1.3"});
}

void LoggingTests::startup_failure() const {
    const TestDirectory directory("dc24h-log-error");
    const auto occupied = bind_ipv4_loopback();
    require(::listen(occupied.get(), 1) == 0);
    const auto address = endpoint(ipv4_socket_port(occupied));
    const auto log = directory.path / "error.log";
    const auto json = directory.path / "error.jsonl";
    const auto result = capture({binary_, "--listen", "127.0.0.1:0", "--listen", address,
                                 "--log-level", "error", "--log-file", log.string()},
                                4s, {}, {"DC24H_CONNECTION_LOG=" + json.string()});
    result.expect(1);
    require(result.out.empty() && count_text(result.err, "bind TCP listener") == 1);
    const auto data = read_file(log);
    contains(data, "[ERROR]");
    contains(data, "bind TCP listener");
    expect_private_values_absent(data, {"[INFO]", "[WARN]"});
    const auto rows = events(json);
    event_row(rows, "listener_failed", {{"category", "hub"}, {"operation", "bind TCP listener"},
        {"transport", "ADC"}, {"local_endpoint", address}, {"socket_error", EADDRINUSE}});
    require(std::none_of(rows.begin(), rows.end(), [](const auto& row) { return row.at("event") == "listener_ready"; }),
            "Failed startup published a ready listener");

    const auto cert = directory.path / "certificate.pem";
    const auto key = directory.path / "private.pem";
    create_loopback_certificate(openssl_, cert, key, directory.path / "openssl.log");
    write_private_file(cert, "PRIVATE_CERTIFICATE_TEST\n");
    const std::pair<Arguments, std::string_view> failures[] = {
        {{"--listen", address}, "bind TCP listener"},
        {{"--adcs-listen", "127.0.0.1:0", "--tls-cert", cert.string(), "--tls-key", key.string()},
         "Cannot load TLS certificate chain"}
    };
    for (const auto& [arguments, reason] : failures) {
        const auto disabled = capture(append({binary_, "--log-level", "off"}, arguments));
        disabled.expect(1);
        require(count_text(disabled.err, "\n") == 1, "Expected one stderr diagnostic");
        contains(disabled.err, reason);
        excludes(disabled.err, "PRIVATE_CERTIFICATE_TEST");
    }
}

void LoggingTests::startup_json_warning() const {
    const TestDirectory directory("dc24h-json-sink");
    const auto path = directory.path / "diag.jsonl";
    const auto backup = directory.path / "diag.jsonl.1";
    write_private_file(backup, "KEEP_BACKUP\n");
    fs::permissions(backup, fs::perms::group_read | fs::perms::others_read, fs::perm_options::add);
    const auto occupied = bind_ipv4_loopback();
    require(::listen(occupied.get(), 1) == 0);
    for (const auto* level : {"info", "warning", "error", "off"}) {
        const auto result = capture({binary_, "--listen", endpoint(ipv4_socket_port(occupied)), "--log-level", level},
                                    4s, {}, {"DC24H_CONNECTION_LOG=" + path.string()});
        result.expect(1);
        require(count_text(result.err, "Connection JSON sink unavailable at startup") == 1);
        excludes(result.err, "KEEP_BACKUP");
    }
    require(read_file(backup) == "KEEP_BACKUP\n");
}

void LoggingTests::configuration() const {
    LoggedHub hub;
    write_private_file(hub.ini, "[network]\nlisten=127.0.0.1:0\n[logging]\nlevel=warning\nconnections=off\n");
    hub.start({binary_, "--config", hub.ini.string(), "--log-level", "info", "--log-connections", "on"});
    auto peer = hub.peer();
    half_close(peer);
    peer.expect_eof();
    const auto log = hub.stop();
    for (const auto* text : {"event=accepted", "event=peer_closed",
                            "Startup settings: adc_listeners=1 adcs_listeners=0", "connection_logging=on"}) {
        contains(log, text);
    }
    write_private_file(hub.ini, "[logging]\nconnections=SECRET_VALUE\n");
    const auto result = capture({binary_, "--config", hub.ini.string(), "--check-config"});
    result.expect(2);
    excludes(result.err, "SECRET_VALUE");
}

void LoggingTests::private_logs() const {
    LoggedHub hub;
    const auto blocked = hub.directory.path / "open.log";
    const auto public_mode = fs::perms::owner_read | fs::perms::owner_write | fs::perms::group_read | fs::perms::others_read;
    write_private_file(blocked, "earlier\n");
    fs::permissions(blocked, public_mode);
    const auto refused = capture({binary_, "--listen", "127.0.0.1:0", "--log-file", blocked.string()});
    refused.expect(1);
    contains(refused.err, "Configured log file must be private");
    excludes(refused.err, "earlier");
    require(read_file(blocked) == "earlier\n" && fs::status(blocked).permissions() == public_mode);

    write_private_file(hub.text, "kept\n");
    hub.start({binary_, "--listen", "127.0.0.1:0", "--partial-frame-timeout", "1"}, false, true);
    auto peer = hub.peer();
    peer.write("HMSG PRIVATE_PARTIAL_DO_NOT_LOG");
    peer.drain_until_closed();
    require(hub.stop().empty());
    const auto data = read_file(hub.text);
    require(data.starts_with("kept\n"));
    contains(data, banner());
    contains(data, "[WARN] Security record=partial_frame_timeout");
    expect_private_values_absent(data, {"Connection id=", "PRIVATE_PARTIAL_DO_NOT_LOG"});
    require(fs::status(hub.text).permissions() == (fs::perms::owner_read | fs::perms::owner_write));
}

void LoggingTests::invalid_options() const {
    for (const auto* value : {"TRACE", "debug", "", "INVALID"}) {
        capture({binary_, "--log-level", value}).expect(2);
    }
    for (const auto* value : {"yes", "true", "1", ""}) {
        capture({binary_, "--log-connections", value}).expect(2);
    }
}
} // namespace

int main(int argc, char** argv) {
    return chat_process_test::run(argc, argv, [](const auto& binary, const auto& openssl) {
        const LoggingTests tests(binary, openssl);
        tests.json_activity();
        tests.private_json();
        tests.stalled_writer();
        tests.warnings_and_privacy();
        tests.warning_file();
        tests.independent_warnings();
        tests.tls_events();
        tests.tls_close();
        tests.startup_failure();
        tests.startup_json_warning();
        tests.configuration();
        tests.private_logs();
        tests.invalid_options();
    });
}
