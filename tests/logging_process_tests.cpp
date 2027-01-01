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

const Json& event_row(const Json& rows, std::string_view event, const Json& fields = Json::object()) {
    const Json* found = nullptr;
    for (const auto& row : rows) {
        if (matches(row, event, fields)) {
            require(!found, "Duplicate log event: " + std::string(event));
            found = &row;
        }
    }
    require(found, "Missing log event: " + std::string(event));
    return *found;
}

bool has_event(const Json& rows, std::string_view event, const Json& fields = Json::object()) {
    return std::any_of(rows.begin(), rows.end(), [&](const auto& row) { return matches(row, event, fields); });
}

struct LoggedHub {
    const TestDirectory directory{"dc24h-logging"};
    const fs::path text = directory.path / "hub.log";
    const fs::path json = directory.path / "events.jsonl";
    const fs::path ini = directory.path / "hub.ini";
    std::unique_ptr<CommandStreams> streams;
    std::unique_ptr<Child> child;
    unsigned port = 0;

    void start(Arguments arguments, bool json_enabled = false, bool file_log = false, bool own_session = false) {
        streams = std::make_unique<CommandStreams>();
        Arguments env;
        if (json_enabled) {
            env.emplace_back("DC24H_CONNECTION_LOG=" + json.string());
        }
        if (file_log) {
            arguments.insert(arguments.end(), {"--log-file", text.string()});
        }
        child = std::make_unique<Child>(std::move(arguments), streams->in.get(), streams->out.get(), streams->err.get(),
                                        env, own_session);
        if (file_log) {
            const auto deadline = std::chrono::steady_clock::now() + 5s;
            while (!fs::exists(text)) {
                require(!child->poll() && std::chrono::steady_clock::now() < deadline,
                        "Hub failed to create its text log");
                std::this_thread::sleep_for(10ms);
            }
        }
        port = wait_hub_listener(*child, file_log ? text : streams->error_path(), "Network listening on 127.0.0.1:");
    }

    AdcPeer peer() const { return AdcPeer(connect_ipv4_loopback(port)); }

    std::string stop(int signal_number = SIGTERM) {
        child->signal(signal_number, "logging test hub");
        const auto result = streams->wait(*child, 4s);
        result.expect(0);
        require(result.out.empty(), "Hub unexpectedly wrote to stdout");
        return result.err;
    }
};

unsigned local_port(const AdcPeer& peer) {
    sockaddr_in address{};
    socklen_t size = sizeof(address);
    require(::getsockname(peer.socket(), reinterpret_cast<sockaddr*>(&address), &size) == 0);
    return ntohs(address.sin_port);
}

void half_close(AdcPeer& peer) {
    require(::shutdown(peer.socket(), SHUT_WR) == 0, "Cannot half-close socket");
}

class LoggingTests {
public:
    LoggingTests(std::string binary, std::string openssl) : binary_(std::move(binary)), openssl_(std::move(openssl)) {}

    void json_activity() const {
        LoggedHub hub;
        write_private_file(hub.ini, "[network]\nlisten=127.0.0.1:0\n");
        const auto api = enable_api(hub.ini, hub.directory.path);
        hub.start({binary_, "--config", hub.ini.string()}, true);
        auto source = hub.peer();
        auto target = hub.peer();
        source.login("LogSource", 1, {.fragmented = true});
        target.login("LogTarget", 2);
        expect_prefix(source, "BINF " + target.sid + ' ');

        const auto update = "BINF " + source.sid + " NIGość\" SUTCP4";
        source.send(update);
        contains(source.line(), "NIGość\"");
        contains(target.line(), "NIGość\"");
        const auto message = "DMSG " + source.sid + ' ' + target.sid + " PRIVATE_CHAT_MARKER";
        source.write_fragmented(message + '\n', 8);
        expect_line(target, message);
        const auto search = "BSCH " + source.sid + " ANPRIVATE_SEARCH_MARKER TOPRIVATE_SEARCH_TOKEN";
        source.send(search);
        expect_line(source, search);
        expect_line(target, search);
        const auto transfer = "DCTM " + source.sid + ' ' + target.sid + " ADC/1.0 1515 PRIVATE_TRANSFER_TOKEN";
        source.send(transfer);
        expect_line(target, transfer);
        source.write("\nHMSG PRIVATE_INVALID_MARKER\\q\n");
        source.send("BMSG " + source.sid + " !hubinfo");
        require(source.bot_reply().starts_with("Hub:"));
        source.send("EMSG " + source.sid + ' ' + source.bot_sid() + " !hubinfo PM" + target.sid + " ME0");
        expect_prefix(source, "ISTA 125 ");
        source.send("BMSG " + source.sid + " +kick\\sLogTarget\\sPRIVATE_KICK_REASON");
        expect_prefix(source, "ISTA 125 ");
        source.send("HSTA 299 PRIVATE_STATUS_MARKER");
        source.drain_until_closed();
        expect_line(target, "IQUI " + source.sid);
        target.send("BMSG " + target.sid + " !hubinfo ME0 ME1");
        require(target.drain_until_closed().starts_with("ISTA 240 "));
        auto partial = hub.peer();
        constexpr std::string_view truncated = "HMSG PRIVATE_TRUNCATED_MARKER";
        partial.write(truncated);
        half_close(partial);
        partial.expect_eof();
        fetch_status(api.endpoint, api.token);
        require(request_api(api.endpoint, "GET", "/missing?secret=PRIVATE_HTTP_VALUE", api.token).status == 404);
        hub.stop();

        const auto rows = events(hub.json);
        std::set<std::pair<Json, Json>> runs;
        for (const auto& row : rows) {
            runs.emplace(row.at("pid"), row.at("run_id"));
        }
        require(runs.size() == 1, "Expected one PID and run ID");
        event_row(rows, "hub_starting", {{"category", "hub"}});
        event_row(rows, "listener_ready", {{"transport", "ADC"}});
        event_row(rows, "hub_ready");
        event_row(rows, "network_stopped", {{"successful_logins", 2}, {"peak_online_users", 2}, {"invalid_frames", 2}});
        event_row(rows, "hub_stopped", {{"outcome", "completed"}});
        const auto source_id = event_row(rows, "login_ready", {{"nickname", "LogSource"}, {"role", "guest"}}).at("connection_id");
        const auto target_id = event_row(rows, "login_ready", {{"nickname", "LogTarget"}, {"role", "guest"}}).at("connection_id");
        event_row(rows, "user_updated", {{"connection_id", source_id}, {"nickname", "Gość\""}});
        event_row(rows, "adc_received", {{"command", "MSG"}, {"message_type", "D"}, {"connection_id", source_id}, {"queued", 1},
            {"frame_bytes", message.size() + 1}, {"source_sid", source.sid}, {"target_sid", target.sid}, {"outcome", "private_dispatch"}});
        event_row(rows, "adc_sent", {{"command", "MSG"}, {"message_type", "D"}, {"source_sid", source.sid},
            {"connection_id", target_id}, {"frame_bytes", message.size() + 1}});
        event_row(rows, "adc_received", {{"command", "SCH"}, {"outcome", "routed"}, {"queued", 2}});
        event_row(rows, "adc_received", {{"command", "CTM"}, {"outcome", "routed"}, {"queued", 1}});
        event_row(rows, "adc_keepalive", {{"connection_id", source_id}, {"frame_bytes", 1}});
        event_row(rows, "adc_invalid_frame", {{"connection_id", source_id}, {"reason", "invalid_escape"}});
        event_row(rows, "adc_invalid_frame", {{"reason", "truncated_frame"}, {"frame_bytes", truncated.size()}});
        event_row(rows, "adc_received", {{"hub_command", "!hubinfo"}, {"outcome", "hub_command"}});
        event_row(rows, "adc_received", {{"connection_id", source_id}, {"message_type", "E"},
            {"outcome", "bot_message_refused"}, {"hub_command", ""}});
        event_row(rows, "adc_received", {{"connection_id", target_id}, {"command", "MSG"}, {"message_type", "B"},
            {"outcome", "rejected"}, {"hub_command", ""}});
        event_row(rows, "kick", {{"category", "admin"}, {"actor_connection_id", source_id},
                                {"target_connection_id", target_id}, {"outcome", "forbidden"}});
        event_row(rows, "adc_received", {{"command", "STA"}, {"connection_id", source_id}, {"adc_status_code", "299"}});
        event_row(rows, "peer_status", {{"connection_id", source_id}, {"invalid_frames", 1}, {"keepalives", 1}});
        event_row(rows, "api_request", {{"category", "api"}, {"operation", "status"}, {"method", "GET"}, {"status", 200}});
        event_row(rows, "api_request", {{"operation", "unmatched"}, {"status", 404}});
        const auto first = adc_identity(1);
        const auto second = adc_identity(2);
        expect_private_values_absent(read_file(hub.json), {"PRIVATE_", "PrivateUnknown", api.token,
            first.pid, first.cid, second.pid, second.cid});
    }

    void private_json() const {
        LoggedHub hub;
        hub.start({binary_, "--listen", "127.0.0.1:0"}, true);
        auto peer = hub.peer();
        peer.handshake();
        const auto log = hub.stop();
        const auto rows = events(hub.json);
        const auto accepted = event_row(rows, "accepted", {{"peer_ip", "127.0.0.1"}, {"peer_port", local_port(peer)},
                                                           {"transport", "ADC"}, {"terminal_cause", ""}});
        const auto closed = event_row(rows, "shutdown", {{"terminal_cause", "shutdown"}});
        require(accepted.at("connection_id") == closed.at("connection_id") && closed.at("received_bytes") > Json(0));
        require(fs::status(hub.json).permissions() == (fs::perms::owner_read | fs::perms::owner_write));
        excludes(read_file(hub.json), "HSUP");
        excludes(log, "Connection id=");
    }

    void stalled_writer() const {
        LoggedHub hub;
        hub.start({binary_, "--listen", "127.0.0.1:0", "--log-connections", "on"}, true, true, true);
        const auto wait_for = [&](auto ready) {
            const auto deadline = std::chrono::steady_clock::now() + 5s;
            while (!ready()) {
                require(!hub.child->poll() && std::chrono::steady_clock::now() < deadline, "Timed out waiting for log output");
                std::this_thread::sleep_for(10ms);
            }
        };
        wait_for([&] { return has_event(events(hub.json, true), "hub_ready"); });
        const auto parent = std::to_string(hub.child->pid());
        std::istringstream children(read_file(fs::path("/proc") / parent / "task" / parent / "children"));
        pid_t writer = 0;
        for (pid_t pid; children >> pid;) {
            std::error_code error;
            if (fs::read_symlink(fs::path("/proc") / std::to_string(pid) / "fd/2", error) == hub.text) {
                require(writer == 0, "Expected one text writer");
                writer = pid;
            }
        }
        require(writer > 0 && ::kill(writer, SIGSTOP) == 0, "Cannot stop text writer");
        try {
            {
                auto peer = hub.peer();
                peer.handshake();
                wait_for([&] { return has_event(events(hub.json, true), "accepted", {{"category", "connection"}}); });
            }
            const auto start = std::chrono::steady_clock::now();
            hub.stop();
            require(std::chrono::steady_clock::now() - start < 3s, "Stalled log writer blocked shutdown");
            const auto rows = events(hub.json);
            require(has_event(rows, "shutdown_requested") && has_event(rows, "hub_stopped"));
            const auto writer_path = fs::path("/proc") / std::to_string(writer);
            const auto deadline = std::chrono::steady_clock::now() + 2s;
            while (fs::exists(writer_path) && std::chrono::steady_clock::now() < deadline) {
                std::this_thread::sleep_for(10ms);
            }
            require(!fs::exists(writer_path), "Stalled writer survived shutdown");
        } catch (...) {
            if (!hub.child->poll()) {
                ::kill(-hub.child->pid(), SIGKILL);
            }
            throw;
        }
    }

    void warnings_and_privacy() const {
        LoggedHub hub;
        hub.start({binary_, "--listen", "127.0.0.1:0", "--log-connections", "on"});
        auto peer = hub.peer();
        peer.write("HPAS PRIVATE_HASH_DO_NOT_LOG\nHMSG INVALID\\q\nHSUP ADBASE\n");
        peer.drain_until_closed();
        const auto log = hub.stop(SIGINT);
        contains(log, banner());
        contains(log, "Startup settings: adc_listeners=");
        contains(log, "frames=2 unknown_commands=0 invalid_frames=1 keepalives=0");
        for (const auto* event : {"accepted", "login_rejected"}) {
            require(std::regex_search(log, std::regex(std::string("Connection id=[0-9]+ transport=ADC event=") + event)));
        }
        contains(log, "[WARN] ADC invalid frame rejected; payload omitted");
        expect_private_values_absent(log, {"PRIVATE_HASH_DO_NOT_LOG", "INVALID"});
    }

    void warning_file() const {
        LoggedHub hub;
        // A separate info sink is unavailable at warning level; wait by connecting.
        const auto port = starting_port();
        const CommandStreams output;
        Child child({binary_, "--listen", endpoint(port), "--log-level", "warning", "--log-connections", "on",
                     "--log-file", hub.text.string()}, output.in.get(), output.out.get(), output.err.get());
        AdcPeer peer(wait_connection(child, port));
        peer.send(R"(HMSG BAD\q)");
        half_close(peer);
        peer.expect_eof();
        stop_quietly(child, output);
        const auto data = read_file(hub.text);
        contains(data, "[WARN] ADC invalid frame rejected");
        expect_private_values_absent(data, {"[INFO]", "Connection id="});
    }

    void independent_warnings() const {
        LoggedHub hub;
        hub.start({binary_, "--listen", "127.0.0.1:0", "--max-connections", "1", "--idle-timeout", "1"});
        auto peer = hub.peer();
        const timeval short_timeout{0, 100000};
        const timeval normal_timeout{3, 0};
        require(::setsockopt(peer.socket(), SOL_SOCKET, SO_RCVTIMEO, &short_timeout, sizeof(short_timeout)) == 0);
        char byte = 0;
        require(::recv(peer.socket(), &byte, 1, 0) < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
        for (int attempt = 0; attempt < 5; ++attempt) {
            hub.peer().expect_eof();
        }
        std::string invalid;
        for (int frame = 0; frame < 32; ++frame) {
            invalid += "HMSG BAD\\q\n";
        }
        peer.write(invalid);
        require(::setsockopt(peer.socket(), SOL_SOCKET, SO_RCVTIMEO, &normal_timeout, sizeof(normal_timeout)) == 0);
        peer.drain_until_closed();
        const auto log = hub.stop();
        contains(log, "frames=0 unknown_commands=0 invalid_frames=32 keepalives=0");
        for (const auto* warning : {"ADC invalid frame rejected", "Network connection limit reached", "Network idle connection closed"}) {
            require(count_text(log, warning) == 1, warning);
        }
        excludes(log, "Connection id=");
    }

    void tls_events() const;
    void tls_close() const;
    void startup_failure() const;
    void startup_json_warning() const;
    void configuration() const;
    void private_logs() const;
    void invalid_options() const;

private:
    static unsigned starting_port() { return ipv4_socket_port(bind_ipv4_loopback()); }
    static std::string endpoint(unsigned port) { return "127.0.0.1:" + std::to_string(port); }

    static Fd wait_connection(Child& child, unsigned port) {
        const auto deadline = std::chrono::steady_clock::now() + 3s;
        while (!child.poll() && std::chrono::steady_clock::now() < deadline) {
            try {
                return connect_ipv4_loopback(port);
            } catch (const std::runtime_error&) {
                std::this_thread::sleep_for(10ms);
            }
        }
        throw std::runtime_error("Timed out connecting to logging test hub");
    }

    static void stop_quietly(Child& child, const CommandStreams& output) {
        child.signal(SIGTERM, "logging test hub");
        const auto result = output.wait(child, 4s);
        result.expect(0);
        require(result.out.empty() && result.err.empty(), "Expected silent shutdown");
    }

    const std::string binary_;
    const std::string openssl_;
};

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
