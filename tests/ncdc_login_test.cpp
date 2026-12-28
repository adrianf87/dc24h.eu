#include "adc_process_test_hub.hpp"
#include "ncdc_ports.hpp"
#include "ncdc_test_support.hpp"
#include "process_test_command.hpp"

#include <algorithm>
#include <charconv>
#include <iostream>
#include <iterator>
#include <map>
#include <mutex>
#include <regex>
#include <set>
#include <sstream>
#include <system_error>

#include <sqlite3.h>

namespace {
using namespace process_test;
using Json = nlohmann::json;

constexpr auto welcome = R"(IMSG Welcome\sto\sdc24h.eu.\sConfigured\sncdc\schat.)";
constexpr std::string_view directory_probe = "FeatureDirectoryProbe Żółw";
constexpr std::string_view directory_sample = "Directory result interoperability probe.\n";
const std::string test_tth = "LWPNACQDBZRYXW3VHJVCJ64QBZNGHOHHHZWCLNQ";
const std::string nick = "dc24hŻółw";
const std::string renamed = "dc24hŁoś";
const auto tiger_id = std::regex("[A-Z2-7]{39}");

unsigned number(std::string_view text) {
    unsigned result = 0;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), result);
    require(!text.empty() && parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size(),
            "Invalid decimal field");
    return result;
}

std::vector<std::string> words(const std::string& line) {
    std::istringstream input(line);
    return {std::istream_iterator<std::string>(input), std::istream_iterator<std::string>()};
}

std::string field(const std::string& line, std::string_view key) {
    const auto parts = words(line);
    for (std::size_t index = 2; index < parts.size(); ++index) {
        if (parts[index].starts_with(key)) {
            return parts[index].substr(key.size());
        }
    }
    return {};
}

bool feature(const std::string& features, std::string_view wanted) {
    return (',' + features + ',').find(',' + std::string(wanted) + ',') != std::string::npos;
}

std::string escape_adc(std::string_view value) {
    std::string result;
    for (const char byte : value) {
        switch (byte) {
        case '\\': result += R"(\\)"; break;
        case ' ': result += R"(\s)"; break;
        default: result += byte;
        }
    }
    return result;
}

std::string_view trim(std::string_view text) {
    constexpr std::string_view whitespace = " \t\r";
    const auto start = text.find_first_not_of(whitespace);
    return start == text.npos ? std::string_view{} :
        text.substr(start, text.find_last_not_of(whitespace) - start + 1);
}

std::string database_section(const fs::path& file) {
    std::istringstream input(read_file(file));
    std::string result = "[database]\n";
    bool database = false;
    bool enabled = false;
    for (std::string line; std::getline(input, line);) {
        const auto text = trim(line);
        if (text.starts_with('[')) {
            database = text == "[database]";
            continue;
        }
        if (!database || text.empty() || text.starts_with('#') || text.starts_with(';')) {
            continue;
        }
        const auto equal = text.find('=');
        require(equal != text.npos, "Invalid database fixture setting");
        const auto key = trim(text.substr(0, equal));
        const auto value = trim(text.substr(equal + 1));
        if (key == "enabled") {
            enabled = value == "on";
        }
        result += key;
        result += '=';
        if (key == "socket" || key == "password_file") {
            result += fs::weakly_canonical(file.parent_path() / value).string();
        } else {
            result += value;
        }
        result += '\n';
    }
    require(enabled, "Database fixture must be enabled");
    return result;
}

struct Options {
    Options(int argc, char** argv) {
        static const std::set<std::string_view> supported{
            "--tls", "--peer-tls", "--terminal-pressure", "--rcm", "--client-capabilities", "--transfer-tokens",
            "--transfer-errors", "--transfer-configuration", "--transfer-limits", "--ctm", "--transfer-core",
            "--connection-security-active", "--connection-security", "--search-security", "--tth",
            "--port-scope-conflict", "--active-passive", "--feature", "--mixed-roster"
        };
        for (int index = 5; index < argc; ++index) {
            const std::string_view option = argv[index];
            if (option == "--database-config") {
                require(++index < argc && database.empty(), "Expected one database fixture path");
                database = fs::absolute(argv[index]);
            } else {
                require(supported.contains(option), "Unknown ncdc login option");
                flags.insert(option);
            }
        }
    }

    bool has(std::string_view flag) const { return flags.contains(flag); }
    bool encrypted() const { return has("--tls"); }
    bool observer_encrypted() const { return encrypted() != has("--mixed-roster"); }
    bool peer_tls() const { return has("--peer-tls"); }
    bool features() const { return has("--feature") || has("--active-passive"); }
    bool reverse() const { return has("--rcm") || has("--client-capabilities") || has("--transfer-tokens"); }
    bool connection_security() const { return has("--connection-security") || has("--connection-security-active"); }
    std::string protocol() const { return peer_tls() ? "ADCS/1.0" : "ADC/1.0"; }

    AdcHubOptions hub() const {
        std::string sections = "[chat]\nwelcome_message=Welcome to dc24h.eu. Configured ncdc chat.\n"
                               "[users]\nmax_sessions=3\nmax_users=2\n"
                               "[security]\nmax_connections_per_ip=8\n";
        if (has("--search-security")) {
            sections += "[search]\nguest_queries=off\n";
        }
        if (connection_security() || has("--transfer-limits") || has("--transfer-configuration")) {
            sections += "[transfers]\n";
            if (connection_security()) {
                sections += "guest_initiate=off\n";
            }
            if (has("--transfer-limits")) {
                sections += "request_rate=1\nrequest_burst=1\n";
            }
            if (has("--transfer-configuration")) {
                sections += "allowed_protocols=" + protocol() + '\n';
            }
        }
        if (!database.empty()) {
            sections += database_section(database);
        }
        return {.plain = !encrypted() || has("--mixed-roster"), .adcs = encrypted() || has("--mixed-roster"),
                .api = true, .log_connections = true,
                .log_chat = true, .extra_sections = std::move(sections)};
    }

    fs::path database;
    std::set<std::string_view> flags;
};

class LoopbackProxy {
public:
    explicit LoopbackProxy(unsigned upstream)
        : listener_(listen_loopback()), port_(ipv4_socket_port(listener_)),
          worker_([this, upstream](std::stop_token stop) {
              try {
                  forward(upstream, stop);
              } catch (...) {
                  failure_ = std::current_exception();
              }
          }) {}

    unsigned port() const { return port_; }
    std::string captured(bool from_client) {
        const std::lock_guard lock(mutex_);
        return from_client ? wire_ : replies_;
    }

    void finish() {
        worker_.request_stop();
        worker_.join();
        if (failure_) {
            std::rethrow_exception(failure_);
        }
    }

private:
    void forward(unsigned port, std::stop_token stop) {
        while (!stop.stop_requested()) {
            pollfd ready{listener_.get(), POLLIN, 0};
            const int result = ::poll(&ready, 1, 50);
            require(result >= 0 || errno == EINTR, "Cannot poll ncdc proxy listener");
            if (result > 0) {
                relay(accept_loopback(listener_), connect_ipv4_loopback(port), stop);
            }
        }
    }

    void relay(const Fd& client, const Fd& upstream, std::stop_token stop) {
        std::array<pollfd, 2> peers{{{client.get(), POLLIN, 0}, {upstream.get(), POLLIN, 0}}};
        while (!stop.stop_requested()) {
            const int result = ::poll(peers.data(), peers.size(), 50);
            require(result >= 0 || errno == EINTR, "Cannot poll ncdc proxy peers");
            if (result <= 0) {
                continue;
            }
            for (std::size_t index = 0; index < peers.size(); ++index) {
                if (peers[index].revents == 0) {
                    continue;
                }
                std::array<char, 65536> bytes{};
                const auto received = ::recv(peers[index].fd, bytes.data(), bytes.size(), 0);
                if (received == 0 || (received < 0 && errno == ECONNRESET)) {
                    return;
                }
                if (received < 0 && errno == EINTR) {
                    continue;
                }
                require(received > 0, "Cannot read ncdc proxy peer");
                const std::string_view chunk(bytes.data(), static_cast<std::size_t>(received));
                {
                    const std::lock_guard lock(mutex_);
                    auto& capture = index == 0 ? wire_ : replies_;
                    require(capture.size() + chunk.size() < 1024 * 1024, "ncdc proxy capture exceeded its bound");
                    capture += chunk;
                }
                try {
                    send_all(peers[1 - index].fd, chunk);
                } catch (const std::system_error& error) {
                    if (error.code().value() == ECONNRESET || error.code().value() == EPIPE) {
                        return;
                    }
                    throw;
                }
            }
        }
    }

    const Fd listener_;
    const unsigned port_;
    std::mutex mutex_;
    std::string wire_;
    std::string replies_;
    std::exception_ptr failure_;
    std::jthread worker_;
};

bool share_indexed(const fs::path& database, const fs::path& filename) {
    sqlite3* handle = nullptr;
    const int opened = sqlite3_open_v2(database.c_str(), &handle, SQLITE_OPEN_READONLY, nullptr);
    const std::unique_ptr<sqlite3, decltype(&sqlite3_close)> connection(handle, sqlite3_close);
    if (opened == SQLITE_CANTOPEN) {
        return false;
    }
    require(opened == SQLITE_OK, "Cannot read ncdc share index");
    sqlite3_stmt* query = nullptr;
    const int prepared = sqlite3_prepare_v2(handle, "SELECT 1 FROM hashfiles WHERE filename=?", -1, &query, nullptr);
    const std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> statement(query, sqlite3_finalize);
    if (prepared == SQLITE_BUSY || prepared == SQLITE_LOCKED) {
        return false;
    }
    require(prepared == SQLITE_OK && sqlite3_bind_text(query, 1, filename.c_str(), -1, SQLITE_TRANSIENT) == SQLITE_OK,
            "Cannot query ncdc share index");
    const auto result = sqlite3_step(query);
    require(result == SQLITE_ROW || result == SQLITE_DONE || result == SQLITE_BUSY || result == SQLITE_LOCKED,
            "ncdc share index query failed");
    return result == SQLITE_ROW;
}

class LoginScenario {
public:
    LoginScenario(int argc, char** argv)
        : options_(argc, argv), hub_(argv[1], argv[4], "dc24h-ncdc-login-hub", options_.hub()),
          observer_(hub_.connect(options_.observer_encrypted())),
          ncdc_(argv[2], directory_.path / "session"),
          proxy_(options_.encrypted() ? hub_.tls_port() : hub_.plain_port()),
          msg_codec_(argv[3]), protocol_(options_.protocol()) {}

    void run();

private:
    std::string read() { return observer_->line([&] { ncdc_.poll(0ms); }); }
    void expect(std::string_view expected, std::source_location where = std::source_location::current()) {
        require(read() == expected, "Unexpected observer frame, expected " + std::string(expected.substr(0, 4)), where);
    }
    void echo(const std::string& frame) {
        observer_->send(frame);
        expect(frame);
    }
    void open_hub() { ncdc_.command("/open dc24h_login"); }
    void capture_contains(bool from_client, const std::string& frame) {
        ncdc_.wait([&] { return proxy_.captured(from_client).find(frame) != std::string::npos; },
                   3s, "Proxy did not capture expected frame");
    }
    void wait_logins(std::size_t logins) {
        ncdc_.wait([&] { return count_text(hub_.log(), "event=login_ready") == logins; }, 5s, "Missing ncdc login");
    }
    Json snapshot(const auto& ready) {
        Json latest;
        ncdc_.wait([&] {
            latest = hub_.status();
            return ready(latest);
        }, 3s, "Hub status did not reach expected ncdc state");
        return latest;
    }
    std::string incoming(std::string_view command) const {
        return std::string(command) + ' ' + observer_->sid + ' ' + replacement_sid_ + ' ';
    }
    std::string outgoing(std::string_view command) const {
        return std::string(command) + ' ' + replacement_sid_ + ' ' + observer_->sid + ' ';
    }
    std::string presence(std::string_view suffix) const {
        return "BINF " + observer_->sid + ' ' + std::string(suffix);
    }

    void chat_and_reconnect();
    void inspect_login_wire(const std::string& initial_join);
    void index_share();
    void search();
    void feature_search();
    void active_passive_search();
    std::pair<unsigned, unsigned> activate();
    TlsContext peer_context(bool server) const;
    void receive_ctm(const std::string& token, unsigned port, bool expect_get = false);
    void passive_request();
    void reverse_connections();
    void capabilities();
    void direct_connection();
    void transfer_configuration();
    void transfer_errors();
    void connection_security();
    void transfer_limits();
    void check_transfer_statistics();
    void shutdown();

    const Options options_;
    const TestDirectory directory_{"dc24h-ncdc-login"};
    AdcHub hub_;
    std::unique_ptr<AdcPeer> observer_;
    TerminalClient ncdc_;
    LoopbackProxy proxy_;
    const std::string msg_codec_;
    const std::string protocol_;
    std::string replacement_sid_;
    std::string replacement_join_;
    std::string cid_;
};

void LoginScenario::chat_and_reconnect() {
    ncdc_.expect_text("3 users");
    ncdc_.expect_text("Welcome to dc24h.eu.");
    ncdc_.expect_text("Configured ncdc chat.");
    ncdc_.input("!help\r/msg dc24h.eu\r");
    ncdc_.expect_text("!help [command]");
    open_hub();
    echo("BMSG " + observer_->sid + " dc24hIncomingChat");
    ncdc_.expect_text("dc24hIncomingChat");
    ncdc_.command("dc24hLoginProbe");
    expect("BMSG " + replacement_sid_ + " dc24hLoginProbe");
    ncdc_.expect_text("dc24hLoginProbe");
    ncdc_.command("dc24hPublicŻółw 😀 \u0301path\\folder");
    expect("BMSG " + replacement_sid_ + " dc24hPublicŻółw\\s😀\\s\u0301path\\\\folder");
    ncdc_.expect_text("dc24hPublicŻółw");
    echo("BMSG " + observer_->sid + R"( dc24hValidatedŻółw\s😀\nsecond\\line ME0)");
    ncdc_.expect_text("dc24hValidatedŻółw");

    for (const std::string command : {"/me dc24hActionProbe likes cats", "/msg ListObserver dc24hPrivateProbe"}) {
        const auto before = hub_.status()["network"]["adc_frames"].get<unsigned>();
        ncdc_.command(command);
        const auto state = snapshot([&](const Json& status) { return status["network"]["adc_frames"] > before; });
        require(state["users"]["online"] == 2, "Unexpected user count after chat");
        if (command.starts_with("/me ")) {
            expect("BMSG " + replacement_sid_ + R"( dc24hActionProbe\slikes\scats ME1)");
        } else {
            expect(outgoing("EMSG") + "dc24hPrivateProbe PM" + replacement_sid_);
            ncdc_.expect_text("dc24hPrivateProbe");
        }
    }
    echo(incoming("EMSG") + "dc24hPrivateReply PM" + observer_->sid);
    ncdc_.expect_text("dc24hPrivateReply");
    const auto flagged_reply = [&](std::string_view marker, std::string_view flag, std::string_view canonical) {
        const auto reply = incoming("EMSG") + std::string(marker);
        observer_->send(reply + ' ' + std::string(flag) + " PM" + observer_->sid);
        expect(reply + " PM" + observer_->sid + ' ' + std::string(canonical));
        ncdc_.expect_text(marker);
    };
    flagged_reply("dc24hPrivatePlainFlag", "ME-0", "ME0");
    flagged_reply("dc24hPrivateActionFlag", "ME01", "ME1");
    ncdc_.command("/me dc24hPrivateAction");
    expect(outgoing("EMSG") + "dc24hPrivateAction PM" + replacement_sid_ + " ME1");
    open_hub();
    ncdc_.expect_text("3 users");
    const auto status = hub_.status();
    require(status["network"]["adc_frames"] >= 3 &&
            status["users"] == Json{{"online", 2}, {"peak_online", 2}, {"successful_logins", 2}},
            "Unexpected counters after initial ncdc login");
    ncdc_.command("/hset description dc24hINFUpdate");
    const auto update = words(read());
    require(update.size() >= 3 && update[0] == "BINF" && update[1] == replacement_sid_ &&
            std::find(update.begin() + 2, update.end(), "DEdc24hINFUpdate") != update.end() &&
            std::all_of(update.begin() + 2, update.end(), [](const auto& value) {
                return value == "DEdc24hINFUpdate" || value == "HN1";
            }), "Unexpected INF delta from ncdc");

    const auto initial_sid = replacement_sid_;
    const auto initial_join = replacement_join_;
    // Login and status waits can already read the terminal's reconnect update.
    const auto reconnect_output = ncdc_.mark();
    ncdc_.command("/nick " + renamed);
    ncdc_.command("/reconnect");
    wait_logins(3);
    expect("IQUI " + initial_sid);
    replacement_join_ = read();
    require(replacement_join_.starts_with("BINF "), "Missing reconnect INF");
    replacement_sid_ = words(replacement_join_).at(1);
    require(field(replacement_join_, "NI") == renamed, "Public reconnect INF changed the Polish nickname");
    require(initial_sid != replacement_sid_ && field(replacement_join_, "ID") == cid_,
            "ncdc reconnect did not keep its CID and obtain a fresh SID");
    snapshot([](const Json& stats) {
        return stats["users"] == Json{{"online", 2}, {"peak_online", 2}, {"successful_logins", 3}};
    });
    ncdc_.expect_text(renamed + " @ ", reconnect_output);
    ncdc_.clear();
    ncdc_.command("dc24hRenamedProbe");
    expect("BMSG " + replacement_sid_ + " dc24hRenamedProbe");
    ncdc_.expect_text("dc24hRenamedProbe");
    inspect_login_wire(initial_join);
    if (options_.has("--mixed-roster")) {
        ncdc_.command("/msg ListObserver dc24hReconnectedRoster");
        expect(outgoing("EMSG") + "dc24hReconnectedRoster PM" + replacement_sid_);
        open_hub();
        echo(presence("NIUpdatedObserver"));
        echo("BMSG " + observer_->sid + " dc24hRosterUpdateFence");
        ncdc_.expect_text("dc24hRosterUpdateFence");
        ncdc_.command("/msg UpdatedObserver dc24hUpdatedRoster");
        expect(outgoing("EMSG") + "dc24hUpdatedRoster PM" + replacement_sid_);
    }
}

void LoginScenario::inspect_login_wire(const std::string& initial_join) {
    const auto wire = proxy_.captured(true);
    const auto replies = proxy_.captured(false);
    if (options_.encrypted()) {
        require(wire.starts_with("\x16\x03"), "ncdc wire does not start with TLS");
        expect_private_values_absent(wire, {"HSUP", "dc24hLoginProbe"});
        excludes(replies, "BINF");
        return;
    }
    contains(wire, "BMSG ");
    contains(wire, "dc24hLoginProbe");
    contains(replies, "BINF ");
    contains(replies, std::string(welcome) + '\n');
    contains(replies, " NI" + nick);
    contains(replies, " NI" + renamed);
    excludes(replies, " PD");
    require(count_text(replies, "ISUP ADBASE ADTIGR\n") == 2 && count_text(replies, " NIListObserver") == 2,
            "Unexpected ADC welcome or roster count");

    std::istringstream frames(wire);
    std::string messages;
    std::vector<std::string> identities;
    bool pm = false;
    bool action = false;
    for (std::string frame; std::getline(frames, frame);) {
        if (frame.starts_with("BMSG ") || frame.starts_with("EMSG ") || frame.starts_with("DMSG ")) {
            messages += frame + '\n';
            pm |= frame.starts_with("EMSG ") && frame.find(" PM") != frame.npos;
            action |= frame.find(" ME1") != frame.npos;
        }
        if (frame.starts_with("BINF ") && frame.find(" PD") != frame.npos) {
            identities.push_back(frame);
        }
    }
    require(pm && action, "Captured ncdc frames lack private chat or an action");
    require(identities.size() == 2 && words(identities[0]).at(1) == words(initial_join).at(1) &&
            words(identities[1]).at(1) == replacement_sid_ && field(identities[0], "ID") == cid_ &&
            field(identities[1], "ID") == cid_, "Unexpected wire identities across ncdc reconnect");

    const auto input = directory_.path / "msg-input";
    write_private_file(input, messages);
    const CommandStreams streams(input);
    Child codec({msg_codec_, "--roundtrip"}, streams.in.get(), streams.out.get(), streams.err.get());
    const auto result = streams.wait(codec, 5s);
    result.expect(0);
    require(result.out == messages, "MSG codec changed captured ncdc frames");
}

void LoginScenario::index_share() {
    const auto share = directory_.path / "shared";
    const auto subdirectory = share / directory_probe;
    fs::create_directories(subdirectory);
    const auto file = share / "FeatureRoutingProbe.txt";
    const auto nested_file = subdirectory / "sample.txt";
    write_private_file(file, "Feature routing interoperability probe.\n");
    write_private_file(nested_file, directory_sample);
    ncdc_.command("/share FeatureShare " + share.string());
    const auto database = directory_.path / "session/db.sqlite3";
    ncdc_.wait([&] { return share_indexed(database, file) && share_indexed(database, nested_file); },
               10s, "ncdc did not index its share");
    // Trigger an INF delta immediately instead of waiting for the share timer.
    ncdc_.command("/hset description dc24hFeatureIndexReady");
    for (unsigned index = 0; index < 12; ++index) {
        const auto delta = read();
        require(delta.starts_with("BINF " + replacement_sid_ + ' '), "Unexpected INF during share indexing");
        if (delta.find("DEdc24hFeatureIndexReady") != delta.npos) {
            return;
        }
    }
    throw std::runtime_error("ncdc did not publish the indexed share update");
}

void LoginScenario::search() {
    if (options_.has("--search-security")) {
        ncdc_.command("/search -hub SecurityDeniedSecret");
        ncdc_.input("\x1b" "2");
        ncdc_.expect_text("Search operation not permitted");
        echo(presence("DESecurityDeniedFence"));
        ncdc_.command("/say SecurityRecoveryProbe");
        const auto recovered = read();
        require(recovered.starts_with("BMSG " + replacement_sid_ + ' '), "Client could not chat after search denial");
        contains(recovered, "SecurityRecoveryProbe");
        return;
    }
    const auto before = hub_.status()["network"]["adc_frames"].get<unsigned>();
    const bool tth = options_.has("--tth");
    ncdc_.command(tth ? "/search -hub -tth " + test_tth : "/search -hub -ge 1K -t archive SearchCoreSecret");
    snapshot([&](const Json& status) { return status["network"]["adc_frames"] > before; });
    ncdc_.expect_text(tth ? test_tth : "SearchCoreSecret");
    const auto routed = read();
    require(routed.starts_with("BSCH " + replacement_sid_ + ' ') || routed.starts_with("FSCH " + replacement_sid_ + ' '),
            "Observer did not receive ncdc search");
    if (tth) {
        require(field(routed, "TR") == test_tth, "Observer received a different ncdc TTH");
        require(!std::regex_search(routed, std::regex(" (?:AN|NO|EX|GE|LE|EQ|TY)")),
                "Observer received extra criteria in a hash-only ncdc search");
    } else {
        require(field(routed, "AN") == "SearchCoreSecret" && field(routed, "GE") == "1024",
                "Observer received different ncdc search terms or minimum size");
        require(std::regex_search(routed, std::regex(" EX(?:7z|7Z|zip|ZIP)")),
                "Observer did not receive the ncdc archive extension filter");
    }
    if (options_.features()) {
        const auto token = field(routed, "TO");
        const auto result = incoming("DRES") + "FN/ResultProbe/SearchCoreSecretNcdcResultProbe.zip SI2048 SL1 TR" +
                            test_tth + (token.empty() ? "" : " TO" + token);
        observer_->send(result);
        ncdc_.expect_text("NcdcResultProbe.zip");
        if (options_.encrypted()) {
            excludes(proxy_.captured(false), "NcdcResultProbe");
        } else {
            capture_contains(false, result + '\n');
        }
    }
    ncdc_.input("\x1b" "2"); // Return to the hub tab from the search results.
    excludes(ncdc_.screen(), "Search routing not implemented");
    if (!options_.encrypted() && routed.starts_with("BSCH ")) {
        capture_contains(false, routed + '\n');
    }
    const auto wire = proxy_.captured(true);
    if (options_.encrypted()) {
        expect_private_values_absent(wire, {"SearchCoreSecret", test_tth});
    } else {
        const std::regex frame("[BF]SCH " + replacement_sid_ + R"( [^\n]*\n)");
        std::smatch found;
        require(std::regex_search(wire, found, frame), "ncdc did not emit a search frame");
        require(found.str() == routed + '\n', "Observer received a changed ncdc search frame");
    }
    if (options_.features()) {
        feature_search();
    }
    if (options_.has("--active-passive")) {
        active_passive_search();
    }
}

void LoginScenario::feature_search() {
    const auto public_features = field(replacement_join_, "SU");
    require(feature(public_features, "ADC0") && !feature(public_features, "TCP4"), "ncdc was not passive");
    const auto query = [&](std::string_view selector, std::string_view token) {
        return "FSCH " + observer_->sid + ' ' + std::string(selector) +
            " ANFeatureRoutingProbe EXtxt TO" + std::string(token);
    };
    const auto expect_result = [&](std::string_view selector, std::string_view token) {
        const auto frame = query(selector, token);
        observer_->send(frame);
        const auto result = read();
        require(result.starts_with(outgoing("DRES")), "ncdc did not reply to a routed feature search");
        contains(result, "/FeatureShare/FeatureRoutingProbe.txt");
        require(field(result, "TO") == token, "Feature result token changed");
        require(std::regex_match(field(result, "TR"), tiger_id), "Invalid feature result TTH");
        if (options_.encrypted()) {
            excludes(proxy_.captured(true), "FeatureRoutingProbe");
            excludes(proxy_.captured(false), "FeatureRoutingProbe");
        } else {
            capture_contains(true, result + '\n');
            capture_contains(false, frame + '\n');
        }
    };
    expect_result("-TCP4", "FeatureRoutingProbeToken");

    if (options_.has("--feature")) {
        const auto directory_token = escape_adc("FeatureDirectoryProbe opaque token");
        observer_->send("FSCH " + observer_->sid + " -TCP4 ANFeatureDirectoryProbe TY2 TO" + directory_token);
        const auto directory_result = read();
        require(directory_result.starts_with(outgoing("DRES")), "ncdc did not send a directory result");
        require(field(directory_result, "FN") == "/FeatureShare/" + escape_adc(directory_probe) + '/' &&
                number(field(directory_result, "SI")) == directory_sample.size() &&
                field(directory_result, "TO") == directory_token && field(directory_result, "TR").empty(),
                "Directory result lost its name, size or token, or contained a file TTH");
        (void)number(field(directory_result, "SL"));
        if (options_.encrypted()) {
            excludes(proxy_.captured(true), "FeatureDirectoryProbe");
            excludes(proxy_.captured(false), "FeatureDirectoryProbe");
        } else {
            capture_contains(true, directory_result + '\n');
        }

        (void)activate();
        const auto before = hub_.status().at("search").at("statistics");
        constexpr std::string_view token = "FeatureRoutingProbeActive";
        const auto excluded = query("-TCP4", token);
        observer_->send(excluded);
        echo(presence("SU"));
        const auto after = snapshot([&](const Json& status) {
            return status.at("search").at("statistics").at("queries_routed") ==
                before.at("queries_routed").get<std::uint64_t>() + 1;
        }).at("search").at("statistics");
        require(after.at("query_queued") == before.at("query_queued") &&
                after.at("tracked_searches") == before.at("tracked_searches"),
                "The negative selector queued a search after ncdc advertised TCP4");

        expect_result("+TCP4", token);
        if (!options_.encrypted()) {
            excludes(proxy_.captured(false), excluded + '\n');
        }
    }
    echo(presence("DEFeatureRoutingFence"));
}

void LoginScenario::active_passive_search() {
    const auto receiver = reserve_active_port(SOCK_DGRAM);
    set_socket_timeout(receiver.reservation, 3s);
    const auto port = std::to_string(receiver.number);
    observer_->send(presence("SUUDP4 I40.0.0.0 U4" + port));
    expect(presence("SUUDP4 I4127.0.0.1 U4" + port));
    const auto query = "FSCH " + observer_->sid + " -UDP4 ANFeatureRoutingProbe EXtxt TO";
    const auto expect_udp = [&](const std::string& token) {
        observer_->send(query + token);
        std::array<char, 16384> packet{};
        const auto received = ::recv(receiver.reservation.get(), packet.data(), packet.size(), 0);
        require(received > 0, "Passive ncdc did not send a UDP result");
        const std::string result(packet.data(), static_cast<std::size_t>(received));
        require(result.starts_with("URES " + cid_ + ' '), "Unexpected UDP result sender");
        require(field(result, "TO") == token, "Unexpected UDP result token");
        contains(result, "/FeatureShare/FeatureRoutingProbe.txt");
        require(std::regex_search(result, std::regex(R"( TR[A-Z2-7]{39}(?: |\n))")), "Invalid UDP result TTH");
    };
    const auto expect_hub = [&](const std::string& token) {
        observer_->send(query + token);
        const auto fallback = read();
        require(fallback.starts_with(outgoing("DRES")), "Passive ncdc did not fall back to hub delivery");
        require(field(fallback, "TO") == token, "Unexpected hub result token");
    };
    expect_udp("ActivePassiveUdpToken");
    echo(presence("DEActivePassiveUdpFence"));
    observer_->send(presence("I4"));
    const auto canceled = read();
    expect_hub("ActivePassiveAddressCanceledToken");
    require(canceled == presence("I4 U40"), "The address cancellation did not disable public UDP");
    observer_->send(presence("I40.0.0.0"));
    expect(presence("I4127.0.0.1 U4" + port));
    expect_udp("ActivePassiveAddressRestoredToken");
    echo(presence("U40"));
    expect_hub("ActivePassiveHubToken");

    ncdc_.command("/set sudp_policy disabled");
    const auto udp_port = activate().second;
    ncdc_.command("/search -hub -ge 1K -t archive ActivePassiveNcdcSecret");
    const auto actual = read();
    contains(actual, "ANActivePassiveNcdcSecret");
    const auto token = field(actual, "TO");
    require(!token.empty(), "Active ncdc query omitted its token");
    const auto reply = "URES " + adc_identity(99).cid +
                       " FN/ActivePassiveNcdcSecretUdpProbe.zip SI2048 SL1 TR" + test_tth + " TO" + token + '\n';
    const auto destination = ipv4_loopback_endpoint(udp_port);
    require(::sendto(receiver.reservation.get(), reply.data(), reply.size(), 0,
                     reinterpret_cast<const sockaddr*>(&destination), sizeof(destination)) ==
            static_cast<ssize_t>(reply.size()), "Cannot send result to active ncdc UDP port");
    ncdc_.expect_text("ActivePassiveNcdcSecretUdpProbe.zip");
    ncdc_.input("\x1b" "2");
    excludes(proxy_.captured(false), "ActivePassiveNcdcSecretUdpProbe");
}

std::pair<unsigned, unsigned> LoginScenario::activate() {
    const auto tcp = reserve_active_port(SOCK_STREAM, options_.has("--port-scope-conflict"));
    const auto udp = reserve_active_port(SOCK_DGRAM, options_.has("--port-scope-conflict"));
    ncdc_.input("/hset local_address 127.0.0.1\r/hset active_ip 127.0.0.1\r/hset active_port " +
                std::to_string(tcp.number) + "\r/hset active_udp_port " + std::to_string(udp.number) + "\r/hset active true\r");
    std::map<std::string, std::string> advertised;
    for (unsigned index = 0; index < 12; ++index) {
        const auto delta = words(read());
        require(delta.size() >= 3 && delta[0] == "BINF" && delta[1] == replacement_sid_,
                "Unexpected ncdc frame while activating reserved ports");
        for (auto part = delta.begin() + 2; part != delta.end(); ++part) {
            advertised[part->substr(0, 2)] = part->substr(2);
        }
        const auto& declared = advertised["SU"];
        if (feature(declared, "TCP4") && feature(declared, "UDP4") && advertised["I4"] == "127.0.0.1" &&
            advertised["U4"] == std::to_string(udp.number)) {
            return {tcp.number, udp.number};
        }
    }
    throw std::runtime_error("ncdc did not publish its reserved active endpoints");
}

TlsContext LoginScenario::peer_context(bool server) const {
    return ncdc_tls_context(server, hub_.cert(), hub_.key(), directory_.path / "session/cert/client.crt");
}

void LoginScenario::receive_ctm(const std::string& token, unsigned port, bool expect_get) {
    auto context = options_.peer_tls() ? peer_context(false) : TlsContext(nullptr, SSL_CTX_free);
    NcdcPeerStream peer(connect_ipv4_loopback(port), options_.peer_tls() ? &context : nullptr);
    peer.write("CSUP ADBASE ADTIGR\n");
    require(peer.line().starts_with("CSUP "), "Active ncdc peer omitted CSUP");
    peer.write("CINF ID" + adc_identity(99).cid + " TO" + token + '\n');
    const auto inf = peer.line();
    require(inf.starts_with("CINF "), "Active ncdc peer omitted CINF");
    if (expect_get) {
        contains(inf, "ID" + cid_);
        require(peer.line().starts_with("CGET "), "Active ncdc did not request the file list");
    }
}

void LoginScenario::passive_request() {
    ncdc_.input("/open dc24h_login\r/browse ListObserver\r");
    const auto request = read();
    const auto parts = words(request);
    require(request.starts_with(outgoing("DRCM")) && parts.size() == 5 && parts[3] == protocol_ && !parts[4].empty(),
            "Invalid passive ncdc reverse-connect request");
    const auto listener = listen_loopback();
    observer_->send(incoming("DCTM") + protocol_ + ' ' + std::to_string(ipv4_socket_port(listener)) + ' ' + parts[4]);
    auto context = options_.peer_tls() ? peer_context(true) : TlsContext(nullptr, SSL_CTX_free);
    NcdcPeerStream peer(accept_loopback(listener), options_.peer_tls() ? &context : nullptr, true);
    require(peer.line().starts_with("CSUP "), "Passive ncdc peer omitted CSUP");
    peer.write("CSUP ADBASE ADTIGR\n");
    auto inf = peer.line();
    // An initiating ncdc can send the hub referrer before the peer identity.
    for (unsigned index = 0; index < 4 && !inf.starts_with("CINF "); ++index) {
        require(inf.starts_with("CSTA 000 "), "Unexpected passive ncdc peer frame");
        inf = peer.line();
    }
    require(inf.starts_with("CINF "), "Passive ncdc peer omitted CINF");
    contains(inf, "ID" + cid_);
    contains(inf, "TO" + parts[4]);
    peer.write("CINF ID" + adc_identity(99).cid + '\n');
    require(peer.line().starts_with("CGET "), "Passive ncdc did not request the file list");
}

void LoginScenario::reverse_connections() {
    passive_request();
    if (options_.has("--terminal-pressure")) {
        ncdc_.fill_output();
        ncdc_.command("/help");
        std::this_thread::sleep_for(200ms); // Let the client start its blocked redraw.
    }
    const auto port = activate().first;
    echo(presence(options_.peer_tls() ? "SUADCS" : "SU"));
    std::string token = "RcmNcdcIncomingPrivate";
    if (options_.has("--transfer-tokens")) {
        std::string decoded = R"( TokenNcdcPrivate Żółw \😀 )";
        decoded.resize(127, 'T');
        decoded += ' ';
        require(decoded.size() == 128, "Invalid boundary token size");
        token = escape_adc(decoded);
    }
    observer_->send(incoming("DRCM") + protocol_ + ' ' + token);
    const auto reply = read();
    const auto parts = words(reply);
    require(reply.starts_with(outgoing("DCTM") + protocol_ + ' ') && parts.size() == 6 &&
            number(parts[4]) == port && parts[5] == token, "ncdc changed the requested RCM endpoint or token");
    receive_ctm(token, port);
    echo("BMSG " + observer_->sid + " RcmNcdcHandshakeRecovery");
    ncdc_.expect_text("RcmNcdcHandshakeRecovery");
    excludes(hub_.log(), token);
    if (options_.has("--transfer-tokens")) {
        echo(presence(options_.peer_tls() ? "SUTCP4,ADCS" : "SUTCP4"));
        observer_->send(incoming("DCTM") + "future/1.0 1515 " + token);
        expect(outgoing("DSTA") + R"(141 Unknown\sprotocol PRfuture/1.0 TO)" + token);
        excludes(hub_.log(), "TokenNcdcPrivate");
    }
}

void LoginScenario::capabilities() {
    ncdc_.command("/hset active false");
    bool passive = false;
    for (unsigned index = 0; index < 12; ++index) {
        const auto delta = read();
        require(delta.starts_with("BINF " + replacement_sid_ + ' '), "Unexpected ncdc capability delta");
        const auto parts = words(delta);
        const auto declared = std::find_if(parts.begin() + 2, parts.end(), [](const auto& value) {
            return value.starts_with("SU");
        });
        if (declared != parts.end() && !feature(declared->substr(2), "TCP4")) {
            passive = true;
            break;
        }
    }
    require(passive, "ncdc did not cancel its TCP4 declaration");
    const auto request = incoming("DRCM") + protocol_ + " CapabilityNcdcPrivate";
    observer_->send(request);
    expect(R"(ISTA 100 RCM\srequires\spassive\ssender\sand\sactive\srecipient FCDRCM)");
    const auto port = activate().first;
    observer_->send(request);
    expect(outgoing("DCTM") + protocol_ + ' ' + std::to_string(port) + " CapabilityNcdcPrivate");
    receive_ctm("CapabilityNcdcPrivate", port);
    echo("BMSG " + observer_->sid + " CapabilityNcdcRecovery");
    ncdc_.expect_text("CapabilityNcdcRecovery");
    excludes(hub_.log(), "CapabilityNcdcPrivate");
}

void LoginScenario::direct_connection() {
    const auto port = activate().first;
    ncdc_.input("/open dc24h_login\r/browse ListObserver\r");
    const auto offer = read();
    const auto parts = words(offer);
    require(offer.starts_with(outgoing("DCTM")) && parts.size() == 6 && parts[3] == protocol_ &&
            number(parts[4]) == port && !parts[5].empty(), "Invalid ncdc CTM endpoint or token");
    receive_ctm(parts[5], port, true);
    echo("BMSG " + observer_->sid + " CtmNcdcHandshakeRecovery");
    ncdc_.expect_text("CtmNcdcHandshakeRecovery");
    if (!options_.encrypted()) {
        capture_contains(true, offer + '\n');
    }
    excludes(hub_.log(), "CINF ID");
}

void LoginScenario::transfer_configuration() {
    const auto config = hub_.status()["transfers"]["configuration"];
    require(config["allowed_protocols"] == Json::array({protocol_}) && config["request_rate"] == 32,
            "Unexpected transfer configuration in hub status");
    for (const std::string denied : {"future/1.0", options_.peer_tls() ? "ADC/1.0" : "ADCS/1.0"}) {
        observer_->send(incoming("ECTM") + denied + " 1515 ConfigurationNcdcPrivate");
        expect(R"(ISTA 125 Connection\sprotocol\snot\spermitted FCECTM)");
    }
    const auto fence = presence("DEConfigurationNcdcFence");
    echo(fence);
    if (!options_.encrypted()) {
        capture_contains(false, fence + '\n');
        excludes(proxy_.captured(false), "ConfigurationNcdcPrivate");
    }
    excludes(hub_.log(), "ConfigurationNcdcPrivate");
}

void LoginScenario::transfer_errors() {
    const auto token = escape_adc(R"(ErrorNcdcPrivate Żółw \ token)");
    {
        const auto listener = listen_loopback();
        observer_->send(incoming("DCTM") + protocol_ + ' ' + std::to_string(ipv4_socket_port(listener)) + ' ' + token);
        const auto peer = accept_loopback(listener);
        const std::string_view expected = options_.peer_tls() ? "\x16\x03" : "CSUP ";
        std::string received;
        while (received.size() < expected.size()) {
            std::array<char, 4096> chunk{};
            const auto size = ::recv(peer.get(), chunk.data(), chunk.size(), 0);
            require(size > 0, "ncdc closed before starting the peer protocol");
            received.append(chunk.data(), static_cast<std::size_t>(size));
        }
        require(received.starts_with(expected), "Wrong ncdc peer protocol before socket reset");
        const linger reset{1, 0};
        require(::setsockopt(peer.get(), SOL_SOCKET, SO_LINGER, &reset, sizeof(reset)) == 0,
                "Cannot reset the peer connection");
    }

    observer_->send(incoming("DCTM") + "future/1.0 1515 " + token);
    bool unsupported = false;
    for (unsigned index = 0; index < 3; ++index) {
        const auto failure = read();
        if (failure.starts_with(outgoing("DSTA") + "141 ")) {
            contains(failure, " PRfuture/1.0");
            contains(failure, " TO" + token);
            unsupported = true;
            break;
        }
        require(failure.starts_with(outgoing("DSTA") + "142 "), "Unexpected ncdc peer failure status");
        contains(failure, " PR" + protocol_);
        contains(failure, " TO" + token);
    }
    require(unsupported, "ncdc did not report the unsupported peer protocol");
    observer_->send(incoming("DSTA") + "242 PeerFailure PR" + protocol_ + " TO" + token);
    echo("BMSG " + observer_->sid + " ErrorNcdcStillOnline");
    ncdc_.expect_text("ErrorNcdcStillOnline");
    ncdc_.input("/open dc24h_login\rErrorNcdcRecovery\r");
    expect("BMSG " + replacement_sid_ + " ErrorNcdcRecovery");
    ncdc_.expect_text("ErrorNcdcRecovery");
}

void LoginScenario::connection_security() {
    const bool active = options_.has("--connection-security-active");
    if (active) {
        activate();
    }
    ncdc_.clear();
    ncdc_.input("/open dc24h_login\r/browse ListObserver\r");
    ncdc_.expect_text("Connection operation not permitted");
    if (!options_.encrypted()) {
        const std::string command = active ? "DCTM" : "DRCM";
        capture_contains(true, outgoing(command));
        capture_contains(false, R"(ISTA 125 Connection\soperation\snot\spermitted FC)" + command + '\n');
    }
    ncdc_.input("/open dc24h_login\rSecurityNcdcRecovery\r");
    expect("BMSG " + replacement_sid_ + " SecurityNcdcRecovery");
    ncdc_.expect_text("SecurityNcdcRecovery");
}

void LoginScenario::transfer_limits() {
    const auto offer = incoming("DCTM") + "future/1.0 1515 LimitsNcdcPrivate";
    constexpr std::string_view limited = R"(ISTA 100 Connection\srequest\srate\slimit\sexceeded FCDCTM)";
    const auto unsupported = outgoing("DSTA") + "141 ";
    std::this_thread::sleep_for(1100ms);
    std::string burst;
    for (unsigned index = 0; index < 32; ++index) {
        burst += offer + '\n';
    }
    observer_->write(burst);
    const std::array received{read(), read()};
    require(std::ranges::count_if(received, [&](const auto& frame) { return frame.starts_with(limited); }) == 1 &&
            std::ranges::count_if(received, [&](const auto& frame) { return frame.starts_with(unsupported); }) == 1,
            "Transfer burst did not produce one rate notice and one routed rejection");
    std::this_thread::sleep_for(1100ms);
    observer_->send(offer);
    require(read().starts_with(unsupported), "Transfer rate budget did not recover");
    echo("BMSG " + observer_->sid + " LimitsNcdcRecovery");
    ncdc_.expect_text("LimitsNcdcRecovery");
    ncdc_.input("/open dc24h_login\rLimitsNcdcStillOnline\r");
    expect("BMSG " + replacement_sid_ + " LimitsNcdcStillOnline");
    excludes(hub_.log(), "LimitsNcdcPrivate");
}

void LoginScenario::check_transfer_statistics() {
    snapshot([&](const Json& status) {
        const auto& transfer = status["transfers"]["statistics"];
        if (transfer["ctm_received"].get<unsigned>() + transfer["rcm_received"].get<unsigned>() == 0) {
            return false;
        }
        for (const std::string kind : {"ctm_", "rcm_"}) {
            unsigned total = 0;
            for (const auto* outcome : {"routed", "rejected", "rate_limited", "recipient_limited", "errors"}) {
                total += transfer[kind + outcome].get<unsigned>();
            }
            if (transfer[kind + "received"] != total) {
                return false;
            }
        }
        if (options_.has("--transfer-limits") &&
            (transfer["ctm_rate_limited"] == 0 || transfer["peer_protocol_unsupported"] < 2)) {
            return false;
        }
        if (options_.has("--transfer-errors") &&
            (transfer["peer_protocol_unsupported"] < 1 || transfer["peer_connection_failed"] < 1)) {
            return false;
        }
        return true;
    });
}

void LoginScenario::shutdown() {
    ncdc_.quit();
    expect("IQUI " + replacement_sid_);
    observer_->send(incoming("DSTA") + "100 Departed");
    require(read().starts_with("ISTA 140 "), "Hub accepted a peer status for the departed ncdc");
    const auto stats = snapshot([](const Json& status) {
        return status["users"]["online"] == 1 && status["network"]["closed_connections"] == 2;
    });
    const auto& search = stats["search"]["statistics"];
    const auto* disposition = options_.has("--search-security") ? "queries_rejected" : "queries_routed";
    require(search["queries_received"] >= 1 && search[disposition] >= 1, "Missing ncdc search counters");
    if (options_.has("--active-passive")) {
        // Two initial passive results and two DRES fallbacks pass through the hub.
        require(search["results_received"] == 4, "Unexpected hub result count for the UDP and DRES transitions");
    }
    observer_.reset();
    require(stats["chat"]["public_dispatches"] > 0 && stats["chat"]["private_dispatches"] > 0,
            "Missing ncdc chat dispatch counters");
    proxy_.finish();
    const auto log = hub_.stop();
    contains(log, "Chat event=public_dispatch");
    contains(log, "Chat event=private_dispatch");
    contains(log, "Users stopped; online=0 peak_online=2 successful_logins=3");
    require(count_text(log, "event=login_ready") == 3, "Unexpected ncdc login count");
    const std::regex record(R"(Connection id=(\d+) transport=(ADC|ADCS) event=([a-z_]+))");
    std::vector<std::string> accepted;
    std::map<std::string, std::vector<std::string>> events;
    for (std::sregex_iterator it(log.begin(), log.end(), record), end; it != end; ++it) {
        const auto id = (*it)[1].str();
        const auto event = (*it)[3].str();
        if (event == "accepted") {
            accepted.push_back(id);
        }
        events[id].push_back(event);
    }
    require(accepted.size() == 3 && number(accepted[1]) < number(accepted[2]), "Reconnect reused a local session identity");
    for (const auto& id : accepted) {
        const auto& sequence = events.at(id);
        const bool encrypted = id == accepted.front() ? options_.observer_encrypted() : options_.encrypted();
        require(std::ranges::count(sequence, "login_ready") == 1 &&
                std::ranges::count(sequence, "tls_ready") == (encrypted ? 1 : 0) &&
                sequence.size() == (encrypted ? 4 : 3), "Unexpected or missing ncdc connection events");
    }
    require(std::regex_search(log, std::regex(R"(ADC stopped; frames=\d+ unknown_commands=\d+ invalid_frames=0 keepalives=\d+)")),
            "Hub logged invalid ADC frames or omitted shutdown counters");
    expect_private_values_absent(log, {nick, renamed, "dc24hLoginProbe", "dc24hINFUpdate", "dc24hActionProbe",
        "dc24hPrivateProbe", "dc24hPrivateReply", "dc24hPrivateAction", "SearchCoreSecret", "SecurityDeniedSecret",
        "SecurityRecoveryProbe", "ErrorNcdcPrivate", test_tth, "FeatureRoutingProbe", "FeatureDirectoryProbe", "dc24hIncomingChat",
        "dc24hPublic", "dc24hValidated", "event=login_rejected"});
}

void LoginScenario::run() {
    if (!options_.database.empty()) {
        require(hub_.status()["database"]["enabled"] == true, "Hub database fixture is disabled");
    }
    observer_->login("ListObserver", 99, {.welcome = welcome});
    echo(presence(options_.peer_tls() ? "SUTCP4,ADCS" : "SUTCP4"));
    ncdc_.command("/set nick " + nick);
    if (options_.peer_tls()) {
        ncdc_.command("/set tls_policy prefer");
    }
    ncdc_.command("/open dc24h_login " + ncdc_url(options_.encrypted(), proxy_.port()));
    wait_logins(2);
    replacement_join_ = read();
    require(replacement_join_.starts_with("BINF "), "Missing ncdc login INF");
    require(field(replacement_join_, "NI") == nick, "Public login INF changed the Polish nickname");
    replacement_sid_ = words(replacement_join_).at(1);
    cid_ = field(replacement_join_, "ID");
    require(std::regex_match(cid_, tiger_id), "Invalid public ncdc CID");
    chat_and_reconnect();

    if (options_.has("--transfer-core")) {
        echo(presence("SU"));
        ncdc_.clear();
        ncdc_.command("/browse ListObserver");
        ncdc_.expect_text("RCM requires passive sender and active recipient");
        ncdc_.input("/open dc24h_login\rdc24hTransferBoundaryRecovery\r");
        expect("BMSG " + replacement_sid_ + " dc24hTransferBoundaryRecovery");
        echo(presence("SUTCP4"));
    }
    if (options_.features()) {
        index_share();
    }
    search();
    if (options_.has("--transfer-configuration")) {
        transfer_configuration();
    } else if (options_.peer_tls()) {
        const std::string token = R"(ProtocolPrivate\sŻółw)";
        observer_->send(incoming("DCTM") + "future/1.0 1515 " + token);
        expect(outgoing("DSTA") + R"(141 Unknown\sprotocol PRfuture/1.0 TO)" + token);
    }
    if (options_.reverse()) {
        reverse_connections();
    }
    if (options_.has("--client-capabilities")) {
        capabilities();
    }
    if (options_.has("--ctm")) {
        direct_connection();
    }
    if (options_.has("--transfer-errors")) {
        transfer_errors();
    }
    if (options_.connection_security()) {
        connection_security();
    }
    if (options_.has("--transfer-limits")) {
        transfer_limits();
    }
    if (options_.has("--transfer-core") || options_.has("--ctm") || options_.reverse() ||
        options_.has("--transfer-errors") || options_.has("--transfer-limits") || options_.connection_security()) {
        check_transfer_statistics();
    }
    shutdown();
}
} // namespace

int main(int argc, char** argv) try {
    require(argc >= 5, "Usage: ncdc_login_test HUB NCDC MSG_CODEC OPENSSL [OPTIONS]");
    ::signal(SIGPIPE, SIG_IGN);
    LoginScenario(argc, argv).run();
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
