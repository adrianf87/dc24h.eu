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
