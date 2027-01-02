class ServiceProcess {
public:
    ServiceProcess(Arguments args, const Arguments& environment = {})
        : child(std::move(args), output.in.get(), output.out.get(), output.err.get(), environment, true) {}

    ~ServiceProcess() {
        try {
            if (!child.poll()) {
                const auto group = -child.pid();
                ::kill(group, SIGTERM);
                try {
                    child.wait(4s, "Stopping isolated TLS service");
                } catch (const ChildTimeout&) {
                    ::kill(group, SIGKILL);
                    child.wait(3s, "Killing isolated TLS service");
                }
            }
        } catch (const std::exception& error) {
            std::cerr << "ACME fixture process cleanup failed: " << error.what() << '\n';
        }
    }

    const CommandStreams output;
    Child child;
};

struct HttpsReply {
    long status = 0;
    std::string body;
};

HttpsReply https(const std::string& url, const fs::path& trust) {
    const std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle(curl_easy_init(), curl_easy_cleanup);
    require(handle != nullptr, "Cannot create HTTPS fixture client");
    HttpsReply result;
    const auto write = +[](char* data, std::size_t size, std::size_t count, void* context) -> std::size_t {
        auto& body = *static_cast<std::string*>(context);
        const auto length = size * count;
        if (length > 8192 - body.size()) {
            return 0;
        }
        try {
            body.append(data, length);
        } catch (...) {
            return 0;
        }
        return length;
    };
    curl_easy_setopt(handle.get(), CURLOPT_URL, url.c_str());
    curl_easy_setopt(handle.get(), CURLOPT_CAINFO, trust.c_str());
    curl_easy_setopt(handle.get(), CURLOPT_NOPROXY, "*");
    curl_easy_setopt(handle.get(), CURLOPT_TIMEOUT_MS, 2000L);
    curl_easy_setopt(handle.get(), CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);
    curl_easy_setopt(handle.get(), CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(handle.get(), CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(handle.get(), CURLOPT_WRITEFUNCTION, write);
    curl_easy_setopt(handle.get(), CURLOPT_WRITEDATA, &result.body);
    const auto sent = curl_easy_perform(handle.get());
    if (sent != CURLE_OK) {
        return {};
    }
    require(curl_easy_getinfo(handle.get(), CURLINFO_RESPONSE_CODE, &result.status) == CURLE_OK,
            "Cannot read HTTPS response status");
    return result;
}

std::string shell_word(std::string_view value) {
    std::string quoted = "'";
    for (const auto character : value) {
        quoted += character == '\'' ? "'\\''" : std::string(1, character);
    }
    return quoted + '\'';
}

fs::path install_hosts(const fs::path& root) {
    const auto hosts = root / "hosts";
    write_private_file(hosts, std::string("127.0.0.1 localhost ") + hostname + '\n');
    return hosts;
}

struct FixtureHost : tls::Host {
    mutable bool active = false;
    bool competing = false;
    mutable unsigned toggles = 0;
    std::function<void(const tls::Configuration&)> hub_check;
    std::function<void()> apache_check;
    std::function<void(const std::string&)> reload_fixture;

    explicit FixtureHost(const fs::path& root) {
        config_dir = root / "config";
        state_dir = root / "state";
        letsencrypt = root / "certbot";
        certbot_work = root / "certbot-work";
        certbot_logs = root / "certbot-logs";
        trust_file = root / "pebble-issuer.pem";
        apache_site = root / "apache.conf";
        acme_directory = ::acme_directory;
        certbot = root / "certbot-command";
        hook = root / "hook";
    }

    std::pair<uid_t, gid_t> hub_identity() const override { return {0, 0}; }

    std::string systemctl(tls::Arguments args, bool, std::chrono::seconds) const override {
        require(args.size() == 3 && (args[0] == "enable" || args[0] == "disable") &&
                args[1] == "--now" && args[2] == tls::timer, "Unexpected systemctl request from renewal policy");
        active = args[0] == "enable";
        ++toggles;
        return {};
    }

    tls::Properties show(const std::string& unit, const tls::Arguments&) const override {
        if (unit == tls::timer) {
            return {{"LoadState", "loaded"}, {"ActiveState", active ? "active" : "inactive"},
                {"UnitFileState", active ? "enabled" : "disabled"}, {"NextElapseUSecRealtime", "Tue 2026-12-15 03:01:00 UTC"}};
        }
        require(unit == "certbot.timer" || unit == "snap.certbot.renew.timer", "Unexpected competing timer");
        return {{"ActiveState", competing ? "active" : "inactive"}, {"UnitFileState", "disabled"}};
    }

    void check_hub(const tls::Configuration& config) const override { hub_check(config); }
    void check_apache(const tls::Configuration&) const override { apache_check(); }
    void configtest() const override { apache_check(); }
    void reload(const std::string& service) const override { reload_fixture(service); }
};
const char* required_env(const char* key) {
    const auto* value = std::getenv(key);
    require(value && *value, "Missing ACME deploy hook parameter");
    return value;
}

void deploy_hook(const fs::path& root) {
    isolated();
    const FixtureHost host(root);
    tls::Renewal(host).deploy_hook(required_env("DC24H_TLS_HOOK_NONCE"), required_env("RENEWED_LINEAGE"));
}

std::string apache_config(const fs::path& root, unsigned port, const fs::path& pair) {
    const auto endpoint = std::string(ip) + ':' + std::to_string(port);
    std::ostringstream data;
    data << "ServerRoot " << root << "\nServerName " << hostname << "\nDefaultRuntimeDir " << root
         << "\nPidFile " << root / "apache.pid" << "\nErrorLog " << root / "apache-error.log"
         << "\nListen " << endpoint << R"(
LoadModule mpm_event_module /usr/lib/apache2/modules/mod_mpm_event.so
LoadModule authz_core_module /usr/lib/apache2/modules/mod_authz_core.so
LoadModule ssl_module /usr/lib/apache2/modules/mod_ssl.so
User nobody
Group nogroup
)" << "<VirtualHost " << endpoint << ">\nServerName " << hostname << "\nDocumentRoot " << root / "html"
         << "\n<Directory " << root / "html" << ">\nRequire all granted\n</Directory>\nSSLEngine on\n"
         << "SSLCertificateFile " << pair / "fullchain.pem" << "\nSSLCertificateKeyFile " << pair / "privkey.pem"
         << "\n</VirtualHost>\n";
    return data.str();
}

Json controller(const tls::Renewal& renewal, std::string_view input, bool allow = true) {
    int pair[2]{-1, -1};
    require(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0, "Cannot open controller socket pair");
    const Fd client(pair[0]), server(pair[1]);
    send_all(client.get(), input);
    require(::shutdown(client.get(), SHUT_WR) == 0, "Cannot close controller request");
    tls::serve(server.get(), renewal, [allow](int) { return allow; });
    require(::shutdown(server.get(), SHUT_WR) == 0, "Cannot complete controller response");
    std::string data;
    for (std::array<char, 2048> buffer{};;) {
        const auto size = ::recv(client.get(), buffer.data(), buffer.size(), 0);
        require(size >= 0, "Cannot read controller response");
        if (size == 0) {
            break;
        }
        data.append(buffer.data(), static_cast<std::size_t>(size));
    }
    return data.empty() ? Json(nullptr) : Json::parse(data);
}

void rejects_certificate(const auto& function, std::string_view expected) {
    try {
        function();
    } catch (const tls::Refused& error) {
        contains(error.what(), expected);
        return;
    }
    throw std::runtime_error("Expected TLS refusal: " + std::string(expected));
}
