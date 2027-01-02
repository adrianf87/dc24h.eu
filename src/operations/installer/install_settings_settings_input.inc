std::optional<std::string> resolve_bind_ipv6(std::string_view value) {
    const auto lower = lowercase(std::string(trim(value)));
    if (lower == "none") {
        return std::nullopt;
    }
    if (!auto_address(lower)) {
        const auto address = ipv6_address(lower, true);
        require(address.has_value(), "Invalid configuration value for HUB_BIND_IPV6");
        return address;
    }
    const auto assigned = assigned_addresses(true, {"scope", "global", "up", "-tentative", "-dadfailed",
                                                     "-deprecated", "-temporary"});
    if (assigned.empty()) {
        return std::nullopt;
    }
    if (const auto route = ipv6_address(route_source(true, "2606:4700:4700::1111"), true);
        route && std::ranges::find(assigned, *route) != assigned.end()) {
        return route;
    }
    for (const auto& address : assigned) {
        in6_addr parsed{};
        if (::inet_pton(AF_INET6, address.c_str(), &parsed) == 1 && (parsed.s6_addr[0] & 0xe0U) == 0x20U &&
            !(parsed.s6_addr[0] == 0x20U && parsed.s6_addr[1] == 0x01U &&
              parsed.s6_addr[2] == 0x0dU && parsed.s6_addr[3] == 0xb8U)) {
            return address;
        }
    }
    return assigned.front();
}

bool tls_path_syntax(std::string_view value) {
    static const std::regex syntax("/[a-zA-Z0-9._/-]+");
    return matches(value, syntax);
}

void validate_listener_conflicts(const Endpoint& web, const HubEndpoint& hub) {
    require(hub.adc_port != hub.port, "Select distinct TCP ports for ADC and ADCS.");
    const bool shared = web.public_ipv4 == hub.public_ipv4 || web.public_ipv4 == hub.bind_ipv4 ||
        web.bind_ipv4 == hub.public_ipv4 || web.bind_ipv4 == hub.bind_ipv4;
    const bool shared_web_port = web.port == "443" || web.port == "80";
    for (const auto& [protocol, number] : hub.listeners()) {
        require(web.port != number || (!shared_web_port && !shared),
                "Select distinct WebAdmin and " + protocol + " listener addresses or ports.");
    }
}

void verify_tcp_listener(std::string_view protocol, const std::string& address, const std::string& number) {
    const bool ipv6 = address.find(':') != address.npos;
    const auto family = ipv6 ? AF_INET6 : AF_INET;
    const auto port_number = htons(static_cast<std::uint16_t>(std::stoi(number)));
    sockaddr_in ipv4_address{};
    sockaddr_in6 ipv6_address_value{};
    ipv4_address.sin_family = AF_INET;
    ipv4_address.sin_port = port_number;
    ipv6_address_value.sin6_family = AF_INET6;
    ipv6_address_value.sin6_port = port_number;
    const bool parsed = ::inet_pton(family, address.c_str(), ipv6 ? static_cast<void*>(&ipv6_address_value.sin6_addr) :
        static_cast<void*>(&ipv4_address.sin_addr)) == 1;
    require(parsed, "Invalid listener address");
    const auto* bind_address = ipv6 ? reinterpret_cast<const sockaddr*>(&ipv6_address_value) :
        reinterpret_cast<const sockaddr*>(&ipv4_address);
    const FileDescriptor socket(::socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0));
    const int yes = 1;
    if (!socket || ::setsockopt(socket.get(), SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes)) != 0 ||
        (ipv6 && ::setsockopt(socket.get(), IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes)) != 0) ||
        ::bind(socket.get(), bind_address, ipv6 ? sizeof(ipv6_address_value) : sizeof(ipv4_address)) != 0 ||
        ::listen(socket.get(), 1) != 0) {
        const auto error = errno;
        const auto endpoint = (ipv6 ? '[' + address + ']' : address) + ':' + number;
        throw upgrade::Error(std::string(protocol) + " listener " + endpoint + " is unavailable [errno " +
            std::to_string(error) + "]: " + std::strerror(error));
    }
}

void check_bindings(const Endpoint& web, const HubEndpoint& hub, std::string_view scheme) {
    require((scheme == "https" && web.port != "80") || (scheme == "http" && web.port != "443"),
            "Invalid port for the selected WebAdmin transport.");
    validate_listener_conflicts(web, hub);
    const auto assigned = assigned_addresses(false);
    for (const auto* endpoint : {&web, static_cast<const Endpoint*>(&hub)}) {
        require(std::ranges::find(assigned, endpoint->bind_ipv4) != assigned.end(),
                "Bind address " + endpoint->bind_ipv4 + " is absent from local interfaces.");
    }
    if (hub.bind_ipv6 && *hub.bind_ipv6 != "::") {
        const auto assigned6 = assigned_addresses(true);
        require(std::ranges::find(assigned6, *hub.bind_ipv6) != assigned6.end(),
                "Bind address " + *hub.bind_ipv6 + " is absent from local interfaces.");
    }
    if (web.port != (scheme == "https" ? "443" : "80")) {
        verify_tcp_listener("WebAdmin", web.bind_ipv4, web.port);
    }
    for (const auto& address : hub.addresses()) {
        for (const auto& [protocol, number] : hub.listeners()) {
            verify_tcp_listener(protocol, address, number);
        }
    }
}

std::string origin(std::string_view scheme, const std::string& domain, const std::string& number) {
    return std::string(scheme) + "://" + domain + (number == (scheme == "https" ? "443" : "80") ? "" : ':' + number);
}

Fields parse_config_file(const fs::path& path) {
    static const std::set<std::string_view> keys{
        "NODE_DIR", "BUILD_JOBS", "INSTALL_MISSING_PACKAGES", "RESET_EXISTING_INSTALL",
        "WEBADMIN_DOMAIN", "WEBADMIN_PUBLIC_IPV4", "WEBADMIN_BIND_IPV4", "WEBADMIN_PORT", "WEBADMIN_HTTPS",
        "WEBADMIN_TLS_FULLCHAIN", "WEBADMIN_TLS_PRIVATE_KEY", "HUB_REUSE_WEBADMIN", "HUB_DOMAIN",
        "HUB_PUBLIC_IPV4", "HUB_BIND_IPV4", "HUB_PORT", "HUB_ADC_PORT", "HUB_BIND_IPV6",
        "HUB_TLS_FULLCHAIN", "HUB_TLS_PRIVATE_KEY", "HUB_HOME", "HUB_NAME", "MARIADB_HOST",
        "MARIADB_PORT", "MARIADB_SOCKET", "MARIADB_DATABASE", "MARIADB_RESET_EXISTING",
        "MARIADB_IMPORT_EXISTING_USERS", "MARIADB_HUB_USER", "MARIADB_HUB_PASSWORD",
        "MARIADB_ROOT_USER", "MARIADB_ROOT_PASSWORD", "WEBADMIN_OWNER_LOGIN", "WEBADMIN_OWNER_EMAIL",
        "WEBADMIN_OWNER_PASSWORD", "HUB_OWNER_LOGIN", "HUB_OWNER_CID", "HUB_OWNER_PASSWORD", "HUB_OWNER_ADC_PASSWORD",
        "SMTP_HOST", "SMTP_PORT", "SMTP_SSL", "SMTP_STARTTLS", "SMTP_USERNAME", "SMTP_PASSWORD",
        "CREDENTIALS_OUTPUT_FILE"
    };
    const FileDescriptor fd(::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    struct stat status{};
    require(fd && ::fstat(fd.get(), &status) == 0, "Cannot open installer config file " + path.string());
    require(S_ISREG(status.st_mode) && status.st_size <= 65536,
            "Installer config file must be a regular file under 64 KiB: " + path.string());
    require(status.st_uid == ::geteuid(), "Installer config file must be owned by the invoking user: " + path.string());
    if ((status.st_mode & 0077U) != 0) {
        require(::fchmod(fd.get(), 0600) == 0, "Cannot restrict installer config permissions");
    }
    std::string data;
    std::array<char, 8192> buffer{};
    for (;;) {
        const auto count = ::read(fd.get(), buffer.data(), buffer.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        require(count >= 0, "Cannot read installer config file");
        if (count == 0) {
            break;
        }
        data.append(buffer.data(), static_cast<std::size_t>(count));
        require(data.size() <= 65536, "Installer config file exceeds 64 KiB");
    }
    require(valid_utf8(data), "Installer config file must be valid UTF-8");
    require(data.find('\0') == data.npos, "Installer config file contains a NUL byte");
    Fields fields;
    std::istringstream input(std::move(data));
    std::size_t line_number = 0;
    for (std::string line; std::getline(input, line);) {
        ++line_number;
        if (line.ends_with('\r')) {
            line.pop_back();
        }
        const auto text = trim(line);
        if (text.empty() || text.starts_with('#')) {
            continue;
        }
        const auto location = " at line " + std::to_string(line_number) + " in " + path.string();
        const auto separator = line.find('=');
        require(separator != line.npos, "Malformed configuration" + location);
        const auto key = trim(std::string_view(line).substr(0, separator));
        require(keys.contains(key), "Unknown configuration key" + location);
        const auto raw = std::string_view(line).substr(separator + 1);
        require(!key.ends_with("_PASSWORD") || trim(raw) == raw, "Surrounding whitespace is not allowed for " + std::string(key));
        require(fields.emplace(key, trim(raw)).second, "Duplicate configuration key " + std::string(key) + location);
    }
    return fields;
}

bool parse_bool(std::string_view value, std::string_view key) {
    const auto lower = lowercase(std::string(trim(value)));
    if (lower == "true" || lower == "1" || lower == "yes" || lower == "y" || lower == "on") {
        return true;
    }
    if (lower == "false" || lower == "0" || lower == "no" || lower == "n" || lower == "off") {
        return false;
    }
    throw upgrade::Error("Invalid boolean value for " + std::string(key));
}

Fields smtp_settings(const Fields& fields) {
    std::optional<bool> direct;
    if (fields.contains("SMTP_SSL")) {
        direct = parse_bool(fields.at("SMTP_SSL"), "SMTP_SSL");
    }
    const bool starttls = fields.contains("SMTP_STARTTLS") ?
        parse_bool(fields.at("SMTP_STARTTLS"), "SMTP_STARTTLS") : !direct.value_or(true);
    require(!direct || *direct != starttls, "SMTP_SSL and SMTP_STARTTLS specify conflicting TLS modes");
    const auto selected_port = required_value(fields, "SMTP_PORT", port, starttls ? "587" : "465");
    return {{"SMTP_PORT", selected_port}, {"SMTP_STARTTLS", starttls ? "true" : "false"}};
}

InstallSettings load_install_settings(const Fields& fields, std::string detected, bool require_tls_files) {
    InstallSettings settings;
    const auto certificate = require_tls_files ? tls_file : tls_path_syntax;
    (void)parse_bool(configured_value(fields, "INSTALL_MISSING_PACKAGES", "true"), "INSTALL_MISSING_PACKAGES");
    settings.reset_install = parse_bool(configured_value(fields, "RESET_EXISTING_INSTALL", "false"), "RESET_EXISTING_INSTALL");
    auto node_dir = configured_value(fields, "NODE_DIR");
    if (node_dir.empty()) {
        node_dir = default_node_dir();
    }
    require(node_directory_valid(node_dir), "Invalid configuration value for NODE_DIR");
    settings.node = fs::canonical(node_dir);
    settings.jobs = configured_value(fields, "BUILD_JOBS", "auto");
    if (settings.jobs.empty() || lowercase(settings.jobs) == "auto") {
        settings.jobs = std::move(detected);
    }
    require(build_jobs(settings.jobs), "Invalid configuration value for BUILD_JOBS");

    const bool web_tls = parse_bool(configured_value(fields, "WEBADMIN_HTTPS", "true"), "WEBADMIN_HTTPS");
    settings.web_scheme = web_tls ? "https" : "http";
    auto& web = settings.web;
    web.domain = lowercase(required_value(fields, "WEBADMIN_DOMAIN", dns_name));
    const auto web_public = configured_value(fields, "WEBADMIN_PUBLIC_IPV4");
    web.public_ipv4 = auto_address(web_public) ? detect_wan_ipv4() : required_value(fields, "WEBADMIN_PUBLIC_IPV4", ipv4);
    web.bind_ipv4 = bind_ipv4(configured_value(fields, "WEBADMIN_BIND_IPV4"), web.public_ipv4, "WEBADMIN_BIND_IPV4");
    web.port = required_value(fields, "WEBADMIN_PORT", listener_port, web_tls ? "7178" : "80");
    if (web_tls) {
        const auto cert_dir = "/etc/letsencrypt/live/" + web.domain + '/';
        web.fullchain = required_value(fields, "WEBADMIN_TLS_FULLCHAIN", certificate, cert_dir + "fullchain.pem");
        web.private_key = required_value(fields, "WEBADMIN_TLS_PRIVATE_KEY", certificate, cert_dir + "privkey.pem");
    }

    auto& hub = settings.hub;
    const auto reuse = parse_bool(configured_value(fields, "HUB_REUSE_WEBADMIN", "true"), "HUB_REUSE_WEBADMIN");
    hub.domain = reuse ? web.domain : lowercase(required_value(fields, "HUB_DOMAIN", dns_name));
    const auto hub_public = configured_value(fields, "HUB_PUBLIC_IPV4");
    hub.public_ipv4 = reuse ? web.public_ipv4 : (auto_address(hub_public) ?
        detect_wan_ipv4() : required_value(fields, "HUB_PUBLIC_IPV4", ipv4));
    const auto hub_cert_dir = "/etc/letsencrypt/live/" + hub.domain + '/';
    hub.fullchain = required_value(fields, "HUB_TLS_FULLCHAIN", certificate, reuse && web_tls ? web.fullchain : hub_cert_dir + "fullchain.pem");
    hub.private_key = required_value(fields, "HUB_TLS_PRIVATE_KEY", certificate, reuse && web_tls ? web.private_key : hub_cert_dir + "privkey.pem");
    const auto hub_bind = configured_value(fields, "HUB_BIND_IPV4");
    hub.bind_ipv4 = reuse && hub_bind.empty() ? web.bind_ipv4 : bind_ipv4(hub_bind, hub.public_ipv4, "HUB_BIND_IPV4");
    hub.port = required_value(fields, "HUB_PORT", listener_port, "1512");
    hub.adc_port = lowercase(required_value(fields, "HUB_ADC_PORT", adc_port, default_adc_port(web.port, hub.port)));
    hub.bind_ipv6 = resolve_bind_ipv6(configured_value(fields, "HUB_BIND_IPV6", "auto"));
    validate_listener_conflicts(web, hub);
    if (const auto home = configured_value(fields, "HUB_HOME"); !home.empty()) {
        require(valid_hub_home(home), "Invalid configuration value for HUB_HOME");
        settings.hub_home = home;
    }
    settings.hub_name = configured_value(fields, "HUB_NAME");
    require(settings.hub_name.empty() || text::valid_hub_name(settings.hub_name), "Invalid configuration value for HUB_NAME");

    auto& db = settings.db;
    db.host = required_value(fields, "MARIADB_HOST", db_host, "127.0.0.1");
    db.port = required_value(fields, "MARIADB_PORT", port, "3306");
    auto socket = configured_value(fields, "MARIADB_SOCKET", db.local() ? "/run/mysqld/mysqld.sock" : "");
    require(db_socket(socket), "Invalid configuration value for MARIADB_SOCKET");
    db.socket = lowercase(socket) == "none" ? "" : std::move(socket);
    db.name = required_value(fields, "MARIADB_DATABASE", db_name, "dc24h");
    settings.reset_database = parse_bool(configured_value(fields, "MARIADB_RESET_EXISTING", "false"), "MARIADB_RESET_EXISTING");
    settings.import_existing_users = settings.reset_database &&
        parse_bool(configured_value(fields, "MARIADB_IMPORT_EXISTING_USERS", "true"), "MARIADB_IMPORT_EXISTING_USERS");
    db.user = required_value(fields, "MARIADB_HUB_USER", db_user, "dc24h_hub");
    settings.db_admin = required_value(fields, "MARIADB_ROOT_USER", [&](std::string_view value) {
        return matches(value, sql_identifier) && value != db.user;
    }, "root");
    settings.db_admin_password = explicit_password(fields, "MARIADB_ROOT_PASSWORD", 0);

    settings.webadmin_owner = required_value(fields, "WEBADMIN_OWNER_LOGIN", owner_login);
    settings.admin_email = lowercase(required_value(fields, "WEBADMIN_OWNER_EMAIL", owner_email, "admin@dc24h.eu"));
    settings.hub_owner = required_value(fields, "HUB_OWNER_LOGIN", [&](std::string_view value) {
        return owner_login(value) && lowercase(std::string(value)) != lowercase(settings.webadmin_owner);
    });
    settings.hub_owner_cid = required_value(fields, "HUB_OWNER_CID", owner_cid);
    settings.smtp = smtp_settings(fields);
    settings.smtp["SMTP_HOST"] = required_value(fields, "SMTP_HOST", db_host);
    settings.smtp["SMTP_USERNAME"] = required_value(fields, "SMTP_USERNAME", smtp_user, "admin@dc24h.eu");
    settings.smtp_password = explicit_password(fields, "SMTP_PASSWORD", 12);
    settings.webadmin_password = explicit_password(fields, "WEBADMIN_OWNER_PASSWORD", 15);
    settings.hub_owner_password = explicit_password(fields, "HUB_OWNER_PASSWORD", 15);
    if (!settings.hub_owner_cid.empty() || !configured_value(fields, "HUB_OWNER_ADC_PASSWORD").empty()) {
        settings.hub_owner_adc_password = explicit_password(fields, "HUB_OWNER_ADC_PASSWORD", 15);
    }
    db.password = explicit_password(fields, "MARIADB_HUB_PASSWORD", 20);
    distinct_passwords(settings);
    settings.credentials_output = required_value(fields, "CREDENTIALS_OUTPUT_FILE", credentials_path);
    return settings;
}

InstallSettings terminal_install_settings(const std::string& detected) {
    InstallSettings settings;
    settings.node = fs::canonical(ask("Verified Node.js 24 LTS installation directory", node_directory_valid, default_node_dir()));
    settings.jobs = ask("Parallel CMake build jobs", build_jobs, detected);
    const auto web_tls = confirm("Use HTTPS for WebAdmin", true);
    settings.web_scheme = web_tls ? "https" : "http";
    settings.web = ask_endpoint("WebAdmin", web_tls ? "7178" : "80", nullptr, web_tls);
    const bool reuse = confirm("Use the WebAdmin domain and public IPv4 for the hub", true);
    auto& hub = settings.hub;
    static_cast<Endpoint&>(hub) = ask_endpoint("ADCS hub", "1512", reuse ? &settings.web : nullptr);
    hub.bind_ipv6 = resolve_bind_ipv6(ask("Hub bind IPv6 (auto, IPv6 address, or none)", [](std::string_view input) {
        return auto_address(input) || lowercase(std::string(input)) == "none" ||
            ipv6_address(std::string(input), true).has_value();
    }, "auto"));
    hub.adc_port = lowercase(ask("ADC hub TCP port (or none)", adc_port, default_adc_port(settings.web.port, hub.port)));
    validate_listener_conflicts(settings.web, hub);
    settings.hub_name = ask("Public hub name", text::valid_hub_name, default_hub_name(hub.domain));
    const auto home = ask("Hub home directory (Enter for the recorded home or " + default_hub_home(settings.hub_name) + ')',
        [](std::string_view value) { return value.empty() || valid_hub_home(value); }, "");
    if (!home.empty()) {
        settings.hub_home = home;
    }
    auto& db = settings.db;
    db.host = ask("MariaDB host", db_host, "127.0.0.1");
    db.port = ask("MariaDB TCP port", port, "3306");
    if (db.local()) {
        db.socket = ask("MariaDB Unix socket (or none for TCP)", db_socket, "/run/mysqld/mysqld.sock");
        if (lowercase(db.socket) == "none") {
            db.socket.clear();
        }
    }
    db.name = ask("Hub MariaDB database name", db_name, "dc24h");
    settings.reset_database = confirm("Back up and clear the database if it already contains data");
    settings.import_existing_users = settings.reset_database && confirm("Import existing non-owner dc24h users after reset", true);
    db.user = ask("Hub MariaDB login", db_user, "dc24h_hub");
    settings.db_admin = ask("MariaDB administrator login", [&](std::string_view value) {
        return matches(value, sql_identifier) && value != db.user;
    }, "root");
    settings.webadmin_owner = ask("WebAdmin Owner login", owner_login);
    settings.admin_email = lowercase(ask("WebAdmin Owner email for login codes", owner_email, "admin@dc24h.eu"));
    settings.hub_owner = ask("Hub Owner login", [&](std::string_view value) {
        return owner_login(value) && lowercase(std::string(value)) != lowercase(settings.webadmin_owner);
    });
    settings.hub_owner_cid = ask("ADC client CID for Hub Owner (Enter to enroll later)", owner_cid);
    const bool direct = confirm("Use direct SMTP SSL/TLS (N for STARTTLS)", true);
    settings.smtp = {{"SMTP_HOST", ask("SMTP server", db_host)}, {"SMTP_PORT", ask("SMTP port", port, direct ? "465" : "587")},
        {"SMTP_USERNAME", ask("SMTP login", smtp_user, "admin@dc24h.eu")}, {"SMTP_STARTTLS", direct ? "false" : "true"}};
    settings.smtp_password = read_password("Existing SMTP password", 12);
    settings.db_admin_password = read_password("MariaDB administrator password (Enter for socket authentication)");
    settings.webadmin_password = read_password("Initial WebAdmin Owner password", 15, true);
    settings.hub_owner_password = read_password("Initial Hub Owner password", 15, true);
    if (!settings.hub_owner_cid.empty()) {
        settings.hub_owner_adc_password = read_password("Hub Owner ADCS password", 15, true);
    }
    db.password = read_password("Hub MariaDB password", 20, true);
    distinct_passwords(settings);
    settings.credentials_output = ask("Optional .txt summary file for configured login details (Enter to skip)", credentials_path);
    return settings;
}
