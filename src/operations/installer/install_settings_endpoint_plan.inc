std::optional<std::string> optional_string(const Json& input) {
    return input.is_null() ? std::nullopt : std::optional(input.get<std::string>());
}

void to_json(Json& out, const Endpoint& endpoint) {
    out = {{"domain", endpoint.domain}, {"public_ipv4", endpoint.public_ipv4}, {"bind_ipv4", endpoint.bind_ipv4},
        {"port", endpoint.port}, {"fullchain", endpoint.fullchain}, {"private_key", endpoint.private_key}};
}

void to_json(Json& out, const HubEndpoint& endpoint) {
    to_json(out, static_cast<const Endpoint&>(endpoint));
    out["adc_port"] = endpoint.adc_port;
    out["bind_ipv6"] = endpoint.bind_ipv6 ? Json(*endpoint.bind_ipv6) : Json(nullptr);
}

void from_json(const Json& in, DatabaseSettings& settings) {
    in.at("name").get_to(settings.name);
    in.at("host").get_to(settings.host);
    in.at("port").get_to(settings.port);
    in.at("user").get_to(settings.user);
    in.at("password").get_to(settings.password);
    settings.socket = optional_string(in.at("socket")).value_or("");
}

bool DatabaseSettings::local() const {
    return host == "localhost" || host == "127.0.0.1";
}

Json DatabaseSettings::connection() const {
    return {{"name", name}, {"host", host}, {"port", std::stoi(port)}, {"socket", socket},
            {"user", user}, {"password", password}};
}

DatabaseSettings InstallSettings::admin() const {
    return {db.name, db.host, db.port, db.socket, db_admin, db_admin_password};
}

Strings HubEndpoint::addresses() const {
    Strings result{bind_ipv4};
    if (bind_ipv6) {
        result.push_back(*bind_ipv6);
    }
    return result;
}

std::vector<std::pair<std::string, std::string>> HubEndpoint::listeners() const {
    std::vector<std::pair<std::string, std::string>> result{{"ADCS", port}};
    if (adc_port != "none") {
        result.emplace_back("ADC", adc_port);
    }
    return result;
}

Json installation_plan(const InstallSettings& settings) {
    Json plan{{"webadmin", settings.web}, {"hub", settings.hub}, {"webadmin_owner", settings.webadmin_owner},
        {"hub_owner", settings.hub_owner}, {"database", settings.db.name}, {"hub_user", settings.db.user},
        {"db_host", settings.db.host}, {"db_port", settings.db.port}, {"socket", settings.db.socket}};
    plan["webadmin"]["scheme"] = settings.web_scheme;
    if (settings.hub_home) {
        plan["hub_home"] = *settings.hub_home;
    }
    return plan;
}

Json plan_with_added_listeners(Json plan, const Json& hub) {
    if (auto web = plan.find("webadmin"); web != plan.end() && web->is_object() && !web->contains("scheme")) {
        (*web)["scheme"] = "https";
    }
    auto& saved = plan["hub"];
    if (!saved.contains("adc_port")) {
        saved["adc_port"] = hub.at("adc_port");
    }
    if (saved["bind_ipv6"].is_null()) {
        saved["bind_ipv6"] = hub.at("bind_ipv6");
    }
    return plan;
}

Strings describe_plan_diff(const Json& saved, const Json& current, const std::string& prefix) {
    std::set<std::string> keys;
    for (const auto& [key, value] : saved.items()) {
        keys.insert(key);
    }
    for (const auto& [key, value] : current.items()) {
        keys.insert(key);
    }
    Strings result;
    for (const auto& key : keys) {
        const auto previous = saved.value(key, Json(nullptr));
        const auto selected = current.value(key, Json(nullptr));
        if (previous.is_object() && selected.is_object()) {
            const auto children = describe_plan_diff(previous, selected, prefix + key + '.');
            result.insert(result.end(), children.begin(), children.end());
        } else if (previous != selected) {
            result.push_back(prefix + key + ": " + previous.dump() + " -> " + selected.dump());
        }
    }
    return result;
}

bool dns_name(std::string_view value) {
    static const std::regex syntax(R"((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?)");
    return value.size() <= 253 && matches(lowercase(std::string(value)), syntax);
}

bool listener_port(std::string_view value) {
    return port(value) && value != "3306" && value != "4278";
}

bool build_jobs(std::string_view value) {
    static const std::regex syntax("[1-9][0-9]{0,8}");
    return matches(value, syntax);
}

std::string default_adc_port(std::string_view web, std::string_view adcs) {
    for (const auto* candidate : {"1511", "1512", "1513"}) {
        if (candidate != web && candidate != adcs) {
            return candidate;
        }
    }
    throw std::logic_error("No default ADC port");
}

std::string detect_wan_ipv4(const std::string& preferred) {
    const auto assigned = assigned_addresses(false);
    const auto available = [&](const std::string& address) {
        return suitable_wan_ipv4(address, true) && std::ranges::find(assigned, address) != assigned.end();
    };
    if (available(preferred)) {
        return preferred;
    }
    const auto route = route_source(false, "1.1.1.1");
    if (available(route)) {
        return route;
    }
    for (const auto& address : assigned) {
        if (suitable_wan_ipv4(address, false)) {
            return address;
        }
    }
    throw upgrade::Error("Cannot detect a non-loopback WAN IPv4 address on local interfaces.");
}
