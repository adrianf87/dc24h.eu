void create_hub_user(const InstallPaths& paths) {
    run({"systemd-sysusers", "--inline", "u dc24h-stage3 - \"dc24h ADCS hub\" " +
        paths.home.value_or(paths.hub_state.string()) + " /usr/sbin/nologin"});
}

void prepare_hub_state(const Json& record, const std::string& hub_password, bool replace) {
    const InstallPaths paths(optional_string(record.at("plan").value("hub_home", Json(nullptr))));
    paths.check(true);
    const auto [uid, gid] = hub_identity();
    if (paths.home) {
        for (const auto& directory : paths.managed_trees) {
            ensure_directory(directory, 0755);
        }
    } else {
        ensure_directory(paths.hub, 0750, 0, gid);
    }
    ensure_directory(paths.hub_state, 0700, uid, gid);
    publish(paths.hub_state / "database.password", hub_password, 0600, uid, gid, replace);
    publish(paths.hub_state / "api.token", record.at("hub_token").get_ref<const std::string&>(), 0600, uid, gid, replace);
    publish(paths.hub_state / "adc.key", adc_key(record), 0600, uid, gid, replace);
}

std::string merge_language_catalog(std::string_view existing, std::string_view shipped) {
    if (existing.size() > text::max_configuration_file_bytes) { return std::string(existing); }
    std::set<std::string> present;
    const auto collect = [&](std::string_view catalog) {
        while (!catalog.empty()) {
            const auto end = catalog.find('\n');
            auto line = catalog.substr(0, end);
            catalog.remove_prefix(end == std::string_view::npos ? catalog.size() : end + 1);
            if (line.ends_with('\r')) {
                line.remove_suffix(1);
            }
            if (line.empty() || line.starts_with('#')) {
                continue;
            }
            const auto tab = line.find('\t');
            if (tab != std::string_view::npos && tab > 0) {
                present.emplace(line.substr(0, tab));
            }
        }
    };
    collect(text::without_utf8_bom(existing));
    std::string merged(existing);
    const auto first_break = existing.find('\n');
    const std::string_view newline = first_break != existing.npos && first_break > 0 && existing[first_break - 1] == '\r'
        ? "\r\n" : "\n";
    auto remaining = text::without_utf8_bom(shipped);
    while (!remaining.empty()) {
        const auto end = remaining.find('\n');
        auto line = remaining.substr(0, end);
        remaining.remove_prefix(end == std::string_view::npos ? remaining.size() : end + 1);
        if (line.ends_with('\r')) {
            line.remove_suffix(1);
        }
        if (line.empty() || line.starts_with('#')) {
            continue;
        }
        const auto tab = line.find('\t');
        if (tab == std::string_view::npos || tab == 0 || !present.emplace(line.substr(0, tab)).second) {
            continue;
        }
        std::string_view separator;
        if (!text::without_utf8_bom(merged).empty() && !merged.ends_with('\n')) {
            // A final CR can be the first part of a truncated CRLF separator.
            separator = merged.ends_with('\r') ? "\n" : newline;
        }
        // The hub falls back to default wording for keys that cannot fit.
        if (separator.size() + line.size() + newline.size() <= text::max_configuration_file_bytes - merged.size()) {
            merged.append(separator).append(line).append(newline);
        }
    }
    return merged;
}

void install_hub(const fs::path& source, const InstallSettings& settings, const InstallPaths& paths,
                 bool public_trust, bool replace) {
    const auto [uid, gid] = hub_identity();
    const auto rendered = render_hub_config({{"source", source.string()}, {"home", paths.home ? Json(*paths.home) : Json(nullptr)},
        {"hub", settings.hub}, {"database", settings.db.name}, {"user", settings.db.user}, {"db_host", settings.db.host},
        {"db_port", settings.db.port}, {"db_socket", settings.db.socket}, {"trusted_certificate", public_trust}});
    const auto unit = rendered.at("unit_name").get<std::string>();
    const auto unit_file = systemd_directory / unit;
    if (paths.home && !exists_entry(paths.hub / "motd")) {
        publish(paths.hub / "motd", read_owned(paths.hub / "motd.txt", 0644).value_or(""), 0644);
    }
    const auto& features = rendered.at("features");
    if (features.at("profile") == true) {
        if (!read_owned(paths.hub_profile_file, 0600, uid, gid)) {
            auto name = settings.hub_name.empty() ? std::string(default_hub_label) : settings.hub_name;
            if (const auto legacy = read_owned(paths.hub_name_file, 0600, uid, gid)) {
                name = text::without_utf8_bom(*legacy);
                if (name.ends_with('\n')) {
                    name.pop_back();
                }
                if (name.ends_with('\r')) {
                    name.pop_back();
                }
            }
            require(text::valid_hub_name(name), "Invalid HUB_NAME");
            publish(paths.hub_profile_file, "name=" + name + "\ndescription=" + default_hub_description + "\ntopic=\n",
                    0600, uid, gid);
        }
        if (features.at("language") == true) {
            ensure_directory(paths.hub_language, 0755);
            for (const auto* lang : hub_language_codes) {
                const auto directory = paths.hub_language / lang;
                const auto catalog = directory / "messages.tsv";
                ensure_directory(directory, 0755);
                const auto shipped = read_file(source / "languages" / lang / "messages.tsv");
                if (!exists_entry(catalog)) {
                    publish(catalog, shipped, 0644);
                } else if (fs::is_regular_file(fs::symlink_status(catalog))) {
                    const auto current = read_file(catalog);
                    const auto merged = merge_language_catalog(current, shipped);
                    if (merged != current) {
                        publish(catalog, merged, 0644, 0, 0, true);
                    }
                }
            }
        }
    } else if (features.at("name") == true && !read_owned(paths.hub_name_file, 0600, uid, gid)) {
        const auto name = settings.hub_name.empty() ? std::string(default_hub_label) : settings.hub_name;
        require(text::valid_hub_name(name), "Invalid HUB_NAME");
        publish(paths.hub_name_file, name + '\n', 0600, uid, gid);
    }
    const auto hublist = paths.hub_state / "hublist.ini";
    if (fs::is_regular_file(source / "include/dc24h/configuration/hublist.hpp") && !read_owned(hublist, 0600, uid, gid)) {
        publish(hublist, "[hublist]\nenabled = off\n\n[hublist.identity]\naddress = adcs://" +
            settings.hub.domain + ':' + settings.hub.port + '\n', 0600, uid, gid);
    }
    const auto config = paths.hub / "dc24h.ini";
    auto config_contents = rendered.at("config").get<std::string>();
    if (replace) {
        if (const auto existing = read_owned(config, 0640, 0, gid)) {
            config_contents = merge_hub_config(*existing, config_contents);
            require(config_contents.size() <= 65536, "Merged hub configuration exceeds 64 KiB");
        }
    }
    publish(config, config_contents, 0640, 0, gid, replace);
    if (paths.home && unit == unified_unit) {
        ensure_directory(fs::path(*paths.home) / "logs", 0700, uid, gid);
    }
    publish(unit_file, rendered.at("unit").get_ref<const std::string&>(), 0644, 0, 0, replace);
    const auto help = capture({"systemd-analyze", "--help"});
    Strings verify{"systemd-analyze"};
    if (help.find("--recursive-errors=") != help.npos) {
        verify.push_back("--recursive-errors=no");
    }
    verify.insert(verify.end(), {"verify", unit_file.string()});
    run(std::move(verify));
    run({"runuser", "-u", "dc24h-stage3", "--", "/opt/dc24h/bin/dc24h", "--config", config.string(), "--database-status"});
    run({"systemctl", "daemon-reload"});
}

Json record_inventory(const fs::path& source, const Json& record, const InstallSettings& settings, Json files) {
    const InstallPaths paths(settings.hub_home);
    const auto unit = release_services(source).at("units").at(0).get<std::string>();
    add_inventory(files, "systemd", systemd_directory / unit, "config/" + unit + ".example");
    add_inventory(files, "config", paths.hub / "dc24h.ini", "generated:dc24h.ini");
    add_inventory(files, "config", paths.hub_state / "database.password", "generated:hub-db-password", true);
    add_inventory(files, "config", paths.hub_state / "api.token", "generated:hub-api-token", true);
    add_inventory(files, "config", paths.hub_state / "adc.key", "generated:hub-adc-key", true);
    add_inventory(files, "config", installer_record, "generated:installer.json", true);
    add_inventory(files, "config", paths.web_config / "stage4-runtime.json", "generated:stage4-runtime.json", true);
    add_inventory(files, "config", paths.web_config / "stage4-activation.env", "generated:stage4-activation.env");
    add_inventory(files, "config", paths.web_config / "stage4-auth-key", "generated:stage4-auth-key", true);
    add_inventory(files, "config", paths.web_mail / ".msmtprc", "generated:msmtprc", true);
    add_inventory(files, "config", paths.web_auth / "auth-db.password", "generated:stage4-auth-db-password", true);
    add_inventory(files, "config", paths.web_auth / "api.token", "generated:stage4-auth-api-token", true);
    add_inventory(files, "config", paths.web_auth / "auth.ini", "generated:stage4-auth.ini");
    if (paths.home) {
        add_inventory(files, "config", paths.hub / "motd", "generated:motd");
    }
    const auto features = release_features(source);
    if (features.at("profile") == true) {
        add_inventory(files, "config", paths.hub_profile_file, "generated:hub-profile");
    } else if (features.at("name") == true) {
        add_inventory(files, "config", paths.hub_name_file, "generated:hub-name");
    }
    if (features.at("language") == true) {
        for (const auto* language : hub_language_codes) {
            add_inventory(files, "config", paths.hub_language / language / "messages.tsv",
                          std::string("languages/") + language + "/messages.tsv");
        }
    }
    if (fs::is_regular_file(source / "include/dc24h/configuration/hublist.hpp")) {
        add_inventory(files, "config", paths.hub_state / "hublist.ini", "generated:hublist");
    }
    auto metadata = release_metadata(source);
    metadata["installation_id"] = record.at("id");
    metadata["files"] = upgrade::describe_installation_files(files);
    return database_operation("--record-inventory", settings.admin(), metadata);
}
