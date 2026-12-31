#include "deployment.hpp"

#include "dc24h/text/configuration_text.hpp"
#include "dc24h/text/public_text.hpp"
#include "hub_config.hpp"
#include "release.hpp"
#include "stage4.hpp"
#include "support.hpp"

#include <openssl/hmac.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <iostream>
#include <regex>
#include <set>
#include <sys/stat.h>
#include <unistd.h>

namespace dc24h::installer {
namespace {
std::string adc_key(const Json& record) {
    std::array<unsigned char, 32> token{};
    const auto hex = record.at("hub_token").get<std::string>();
    require(hex.size() == token.size() * 2, "Invalid installation hub token");
    for (std::size_t i = 0; i < token.size(); ++i) {
        const auto* start = hex.data() + 2 * i;
        unsigned value{};
        const auto [end, error] = std::from_chars(start, start + 2, value, 16);
        require(error == std::errc{} && end == start + 2, "Invalid installation hub token");
        token[i] = static_cast<unsigned char>(value);
    }
    const auto message = "dc24h-adc-key-v1:" + record.at("id").get<std::string>();
    std::array<unsigned char, 32> mac{};
    unsigned size{};
    require(::HMAC(EVP_sha256(), token.data(), static_cast<int>(token.size()),
        reinterpret_cast<const unsigned char*>(message.data()), message.size(), mac.data(), &size) &&
        size == mac.size(), "Cannot seal the installation's ADC key");
    std::string result;
    for (const auto byte : mac) {
        constexpr std::string_view alphabet = "0123456789abcdef";
        result += alphabet[byte >> 4U];
        result += alphabet[byte & 0x0fU];
    }
    return result;
}

void reset_aborted_installation(const std::optional<std::string>& saved) {
    require(!exists_entry(apache_enabled), "Disable the Stage IV Apache site before resetting an aborted installation.");
    for (const auto& unit : installation_units()) {
        const auto properties = capture({"systemctl", "show", "--property=ActiveState,DropInPaths", unit});
        require(properties.find("ActiveState=inactive\n") != properties.npos &&
                (properties.starts_with("DropInPaths=\n") || properties.find("\nDropInPaths=\n") != properties.npos),
                "Cannot reset while " + unit + " is active or has drop-ins.");
    }
    auto home = saved ? optional_string(read_json(*saved).at("plan").value("hub_home", Json(nullptr))) : std::nullopt;
    const InstallPaths paths(std::move(home));
    paths.check();
    std::vector<fs::path> targets{config_directory, "/opt/dc24h", "/opt/dc24h-stage3",
        "/usr/local/share/dc24h/stage4", stage4_bootstrap, apache_site, "/etc/sysusers.d/dc24h-stage4-webadmin.conf"};
    if (paths.home) {
        targets.insert(targets.end(), paths.managed_trees.begin(), paths.managed_trees.end());
        targets.push_back(paths.ssl);
    } else {
        targets.insert(targets.end(), {paths.hub, paths.hub_state, paths.web_mail, paths.web_auth});
    }
    for (const auto& unit : managed_units()) {
        targets.push_back(systemd_directory / unit);
    }
    for (const auto& path : targets) {
        if (exists_entry(path)) {
            fs::remove_all(path);
            std::cout << "Removed inactive installation artifact " << path.string() << '\n';
        }
    }
    run({"systemctl", "daemon-reload"});
}

void add_inventory(Json& files, const char* component, const fs::path& path, std::string source, bool secret = false) {
    files.push_back({{"component", component}, {"installed_path", path.string()}, {"source_path", std::move(source)},
                     {"is_secret", secret}});
}

} // namespace

InstallPaths::InstallPaths(std::optional<std::string> selected_home) : home(std::move(selected_home)) {
    const auto paths = install_paths(home);
    hub = paths.at("hub").get<std::string>();
    hub_state = paths.at("hub_state").get<std::string>();
    web_config = paths.at("web_config").get<std::string>();
    web_auth = paths.at("web_auth").get<std::string>();
    web_mail = paths.at("web_mail").get<std::string>();
    hub_name_file = paths.at("hub_name_file").get<std::string>();
    hub_profile_file = paths.at("hub_profile_file").get<std::string>();
    hub_language = paths.at("hub_language").get<std::string>();
    ssl = optional_string(paths.at("ssl")).value_or("");
    for (const auto& tree : paths.at("managed_trees")) {
        managed_trees.emplace_back(tree.get<std::string>());
    }
}

void InstallPaths::check(bool create) const {
    if (home) {
        check_home(*home, create);
    }
}

Json new_installation_record(const Json& plan) {
    return {{"plan", plan}, {"id", private_token()}, {"web_password", private_token()}, {"hub_token", private_token()}};
}

void validate_installation_record(const Json& record) {
    static const std::regex token("[0-9a-f]{64}");
    require(record.is_object() && record.contains("plan") && record.at("plan").is_object(),
            "Invalid installation record");
    for (const auto* field : {"id", "web_password", "hub_token"}) {
        require(record.contains(field) && record.at(field).is_string() &&
                std::regex_match(record.at(field).get_ref<const std::string&>(), token), "Invalid installation record");
    }
}

void publish_installation_record(const Json& record, bool replace) {
    publish(installer_record, record.dump(2) + '\n', 0600, 0, 0, replace);
}

Json prepare_installation_record(const Json& plan, bool reset, bool persist) {
    check_remote_gateway_stopped();
    const InstallPaths paths(optional_string(plan.value("hub_home", Json(nullptr))));
    paths.check();
    if (exists_entry(config_directory)) {
        ensure_directory(config_directory, 0700);
    }
    auto saved = read_owned(installer_record);
    if (reset) {
        reset_aborted_installation(saved);
        saved.reset();
    }
    if (persist) {
        ensure_directory(config_directory, 0700);
    }
    Json record;
    if (saved) {
        record = read_json(*saved);
        validate_installation_record(record);
        const auto previous = plan_with_added_listeners(record.at("plan"), plan.at("hub"));
        if (previous != plan) {
            const auto differences = describe_plan_diff(previous, plan);
            std::string details;
            for (std::size_t i = 0; i < std::min<std::size_t>(6, differences.size()); ++i) {
                details += (i ? ", " : "") + differences[i];
            }
            throw upgrade::Error("Settings differ from the recorded installation (" + details +
                "). Use the original settings or reset the aborted installation.");
        }
        record["plan"] = plan;
    } else {
        const InstallPaths legacy(std::nullopt);
        auto targets = paths.managed_trees;
        targets.insert(targets.end(), {apache_site, "/opt/dc24h", "/opt/dc24h-stage3", legacy.hub, legacy.hub_state,
            legacy.web_mail, legacy.web_auth, "/usr/local/share/dc24h/stage4", stage4_bootstrap});
        require(!(fs::is_directory(config_directory) && !fs::is_empty(config_directory)) &&
                std::ranges::none_of(targets, exists_entry),
                "An existing installation was found. Use the upgrade procedure or reset the aborted installation.");
        record = new_installation_record(plan);
    }
    require(!exists_entry(apache_enabled), "Review the enabled Stage IV Apache site before installing.");
    for (const auto& unit : installation_units()) {
        const auto properties = '\n' + capture({"systemctl", "show", "--property=LoadState,ActiveState,DropInPaths", unit});
        const auto has = [&](std::string_view setting) { return properties.find(setting) != properties.npos; };
        require(has("\nActiveState=inactive\n") && has("\nDropInPaths=\n"),
                "Review the state and drop-ins of " + unit + " before installation.");
        require((saved && unit == unified_unit) || has("\nLoadState=not-found\n"),
                "An existing unit needs the documented upgrade procedure: " + unit);
    }
    if (persist) {
        publish_installation_record(record, saved.has_value());
    }
    return record;
}

std::optional<EndpointCertificate> current_certificate(const fs::path& source, const InstallPaths& paths,
                                                        std::string_view target, const std::string& domain) {
    if (paths.ssl.empty() || !release_features(source).at("certificates").get<bool>() ||
        !exists_entry(paths.ssl / "settings.json")) {
        return std::nullopt;
    }
    const CertificateStore store(paths.ssl);
    if (store.domains().at(std::string(target)) != domain) {
        return std::nullopt;
    }
    const auto selection = store.selection(target, domain);
    const auto directory = paths.ssl / target / "current";
    return EndpointCertificate{directory / "fullchain.pem", directory / "privkey.pem",
        selection.at("mode") == "letsencrypt"};
}

void check_install_endpoints(const fs::path& source, const InstallSettings& settings, const InstallPaths& paths) {
    check_bindings(settings.web, settings.hub, settings.web_scheme);
    const auto verify = [&](std::string_view target, const Endpoint& endpoint) {
        try {
            verify_certificate(current_certificate(source, paths, target, endpoint.domain).value_or(
                EndpointCertificate{endpoint.fullchain, endpoint.private_key, true}), endpoint.domain, false);
        } catch (const std::exception&) {
            throw upgrade::Error(std::string(target) + " requires a valid certificate for " + endpoint.domain +
                " and a readable matching key.");
        }
    };
    if (settings.web_scheme == "https") { verify("webadmin", settings.web); }
    verify("hub", settings.hub);
}

void configure_certificates(const fs::path& source, InstallSettings& settings, const InstallPaths& paths, const Fields& requested) {
    if (paths.ssl.empty() || !release_features(source).at("certificates").get<bool>()) {
        return;
    }
    const auto use_renewal = [](const Endpoint& endpoint) {
        return fs::path(endpoint.fullchain).parent_path() == "/etc/dc24h-tls/served/current";
    };
    if (!exists_entry(paths.ssl / "settings.json") && (use_renewal(settings.web) || use_renewal(settings.hub))) {
        return;
    }
    paths.check(true);
    const CertificateStore store(paths.ssl);
    const auto previous = exists_entry(paths.ssl / "settings.json") ? store.domains() : Json::object();
    const Json domains{{"hub", settings.hub.domain},
        {"webadmin", settings.web.fullchain.empty() ? Json(nullptr) : Json(settings.web.domain)}};
    const auto configure = [&](const char* target, Endpoint& endpoint) {
        const auto& domain = domains.at(target);
        if (domain.is_null()) {
            return;
        }
        if (previous.value(target, Json(nullptr)) == domain && !requested.contains(target)) {
            (void)store.selection(target, domain);
        } else {
            const auto mode = requested.find(target);
            store.import_files(target, endpoint.domain, endpoint.fullchain, endpoint.private_key,
                               mode == requested.end() ? std::string_view{} : std::string_view(mode->second));
        }
        const auto current = paths.ssl / target / "current";
        endpoint.fullchain = current / "fullchain.pem";
        endpoint.private_key = current / "privkey.pem";
    };
    configure("hub", settings.hub);
    configure("webadmin", settings.web);
    if (previous != domains) {
        store.save_domains(domains);
    }
}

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

void build_release(const fs::path& source, const fs::path& build, const std::string& jobs, bool quiet) {
    CommandOptions options;
    options.quiet = quiet;
    std::string cmake = "cmake";
    Strings profile;
    if (bullseye_host()) {
        const auto cmake_path = bullseye_build_prefix / "bin/cmake";
        const auto toolchain = bullseye_build_prefix / "share/dc24h/cmake/bullseye.cmake";
        for (const auto& file : {cmake_path, toolchain}) {
            struct stat info{};
            require(::lstat(file.c_str(), &info) == 0 && S_ISREG(info.st_mode) && info.st_uid == 0 &&
                (info.st_mode & 0022) == 0 && approved_checkout(file.parent_path()) == file.parent_path(),
                "Install the root-owned Debian 11 build profile with scripts/install-bullseye-toolchain.sh.");
        }
        cmake = cmake_path.string();
        profile.push_back("-DCMAKE_TOOLCHAIN_FILE=" + toolchain.string());
    }
    Strings configure{cmake, "-S", source, "-B", build, "-DCMAKE_BUILD_TYPE=Release", "-DBUILD_TESTING=OFF"};
    configure.insert(configure.end(), profile.begin(), profile.end());
    run(std::move(configure), options);
    Strings build_args{cmake, "--build", build, "--parallel", jobs, "--target"};
    const auto programs = release_services(source).at("programs").get<Strings>();
    build_args.insert(build_args.end(), programs.begin(), programs.end());
    run(std::move(build_args), options);
}

Json publish_release(const fs::path& support, const fs::path& source, const fs::path& build,
                     const InstallSettings& settings, bool prepared) {
    const auto manifest = build / "installed-files.json";
    Strings args{support, "stage4-install", "--source", source, "--manifest-out", manifest, "--scheme", settings.web_scheme};
    if (prepared) {
        args.emplace_back("--prepared");
    }
    if (settings.hub_home) {
        args.insert(args.end(), {"--hub-home", *settings.hub_home});
    }
    const auto& web = settings.web;
    args.insert(args.end(), {settings.node.string(), build.string(), web.port, web.domain, web.bind_ipv4, web.fullchain, web.private_key});
    CommandOptions options;
    options.umask = 0022;
    run(std::move(args), options);
    return read_json(read_file(manifest));
}

void prepare_stage4_release(const fs::path& source, const fs::path& build, const fs::path& node_directory) {
    CommandOptions options;
    options.cwd = source / "webadmin";
    options.path = (node_directory / "bin").string() + ":/usr/bin:/bin";
    options.umask = 0022;
    const auto npm = (node_directory / "bin/npm").string();
    run({npm, "ci", "--no-audit", "--no-fund"}, options);
    for (const auto& script : stage4_webadmin_build_scripts(source)) {
        run({npm, "run", script}, options);
    }
    const auto node = node_directory / "bin/node";
    validate_stage4_release_files(source, build, planned_manifest(source, node));
}

} // namespace dc24h::installer
