#include "web_install.hpp"

#include "dc24h/text/public_text.hpp"
#include "install_upgrade.hpp"
#include "recovery.hpp"
#include "release.hpp"
#include "stage4.hpp"
#include "support.hpp"
#include "web_database.hpp"

#include <chrono>
#include <grp.h>
#include <iostream>
#include <map>
#include <memory>
#include <thread>

namespace dc24h::installer {
namespace {
using namespace std::chrono_literals;

constexpr auto migration_directory = "/opt/dc24h/database/stage4";

bool preserves_accounts(const Json& form) {
    return form.at("action") == "upgrade" && form.at("database_mode") != "fresh";
}

std::optional<EndpointCertificate> requested_certificate(const Json& form, const std::string& target, const std::string& domain) {
    const auto directory = form.at(target + "_certificate_directory").get<std::string>();
    const auto mode = form.at(target + "_certificate_mode").get<std::string>();
    if (mode == "letsencrypt") {
        return certificate_from(directory.empty() ? fs::path(certbot_live) / domain : fs::path(directory), domain, mode);
    }
    if (mode == "custom") {
        require(!directory.empty(), "Podaj katalog własnego certyfikatu i klucza TLS");
        return certificate_from(directory, domain, mode);
    }
    if (!directory.empty()) {
        return certificate_from(directory, domain, fs::path(directory).parent_path() == certbot_live ? "letsencrypt" : "custom");
    }
    return std::nullopt;
}

void generate_certificate(const EndpointCertificate& certificate, const InstallPaths& paths, const std::string& domain) {
    if (!paths.ssl.empty() && certificate.chain.lexically_relative(paths.ssl / "hub/staged") == "fullchain.pem") {
        ensure_directory(paths.ssl, 0700);
        ensure_directory(paths.ssl / "hub", 0700);
    }
    ensure_directory(certificate.chain.parent_path(), 0700);
    const WorkDirectory temporary("/var/tmp", "dc24h-adcs-tls-");
    const auto chain = temporary.path / "fullchain.pem";
    const auto key = temporary.path / "privkey.pem";
    const auto request_config = temporary.path / "request.cnf";
    // OpenSSL 1.1 appends -addext to the distribution's v3_ca defaults.
    publish(request_config, "[req]\ndistinguished_name = subject\n[subject]\n");
    CommandOptions options;
    options.quiet = true;
    run({"openssl", "req", "-config", request_config, "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "365",
        "-subj", "/CN=" + domain,
        "-addext", "subjectAltName=DNS:" + domain, "-addext", "basicConstraints=critical,CA:FALSE",
        "-addext", "extendedKeyUsage=serverAuth", "-out", chain, "-keyout", key}, options);
    check_web_certificate({chain, key, false}, domain);
    publish(certificate.chain, read_file(chain), 0644, 0, 0, true);
    publish(certificate.key, read_file(key), 0600, 0, 0, true);
}

struct UnitState {
    bool active;
    bool enabled;
};

struct ServiceState {
    bool apache;
    std::map<std::string, UnitState> units;
};

ServiceState previous_services() {
    ServiceState result{exists_entry(apache_enabled), {}};
    for (const auto& unit : managed_units()) {
        const auto state = '\n' + capture({"systemctl", "show", "--property=ActiveState,UnitFileState", unit});
        result.units.emplace(unit, UnitState{state.find("\nActiveState=active\n") != state.npos,
            state.find("\nUnitFileState=enabled\n") != state.npos});
    }
    return result;
}

Json service_observation(const ServiceState& state) {
    Json units = Json::object();
    for (const auto& [unit, properties] : state.units) {
        units[unit] = {{"active", properties.active}, {"enabled", properties.enabled}};
    }
    return {{"apache_site_enabled", state.apache}, {"units", std::move(units)}};
}

bool unlink_site() {
    if (!exists_entry(apache_enabled)) {
        return false;
    }
    run({"a2dissite", apache_site.stem()});
    return true;
}

void stop_services(const ServiceState& state) {
    Strings args{"systemctl", "stop"};
    for (const auto& [unit, properties] : state.units) {
        if (properties.active) {
            args.push_back(unit);
        }
    }
    if (args.size() > 2) {
        run(std::move(args));
    }
}

void restart_services(const ServiceState& state, bool reload_site) {
    if (state.apache) {
        run({"a2ensite", apache_site.stem()});
    }
    if (state.apache || reload_site) {
        configure_apache();
    }
    Strings active{"systemctl", "start"};
    Strings enabled{"systemctl", "enable"};
    for (const auto& [unit, properties] : state.units) {
        if (properties.active) {
            active.push_back(unit);
        }
        if (properties.enabled) {
            enabled.push_back(unit);
        }
    }
    if (active.size() > 2) {
        run(std::move(active));
    }
    if (enabled.size() > 2) {
        run(std::move(enabled));
    }
}

#include "web_install_release_deployment.inc"

} // namespace

void quiesce_activation(const Strings& units, const std::function<std::string(Strings)>& invoke) {
    // A failed start can leave queued jobs even if the command was interrupted.
    invoke(service_command("stop", units));
    for (const auto& unit : units) {
        const auto state = invoke({"systemctl", "show", "--property=ActiveState", "--value", "--", unit});
        if (trim(state) == "failed") {
            // Stopping a failed systemd unit does not clear its failed state.
            invoke({"systemctl", "reset-failed", "--", unit});
        }
    }
}

BrowserEndpoints browser_endpoints(const fs::path& source, const WebSetupSettings& web, const Json& form,
                                   const Json& installed) {
    const auto old = form.at("action") == "upgrade" ? installed.at("plan") : Json::object();
    const auto old_web = old.value("webadmin", Json::object());
    const auto old_hub = old.value("hub", Json::object());
    const auto web_domain = form.at("web_domain").get<std::string>();
    const auto hub_domain = form.at("hub_domain").get<std::string>();
    const InstallPaths paths(optional_string(form.at("hub_home")));
    const auto current = [&](const char* target, const std::string& domain) -> std::optional<EndpointCertificate> {
        if (!old.empty()) {
            if (const auto certificate = current_certificate(source, paths, target, domain)) {
                return check_web_certificate(*certificate, domain);
            }
        }
        return std::nullopt;
    };
    std::optional<EndpointCertificate> web_certificate;
    if (web.scheme == "https") {
        web_certificate = requested_certificate(form, "web", web_domain);
        if (!web_certificate) {
            web_certificate = current("webadmin", web_domain);
        }
        if (!web_certificate) {
            require(web.certificate.has_value(), "HTTPS wymaga certyfikatu");
            if (web_domain == web.domain) {
                web_certificate = web.certificate;
            } else if (old_web.value("domain", "") == web_domain && !old_web.value("fullchain", "").empty() &&
                       !old_web.value("private_key", "").empty()) {
                const fs::path chain(old_web.at("fullchain").get<std::string>());
                web_certificate = check_web_certificate({chain, old_web.at("private_key").get<std::string>(),
                    chain.parent_path().parent_path() == certbot_live}, web_domain);
            } else if (web.certificate_mode == "letsencrypt") {
                web_certificate = certificate_from(fs::path(certbot_live) / web_domain, web_domain, "letsencrypt");
            } else {
                web_certificate = check_web_certificate(*web.certificate, web_domain);
            }
        }
    }
    Endpoint web_endpoint{web_domain, web.bind, web.bind, web.port, web_certificate ? web_certificate->chain.string() : "",
                          web_certificate ? web_certificate->key.string() : ""};
    auto certificate = requested_certificate(form, "hub", hub_domain);
    if (!certificate) {
        certificate = current("hub", hub_domain);
    }
    if (!certificate) {
        if (hub_domain == web_domain && web_certificate) {
            certificate = web_certificate;
        } else if (old_hub.value("domain", "") == hub_domain) {
            certificate = check_web_certificate({old_hub.at("fullchain").get<std::string>(),
                old_hub.at("private_key").get<std::string>(), old_hub.value("public_trust", true)}, hub_domain);
        } else if (fs::is_regular_file(fs::path(certbot_live) / hub_domain / "fullchain.pem")) {
            certificate = certificate_from(fs::path(certbot_live) / hub_domain, hub_domain, "letsencrypt");
        }
    }
    const bool generate = !certificate;
    if (generate) {
        const auto tls = !paths.ssl.empty() && release_features(source).at("certificates") == true ?
            paths.ssl / "hub/staged" : paths.hub / "tls";
        certificate = EndpointCertificate{tls / "fullchain.pem", tls / "privkey.pem", false};
    }
    const auto adcs = old_hub.value("port", "1512");
    const auto adc = old_hub.value("adc_port", default_adc_port(web.port, adcs));
    HubEndpoint hub{{hub_domain, web.bind, web.bind, adcs, certificate->chain.string(), certificate->key.string()},
        adc, resolve_bind_ipv6("auto")};
    validate_listener_conflicts(web_endpoint, hub);
    return {std::move(web_endpoint), std::move(hub), *certificate, generate};
}

Json browser_result(const InstallSettings& settings, bool public_trust) {
    const auto& hub = settings.hub;
    auto adcs = "adcs://" + hub.domain + ':' + hub.port;
    if (!public_trust) {
        adcs += "/?kp=SHA256/" + certificate_pin(hub.fullchain);
    }
    return {{"state", "done"}, {"message", "Instalacja zakończona"},
            {"webadmin", origin(settings.web_scheme, settings.web.domain, settings.web.port)}, {"adcs", adcs},
            {"adc", hub.adc_port == "none" ? Json(nullptr) : Json("adc://" + hub.domain + ':' + hub.adc_port)}};
}

void run_web_install(const fs::path& source, const fs::path& support, const Strings& additional_sources,
                     const std::string& port) {
    require_install_host("Uruchom instalator jako root na Debianie lub Ubuntu z systemd");
    require(::isatty(STDIN_FILENO), "Uruchom instalator w terminalu, aby wybrać protokół i odbierać status");
    for (const auto* package : {"apache2", "mariadb-server", "mariadb-client"}) {
        require(package_installed(package), std::string("Brak wymaganego pakietu ") + package);
    }
    const InstallLock lock;
    install_packages(missing_packages(true));
    std::vector<fs::path> checkouts{source};
    for (const auto& directory : additional_sources) {
        checkouts.push_back(approved_checkout(directory));
    }
    std::map<std::string, std::pair<fs::path, Json>> releases;
    Json choices = Json::array();
    Json versions = Json::array();
    Json adc_password_versions = Json::array();
    for (const auto& checkout : checkouts) {
        const auto manifest = read_upgrade_manifest(checkout);
        const auto version = manifest.at("version").get<std::string>();
        require(releases.emplace(version, std::pair{checkout, manifest}).second, "Ta sama wersja występuje w kilku katalogach");
        choices.push_back({{"version", version}, {"source", checkout.string()}});
        versions.push_back(version);
        if (release_features(checkout).at("owner_adc_password") == true) {
            adc_password_versions.push_back(version);
        }
    }
    const auto web = web_terminal_settings();
    const auto saved = read_owned(installer_record);
    auto installed = saved ? read_json(*saved) : Json(nullptr);
    Json previous_domain;
    std::string hub_domain = web.domain;
    Json public_installation;
    if (saved) {
        validate_installation_record(installed);
        previous_domain = installed.at("plan").at("webadmin").at("domain");
        hub_domain = installed.at("plan").at("hub").at("domain").get<std::string>();
        public_installation = {{"plan", installed.at("plan")}};
    }
    const Json options{{"web_domain", web.domain}, {"hub_domain", hub_domain}, {"previous_web_domain", previous_domain},
        {"scheme", web.scheme}, {"can_upgrade", saved.has_value()}, {"versions", versions},
        {"adc_password_versions", adc_password_versions},
        {"hub_home_base", "/var/lib/dc24h.eu"}, {"default_hub_name", default_hub_label},
        {"max_hub_name_bytes", text::max_hub_name_bytes}};
    const Json context{{"domain", web.domain}, {"installed", public_installation}, {"releases", choices}};
    const WorkDirectory workspace("/run", "dc24h-setup-");
    const auto* group = ::getgrnam("www-data");
    require(group != nullptr, "Brak grupy Apache www-data");
    const auto gid = group->gr_gid;
    require(::chown(workspace.path.c_str(), 0, gid) == 0 && ::chmod(workspace.path.c_str(), 0750) == 0,
            "Nie można ustawić uprawnień katalogu instalatora WWW");
    const auto socket = workspace.path / "setup.sock";
    const auto token = private_token();
    SetupPortal portal(support, socket, source / "scripts/web-installer", token, options, context);
    require(::chown(socket.c_str(), 0, gid) == 0 && ::chmod(socket.c_str(), 0660) == 0,
            "Nie można ustawić uprawnień gniazda instalatora WWW");
    SetupApacheSite site(web, socket, port);
    try {
        portal.start(site.origin());
        std::cout << "Otwórz instalator " << site.origin() << "/\nKod instalatora " << token << std::endl;
        const auto form = portal.wait_for_form();
        const auto& [selected, manifest] = releases.at(form.at("release").get<std::string>());
        const WorkDirectory work("/var/tmp", "dc24h-deploy-");
        const auto result = deploy(support, portal, web, form, selected, manifest, installed, work.path);
        std::cout << "WebAdmin " << result.at("webadmin").get<std::string>() << "\nADCS "
                  << result.at("adcs").get<std::string>() << '\n';
        if (!result.at("adc").is_null()) {
            std::cout << "ADC " << result.at("adc").get<std::string>() << '\n';
        }
        std::cout << std::flush;
        portal.finish(result);
    } catch (const std::exception& error) {
        recover_from_interrupt();
        const auto* displayable = dynamic_cast<const upgrade::Error*>(&error);
        portal.finish({{"state", "failed"}, {"message", displayable ? error.what() :
            "Instalacja nie powiodła się. Szczegóły są w terminalu."}});
        throw;
    }
    site.close();
}

} // namespace dc24h::installer
