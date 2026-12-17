#include "certificates.hpp"
#include "hub_config.hpp"
#include "support.hpp"
#include "release.hpp"
#include "recovery.hpp"
#include "stage4.hpp"
#include "web_setup.hpp"
#include "web_form.hpp"
#include "web_database.hpp"

#include "dc24h/text/public_text.hpp"

#include <charconv>
#include <iostream>
#include <optional>
#include <unistd.h>

namespace {
using nlohmann::json;
using namespace dc24h::installer;

template <typename Number>
Number id(std::string_view value) {
    Number result{};
    const auto parsed = std::from_chars(value.data(), value.data() + value.size(), result);
    if (parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size() || result == 0) {
        throw std::invalid_argument("Invalid service account identity");
    }
    return result;
}

json certificate_command(std::string_view operation, const json& args) {
    if (operation == "certificate-lineage") {
        return CertificateStore({}).lineage_path(args.at(0).get<std::string>()).string();
    }
    const CertificateStore store(args.at(0).get<std::string>());
    if (operation == "certificate-domains") {
        return store.domains();
    }
    if (operation == "certificate-selection") {
        return store.selection(args.at(1).get<std::string>(), args.at(2));
    }
    if (operation == "certificate-import") {
        store.import_files(args.at(1).get<std::string>(), args.at(2).get<std::string>(), args.at(3).get<std::string>(),
                           args.at(4).get<std::string>(), args.at(5).get<std::string>());
        return nullptr;
    }
    if (operation == "certificate-save-domains") {
        store.save_domains(args.at(1));
        return nullptr;
    }
    throw std::invalid_argument("Unknown certificate operation");
}

json execute(std::string_view operation, const json& args) {
    if (operation == "valid-hub-name") {
        return dc24h::text::valid_hub_name(args.at(0).get<std::string>());
    }
    if (operation == "default-hub-name") {
        return default_hub_name(args.at(0).get<std::string>());
    }
    if (operation == "default-hub-home") {
        return default_hub_home(args.at(0).get<std::string>());
    }
    if (operation == "valid-hub-home") {
        return valid_hub_home(args.at(0).get<std::string>());
    }
    if (operation == "render-hub-config") {
        return render_hub_config(args.at(0));
    }
    if (operation == "install-paths") {
        return install_paths(args.at(0).is_null() ? std::nullopt
                                               : std::optional(args.at(0).get<std::string>()));
    }
    if (operation == "check-home") {
        check_home(args.at(0).get<std::string>(), args.at(1).get<bool>());
        return nullptr;
    }
    if (operation == "planned-manifest") {
        return planned_manifest(args.at(0).get<std::string>(), args.at(1).get<std::string>());
    }
    if (operation == "release-metadata") {
        return release_metadata(args.at(0).get<std::string>());
    }
    if (operation == "read-upgrade-manifest") {
        return read_upgrade_manifest(args.at(0).get<std::string>());
    }
    if (operation == "require-upgrade-path") {
        require_upgrade_path(args.at(0), args.at(1));
        return nullptr;
    }
    if (operation == "approved-checkout") {
        return approved_checkout(args.at(0).get<std::string>()).string();
    }
    if (operation.starts_with("recovery-")) {
        return recovery_operation(operation, args);
    }
    if (operation == "web-form") {
        return web_form(args.at(0), args.at(1));
    }
    if (operation == "web-database") {
        return web_database(args);
    }
    if (operation == "shipped-procedures") {
        return shipped_procedures(args.at(0).get<std::string>(), args.at(1));
    }
    if (operation == "release-features") {
        return release_features(args.at(0).get<std::string>());
    }
    if (operation == "release-services") {
        return release_services(args.at(0).get<std::string>());
    }
    if (operation == "webadmin-ready") {
        return webadmin_ready();
    }
    return certificate_command(operation, args);
}
} // namespace

int main(int argc, char** argv) {
    try {
        if (argc == 2 && std::string_view(argv[1]) == "web-setup") {
            return web_setup();
        }
        if (argc >= 2 && std::string_view(argv[1]) == "upgrade-manifest") {
            return upgrade_manifest_command(std::span(argv + 2, static_cast<std::size_t>(argc - 2)));
        }
        if (argc >= 2 && std::string_view(argv[1]) == "stage4-install") {
            return stage4_install(std::span(argv + 2, static_cast<std::size_t>(argc - 2)));
        }
        if (argc == 5 && std::string_view(argv[1]) == "serve-certificates" && ::geteuid() == 0) {
            serve_certificates(CertificateStore(argv[2]), id<uid_t>(argv[3]), id<gid_t>(argv[4]));
            return 0;
        }
        if (argc != 2) {
            throw std::invalid_argument("Usage: dc24h-install-support OPERATION < arguments.json");
        }
        const auto args = json::parse(std::cin);
        if (!args.is_array()) {
            throw std::invalid_argument("Expected installer arguments as a JSON array");
        }
        std::cout << execute(argv[1], args).dump() << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
