#include "deployment.hpp"
#include "install_upgrade.hpp"
#include "release.hpp"
#include "web_install.hpp"

#include <iostream>

namespace {
using namespace dc24h::installer;

constexpr auto usage = R"help(Usage: dc24h-install [--source DIRECTORY] [options]

Install or upgrade dc24h.eu on Debian or Ubuntu. The source defaults to the
current directory. With no mode selected, open the temporary browser installer.

  --terminal                       Prompt for a terminal installation
  --config FILE                    Use a private KEY=value configuration file
  --check-config                   Validate --config without deploying
  --reset-install                  Remove artifacts of an inactive aborted installation
  --release-source DIRECTORY       Offer an additional trusted checkout in the browser
  --setup-port PORT                Select the temporary Apache installer port

  --upgrade-plan                   Inspect the installed release and file changes
  --upgrade-prepare                Back up and rehearse the offline database upgrade
  --upgrade                        Apply the offline upgrade
  --upgrade-scratch-socket PATH    Socket of the isolated scratch MariaDB
  --confirm-upgrade                Confirm offline cutover
  --allow-legacy-inventory         Acknowledge a previous lockfile-only npm inventory
  --help                           Show this help
)help";

enum class Mode { none, terminal, check, plan, prepare, apply };

struct Arguments {
    Mode mode = Mode::none;
    fs::path source = ".";
    fs::path config;
    Strings additional_sources;
    std::string setup_port;
    std::string scratch_socket;
    bool reset = false;
    bool confirm_upgrade = false;
    bool allow_legacy = false;
};

Arguments parse_arguments(int argc, char** argv) {
    Arguments result;
    for (int index = 1; index < argc; ++index) {
        const std::string_view argument(argv[index]);
        const auto separator = argument.find('=');
        const auto name = argument.substr(0, separator);
        const auto value = [&] {
            std::string_view parameter;
            if (separator != argument.npos) {
                parameter = argument.substr(separator + 1);
            } else if (index + 1 < argc && !std::string_view(argv[index + 1]).starts_with("--")) {
                parameter = argv[++index];
            }
            require(!parameter.empty(), "Provide a value for " + std::string(name));
            return std::string(parameter);
        };
        const auto mode = [&](Mode selected) {
            require(result.mode == Mode::none, "Choose one installer mode");
            result.mode = selected;
        };
        if (name == "--source") {
            result.source = value();
        } else if (name == "--config") {
            result.config = value();
        } else if (name == "--release-source") {
            result.additional_sources.push_back(value());
        } else if (name == "--setup-port") {
            result.setup_port = value();
        } else if (name == "--upgrade-scratch-socket") {
            result.scratch_socket = value();
        } else if (argument == "--terminal") {
            mode(Mode::terminal);
        } else if (argument == "--check-config") {
            mode(Mode::check);
        } else if (argument == "--upgrade-plan") {
            mode(Mode::plan);
        } else if (argument == "--upgrade-prepare") {
            mode(Mode::prepare);
        } else if (argument == "--upgrade") {
            mode(Mode::apply);
        } else if (argument == "--reset-install") {
            result.reset = true;
        } else if (argument == "--confirm-upgrade") {
            result.confirm_upgrade = true;
        } else if (argument == "--allow-legacy-inventory") {
            result.allow_legacy = true;
        } else {
            throw dc24h::upgrade::Error("Unknown installer option");
        }
    }
    const auto browser = result.mode == Mode::none && result.config.empty() && !result.reset;
    require(browser || (result.additional_sources.empty() && result.setup_port.empty()),
            "--release-source and --setup-port are for the browser installer");
    require(result.setup_port.empty() || listener_port(result.setup_port), "Invalid --setup-port");
    const auto upgrading = result.mode == Mode::plan || result.mode == Mode::prepare || result.mode == Mode::apply;
    const auto upgrade_flags = !result.scratch_socket.empty() || result.confirm_upgrade || result.allow_legacy;
    if (result.mode == Mode::check) {
        require(!result.config.empty() && !result.reset && !upgrade_flags,
                "--check-config requires --config FILE and no reset/upgrade options");
    }
    if (upgrading) {
        require(!result.config.empty() && !result.reset, "Upgrade requires --config, without reset");
    } else {
        require(!upgrade_flags, "Upgrade options require an upgrade mode");
    }
    return result;
}

void check_configuration(const fs::path& source, const fs::path& config) {
    require_install_host("Run installer configuration checks as root.");
    const auto settings = load_install_settings(parse_config_file(config), detected_cpus());
    const InstallPaths paths(settings.hub_home);
    paths.check();
    validate_node(settings.node);
    std::cout << "Installer configuration valid for " << release_metadata(source).at("release_name").get<std::string>()
              << ".\n";
    if (settings.reset_install || settings.reset_database) {
        std::cout << "Warning: destructive reset requested by configuration; no reset was performed.\n";
    }
    std::cout << "No installation performed. TLS trust, listener availability, SQL and SMTP require separate checks.\n";
}

} // namespace

int main(int argc, char** argv) {
    using namespace dc24h::installer;
    for (int i = 1; i < argc; ++i) {
        if (std::string_view(argv[i]) == "--help" || std::string_view(argv[i]) == "-h") {
            std::cout << usage;
            return 0;
        }
    }
    try {
        const auto args = parse_arguments(argc, argv);
        const auto source = fs::canonical(args.source);
        const auto support = fs::canonical("/proc/self/exe").parent_path() / "dc24h-install-support";
        ::umask(0077);
        handle_install_signals();
        switch (args.mode) {
        case Mode::check:
            check_configuration(source, args.config);
            break;
        case Mode::plan:
        case Mode::prepare:
        case Mode::apply: {
            const auto mode = args.mode == Mode::plan ? UpgradeMode::plan :
                (args.mode == Mode::prepare ? UpgradeMode::prepare : UpgradeMode::apply);
            run_offline_upgrade(source, support, {mode, args.config, args.scratch_socket, args.confirm_upgrade, args.allow_legacy});
            break;
        }
        case Mode::terminal:
        case Mode::none:
            if (args.mode == Mode::terminal || !args.config.empty() || args.reset) {
                terminal_install(source, support, args.config, args.reset);
            } else {
                run_web_install(source, support, args.additional_sources, args.setup_port);
            }
            break;
        }
    } catch (const Json::exception&) {
        std::cerr << "Installation failed: invalid installer data\n";
        return 1;
    } catch (const std::exception& error) {
        std::cerr << "Installation failed: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
