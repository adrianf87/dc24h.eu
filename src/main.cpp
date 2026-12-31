#include "main/internal.hpp"

using namespace dc24h::main_detail;

int main(int argc, char* argv[]) try {
    // A TLS write after a peer closes must fail locally, not kill the process.
    if (std::signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
        report_fatal_error(Language::us, {}, "Cannot configure SIGPIPE handling");
        return EXIT_FAILURE;
    }
    dc24h::core::ShutdownController shutdown;
    const auto signal_result = [&] { return shutdown.signal() < 0 ? EXIT_FAILURE : EXIT_SUCCESS; };
    auto language = dc24h::configuration::argument_language(argc, argv);
    dc24h::configuration::CommandLine parsed;
    bool database_action = false;
    try {
        parsed = dc24h::configuration::parse_arguments(argc, argv);
        language = parsed.settings.logging.language;
        database_action = parsed.check_database || parsed.migrate_database || parsed.database_status ||
            !parsed.backup_database.empty() || !parsed.restore_database.empty() || !parsed.verify_database_backup.empty();
        if (!database_action && !parsed.show_help && !parsed.show_version && !parsed.show_configuration) {
            apply_hub_environment(parsed.settings);
        }
    } catch (const std::exception& error) {
        if (shutdown.signal() != 0) { return signal_result(); }
        report_fatal_exception(language, "Invalid arguments: ", error, true);
        return 2;
    }
    if (shutdown.signal() != 0) { return signal_result(); }

    if (parsed.show_help) {
        std::cout << dc24h::i18n::help(language);
        return EXIT_SUCCESS;
    }
    if (parsed.show_version) {
        std::cout << "dc24h.eu " << dc24h::release_name << " (" << dc24h::version << ")\n";
        return EXIT_SUCCESS;
    }
    if (parsed.show_configuration) {
        std::cout << dc24h::api::configuration_json(dc24h::configuration::public_settings(parsed.settings)) << '\n';
        return EXIT_SUCCESS;
    }
    if (parsed.check_only) {
        try {
            shutdown.phase("configuration check");
            verify_hub_files(parsed.settings, shutdown.termination());
            std::cout << dc24h::i18n::translate("Configuration OK (network ports not bound; log file not opened)\n", language);
            return EXIT_SUCCESS;
        } catch (const std::exception& error) {
            report_fatal_exception(language, "Configuration check failed: ", error);
            return 2;
        }
    }

    if (database_action) {
        return run_database_command(parsed, language, shutdown);
    }

    auto settings = std::move(parsed.settings);
    return run_hub(settings, shutdown, argc, argv);
} catch (const std::exception& error) {
    report_fatal_exception(Language::us, "Startup failure: ", error);
    return EXIT_FAILURE;
}
