#include "internal.hpp"

namespace dc24h::main_detail {

int run_database_command(const dc24h::configuration::CommandLine& parsed, Language language,
    dc24h::core::ShutdownController& shutdown) {
    try {
        if (!parsed.verify_database_backup.empty()) {
            shutdown.phase("Database archive verification");
            const auto report = dc24h::database::verify_backup(parsed.verify_database_backup);
            std::cout << dc24h::i18n::translate("Database backup verified schema=", language) << report.schema_version
                      << " bytes=" << report.bytes << " rows=" << report.application_rows << '\n';
            return std::cout.flush() ? EXIT_SUCCESS : EXIT_FAILURE;
        }
        shutdown.phase("MariaDB command");
        auto options = parsed.settings.database;
        options.shutdown = shutdown.termination();
        options.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(options.timeout);
        dc24h::database::Connection database(options);
        if (parsed.migrate_database) {
            const auto applied = dc24h::database::migrate(database);
            std::cout << dc24h::i18n::translate("Database migrations applied=", language) << applied << '\n';
        } else if (!parsed.backup_database.empty()) {
            const auto report = dc24h::database::backup(database, parsed.backup_database);
            std::cout << dc24h::i18n::translate("Database backup written bytes=", language) << report.bytes << '\n';
        } else if (!parsed.restore_database.empty()) {
            const auto report = dc24h::database::restore(database, parsed.restore_database);
            std::cout << dc24h::i18n::translate("Database backup restored rows=", language) << report.rows << '\n';
        } else if (parsed.database_status) {
            const auto status = dc24h::database::inspect_migrations(database);
            std::cout << dc24h::i18n::translate("Database schema version=", language) << status.current_version
                      << " latest=" << status.latest_version << " pending=" << status.pending
                      << " dirty=" << (status.dirty ? "yes" : "no") << '\n';
            return status.dirty ? EXIT_FAILURE : EXIT_SUCCESS;
        } else {
            database.ping();
            std::cout << dc24h::i18n::translate("Database connection OK\n", language);
        }
        return EXIT_SUCCESS;
    } catch (const dc24h::database::Error& error) {
        if (error.outcome_unknown()) {
            dc24h::logging::report_diagnostic(dc24h::i18n::translate(
                "Database write outcome unknown; inspect storage before retrying", language));
            return 3;
        }
        report_fatal_exception(language, {}, error);
        return EXIT_FAILURE;
    } catch (const std::exception& error) {
        report_fatal_exception(language, {}, error);
        return EXIT_FAILURE;
    }
}

} // namespace dc24h::main_detail
