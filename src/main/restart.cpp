#include "internal.hpp"

namespace dc24h::main_detail {

void finish_restart(const RestartAudit& record, bool succeeded, dc24h::logging::Logger* logger) {
    try {
        auto options = record.database;
        // The outcome write shares a short budget with establishing the connection.
        options.deadline = std::min(options.deadline,
            std::chrono::steady_clock::now() + std::chrono::seconds(1));
        dc24h::database::Connection database(options);
        dc24h::audit::Repository(database).finish_service(record.event, record.actor, succeeded);
    } catch (...) {
        if (logger) { logger->warning("Hub restart audit outcome unavailable"); }
        else { dc24h::logging::report_diagnostic("Hub restart audit outcome unavailable", true); }
    }
}

int run_hub(dc24h::configuration::Settings& settings, dc24h::core::ShutdownController& shutdown,
    int argc, char* argv[]) {
    const auto signal_result = [&] { return shutdown.signal() < 0 ? EXIT_FAILURE : EXIT_SUCCESS; };
    std::optional<dc24h::configuration::Settings> fallback;
    std::optional<RestartAudit> starting;
    for (;;) {
        if (shutdown.signal() != 0) {
            if (starting) {
                shutdown.phase("restart audit");
                finish_restart(*starting, false);
            }
            return signal_result();
        }
        std::optional<HubRestart> restart;
        bool startup_reached = false;
        int result = EXIT_FAILURE;
        try { result = serve_hub(settings, restart, starting, startup_reached, shutdown, argc, argv); }
        catch (const std::exception& error) {
            shutdown.begin_shutdown();
            if (shutdown.signal() > 0) { result = EXIT_SUCCESS; }
            else {
                report_fatal_exception(settings.logging.language, "Startup failure: ", error);
            }
        }
        if (starting && !startup_reached) {
            shutdown.phase("restart audit");
            finish_restart(*starting, false);
            if (shutdown.signal() == 0 && result == EXIT_FAILURE && fallback) {
                dc24h::logging::report_diagnostic("Hub restart failed. Restoring previous startup settings.", true);
                settings = std::move(*fallback);
                fallback.reset();
                starting.reset();
                shutdown.finish_cycle();
                continue;
            }
        }
        if (!restart) { return shutdown.signal() < 0 ? EXIT_FAILURE : result; }
        fallback.emplace(std::move(settings));
        settings = std::move(restart->settings);
        starting = std::move(restart->audit);
        shutdown.finish_cycle();
    }
}

} // namespace dc24h::main_detail
