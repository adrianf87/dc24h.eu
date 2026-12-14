#include "internal.hpp"

namespace dc24h::main_detail {

std::string safe_error(const std::exception& error) {
    const std::string_view message(error.what(), ::strnlen(error.what(), 256));
    if (dc24h::i18n::is_diagnostic(message)) { return std::string(message); }
    if (const auto* system = dynamic_cast<const std::system_error*>(&error)) {
        const auto operation = message.substr(0, message.find(": "));
        const auto code = system->code();
        if (code.category() == std::generic_category() || code.category() == std::system_category()) {
            std::string reason(dc24h::i18n::is_diagnostic(operation) ? operation : "Operating system failure");
            return reason + " (errno=" + std::to_string(code.value()) + ")";
        }
    }
    return unexpected_error;
}

void report_fatal_error(Language language, std::string_view prefix, std::string_view reason,
                        bool usage) noexcept {
    try {
        auto message = dc24h::i18n::translate(prefix, language) + dc24h::i18n::translate(reason, language);
        if (usage) { message += dc24h::i18n::translate(". Use dc24h --help.\n", language); }
        dc24h::logging::report_diagnostic(message);
    } catch (...) {
        dc24h::logging::report_diagnostic(language == Language::pl ? "Nieoczekiwany błąd procesu" : unexpected_error);
    }
}

void report_fatal_exception(Language language, std::string_view prefix, const std::exception& error,
                            bool usage) noexcept {
    try { report_fatal_error(language, prefix, safe_error(error), usage); }
    catch (...) { report_fatal_error(language, prefix, unexpected_error, usage); }
}

} // namespace dc24h::main_detail
