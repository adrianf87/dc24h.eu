#pragma once

namespace dc24h::logging { enum class Level; }

namespace dc24h::windows {
enum class DiagnosticEvent { starting, ready, stopped, failed, moderation_failure };

// Fixed lifecycle diagnostics only. Never accepts exception text, configuration
// values, peer information, chat or protocol data.
void diagnostic(logging::Level threshold, DiagnosticEvent event) noexcept;
} // namespace dc24h::windows
