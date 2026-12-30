#pragma once
#include "dc24h/database/database.hpp"
#include <cstdint>
#include <exception>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace dc24h::audit {
inline constexpr std::size_t page_size = 16;
enum class ErrorKind { invalid_input, schema, invalid_record };
class Error final : public std::exception {
public:
    explicit Error(ErrorKind kind) noexcept : kind_(kind) {}
    [[nodiscard]] ErrorKind kind() const noexcept { return kind_; }
    [[nodiscard]] const char* what() const noexcept override;
private:
    ErrorKind kind_;
};
// Fixed successful maintenance facts. No password, proof, nickname or reason text.
struct Event {
    std::uint64_t id{};
    std::int64_t occurred_at{};
    std::string action;
    std::uint64_t actor_id{};
    std::string target_kind;
    std::uint64_t target_id{};
    std::string outcome{"succeeded"};
    friend bool operator==(const Event&, const Event&) = default;
};
struct Page {
    std::vector<Event> events;
    std::optional<std::uint64_t> next_after;
};
struct KickDetails {
    std::string source, instance, operation, category, reason, note;
    std::string target_kind{}, target_subject{}, rule_version{}, rule_reference{};
    std::string operation_kind{}, operation_reference{};
    friend bool operator==(const KickDetails&, const KickDetails&) = default;
};
struct KickEvent {
    std::uint64_t id{}, actor{}, target{};
    std::int64_t occurred_at{};
    std::string outcome, result;
    std::optional<std::int64_t> resolved_at;
    KickDetails details;
};
struct KickQuery {
    std::uint64_t before{}, actor{};
    std::int64_t since{}, until{};
    std::string_view outcome, source, category;
};
struct KickPage {
    std::vector<KickEvent> events;
    std::optional<std::uint64_t> next_before;
};
[[nodiscard]] bool known_action(std::string_view action) noexcept;
// Append-only history. Reads and schema checks refuse an open transaction.
// append_in_transaction must run on the same transaction as the change it records.
class Repository final {
public:
    explicit Repository(database::Connection& connection) noexcept : connection_(connection) {}
    void require_schema();
    void append_in_transaction(std::string_view action, std::uint64_t actor, std::string_view target_kind,
        std::uint64_t target, std::int64_t occurred_at);
    // Durable intent precedes a filesystem mutation. A crash leaves a
    // 'started' entry, never a misleading successful record.
    [[nodiscard]] std::uint64_t begin_configuration(std::string_view action, std::uint64_t actor,
        std::int64_t occurred_at);
    void finish_configuration(std::uint64_t event_id, std::uint64_t actor, bool succeeded);
    // Append an intent before any systemd operation; a crash or ambiguous
    // result intentionally retains the 'started' row for manual recovery.
    [[nodiscard]] std::uint64_t begin_service(std::string_view action, std::uint64_t actor, std::int64_t occurred_at);
    void finish_service(std::uint64_t event_id, std::uint64_t actor, bool succeeded);
    // Durable intent before changing a live lifetime; unresolved intents remain started.
    [[nodiscard]] std::uint64_t begin_kick(std::uint64_t actor,std::uint64_t target,std::int64_t occurred_at);
    void finish_kick(std::uint64_t event_id,std::uint64_t actor,bool succeeded);
    // Returns the existing operation (and false) on a replay.
    [[nodiscard]] std::pair<KickEvent, bool> begin_kick(std::uint64_t actor, std::uint64_t target,
        std::int64_t occurred_at, const KickDetails& details);
    void finish_kick(std::uint64_t event, std::uint64_t actor, std::string_view result, std::int64_t resolved_at);
    [[nodiscard]] std::optional<KickEvent> kick(std::uint64_t event);
    [[nodiscard]] std::optional<KickEvent> kick_operation(std::uint64_t actor, std::string_view operation);
    [[nodiscard]] std::optional<std::string> batch_binding(std::uint64_t actor, std::string_view batch);
    [[nodiscard]] KickPage kicks(const KickQuery& query);
    [[nodiscard]] Page list(std::uint64_t after);
private:
    void require_kick_schema();
    [[nodiscard]] std::uint64_t insert_kick(std::uint64_t actor, std::uint64_t target, std::int64_t occurred_at);
    database::Connection& connection_;
};
} // namespace dc24h::audit
