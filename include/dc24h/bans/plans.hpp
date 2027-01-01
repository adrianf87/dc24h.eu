#pragma once

#include "dc24h/bans/repository.hpp"

namespace dc24h::bans {

struct Plan {
    std::uint64_t id{}, actor{}, revision{};
    std::string operation_id;
    Kind kind{};
    std::string subject, reason, state;
    Timestamp issued_at{}, proposal_until{};
    std::optional<Timestamp> starts_at, ends_at;
    std::optional<std::uint64_t> duration, reviewer, result;
    bool requires_approval{};
};

class Plans {
public:
    explicit Plans(database::Connection& connection) : connection_(connection) {}
    [[nodiscard]] std::vector<Plan> list(std::uint64_t before);
    [[nodiscard]] Plan submit(const accounts::StoredAccount& actor, std::string_view key, const Proposal& proposal,
        std::optional<Timestamp> start, std::optional<std::uint64_t> duration, Timestamp now);
    [[nodiscard]] Plan decide(const accounts::StoredAccount& actor, std::uint64_t id, std::uint64_t revision,
        std::string_view decision, Timestamp now);
    [[nodiscard]] bool approval_enabled();
    void set_approval(const accounts::StoredAccount& actor, bool enabled);
    // Returns false if another SQL session owns the workflow lock.
    bool activate_due(Timestamp now);
private:
    [[nodiscard]] std::optional<Plan> find(std::uint64_t id);
    [[nodiscard]] std::optional<Plan> reconcile(const Plan& plan, RequestKey key);
    [[nodiscard]] Plan settle(Plan plan, std::string_view state, std::optional<std::uint64_t> result = {});
    [[nodiscard]] Plan activate(Plan plan, Timestamp now);
    database::Connection& connection_;
};

} // namespace dc24h::bans
