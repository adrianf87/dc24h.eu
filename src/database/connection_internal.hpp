#pragma once

#include "dc24h/database/database.hpp"

#include <chrono>

namespace dc24h::database::detail {
// A compound operation and all of its SQL calls share the earliest deadline.
class OperationBudget {
public:
    explicit OperationBudget(Connection& connection);
    ~OperationBudget();
    OperationBudget(const OperationBudget&) = delete;
    OperationBudget& operator=(const OperationBudget&) = delete;
private:
    friend struct Connection::Impl;
    friend class database::Transaction;
    using Clock = std::chrono::steady_clock;
    explicit OperationBudget(Connection::Impl& impl);
    Clock::time_point* deadline_{};
    Clock::time_point previous_{};
};
} // namespace dc24h::database::detail
