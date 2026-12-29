#pragma once

#include "dc24h/hub/profile.hpp"
#include "dc24h/hublist/settings.hpp"

#include <functional>
#include <memory>
#include <thread>

namespace dc24h::hublist {
struct RegistrationAttempt {
    std::string target;
    std::string_view outcome;
};
struct RegistrationStatus {
    std::shared_ptr<const Settings> settings;
    std::int64_t attempted_at{};
    std::vector<RegistrationAttempt> attempts;
};

// DNS, TLS and provider responses run on one worker. The hub reactor only
// supplies an immutable profile and a copy of aggregated public statistics.
class Registrar final {
public:
    using ReadSettings = std::function<std::shared_ptr<const Settings>()>;
    using ReadProfile = std::function<std::shared_ptr<const hub::Profile>()>;
    using ReadStatistics = std::function<std::optional<Statistics>(const std::shared_ptr<const Settings>&)>;
    using ReportAttempt = std::function<void(std::size_t, std::string_view)>;
    Registrar(ReadSettings settings, ReadProfile profile, ReadStatistics statistics,
        std::function<bool()> ready, ReportAttempt report = {});
    void request_stop() noexcept { worker_.request_stop(); }
    [[nodiscard]] std::shared_ptr<const RegistrationStatus> status() const noexcept;
private:
    std::shared_ptr<const RegistrationStatus> status_;
    std::jthread worker_;
};
}
