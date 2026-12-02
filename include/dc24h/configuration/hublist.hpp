#pragma once

#include "dc24h/hublist/settings.hpp"

#include <memory>

namespace dc24h::configuration {
struct Settings;

class Hublist final {
public:
    explicit Hublist(const Settings& settings);
    [[nodiscard]] std::shared_ptr<const hublist::Settings> get() const noexcept;
    [[nodiscard]] bool editable() const noexcept { return !filename_.empty(); }
    void update(hublist::Settings settings);
private:
    std::string filename_;
    std::shared_ptr<const hublist::Settings> current_;
};
}
