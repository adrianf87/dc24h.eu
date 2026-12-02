#pragma once

#include <memory>
#include <string>
#include <string_view>

namespace dc24h::configuration {
struct Settings;

// The API worker publishes a complete name once its dedicated file is updated.
// The status API and the ADC reactor read the same immutable name.
class HubName final {
public:
    explicit HubName(const Settings& settings);
    [[nodiscard]] std::shared_ptr<const std::string> get() const noexcept;
    [[nodiscard]] bool editable() const noexcept { return !filename_.empty(); }
    void rename(std::string_view name);
private:
    std::string filename_;
    std::shared_ptr<const std::string> current_;
};
}
