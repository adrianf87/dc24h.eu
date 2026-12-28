#pragma once

#include <cstdint>
#include <initializer_list>
#include <string_view>
#include <variant>

namespace dc24h::logging {
enum class JsonCategory { hub, adc, admin, api };

struct JsonField {
    std::string_view name;
    std::variant<std::string_view, std::uint64_t> value;

    JsonField(std::string_view key, std::string_view text) noexcept : name(key), value(text) {}
    JsonField(std::string_view key, std::uint64_t number) noexcept : name(key), value(number) {}
};

// The protocol only emits structured events. Platform sinks own storage and I/O.
class EventSink {
public:
    virtual ~EventSink() = default;
    [[nodiscard]] virtual bool connection_json_enabled() const noexcept = 0;
    virtual void event_json(JsonCategory category, std::string_view event,
                            std::initializer_list<JsonField> fields = {}) noexcept = 0;
};
} // namespace dc24h::logging
