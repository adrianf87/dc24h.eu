#include "dc24h/adc/serializer.hpp"
#include "dc24h/adc/feature_code.hpp"
#include "dc24h/text/nfc.hpp"
#include "wire_syntax.hpp"

namespace dc24h::adc {
namespace {
std::optional<SerializeError> encode(const Message& message, std::string* line) {
    if (!wire::command_name(message.command) || recognize_command(message.command) != message.kind ||
        message.parameters.size() > max_parameters || message.features.size() > max_feature_selectors) {
        return SerializeError::invalid_message;
    }
    const auto type = message.type;
    if (!wire::valid_type(type) || wire::with_source(type) != message.source.has_value() ||
        wire::with_target(type) != message.target.has_value() ||
        (type == MessageType::feature ? message.features.empty() : !message.features.empty())) {
        return SerializeError::invalid_message;
    }
    const char prefix = static_cast<char>(type);
    std::size_t body_bytes = 0;
    // Count the same fragments in validation and emission mode. LF is separate.
    auto raw = [&](std::string_view value) {
        if (value.size() > max_frame_bytes - body_bytes) { return false; }
        body_bytes += value.size();
        if (line) { line->append(value); }
        return true;
    };
    (void)raw(std::string_view(&prefix, 1));
    (void)raw(message.command);
    if (message.source) {
        if (message.source->size() >= max_frame_bytes - body_bytes) { return SerializeError::frame_too_long; }
        if (!(type == MessageType::udp ? wire::cid(*message.source) : wire::sid(*message.source))) {
            return SerializeError::invalid_message;
        }
        (void)raw(" ");
        (void)raw(*message.source);
    }
    if (message.target) {
        if (!wire::sid(*message.target)) { return SerializeError::invalid_message; }
        if (!raw(" ") || !raw(*message.target)) { return SerializeError::frame_too_long; }
    }
    if (!message.features.empty()) {
        if (!raw(" ")) { return SerializeError::frame_too_long; }
        for (const auto& feature : message.features) {
            if (!valid_feature_code(feature.name)) { return SerializeError::invalid_message; }
            if (!raw(feature.required ? "+" : "-") || !raw(feature.name)) { return SerializeError::frame_too_long; }
        }
    }
    for (const auto& parameter : message.parameters) {
        if (parameter.empty()) { return SerializeError::invalid_message; }
        if (parameter.size() >= max_frame_bytes - body_bytes) { return SerializeError::frame_too_long; }
        (void)raw(" ");
        const auto value = std::string_view(parameter);
        std::size_t start = 0;
        bool ascii = true;
        for (std::size_t i = 0; i < value.size(); ++i) {
            const auto c = static_cast<unsigned char>(value[i]);
            std::string_view escaped;
            switch (c) {
            case ' ': escaped = "\\s"; break;
            case '\n': escaped = "\\n"; break;
            case '\\': escaped = "\\\\"; break;
            default:
                if (wire::control(c)) { return SerializeError::invalid_message; }
                ascii &= c < 0x80;
                continue;
            }
            if (!raw(value.substr(start, i - start)) || !raw(escaped)) {
                return SerializeError::frame_too_long;
            }
            start = i + 1;
        }
        if (!raw(value.substr(start))) { return SerializeError::frame_too_long; }
        if (!ascii && text::check_nfc(value) != text::NfcCheck::valid) {
            return SerializeError::invalid_message;
        }
    }
    std::optional<std::size_t> positional;
    if (wire::validate_arguments(message.kind, message.parameters, positional) ||
        (message.positional_count && positional != message.positional_count)) {
        return SerializeError::invalid_message;
    }
    return std::nullopt;
}
} // namespace

std::optional<SerializeError> wire::validate_encoding(const Message& message) {
    return encode(message, nullptr);
}

std::variant<std::string, SerializeError> serialize(const Message& message) {
    std::string line;
    if (const auto error = encode(message, &line)) { return *error; }
    line += '\n';
    return line;
}
} // namespace dc24h::adc
