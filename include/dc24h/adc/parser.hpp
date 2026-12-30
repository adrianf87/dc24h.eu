#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace dc24h::adc {

// Application limits, not limits imposed by the ADC specification. LF is excluded.
inline constexpr std::size_t max_frame_bytes = 16384;
inline constexpr std::size_t max_parameters = 128;
inline constexpr std::size_t max_feature_selectors = 128;

enum class MessageType : char {
    broadcast = 'B', client = 'C', direct = 'D', echo = 'E',
    feature = 'F', hub = 'H', info = 'I', udp = 'U'
};

enum class Command { unknown, sta, sup, sid, inf, msg, sch, res, ctm, rcm, gpa, pas, qui, get, gfi, snd };
[[nodiscard]] Command recognize_command(std::string_view name) noexcept;

struct FeatureSelector {
    bool required;
    std::string name;
    friend bool operator==(const FeatureSelector&, const FeatureSelector&) = default;
};

struct NamedParameterView {
    std::string_view name;
    std::string_view value; // Empty means a bare field name, e.g. INF cancellation.
};
// Input is an already unescaped token. Views borrow its storage; no allocation.
[[nodiscard]] std::optional<NamedParameterView> parse_named_parameter(std::string_view token) noexcept;
// Decimal signed 64-bit ADC integer: optional '-', digits, no '+' or whitespace.
[[nodiscard]] std::optional<std::int64_t> parse_integer(std::string_view token) noexcept;

struct Message {
    MessageType type;
    std::string command; // Unknown extension commands retain their original name.
    Command kind;
    std::optional<std::string> source; // SID, or CID for U
    std::optional<std::string> target;
    std::vector<FeatureSelector> features;
    // Unescaped values, in wire order. Named fields remain intact (e.g. "NIalice").
    std::vector<std::string> parameters;
    // Known BASE commands: leading positional count; remaining tokens are named.
    // SUP is variadic/all positional. Unknown commands keep an opaque layout.
    std::optional<std::size_t> positional_count{};
    friend bool operator==(const Message&, const Message&) = default;
};

// Clear the PID and password proof in an owned input message after dispatch.
// The message, when present, must outlive the guard.
class PrivateParameterGuard final {
public:
    explicit PrivateParameterGuard(Message* message) noexcept : message_(message) {}
    ~PrivateParameterGuard();
    PrivateParameterGuard(const PrivateParameterGuard&) = delete;
    PrivateParameterGuard& operator=(const PrivateParameterGuard&) = delete;
    void release() noexcept { message_ = nullptr; }
private:
    Message* message_;
};

struct KeepAlive {
    friend bool operator==(KeepAlive, KeepAlive) = default;
};
enum class ParseError {
    frame_too_long, too_many_parameters, invalid_utf8, non_normalized_text,
    control_character, invalid_header, invalid_separator, invalid_escape,
    invalid_sid, invalid_cid, invalid_features, truncated_frame,
    missing_parameters, invalid_named_parameter, invalid_support,
    invalid_status_code, invalid_integer, invalid_transfer_type, too_many_features
};
[[nodiscard]] std::string_view parse_error_name(ParseError error) noexcept;
using ParseResult = std::variant<KeepAlive, Message, ParseError>;

// Exactly one frame body WITHOUT the terminating LF. Empty body is a keepalive.
// Validates line and BASE argument syntax, not field meaning, state or authorization.
[[nodiscard]] ParseResult parse_line(std::string_view body);

// One decoder per TCP stream; confined to its owner's thread. No retained messages.
class StreamDecoder final {
public:
    StreamDecoder() = default;
    ~StreamDecoder();
    StreamDecoder(const StreamDecoder&) = delete;
    StreamDecoder& operator=(const StreamDecoder&) = delete;

    using Sink = std::function<void(ParseResult)>;
    // Synchronous ordered delivery. Sink must not reenter the decoder. If it
    // throws, the reported frame boundary is committed and delivery stops for
    // this chunk. An unterminated oversize frame remains in discard mode.
    void feed(std::string_view bytes, const Sink& sink);
    // Feed one span up to, but excluding, its LF. A true terminated flag
    // consumes that LF. Oversize frames produce one error and discard through LF.
    [[nodiscard]] std::optional<ParseResult> feed_part(std::string_view body, bool terminated);
    // Call on EOF: reports a partial frame once, resets and permits reuse.
    [[nodiscard]] std::optional<ParseError> finish() noexcept;
    // Includes oversized frames being discarded through their next LF.
    [[nodiscard]] bool in_progress() const noexcept { return discarding_ || !buffer_.empty(); }
    [[nodiscard]] bool discarding() const noexcept { return discarding_; }
    [[nodiscard]] std::size_t buffered_bytes() const noexcept { return buffer_.size(); }
private:
    void append(std::string_view body);
    void clear_buffer() noexcept;
    std::string buffer_;
    bool discarding_{false};
};

} // namespace dc24h::adc
