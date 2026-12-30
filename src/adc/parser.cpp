#include "dc24h/adc/parser.hpp"
#include "dc24h/adc/feature_code.hpp"
#include "dc24h/adc/status.hpp"
#include "dc24h/text/nfc.hpp"
#include "wire_syntax.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <utility>

namespace dc24h::adc {
namespace {
bool unescape(std::string_view value, std::string& result) {
    if (value.find('\\') == std::string_view::npos) {
        result.assign(value);
        return true;
    }
    result.reserve(value.size());
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (value[i] != '\\') { result.push_back(value[i]); continue; }
        if (++i == value.size()) { return false; }
        switch (value[i]) {
        case 's': result.push_back(' '); break;
        case 'n': result.push_back('\n'); break;
        case '\\': result.push_back('\\'); break;
        default: return false;
        }
    }
    return true;
}
} // namespace

PrivateParameterGuard::~PrivateParameterGuard() {
    if (!message_) { return; }
    if (message_->kind == Command::pas && !message_->parameters.empty()) {
        auto& proof = message_->parameters.front();
        OPENSSL_cleanse(proof.data(), proof.size());
    } else if (message_->kind == Command::inf) {
        for (auto& field : message_->parameters) {
            if (field.starts_with("PD") && field.size() > 2) {
                OPENSSL_cleanse(field.data() + 2, field.size() - 2);
            }
        }
    }
}

std::optional<ParseError> wire::validate_arguments(Command command, const std::vector<std::string>& values,
                                                   std::optional<std::size_t>& positional_count) {
    std::size_t positional = 0;
    switch (command) {
    case Command::unknown: return std::nullopt; // Extension layout cannot be inferred.
    case Command::sup:
        if (values.empty()) { return ParseError::missing_parameters; }
        for (const auto& value : values) {
            const auto token = std::string_view(value);
            if (token.size() != 6 || (token.substr(0, 2) != "AD" && token.substr(0, 2) != "RM") ||
                !valid_feature_code(token.substr(2))) { return ParseError::invalid_support; }
        }
        positional_count = values.size();
        return std::nullopt;
    case Command::sta: case Command::rcm: case Command::gfi: positional = 2; break;
    case Command::sid: case Command::msg: case Command::gpa:
    case Command::pas: case Command::qui: positional = 1; break;
    case Command::ctm: positional = 3; break;
    case Command::get: case Command::snd: positional = 4; break;
    case Command::inf: case Command::sch: case Command::res: break;
    }
    if (values.size() < positional) { return ParseError::missing_parameters; }
    if ((command == Command::sid || command == Command::qui) && !sid(values[0])) {
        return ParseError::invalid_sid;
    }
    if (command == Command::sta && !StatusCode::parse(values[0])) {
        return ParseError::invalid_status_code;
    }
    if (command == Command::ctm && !parse_integer(values[1])) { return ParseError::invalid_integer; }
    if (command == Command::get || command == Command::gfi || command == Command::snd) {
        if (values[0].empty() || !std::all_of(values[0].begin(), values[0].end(), [](char c) {
            return alnum(c) || (c >= 'a' && c <= 'z');
        })) { return ParseError::invalid_transfer_type; }
        if (command != Command::gfi && (!parse_integer(values[2]) || !parse_integer(values[3]))) {
            return ParseError::invalid_integer;
        }
    }
    for (std::size_t i = positional; i < values.size(); ++i) {
        if (!parse_named_parameter(values[i])) { return ParseError::invalid_named_parameter; }
    }
    positional_count = positional;
    return std::nullopt;
}

std::optional<NamedParameterView> parse_named_parameter(std::string_view token) noexcept {
    if (token.size() < 2 || !wire::alpha(token[0]) || !wire::alnum(token[1])) { return std::nullopt; }
    return NamedParameterView{token.substr(0, 2), token.substr(2)};
}

std::optional<std::int64_t> parse_integer(std::string_view token) noexcept {
    if (token.empty()) { return std::nullopt; }
    std::int64_t value{};
    const auto [end, error] = std::from_chars(token.data(), token.data() + token.size(), value, 10);
    if (error != std::errc{} || end != token.data() + token.size()) { return std::nullopt; }
    return value;
}

Command recognize_command(std::string_view name) noexcept {
    constexpr std::array names{
        std::pair{"STA", Command::sta}, std::pair{"SUP", Command::sup},
        std::pair{"SID", Command::sid}, std::pair{"INF", Command::inf},
        std::pair{"MSG", Command::msg}, std::pair{"SCH", Command::sch},
        std::pair{"RES", Command::res}, std::pair{"CTM", Command::ctm},
        std::pair{"RCM", Command::rcm}, std::pair{"GPA", Command::gpa},
        std::pair{"PAS", Command::pas}, std::pair{"QUI", Command::qui},
        std::pair{"GET", Command::get}, std::pair{"GFI", Command::gfi},
        std::pair{"SND", Command::snd}
    };
    for (const auto& [text, kind] : names) { if (name == text) { return kind; } }
    return Command::unknown;
}

std::string_view parse_error_name(ParseError error) noexcept {
    switch (error) {
    case ParseError::frame_too_long: return "frame_too_long";
    case ParseError::too_many_parameters: return "too_many_parameters";
    case ParseError::invalid_utf8: return "invalid_utf8";
    case ParseError::non_normalized_text: return "non_normalized_text";
    case ParseError::control_character: return "control_character";
    case ParseError::invalid_header: return "invalid_header";
    case ParseError::invalid_separator: return "invalid_separator";
    case ParseError::invalid_escape: return "invalid_escape";
    case ParseError::invalid_sid: return "invalid_sid";
    case ParseError::invalid_cid: return "invalid_cid";
    case ParseError::invalid_features: return "invalid_features";
    case ParseError::truncated_frame: return "truncated_frame";
    case ParseError::missing_parameters: return "missing_parameters";
    case ParseError::invalid_named_parameter: return "invalid_named_parameter";
    case ParseError::invalid_support: return "invalid_support";
    case ParseError::invalid_status_code: return "invalid_status_code";
    case ParseError::invalid_integer: return "invalid_integer";
    case ParseError::invalid_transfer_type: return "invalid_transfer_type";
    case ParseError::too_many_features: return "too_many_features";
    }
    return {};
}

ParseResult parse_line(std::string_view body) {
    if (body.size() > max_frame_bytes) { return ParseError::frame_too_long; }
    if (body.empty()) { return KeepAlive{}; }
    bool ascii = true;
    for (const char character : body) {
        const auto byte = static_cast<unsigned char>(character);
        if (wire::control(byte)) { return ParseError::control_character; }
        ascii &= byte < 0x80;
    }
    const auto type = static_cast<MessageType>(body.front());
    if (body.size() < 4 || !wire::command_name(body.substr(1, 3)) || !wire::valid_type(type)) {
        return ParseError::invalid_header;
    }
    if (body.size() > 4 && body[4] != ' ') { return ParseError::invalid_header; }

    struct Token { std::size_t offset, size; };
    std::array<Token, max_parameters + 2> tokens;
    std::size_t count = 0;
    for (std::size_t offset = 4; offset < body.size();) {
        ++offset; // Consume the single separator before a nonempty token.
        const auto next = body.find(' ', offset);
        const auto end = next == std::string_view::npos ? body.size() : next;
        if (end == offset) { return ParseError::invalid_separator; }
        if (count == tokens.size()) { return ParseError::too_many_parameters; }
        tokens[count++] = {offset, end - offset};
        offset = end;
    }
    const auto token = [&](std::size_t index) {
        return body.substr(tokens[index].offset, tokens[index].size);
    };

    std::string_view source, target, selectors;
    std::size_t index = 0;
    if (wire::with_source(type)) {
        source = index < count ? token(index++) : std::string_view{};
        if (type == MessageType::udp) {
            if (!wire::cid(source)) { return ParseError::invalid_cid; }
        } else if (!wire::sid(source)) {
            return ParseError::invalid_sid;
        }
    }
    if (wire::with_target(type)) {
        if (index == count || !wire::sid(token(index))) { return ParseError::invalid_sid; }
        target = token(index++);
    }
    if (type == MessageType::feature) {
        if (index == count) { return ParseError::invalid_features; }
        selectors = token(index++);
        if (selectors.size() % 5 != 0) { return ParseError::invalid_features; }
        if (selectors.size() / 5 > max_feature_selectors) { return ParseError::too_many_features; }
        for (std::size_t i = 0; i < selectors.size(); i += 5) {
            if ((selectors[i] != '+' && selectors[i] != '-') || !valid_feature_code(selectors.substr(i + 1, 4))) {
                return ParseError::invalid_features;
            }
        }
    }
    if (count - index > max_parameters) { return ParseError::too_many_parameters; }
    Message result{type, std::string(body.substr(1, 3)), recognize_command(body.substr(1, 3)),
                   {}, {}, {}, {}, std::nullopt};
    PrivateParameterGuard private_parameters(&result);
    if (!source.empty()) { result.source.emplace(source); }
    if (!target.empty()) { result.target.emplace(target); }
    result.features.reserve(selectors.size() / 5);
    for (std::size_t i = 0; i < selectors.size(); i += 5) {
        result.features.push_back({selectors[i] == '+', std::string(selectors.substr(i + 1, 4))});
    }
    result.parameters.reserve(count - index);
    for (; index < count; ++index) {
        auto& value = result.parameters.emplace_back();
        if (!unescape(token(index), value)) { return ParseError::invalid_escape; }
        if (!ascii) {
            // Validate decoded text. The 's' and 'n' in escapes are wire
            // syntax and must never act as bases for Unicode composition.
            switch (text::check_nfc(value)) {
            case text::NfcCheck::valid: break;
            case text::NfcCheck::invalid_utf8: return ParseError::invalid_utf8;
            case text::NfcCheck::not_normalized: return ParseError::non_normalized_text;
            }
        }
    }
    if (const auto error = wire::validate_arguments(result.kind, result.parameters, result.positional_count)) {
        return *error;
    }
    private_parameters.release();
    return result;
}

StreamDecoder::~StreamDecoder() { clear_buffer(); }

void StreamDecoder::clear_buffer() noexcept {
    OPENSSL_cleanse(buffer_.data(), buffer_.size());
    buffer_.clear();
}

void StreamDecoder::append(std::string_view body) {
    if (body.size() <= buffer_.capacity() - buffer_.size()) {
        buffer_.append(body);
        return;
    }
    // Keep amortized growth without letting string reallocation release a
    // previous copy of a partial PID or password proof without wiping it.
    std::string expanded;
    const auto needed = buffer_.size() + body.size();
    const auto growth = std::min(max_frame_bytes, buffer_.capacity() * 2);
    expanded.reserve(std::max(needed, growth));
    expanded.append(buffer_);
    expanded.append(body);
    clear_buffer();
    buffer_.swap(expanded);
}

void StreamDecoder::feed(std::string_view bytes, const Sink& sink) {
    while (!bytes.empty()) {
        const auto lf = bytes.find('\n');
        const bool terminated = lf != std::string_view::npos;
        auto result = feed_part(bytes.substr(0, lf), terminated);
        if (result) { sink(std::move(*result)); }
        if (!terminated) { break; }
        bytes.remove_prefix(lf + 1);
    }
}

std::optional<ParseResult> StreamDecoder::feed_part(std::string_view body, bool terminated) {
    if (discarding_) {
        discarding_ = !terminated;
        return std::nullopt;
    }
    if (body.size() > max_frame_bytes - buffer_.size()) {
        clear_buffer();
        discarding_ = !terminated;
        return ParseError::frame_too_long;
    }
    if (!terminated) {
        if (!body.empty()) { append(body); }
        return std::nullopt;
    }
    if (buffer_.empty()) { return parse_line(body); }
    struct Reset {
        StreamDecoder& decoder;
        ~Reset() { decoder.clear_buffer(); }
    } reset{*this};
    if (!body.empty()) { append(body); }
    return parse_line(buffer_);
}

std::optional<ParseError> StreamDecoder::finish() noexcept {
    const bool partial = !buffer_.empty() && !discarding_;
    clear_buffer();
    discarding_ = false;
    return partial ? std::optional{ParseError::truncated_frame} : std::nullopt;
}

} // namespace dc24h::adc
