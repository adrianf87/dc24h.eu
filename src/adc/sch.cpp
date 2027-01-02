#include "dc24h/adc/sch.hpp"
#include "dc24h/adc/sid.hpp"
#include "dc24h/text/public_text.hpp"
#include "wire_syntax.hpp"

#include <algorithm>
#include <array>
#include <utility>

namespace dc24h::adc {
namespace {
struct Decoded {
    search::QueryData criteria;
    search::Selection selection;
    bool grouped_extensions{};
};

// ADC-EXT SEGA enumerates the extensions in bit order.
constexpr std::array<std::string_view, 6> extension_groups{
    "ape flac m4a mid mp3 mpc ogg ra wav wma",
    "7z ace arj bz2 gz lha lzh rar tar tz z zip",
    "doc docx htm html nfo odf odp ods odt pdf ppt pptx rtf txt xls xlsx xml xps",
    "app bat cmd com dll exe jar msi ps1 vbs wsf",
    "bmp cdr eps gif ico img jpeg jpg png ps psd sfw tga tif webp",
    "3gp asf asx avi divx flv mkv mov mp4 mpeg mpg ogm pxp qt rm rmvb swf vob webm wmv"
};

std::string fold_extension(std::string_view value) {
    std::string result(value);
    for (auto& ch : result) {
        if (ch >= 'A' && ch <= 'Z') { ch = static_cast<char>(ch - 'A' + 'a'); }
    }
    return result;
}

bool valid_extension(std::string_view value) {
    return !value.empty() && value.size() <= search::max_extension_bytes && value.front() != '.' &&
           value.find_first_of("/\\ ") == value.npos && text::valid_public_text(value);
}

bool expand_groups(unsigned mask, const std::vector<std::string>& excluded, std::vector<std::string>& extensions) {
    std::vector<std::string_view> grouped;
    for (std::size_t index = 0; index < extension_groups.size(); ++index) {
        if ((mask & (1U << index)) == 0) { continue; }
        auto values = extension_groups[index];
        while (!values.empty()) {
            const auto space = values.find(' ');
            grouped.push_back(values.substr(0, space));
            values.remove_prefix(space == values.npos ? values.size() : space + 1);
        }
    }
    if (std::ranges::any_of(excluded, [&](std::string_view value) { return std::ranges::find(grouped, value) == grouped.end(); })) {
        return false;
    }
    for (auto& extension : extensions) { extension = fold_extension(extension); }
    for (const auto extension : grouped) { extensions.emplace_back(extension); }
    std::erase_if(extensions, [&](std::string_view value) { return std::ranges::find(excluded, value) != excluded.end(); });
    std::ranges::sort(extensions);
    const auto duplicate = std::ranges::unique(extensions);
    extensions.erase(duplicate.begin(), duplicate.end());
    return !extensions.empty() && extensions.size() <= search::max_extensions;
}

std::optional<SchError> preflight(const Message& message) noexcept {
    if (message.kind != Command::sch || message.command != "SCH" ||
        (message.positional_count && *message.positional_count != 0)) { return SchError::invalid_message; }
    if (message.type != MessageType::broadcast && message.type != MessageType::feature &&
        message.type != MessageType::direct && message.type != MessageType::echo) { return SchError::invalid_type; }
    const bool directed = message.type == MessageType::direct || message.type == MessageType::echo;
    if (!message.source || !Sid::parse(*message.source) || directed != message.target.has_value() ||
        (message.target && !Sid::parse(*message.target)) ||
        (message.type == MessageType::feature ? message.features.empty() : !message.features.empty())) {
        return SchError::invalid_message;
    }
    if (message.parameters.size() > max_parameters || message.features.size() > search::max_selectors) { return SchError::field_limit; }
    std::size_t bytes = 0;
    for (const auto& parameter : message.parameters) {
        if (parameter.size() > max_sch_bytes - bytes) { return SchError::field_limit; }
        bytes += parameter.size();
    }
    for (std::size_t i = 0; i < message.features.size(); ++i) {
        const auto& name = message.features[i].name;
        if (!search::FeatureCode::parse(name)) { return SchError::invalid_features; }
        for (std::size_t j = 0; j < i; ++j) {
            if (message.features[j].name == name) { return SchError::invalid_features; }
        }
    }
    return {};
}
std::variant<Decoded, SchError> decode(const Message& message) {
    Decoded result;
    auto& data = result.criteria;
    for (const auto& selector : message.features) {
        (selector.required ? result.selection.required_features : result.selection.excluded_features).push_back(selector.name);
    }
    std::array<bool, 6> seen{}; // GE, LE, EQ, TY, TO, TR are singular.
    unsigned groups = 0;
    std::vector<std::string> excluded_extensions;
    bool criterion = false;
    for (const auto& parameter : message.parameters) {
        const auto field = parse_named_parameter(parameter);
        if (!field) { return SchError::invalid_message; }
        const auto name = field->name, value = field->value;
        if (name == "AN" || name == "NO") {
            if (data.include.size() + data.exclude.size() == search::max_terms) { return SchError::field_limit; }
            if (value.empty() || value.size() > search::max_term_bytes ||
                std::all_of(value.begin(), value.end(), [](char c) { return c == ' '; }) || !text::valid_public_text(value)) {
                return SchError::invalid_text;
            }
            (name == "AN" ? data.include : data.exclude).emplace_back(value); criterion = true;
        } else if (name == "EX" || name == "RX") {
            if (data.extensions.size() + excluded_extensions.size() == search::max_extensions) { return SchError::field_limit; }
            if (!valid_extension(value)) { return SchError::invalid_extension; }
            if (name == "EX") { data.extensions.emplace_back(value); criterion = true; }
            else { excluded_extensions.push_back(fold_extension(value)); }
        } else if (name == "GR") {
            if (groups != 0) { return SchError::duplicate_field; }
            const auto value_mask = parse_integer(value);
            if (!value_mask || *value_mask <= 0 || *value_mask >= (1U << extension_groups.size())) { return SchError::invalid_integer; }
            groups = static_cast<unsigned>(*value_mask);
            criterion = true;
        } else {
            const std::array<std::string_view, 6> names{"GE","LE","EQ","TY","TO","TR"};
            const auto found = std::find(names.begin(), names.end(), name);
            if (found == names.end()) { continue; } // Unknown fields remain in the owning Message.
            const auto index = static_cast<std::size_t>(found-names.begin());
            if (seen[index]) { return SchError::duplicate_field; }
            seen[index] = true;
            if (index <= 3) {
                const auto number = parse_integer(value);
                if (!number || *number < 0) { return SchError::invalid_integer; }
                if (index == 0) { data.min_bytes = *number; }
                else if (index == 1) { data.max_bytes = *number; }
                else if (index == 2) { data.exact_bytes = *number; }
                else {
                    if (*number != 1 && *number != 2) { return SchError::invalid_file_type; }
                    data.type = *number == 1 ? search::ItemType::file : search::ItemType::directory;
                }
                criterion = true;
            } else if (index == 4) {
                if (value.empty() || value.size() > search::max_token_bytes || !text::valid_public_text(value)) { return SchError::invalid_token; }
                data.token = std::string(value);
            } else {
                data.tth = parse_tiger_base32(value);
                if (!data.tth) { return SchError::invalid_hash; }
                criterion = true;
            }
        }
    }
    const bool excludes_sega = std::ranges::find(result.selection.excluded_features, "SEGA") != result.selection.excluded_features.end();
    if (groups != 0) {
        if (excludes_sega) { return SchError::invalid_features; }
        if (!expand_groups(groups, excluded_extensions, data.extensions)) { return SchError::invalid_extension; }
        result.grouped_extensions = true;
    } else if (!excluded_extensions.empty()) {
        return SchError::invalid_extension;
    } else if (!excludes_sega && data.extensions.size() > max_base_sch_extensions) {
        return SchError::field_limit;
    }
    if ((data.min_bytes && data.max_bytes && *data.min_bytes > *data.max_bytes) ||
        (data.exact_bytes && data.min_bytes && *data.exact_bytes < *data.min_bytes) ||
        (data.exact_bytes && data.max_bytes && *data.exact_bytes > *data.max_bytes)) { return SchError::invalid_size; }
    if (!criterion) { return SchError::no_criteria; }
    return result;
}
} // namespace
SchRequest::SchRequest(SchRequest&& other) noexcept
    : message_(std::exchange(other.message_, Message{})),
      criteria_(std::exchange(other.criteria_, search::QueryData{})),
      selection_(std::exchange(other.selection_, search::Selection{})),
      grouped_extensions_(std::exchange(other.grouped_extensions_, false)) {}

SchRequest& SchRequest::operator=(SchRequest other) noexcept {
    // Replace the wire message and its interpretation only after a complete copy.
    message_ = std::move(other.message_);
    criteria_ = std::move(other.criteria_);
    selection_ = std::move(other.selection_);
    grouped_extensions_ = other.grouped_extensions_;
    return *this;
}

SchParseResult parse_sch(std::string_view body) {
    auto parsed = parse_line(body);
    if (const auto* error = std::get_if<ParseError>(&parsed)) { return *error; }
    auto* message = std::get_if<Message>(&parsed);
    if (!message) { return SchError::invalid_message; }
    if (const auto error = preflight(*message)) { return *error; }
    auto fields = decode(*message);
    if (const auto* error = std::get_if<SchError>(&fields)) { return *error; }
    auto& data = std::get<Decoded>(fields);
    return SchRequest(std::move(*message), std::move(data.criteria), std::move(data.selection), data.grouped_extensions);
}
std::variant<SchRequest, SchError> validate_sch(const Message& message) {
    if (const auto error = preflight(message)) { return *error; }
    if (wire::validate_encoding(message)) { return SchError::invalid_message; }
    auto fields = decode(message);
    if (const auto* error = std::get_if<SchError>(&fields)) { return *error; }
    auto& data = std::get<Decoded>(fields);
    return SchRequest(message, std::move(data.criteria), std::move(data.selection), data.grouped_extensions);
}
std::variant<search::Query, search::QueryError, SchError> SchRequest::to_core_query() const {
    if (message_.kind != Command::sch) { return SchError::invalid_message; }
    auto result = search::Query::create(criteria_);
    if (auto* query = std::get_if<search::Query>(&result)) { return std::move(*query); }
    return std::get<search::QueryError>(result);
}
std::variant<search::Filter, search::QueryError, SchError> SchRequest::to_filter() const {
    if (message_.kind != Command::sch) { return SchError::invalid_message; }
    auto result = search::Filter::create(criteria_);
    if (auto* filter = std::get_if<search::Filter>(&result)) { return std::move(*filter); }
    return std::get<search::QueryError>(result);
}
} // namespace dc24h::adc
