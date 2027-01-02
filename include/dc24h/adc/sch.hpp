#pragma once

#include "dc24h/adc/parser.hpp"
#include "dc24h/adc/identity_hash.hpp"
#include "dc24h/search/core.hpp"
#include "dc24h/search/filters.hpp"

namespace dc24h::adc {
// Local decoded payload bound, including two-byte field names and unknown fields.
inline constexpr std::size_t max_sch_bytes = 4096;
inline constexpr std::size_t max_base_sch_extensions = 20;
enum class SchError {
    invalid_message, invalid_type, field_limit, duplicate_field, invalid_text,
    invalid_extension, invalid_integer, invalid_size, invalid_file_type,
    invalid_token, invalid_hash, invalid_features, no_criteria,
    unsupported_hash_query // Legacy projection error; TTH is supported as of alpha-0.5.4.
};
// Owns both the original checked ADC fields (including unknown fields and numeric
// spellings) and their typed interpretation. A moved-from request cannot be projected.
class SchRequest final {
public:
    SchRequest(const SchRequest&) = default;
    SchRequest(SchRequest&& other) noexcept;
    SchRequest& operator=(SchRequest other) noexcept;
    [[nodiscard]] const Message& message() const noexcept { return message_; }
    [[nodiscard]] const search::QueryData& criteria() const noexcept { return criteria_; }
    [[nodiscard]] const search::Selection& selection() const noexcept { return selection_; }
    [[nodiscard]] bool grouped_extensions() const noexcept { return grouped_extensions_; }
    [[nodiscard]] const std::optional<TigerDigest>& root() const noexcept { return criteria_.tth; }
    // Preserve TR and every other known criterion in both projections.
    [[nodiscard]] std::variant<search::Query, search::QueryError, SchError> to_core_query() const;
    [[nodiscard]] std::variant<search::Filter, search::QueryError, SchError> to_filter() const;
private:
    friend class SearchRouter;
    friend std::variant<SchRequest, SchError> validate_sch(const Message& message);
    friend std::variant<SchRequest, ParseError, SchError> parse_sch(std::string_view body);
    SchRequest(Message message, search::QueryData criteria, search::Selection selection, bool grouped_extensions)
        : message_(std::move(message)), criteria_(std::move(criteria)), selection_(std::move(selection)),
          grouped_extensions_(grouped_extensions) {}
    Message message_;
    search::QueryData criteria_;
    search::Selection selection_;
    bool grouped_extensions_{};
};
using SchParseResult = std::variant<SchRequest, ParseError, SchError>;
// Hub-side B/F/D/E profile. Body excludes LF; syntax errors retain ParseError.
// Typed validation is separate from session/source authorization and routing.
[[nodiscard]] SchParseResult parse_sch(std::string_view body);
// Also checks hand-built Message objects against the shared wire encoding rules.
// no_criteria means no recognized search criterion (including token-only input).
[[nodiscard]] std::variant<SchRequest, SchError> validate_sch(const Message& message);
} // namespace dc24h::adc
