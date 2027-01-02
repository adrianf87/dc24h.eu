#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace dc24h::search {
inline constexpr std::size_t max_selectors = 32;
struct Selection {
    std::vector<std::string> required_features, excluded_features;
    friend bool operator==(const Selection&, const Selection&) = default;
};
// Exact ADC feature identifiers according to the shared ADC wire grammar.
class FeatureCode final {
public:
    [[nodiscard]] static std::optional<FeatureCode> parse(std::string_view name) noexcept;
    friend bool operator==(const FeatureCode&, const FeatureCode&) = default;
private:
    friend class FeatureFilter;
    explicit FeatureCode(std::uint32_t value) : value_(value) {}
    std::uint32_t value_;
};
enum class FeatureError { too_many, invalid_name, duplicate, conflict };
// Compiled once per plan, shared by preparation and dispatch. Public INF SU is
// supplied by the caller; negotiated SUP is deliberately not part of this API.
class FeatureFilter final {
public:
    FeatureFilter(const FeatureFilter&) noexcept = default;
    FeatureFilter& operator=(const FeatureFilter&) noexcept = default;
    [[nodiscard]] static std::variant<FeatureFilter, FeatureError> create(const Selection& selection);
    [[nodiscard]] const Selection& selection() const noexcept;
    [[nodiscard]] bool matches(std::span<const std::string> advertised) const noexcept;
    [[nodiscard]] bool disjoint_with(const FeatureFilter& other) const noexcept;
private:
    struct Rule {
        std::uint32_t code;
        std::uint32_t required_bit; // Zero denotes an excluded feature.
    };
    struct Data {
        Selection selection;
        std::array<Rule, max_selectors> rules;
        std::size_t required, count;
        std::uint32_t required_mask;
    };
    explicit FeatureFilter(std::shared_ptr<const Data> data) noexcept : data_(std::move(data)) {}
    std::shared_ptr<const Data> data_;
};
} // namespace dc24h::search
