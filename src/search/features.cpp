#include "dc24h/search/features.hpp"
#include "dc24h/adc/feature_code.hpp"

#include <algorithm>
#include <limits>

namespace dc24h::search {
namespace {
static_assert(max_selectors <= std::numeric_limits<std::uint32_t>::digits);

std::uint32_t encode_feature(std::string_view name) noexcept {
    std::uint32_t value = 0;
    for (const char ch : name) {
        value = (value << 8U) | static_cast<unsigned char>(ch);
    }
    return value;
}
} // namespace
std::optional<FeatureCode> FeatureCode::parse(std::string_view name) noexcept {
    if (!adc::valid_feature_code(name)) { return {}; }
    return FeatureCode(encode_feature(name));
}
std::variant<FeatureFilter, FeatureError> FeatureFilter::create(const Selection& selection) {
    if (selection.required_features.size() > max_selectors ||
        selection.excluded_features.size() > max_selectors - selection.required_features.size()) {
        return FeatureError::too_many;
    }
    if (selection.required_features.empty() && selection.excluded_features.empty()) { return FeatureFilter(nullptr); }
    std::array<Rule, max_selectors> rules{};
    std::size_t count = 0;
    std::uint32_t required_mask = 0;
    const auto required = selection.required_features.size();
    for (const auto* names : {&selection.required_features, &selection.excluded_features}) {
        for (const auto& name : *names) {
            const auto code = FeatureCode::parse(name);
            if (!code) { return FeatureError::invalid_name; }
            const auto checked = std::span(rules).first(count);
            const auto duplicate = std::ranges::find(checked, code->value_, &Rule::code);
            const bool is_required = count < required;
            if (duplicate != checked.end()) {
                return !is_required && duplicate->required_bit != 0 ? FeatureError::conflict : FeatureError::duplicate;
            }
            const auto bit = is_required ? std::uint32_t{1} << count : 0U;
            rules[count++] = {code->value_, bit};
            required_mask |= bit;
        }
    }
    std::ranges::sort(std::span(rules).first(count), {}, &Rule::code);
    // Validate before copying any untrusted local strings. No state is published
    // if the single owning Selection copy fails.
    return FeatureFilter(std::make_shared<const Data>(Data{selection, rules, required, count, required_mask}));
}
const Selection& FeatureFilter::selection() const noexcept {
    static const Selection empty;
    return data_ ? data_->selection : empty;
}
bool FeatureFilter::disjoint_with(const FeatureFilter& other) const noexcept {
    if (!data_ || !other.data_) { return false; }
    const auto left = std::span(data_->rules).first(data_->count);
    const auto right = std::span(other.data_->rules).first(other.data_->count);
    auto a = left.begin();
    auto b = right.begin();
    while (a != left.end() && b != right.end()) {
        if (a->code < b->code) { ++a; }
        else if (b->code < a->code) { ++b; }
        else {
            if ((a->required_bit == 0) != (b->required_bit == 0)) { return true; }
            ++a;
            ++b;
        }
    }
    return false;
}

bool FeatureFilter::matches(std::span<const std::string> advertised) const noexcept {
    if (!data_) { return true; }
    if (advertised.size() < data_->required) { return false; }
    const auto rules = std::span(data_->rules).first(data_->count);
    std::uint32_t found = 0;
    for (const auto& name : advertised) {
        // The compiled codes are valid four-byte identifiers, so malformed
        // labels cannot equal one of them.
        if (name.size() != 4) { continue; }
        const auto code = encode_feature(name);
        const auto rule = rules.size() <= 4 ? std::ranges::find(rules, code, &Rule::code) :
            std::ranges::lower_bound(rules, code, {}, &Rule::code);
        if (rule == rules.end() || rule->code != code) { continue; }
        if (rule->required_bit == 0) { return false; }
        found |= rule->required_bit;
    }
    return found == data_->required_mask;
}
} // namespace dc24h::search
