#include "dc24h/search/features.hpp"
#include "dc24h/adc/feature_code.hpp"

namespace dc24h::search {
std::optional<FeatureCode> FeatureCode::parse(std::string_view name) noexcept {
    if (!adc::valid_feature_code(name)) { return {}; }
    std::uint32_t value = 0;
    for (const char ch : name) {
        value = (value << 8U) | static_cast<unsigned char>(ch);
    }
    return FeatureCode(value);
}
std::variant<FeatureFilter, FeatureError> FeatureFilter::create(const Selection& selection) {
    if (selection.required_features.size() > max_selectors ||
        selection.excluded_features.size() > max_selectors - selection.required_features.size()) {
        return FeatureError::too_many;
    }
    if (selection.required_features.empty() && selection.excluded_features.empty()) { return FeatureFilter(nullptr); }
    std::array<std::optional<FeatureCode>, max_selectors> rules{};
    std::size_t count = 0;
    const auto required = selection.required_features.size();
    for (const auto* names : {&selection.required_features, &selection.excluded_features}) {
        for (const auto& name : *names) {
            const auto code = FeatureCode::parse(name);
            if (!code) { return FeatureError::invalid_name; }
            for (std::size_t i = 0; i < count; ++i) {
                if (rules[i] == code) {
                    return i < required && count >= required ? FeatureError::conflict : FeatureError::duplicate;
                }
            }
            rules[count++] = code;
        }
    }
    // Validate before copying any untrusted local strings. No state is published
    // if the single owning Selection copy fails.
    return FeatureFilter(std::make_shared<const Data>(Data{selection, rules, required, count}));
}
const Selection& FeatureFilter::selection() const noexcept {
    static const Selection empty;
    return data_ ? data_->selection : empty;
}
bool FeatureFilter::matches(std::span<const std::string> advertised) const noexcept {
    if (!data_) { return true; }
    const auto required = data_->required;
    if (advertised.size() < required) { return false; }
    std::uint64_t found = 0;
    for (const auto& name : advertised) {
        const auto code = FeatureCode::parse(name);
        if (!code) { continue; } // An unrelated label cannot satisfy a selector.
        for (std::size_t i = 0; i < data_->count; ++i) {
            if (data_->rules[i] != code) { continue; }
            if (i >= required) { return false; }
            found |= std::uint64_t{1} << i;
            break;
        }
    }
    return found == (std::uint64_t{1} << required) - 1;
}
} // namespace dc24h::search
