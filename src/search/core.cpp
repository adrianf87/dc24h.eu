#include "dc24h/search/core.hpp"

namespace dc24h::search {
namespace {
bool eligible(const users::Session& model, const FeatureFilter& features) noexcept {
    return model.ready() && model.user() && features.matches(model.user()->profile().data().features);
}
} // namespace
std::optional<Error> Core::validate_sender(users::SessionId sender, std::string_view source) const noexcept {
    const auto* model = sessions_.find(sender);
    if (!model) { return Error::missing_sender; }
    if (!model->ready() || !model->identity()) { return Error::sender_not_ready; }
    if (model->identity()->sid() != source) { return Error::wrong_source; }
    return {};
}
std::optional<users::SessionId> Core::resolve_target(std::string_view source) const noexcept {
    const auto* model = sessions_.by_sid(source);
    return model && model->ready() ? std::optional{model->id()} : std::nullopt;
}
std::optional<ReplyPaths> Core::reply_paths(users::SessionId owner) const noexcept {
    const auto* model = sessions_.find(owner);
    if (!model || !model->ready() || !model->user()) { return {}; }
    return search::reply_paths(model->user()->profile());
}
Preparation Core::prepare(users::SessionId sender, std::string_view source, const QueryData& data, const Selection& selection, const Audience& audience) const {
    if (const auto error = validate_sender(sender, source)) { return *error; }
    const auto criteria = check_criteria(sender, data, selection, audience);
    if (const auto* error = std::get_if<Error>(&criteria)) { return *error; }
    if (const auto* error = std::get_if<QueryError>(&criteria)) { return *error; }
    return make_plan(sender, source, std::get<CheckedCriteria>(criteria), audience);
}
std::variant<Core::CheckedCriteria, Error, QueryError> Core::check_criteria(
    users::SessionId sender, const QueryData& data, const Selection& selection, const Audience& audience) const {
    auto compiled = FeatureFilter::create(selection);
    if (std::holds_alternative<FeatureError>(compiled)) { return Error::invalid_selection; }
    const auto& features = std::get<FeatureFilter>(compiled);
    if ((audience.scope != Scope::broadcast && audience.scope != Scope::direct && audience.scope != Scope::echo) ||
        (audience.scope != Scope::broadcast) != audience.target.has_value()) { return Error::invalid_audience; }
    auto query = Query::create(data);
    if (const auto* error = std::get_if<QueryError>(&query)) { return *error; }
    const auto paths = reply_paths(sender);
    if (!paths) { return Error::sender_not_ready; }
    if (audience.target) {
        const auto* target = sessions_.find(*audience.target);
        if (!target || !eligible(*target, features)) { return Error::recipient_unavailable; }
    }
    return CheckedCriteria{std::get<Query>(query), features, *paths};
}
Plan Core::make_plan(users::SessionId sender, std::string_view source,
                     const CheckedCriteria& criteria, const Audience& audience) const {
    const auto& features = criteria.features;
    std::vector<users::SessionId> recipients;
    if (audience.target) {
        recipients.push_back(*audience.target);
        if (audience.scope == Scope::echo && sender != *audience.target && eligible(*sessions_.find(sender), features)) {
            recipients.push_back(sender);
        }
    } else if (features.selection().required_features.empty() && features.selection().excluded_features.empty()) {
        recipients = sessions_.ready_users();
    } else {
        const auto select = [&](const users::Session& model) { return eligible(model, features); };
        recipients = sessions_.ready_users(std::cref(select));
    }
    return Plan({domain_, sender, std::string(source), criteria.query, features,
                 std::move(recipients), criteria.paths, audience.target});
}
template<class IsActive>
DispatchReport Core::dispatch_recipients(const Plan plan, const Sink& sink, IsActive is_active) const {
    DispatchReport report;
    const auto& data = *plan.data_;
    if (data.target) {
        const auto* target = sessions_.find(*data.target);
        if (!target || !eligible(*target, data.features)) {
            report.unavailable = data.recipients.size();
            return report;
        }
    }
    for (std::size_t i = 0; i < data.recipients.size(); ++i) {
        if (validate_sender(data.sender, data.source) || !is_active()) {
            report.canceled = data.recipients.size() - i;
            break;
        }
        const auto recipient = data.recipients[i];
        const auto* model = sessions_.find(recipient);
        if (!model || !eligible(*model, data.features)) { ++report.unavailable; continue; }
        if (sink(recipient, plan)) { ++report.queued; }
        else { ++report.refused; }
    }
    return report;
}
std::variant<DispatchReport, Error> Core::dispatch(const Plan& plan, const Sink& sink) const {
    if (!owns(plan)) { return Error::foreign_plan; }
    if (const auto error = validate_sender(plan.sender(), plan.source())) { return *error; }
    if (!sink) { return Error::missing_sink; }
    return dispatch_recipients(plan, sink, [] { return true; });
}
StartResult Core::start(users::SessionId sender, std::string_view source, const QueryData& data,
                        users::TimePoint now, const Selection& selection, const Audience& audience) {
    if (const auto error = validate_sender(sender,source)) { return *error; }
    if (!data.token) { return TokenError::missing_token; }
    const auto checked = check_criteria(sender, data, selection, audience);
    if (const auto* error = std::get_if<Error>(&checked)) { return *error; }
    if (const auto* error = std::get_if<QueryError>(&checked)) { return *error; }
    const auto& criteria = std::get<CheckedCriteria>(checked);
    const auto& token = *criteria.query.data().token;
    const auto admission = tokens_.admit(sender, token, now);
    if (const auto* error = std::get_if<TokenError>(&admission)) { return *error; }
    // Build the snapshot after admission checks and publish only once it owns
    // all recipients. A failed allocation leaves the token generation unused.
    const auto plan = make_plan(sender, source, criteria, audience);
    auto handle = tokens_.insert(std::get<ActiveSearch>(admission), token);
    if (const auto* error = std::get_if<TokenError>(&handle)) { return *error; }
    return ActivePlan(plan, std::get<TokenHandle>(std::move(handle)));
}
std::variant<DispatchReport, Error, TokenError> Core::dispatch(const ActivePlan& search, const Sink& sink, users::TimePoint now) {
    const auto& plan = search.plan();
    if (!owns(plan)) { return Error::foreign_plan; }
    if (const auto error = validate_sender(plan.sender(), plan.source())) { return *error; }
    const auto handle = search.handle();
    if (!tokens_.active(handle, now)) { return TokenError::inactive_search; }
    if (!sink) { return Error::missing_sink; }
    return dispatch_recipients(plan, sink, [this, &handle] { return tokens_.registered(handle); });
}
bool Core::complete(const ActivePlan& search) noexcept {
    return owns(search.plan()) && tokens_.cancel(search.handle());
}
} // namespace dc24h::search
