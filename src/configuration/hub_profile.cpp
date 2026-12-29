#include "internal.hpp"

#include <limits>

namespace dc24h::configuration {
using namespace detail;

HubProfile::HubProfile(const Settings& settings, std::string_view default_language)
    : filename_(settings.hub_profile_file.empty() ? settings.hub_name_file : settings.hub_profile_file),
      language_directory_(settings.hub_language_directory),
      default_language_(default_language),
      full_profile_(!settings.hub_profile_file.empty()),
      current_(std::make_shared<const hub::Profile>(load_initial_profile(settings, default_language_))) {}

std::shared_ptr<const hub::Profile> HubProfile::get() const noexcept { return std::atomic_load(&current_); }

void HubProfile::assign_user_limit_revision(hub::Profile& next, const hub::Profile& previous) {
    next.user_limit_revision = previous.user_limit_revision;
    if (next.user_capacity != previous.user_capacity) {
        if (next.user_limit_revision == std::numeric_limits<std::uint64_t>::max()) {
            throw std::overflow_error("User limit revision exhausted");
        }
        ++next.user_limit_revision;
    }
}

std::vector<std::string> HubProfile::language_codes() const {
    std::vector<std::string> codes{std::string(hub::default_language)};
    if (language_directory_.empty()) { return codes; }
    std::error_code error;
    for (fs::directory_iterator item(file_path(language_directory_), error), end; !error && item != end; item.increment(error)) {
        const auto code = path_text_utf8(item->path().filename());
        if (code == hub::default_language || !hub::valid_language_code(code)) { continue; }
        try {
            (void)load_hub_language(language_directory_, code);
            codes.push_back(code);
        } catch (const std::invalid_argument&) { continue; }
    }
    std::sort(codes.begin() + 1, codes.end());
    return codes;
}

void HubProfile::set_language(std::string_view code, std::string_view expected) {
    if (!profile_editable()) { throw std::invalid_argument("Hub language is read-only"); }
    edit([&](auto& profile) {
        if (!expected.empty() && expected != profile.language_code()) { throw StaleReview(); }
        try { profile.language_pack = load_hub_language(language_directory_, code); }
        catch (const std::invalid_argument&) {
            if (code != hub::default_language) { throw; }
            profile.language_pack.reset();
        }
        profile.saved_language = code;
    });
}

void HubProfile::update(hub::Profile profile) {
    edit([&](auto& current) { current = std::move(profile); });
}

std::shared_ptr<const hub::Profile> HubProfile::edit(const std::function<void(hub::Profile&)>& change) {
    if (!editable()) { throw std::invalid_argument("Hub profile is read-only"); }
    std::lock_guard lock(write_mutex_);
    const auto previous = get();
    auto profile = *previous;
    change(profile);
    if (!hub::valid_profile(profile)) { throw std::invalid_argument("Invalid hub profile update"); }
    if (!full_profile_ && (profile.description != previous->description || profile.topic != previous->topic ||
        profile.bot_nickname != previous->bot_nickname || profile.bot_description != previous->bot_description ||
        profile.share_limits != previous->share_limits || profile.user_capacity != previous->user_capacity ||
        profile.default_send_user_info != previous->default_send_user_info ||
        profile.saved_send_user_info != previous->saved_send_user_info ||
        profile.saved_language != previous->saved_language || profile.language_pack != previous->language_pack)) {
        throw std::invalid_argument("Only the hub name is editable");
    }
    assign_user_limit_revision(profile, *previous);
    auto updated = std::make_shared<const hub::Profile>(std::move(profile));
    auto bytes = full_profile_ ? "name=" + updated->name + "\ndescription=" + updated->description +
        "\ntopic=" + updated->topic + "\nbot_nickname=" + updated->bot_nickname +
        "\nbot_description=" + updated->bot_description + '\n' : updated->name + '\n';
    if (full_profile_) {
        if (const auto saved = updated->saved_send_user_info) {
            bytes += *saved ? "send_user_info=1\n" : "send_user_info=0\n";
        }
        if (updated->saved_language) { bytes += "language=" + *updated->saved_language + '\n'; }
        for (const auto& setting : users::share_settings()) {
            bytes.append("users.").append(setting.key()).append("=").append(std::to_string(setting.value(updated->share_limits))).append("\n");
        }
        if (updated->user_capacity) {
            for (const auto& key : users::user_capacity_keys()) {
                if (const auto saved = key.limit(*updated->user_capacity).saved) {
                    bytes.append("users.").append(key.name()).append("=").append(std::to_string(*saved)).append("\n");
                }
            }
        }
    }
    try { persist_live_file(filename_, bytes); }
    catch (const WriteOutcomeUnknown&) {
        std::atomic_store(&current_, std::move(updated));
        throw;
    }
    std::atomic_store(&current_, updated);
    return updated;
}

} // namespace dc24h::configuration
