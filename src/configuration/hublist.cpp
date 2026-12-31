#include "internal.hpp"

namespace dc24h::configuration {
using namespace detail;

Hublist::Hublist(const Settings& settings) : filename_(settings.hublist_file) {
    auto current = editable() ? load_ini(filename_, true).hublist : settings.hublist;
    hublist::validate(current);
    current_ = std::make_shared<const hublist::Settings>(std::move(current));
}

std::shared_ptr<const hublist::Settings> Hublist::get() const noexcept { return std::atomic_load(&current_); }

void Hublist::update(hublist::Settings settings) {
    edit([&](auto& current) { current = std::move(settings); });
}

void Hublist::edit(const std::function<void(hublist::Settings&)>& change) {
    if (!editable()) { throw std::invalid_argument("Hublist settings are read-only"); }
    std::lock_guard lock(write_mutex_);
    const auto previous = get();
    auto settings = *previous;
    change(settings);
    hublist::validate(settings);
    if (*previous == settings) { return; }
    const auto bytes = hublist::ini(settings);
    auto updated = std::make_shared<const hublist::Settings>(std::move(settings));
    try { persist_live_file(filename_, bytes); }
    catch (const WriteOutcomeUnknown&) {
        std::atomic_store(&current_, std::move(updated));
        throw;
    }
    std::atomic_store(&current_, std::move(updated));
}

void reload_hub_files(const Settings& settings, HubProfile& profile, Hublist& hublist) {
    const auto& profile_file = settings.hub_profile_file.empty() ? settings.hub_name_file : settings.hub_profile_file;
    if (profile_file != profile.filename_ || settings.hublist_file != hublist.filename_ ||
        profile.full_profile_ != !settings.hub_profile_file.empty() ||
        profile.language_directory_ != settings.hub_language_directory) {
        throw ReloadRequiresRestart();
    }
    std::scoped_lock lock(profile.write_mutex_, hublist.write_mutex_);
    auto proposed_profile = load_initial_profile(settings, profile.default_language_);
    const Hublist proposed_hublist(settings);
    const auto previous_profile = profile.get();
    if (proposed_profile.language_pack && previous_profile->language_pack &&
        *proposed_profile.language_pack == *previous_profile->language_pack) {
        proposed_profile.language_pack = previous_profile->language_pack;
    }
    HubProfile::assign_user_limit_revision(proposed_profile, *previous_profile);
    if (*previous_profile != proposed_profile) {
        std::atomic_store(&profile.current_, std::make_shared<const hub::Profile>(std::move(proposed_profile)));
    }
    if (*hublist.get() != *proposed_hublist.get()) { std::atomic_store(&hublist.current_, proposed_hublist.get()); }
}

} // namespace dc24h::configuration
