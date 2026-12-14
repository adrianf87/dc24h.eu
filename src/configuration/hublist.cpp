#include "storage.hpp"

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
    LockedConfig storage(filename_);
    const auto current = storage.primary();
    storage.check_primary(current.state);
    try { storage.persist_primary(bytes, current.state.st_mode); }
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
    const HubProfile proposed_profile(settings);
    const Hublist proposed_hublist(settings);
    if (*profile.get() != *proposed_profile.get()) { std::atomic_store(&profile.current_, proposed_profile.get()); }
    if (*hublist.get() != *proposed_hublist.get()) { std::atomic_store(&hublist.current_, proposed_hublist.get()); }
}

} // namespace dc24h::configuration
