#include "storage.hpp"

namespace dc24h::configuration {
using namespace detail;

namespace {
std::shared_ptr<const hub::LanguagePack> load_hub_language(const std::string& directory, std::string_view code) {
    if (!hub::valid_language_code(code)) { throw std::invalid_argument("Invalid hub language code"); }
    const bool english = code == hub::default_language;
    const auto folder = fs::path(directory) / code;
    std::error_code error;
    if (directory.empty() || !fs::is_directory(fs::symlink_status(folder, error))) {
        if (english) { return {}; }
        throw std::invalid_argument("Hub language pack is unavailable");
    }
    const auto bytes = read_file((folder / "messages.tsv").string(), english);
    if (english && bytes.empty()) { return {}; }
    std::string_view remaining(bytes);
    if (remaining.starts_with("\xEF\xBB\xBF")) { remaining.remove_prefix(3); }
    auto pack = std::make_shared<hub::LanguagePack>();
    pack->code = code;
    while (!remaining.empty()) {
        const auto end = remaining.find('\n');
        auto line = remaining.substr(0, end);
        remaining.remove_prefix(end == std::string_view::npos ? remaining.size() : end + 1);
        if (line.ends_with('\r')) { line.remove_suffix(1); }
        if (line.empty() || line.starts_with('#')) { continue; }
        const auto delimiter = line.find('\t');
        if (delimiter == std::string_view::npos) { throw std::invalid_argument("Invalid hub language entry"); }
        const auto source = line.substr(0, delimiter);
        const auto translation = line.substr(delimiter + 1);
        if (source.empty() || translation.empty() || source.size() > 512 || translation.size() > 512 ||
            !text::valid_public_text(source) || !text::valid_public_text(translation) ||
            !pack->messages.emplace(source, translation).second) {
            throw std::invalid_argument("Invalid or duplicate hub language entry");
        }
    }
    if (!english && pack->messages.empty()) { throw std::invalid_argument("Empty hub language pack"); }
    return pack;
}
} // namespace

HubProfile::HubProfile(const Settings& settings)
    : filename_(settings.hub_profile_file.empty() ? settings.hub_name_file : settings.hub_profile_file),
      language_directory_(settings.hub_language_directory),
      full_profile_(!settings.hub_profile_file.empty()) {
    auto profile = settings.hub_profile;
    profile.user_capacity.emplace(settings.network.users);
    profile.user_capacity->global.configured_is_ceiling = settings.max_users_from_cli;
    if (full_profile_) {
        const auto bytes = read_file(filename_);
        std::string_view remaining(bytes);
        const auto field = [&](std::string_view prefix, bool last = false) {
            if (!remaining.starts_with(prefix)) { throw std::invalid_argument("Invalid saved hub profile"); }
            const auto end = remaining.find('\n');
            if (end == std::string_view::npos && !last) { throw std::invalid_argument("Incomplete saved hub profile"); }
            auto value = remaining.substr(prefix.size(), end == std::string_view::npos ? end : end - prefix.size());
            if (value.ends_with('\r')) { value.remove_suffix(1); }
            remaining.remove_prefix(end == std::string_view::npos ? remaining.size() : end + 1);
            return std::string(value);
        };
        profile.name = field("name=");
        profile.description = field("description=");
        profile.topic = field("topic=", true);
        if (remaining.starts_with("bot_nickname=")) {
            profile.bot_nickname = field("bot_nickname=");
            profile.bot_description = field("bot_description=", true);
        }
        if (remaining.starts_with("send_user_info=")) {
            profile.saved_send_user_info = send_user_info_value(field("send_user_info=", true));
        }
        if (remaining.starts_with("language=")) {
            auto code = field("language=", true);
            if (!hub::valid_language_code(code)) { throw std::invalid_argument("Invalid saved hub language code"); }
            profile.saved_language = std::move(code);
        }
        std::unordered_set<std::string_view> user_keys;
        while (!remaining.empty()) {
            const auto end = remaining.find('\n');
            const auto line = remaining.substr(0, end);
            remaining.remove_prefix(end == std::string_view::npos ? remaining.size() : end + 1);
            const auto equal = line.find('=');
            if (equal == std::string_view::npos || !line.starts_with("users.")) {
                throw std::invalid_argument("Unexpected content in saved hub profile");
            }
            const auto key = line.substr(6, equal - 6);
            if (!user_keys.insert(key).second) { throw std::invalid_argument("Duplicate saved user limit key"); }
            auto value = line.substr(equal + 1);
            if (value.ends_with('\r')) { value.remove_suffix(1); }
            if (const auto share = users::share_setting(key)) {
                share->set(profile.share_limits, users::parse_share_size(value));
            } else if (const auto capacity = users::user_capacity_key(key)) {
                capacity->set(*profile.user_capacity, capacity->parse(value));
            } else {
                throw std::invalid_argument("Invalid saved user limit key");
            }
        }
    } else if (editable()) {
        profile.name = read_file(filename_);
        if (profile.name.ends_with('\n')) {
            profile.name.pop_back();
            if (profile.name.ends_with('\r')) { profile.name.pop_back(); }
        }
    }
    if (!hub::valid_profile(profile)) { throw std::invalid_argument("Invalid saved hub profile"); }
    try { profile.language_pack = load_hub_language(language_directory_,
        profile.saved_language ? std::string_view(*profile.saved_language) : hub::default_language); }
    catch (const std::invalid_argument&) { profile.language_pack.reset(); }
    current_ = std::make_shared<const hub::Profile>(std::move(profile));
}

std::shared_ptr<const hub::Profile> HubProfile::get() const noexcept { return std::atomic_load(&current_); }

std::vector<std::string> HubProfile::language_codes() const {
    std::vector<std::string> codes{std::string(hub::default_language)};
    if (language_directory_.empty()) { return codes; }
    std::error_code error;
    for (fs::directory_iterator item(language_directory_, error), end; !error && item != end; item.increment(error)) {
        const auto code = item->path().filename().string();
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

void HubProfile::edit(const std::function<void(hub::Profile&)>& change) {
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

} // namespace dc24h::configuration
