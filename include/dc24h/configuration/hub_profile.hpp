#pragma once

#include "dc24h/hub/profile.hpp"

#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace dc24h::configuration {
struct Settings;
class Hublist;

// The API worker and the reactor share an immutable profile.
class HubProfile final {
public:
    explicit HubProfile(const Settings& settings, std::string_view default_language = hub::default_language);
    [[nodiscard]] std::shared_ptr<const hub::Profile> get() const noexcept;
    [[nodiscard]] bool editable() const noexcept { return !filename_.empty(); }
    [[nodiscard]] bool profile_editable() const noexcept { return full_profile_; }
    [[nodiscard]] std::vector<std::string> language_codes() const;
    void set_language(std::string_view code, std::string_view expected = {});
    std::shared_ptr<const hub::Profile> set_role_welcome(accounts::Role role, std::string_view message,
                                                         std::string_view expected);
    std::shared_ptr<const hub::Profile> set_message_action(std::string_view command,
        std::optional<hub::MessageAction> rule, std::string_view expected, bool create = false);
    std::shared_ptr<const hub::Profile> set_message_action_paused(std::string_view command, bool paused,
        std::string_view expected);
    std::shared_ptr<const hub::Profile> copy_message_action(std::string_view source, std::string_view command,
        std::string_view expected);
    std::shared_ptr<const hub::Profile> reload_message_action_source(std::string_view command, std::string_view expected);
    [[nodiscard]] hub::MessageActionSource inspect_message_action(hub::MessageAction rule) const;
    void update(hub::Profile profile);
    std::shared_ptr<const hub::Profile> edit(const std::function<void(hub::Profile&)>& change);
private:
    friend void reload_hub_files(const Settings&, HubProfile&, Hublist&);
    std::shared_ptr<const hub::Profile> edit_message_actions(std::string_view expected,
        const std::function<void(hub::MessageActions&)>& change);
    static void assign_user_limit_revision(hub::Profile& next, const hub::Profile& previous);
    static void assign_message_action_generations(hub::Profile& next, const hub::Profile& previous);
    std::string filename_;
    std::string language_directory_;
    std::string default_language_;
    bool full_profile_{};
    std::mutex write_mutex_;
    std::string file_bytes_;
    std::shared_ptr<const hub::Profile> current_;
};
}
