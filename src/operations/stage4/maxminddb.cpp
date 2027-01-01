#include "maxminddb.hpp"

#include "maxmind_archive.hpp"
#include "maxmind_files.hpp"

#include <ctime>
#include <regex>
#include <set>

namespace dc24h::stage4::maxmind {
namespace {
namespace fs = std::filesystem;
using nlohmann::json;
using files::private_directory;
using files::replace_private_file;
using files::sync_directory;

const std::set<std::string_view> results{"updated", "up_to_date", "credentials_refused", "download_limited",
    "download_failed", "invalid_database", "storage_unavailable"};
constexpr auto interval = 6 * 60 * 60;

class Cancelled : public std::exception {};

fs::path selected_path(const fs::path& root) {
    if (!private_directory(root)) {
        return {};
    }
    const auto name = files::read_current(root);
    if (!name) { return {}; }
    if (!files::valid_generation_name(*name)) {
        throw std::runtime_error("Unsafe MaxMind generation");
    }
    return root / *name;
}

json catalog_status(const fs::path& root) {
    constexpr int maximum_attempts = 3;
    for (int attempt = 1;; ++attempt) {
        const auto current = selected_path(root);
        if (current.empty()) { return json::array(); }
        try {
            if (private_directory(current)) {
                json databases = json::array();
                for (const auto& edition : editions) {
                    const auto path = current / (std::string(edition.name) + ".mmdb");
                    // Report only complete sets. A missing edition can be restored by the next check.
                    if (fs::symlink_status(path).type() == fs::file_type::not_found) { break; }
                    databases.push_back(metadata(path, edition));
                }
                if (databases.size() == editions.size()) { return databases; }
            }
        } catch (const std::exception&) {
            // A separate maintenance process can publish while we read metadata.
            if (attempt == maximum_attempts || selected_path(root) == current) { throw; }
            continue;
        }
        if (selected_path(root) == current) { return json::array(); }
        if (attempt == maximum_attempts) { throw std::runtime_error("MaxMind catalog changed during read"); }
    }
}

bool valid_credentials(const std::string& account, const std::string& key) {
    static const std::regex account_id("[1-9][0-9]{0,18}"), license_key("[A-Za-z0-9_]{1,128}");
    return std::regex_match(account, account_id) && std::regex_match(key, license_key);
}

bool valid_time(const json& date) {
    return date.is_number_integer() && date > 0 && date <= maximum_epoch;
}

bool check_due(const json& settings) {
    const auto now = std::time(nullptr);
    const auto next = settings.at("next_check_at").get<std::int64_t>();
    // A backwards wall-clock adjustment can leave the persisted schedule too far ahead.
    return next <= now || next - now > interval;
}

} // namespace

json read_json(const fs::path& path) {
    const auto text = files::read_private_file(path, 2048);
    return text ? json::parse(*text) : json(nullptr);
}

void Databases::create_root() {
    if (files::create_directory(root_)) { sync_directory(root_.parent_path()); }
}

json Databases::settings() const {
    if (!private_directory(root_)) {
        return nullptr;
    }
    auto value = read_json(root_ / "automatic.json");
    if (value.is_null()) {
        return value;
    }
    static const std::regex revision("[0-9a-f]{32}");
    if (!value.is_object() || value.size() != 6 ||
        !valid_credentials(value.at("account_id").get<std::string>(), value.at("license_key").get<std::string>()) ||
        !std::regex_match(value.at("revision").get_ref<const std::string&>(), revision) ||
        !valid_time(value.at("next_check_at")) ||
        (!value.at("last_checked_at").is_null() && !valid_time(value.at("last_checked_at"))) ||
        (!value.at("result").is_null() && !results.contains(value.at("result").get_ref<const std::string&>()))) {
        throw std::runtime_error("Invalid automatic MaxMind settings");
    }
    return value;
}

json Databases::status() { return status(true); }

json Databases::metadata_status() { return status(false); }

json Databases::status(bool include_automatic) {
    std::lock_guard lock(catalog_);
    auto databases = catalog_status(root_);
    json automatic{{"state", include_automatic ? "disabled" : "unavailable"},
        {"last_checked_at", nullptr}, {"next_check_at", nullptr}, {"result", nullptr}};
    if (include_automatic) {
        try {
            if (const auto value = settings(); !value.is_null()) {
                automatic["state"] = value.at("revision") == running_ ? "running" :
                    check_due(value) ? "queued" : "enabled";
                for (const auto* key : {"last_checked_at", "next_check_at", "result"}) {
                    automatic[key] = value.at(key);
                }
            }
        } catch (const std::exception&) { automatic["state"] = "unavailable"; }
    }
    return {{"databases", std::move(databases)}, {"automatic", std::move(automatic)}};
}

json Databases::configure(const Fields& fields) {
    if (!fields.contains("action")) {
        throw Error(400, "invalid_maxminddb_settings");
    }
    {
        std::lock_guard lock(catalog_);
        const auto& action = fields.at("action");
        if (action == "save" && fields.size() == 3 && fields.contains("account_id") && fields.contains("license_key") &&
            valid_credentials(fields.at("account_id"), fields.at("license_key"))) {
            create_root();
            const json value{{"account_id", fields.at("account_id")}, {"license_key", fields.at("license_key")},
                {"revision", files::random_hex(16)}, {"next_check_at", std::time(nullptr)},
                {"last_checked_at", nullptr}, {"result", nullptr}};
            replace_private_file(root_ / "automatic.json", value.dump());
        } else if (action == "disable" && fields.size() == 1) {
            if (private_directory(root_)) {
                fs::remove(root_ / "automatic.json");
                sync_directory(root_);
            }
        } else if (action == "check" && fields.size() == 1) {
            auto value = settings();
            if (value.is_null()) {
                throw Error(409, "maxminddb_not_configured");
            }
            if (value.at("revision") != running_) {
                value["next_check_at"] = std::time(nullptr);
                replace_private_file(root_ / "automatic.json", value.dump());
            }
        } else {
            throw Error(400, "invalid_maxminddb_settings");
        }
    }
    wake();
    return status();
}

bool Databases::publish(const Prepare& prepare, const Check& check_locked) {
    create_root();
    auto current = selected_path(root_);
    if (!current.empty() && !private_directory(current)) { current.clear(); }
    for (const auto& entry : fs::directory_iterator(root_)) {
        if (entry.path() != current && fs::is_directory(entry.symlink_status()) &&
            files::valid_generation_name(entry.path().filename().string())) {
            // Windows can retain old memory maps until the hub's next lookup.
            files::remove_generation(entry.path());
        }
    }
    const auto generation = root_ / ("set-" + files::random_hex(16));
    if (!files::create_directory(generation)) {
        throw std::runtime_error("Cannot create staging directory");
    }
    bool published = false;
    try {
        const auto [changed, wanted] = prepare(current, generation);
        if (!wanted) {
            files::remove_generation(generation);
            return changed;
        }
        sync_directory(generation);
        std::lock_guard lock(catalog_);
        if (check_locked) {
            check_locked();
        }
        files::write_current(root_, generation);
        published = true;
        try {
            sync_directory(root_);
        } catch (const std::exception&) {
            throw Error(503, "outcome_unknown");
        }
        if (!current.empty()) {
            files::remove_generation(current);
        }
        return changed;
    } catch (...) {
        if (!published) {
            files::remove_generation(generation);
        }
        throw;
    }
}

json Databases::install(const Read& read, std::size_t length, const Check& authorize) {
    std::unique_lock lock(installer_, std::try_to_lock);
    if (!lock.owns_lock()) {
        throw Error(409, "maxminddb_busy");
    }
    const auto prepare = [&](const fs::path&, const fs::path& generation) {
        prepare_archives(read, length, generation);
        return std::pair{true, true};
    };
    (void)publish(prepare, [&] { authorize(); });
    lock.unlock();
    wake();
    return status();
}

void Databases::check_updates(std::stop_token stop) {
    if (stop.stop_requested()) { return; }
    std::unique_lock lock(installer_, std::try_to_lock);
    if (!lock.owns_lock()) {
        return;
    }
    json value;
    {
        std::lock_guard catalog(catalog_);
        value = settings();
        if (value.is_null() || !check_due(value)) {
            return;
        }
        running_ = value.at("revision").get<std::string>();
    }
    const auto clear = [&] {
        std::lock_guard catalog(catalog_);
        running_.clear();
    };
    const auto check_locked = [&] {
        if (stop.stop_requested()) {
            throw Cancelled();
        }
        const auto latest = settings();
        if (latest.is_null() || latest.at("revision") != value.at("revision")) {
            throw Cancelled();
        }
    };
    const auto check = [&] {
        std::lock_guard catalog(catalog_);
        check_locked();
    };
    try {
        std::string result;
        try {
            const bool updated = publish([&](const fs::path& current, const fs::path& generation) {
                return prepare_downloads(value, current, generation, check, download_);
            }, check_locked);
            result = updated ? "updated" : "up_to_date";
        } catch (const Cancelled&) {
            throw;
        } catch (const Error& error) {
            result = results.contains(error.what()) ? error.what() : "storage_unavailable";
        } catch (const std::exception&) {
            result = "storage_unavailable";
        }
        std::lock_guard catalog(catalog_);
        check_locked();
        const auto finished = std::time(nullptr);
        value["next_check_at"] = finished + interval;
        value["last_checked_at"] = finished;
        value["result"] = result;
        replace_private_file(root_ / "automatic.json", value.dump());
        running_.clear();
        return;
    } catch (const Cancelled&) {
        // The schedule changed or the bridge is shutting down.
    } catch (...) {
        clear();
        throw;
    }
    clear();
}

void Databases::wake() {
    {
        std::lock_guard lock(catalog_);
        ++revision_;
    }
    changed_.notify_all();
}

void Databases::run(std::stop_token stop) {
    while (!stop.stop_requested()) {
        std::size_t revision;
        {
            std::lock_guard lock(catalog_);
            revision = revision_;
        }
        auto delay = std::chrono::seconds(30);
        try {
            check_updates(stop);
        } catch (const std::exception&) {
            delay = std::chrono::seconds(300);
        }
        std::unique_lock lock(catalog_);
        changed_.wait_for(lock, stop, delay, [&] { return revision_ != revision; });
    }
}
} // namespace dc24h::stage4::maxmind
