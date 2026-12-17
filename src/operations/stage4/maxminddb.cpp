#include "maxminddb.hpp"

#include "maxmind_archive.hpp"
#include "../private_files.hpp"

#include <cerrno>
#include <ctime>
#include <regex>
#include <set>
#include <sys/stat.h>
#include <unistd.h>

namespace dc24h::stage4::maxmind {
namespace {
namespace fs = std::filesystem;
using nlohmann::json;
using operations::read_checked;
using operations::replace_private_file;
using operations::sync_directory;

const std::regex generation_name("set-[0-9a-f]{32}");
const std::set<std::string_view> results{"updated", "up_to_date", "credentials_refused", "download_limited",
    "download_failed", "invalid_database", "storage_unavailable"};
constexpr auto interval = 6 * 60 * 60;

class Cancelled : public std::exception {};

bool private_directory(const fs::path& path) {
    struct stat status{};
    if (::lstat(path.c_str(), &status) != 0) {
        if (errno == ENOENT) {
            return false;
        }
        throw std::system_error(errno, std::generic_category(), "Cannot inspect MaxMind directory");
    }
    if (!S_ISDIR(status.st_mode) || status.st_uid != ::geteuid() || (status.st_mode & 0077) != 0) {
        throw std::runtime_error("Unsafe MaxMind directory");
    }
    return true;
}

fs::path selected(const fs::path& root) {
    if (!private_directory(root)) {
        return {};
    }
    std::error_code error;
    const auto name = fs::read_symlink(root / "current", error).native();
    if (error == std::errc::no_such_file_or_directory) {
        return {};
    }
    if (error || !std::regex_match(name, generation_name) || !private_directory(root / name)) {
        throw std::runtime_error("Unsafe MaxMind generation");
    }
    return root / name;
}

bool valid_credentials(const std::string& account, const std::string& key) {
    static const std::regex account_id("[1-9][0-9]{0,18}"), license_key("[A-Za-z0-9_]{1,128}");
    return std::regex_match(account, account_id) && std::regex_match(key, license_key);
}

bool valid_time(const json& date) {
    return date.is_number_integer() && date > 0 && date <= maximum_epoch;
}

void remove_tree(const fs::path& path) {
    std::error_code ignored;
    fs::remove_all(path, ignored);
}

void discard(const fs::path& path) {
    std::error_code ignored;
    fs::remove(path, ignored);
}
} // namespace

json read_json(const fs::path& path) {
    try {
        return json::parse(read_checked(path, 2048, ::geteuid(), 0077));
    } catch (const std::system_error& error) {
        if (error.code() != std::errc::no_such_file_or_directory) {
            throw;
        }
        return nullptr;
    }
}

void Databases::create_root() {
    if (::mkdir(root_.c_str(), 0700) == 0) {
        sync_directory(root_.parent_path());
    } else if (errno != EEXIST || !private_directory(root_)) {
        throw std::runtime_error("Cannot create MaxMind directory");
    }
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

json Databases::status() {
    std::lock_guard lock(catalog_);
    const auto current = selected(root_);
    json databases = json::array();
    if (!current.empty()) {
        for (const auto& edition : editions) {
            databases.push_back(metadata(current / (std::string(edition.name) + ".mmdb"), edition));
        }
    }
    json automatic{{"state", "disabled"}, {"last_checked_at", nullptr}, {"next_check_at", nullptr}, {"result", nullptr}};
    try {
        if (const auto value = settings(); !value.is_null()) {
            automatic["state"] = value.at("revision") == running_ ? "running" :
                value.at("next_check_at") <= std::time(nullptr) ? "queued" : "enabled";
            for (const auto* key : {"last_checked_at", "next_check_at", "result"}) {
                automatic[key] = value.at(key);
            }
        }
    } catch (const std::exception&) {
        automatic["state"] = "unavailable";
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
                {"revision", operations::random_hex(16)}, {"next_check_at", std::time(nullptr)},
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
    const auto current = selected(root_);
    for (const auto& entry : fs::directory_iterator(root_)) {
        if (entry.path() != current && fs::is_directory(entry.symlink_status()) &&
            std::regex_match(entry.path().filename().native(), generation_name)) {
            fs::remove_all(entry.path());
        }
    }
    const auto generation = root_ / ("set-" + operations::random_hex(16));
    if (::mkdir(generation.c_str(), 0700) != 0) {
        throw std::runtime_error("Cannot create staging directory");
    }
    const auto pending = root_ / ".current";
    bool published = false;
    try {
        const auto [changed, wanted] = prepare(current, generation);
        if (!wanted) {
            remove_tree(generation);
            return changed;
        }
        sync_directory(generation);
        fs::remove(pending);
        fs::create_symlink(generation.filename(), pending);
        std::lock_guard lock(catalog_);
        if (check_locked) {
            check_locked();
        }
        fs::rename(pending, root_ / "current");
        published = true;
        try {
            sync_directory(root_);
        } catch (const std::exception&) {
            throw Error(503, "outcome_unknown");
        }
        if (!current.empty()) {
            remove_tree(current);
        }
        return changed;
    } catch (...) {
        discard(pending);
        if (!published) {
            remove_tree(generation);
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
        authorize();
        return std::pair{true, true};
    };
    (void)publish(prepare);
    lock.unlock();
    wake();
    return status();
}

void Databases::check_updates(std::stop_token stop) {
    std::unique_lock lock(installer_, std::try_to_lock);
    if (!lock.owns_lock()) {
        return;
    }
    json value;
    {
        std::lock_guard catalog(catalog_);
        value = settings();
        if (value.is_null() || value.at("next_check_at") > std::time(nullptr)) {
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
