#include "files.hpp"

#include "../private_files.hpp"
#include "dc24h/storage/file.hpp"

#include <array>
#include <cmath>
#include <ctime>
#include <fcntl.h>
#include <iostream>
#include <regex>
#include <sstream>
#include <sys/file.h>
#include <sys/stat.h>
#include <thread>

namespace dc24h::tls_renewal {
namespace {
using namespace std::chrono_literals;
using storage::FileDescriptor;

const std::regex bundle_pattern("cert-[0-9a-f]{64}");
constexpr std::array services{std::pair{hub_service, "hub"}, std::pair{apache_service, "apache"}};

void check_system(bool ok) {
    if (!ok) {
        throw Refused("state_unavailable");
    }
}

FileDescriptor lock(const Host& host, bool blocking = false) {
    const auto path = host.state_dir / "operation.lock";
    FileDescriptor file(::open(path.c_str(), O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600));
    struct stat status{};
    check_system(file && ::fstat(file.get(), &status) == 0 && S_ISREG(status.st_mode) &&
                 status.st_uid == 0 && status.st_nlink == 1 && (status.st_mode & 0077) == 0);
    for (;;) {
        if (::flock(file.get(), LOCK_EX | (blocking ? 0 : LOCK_NB)) == 0) {
            return file;
        }
        if (errno == EWOULDBLOCK) {
            throw Refused("busy");
        }
        check_system(errno == EINTR);
    }
}

bool pending(const Json& state) { return !state.value("pending", Json{}).is_null(); }

std::string property(const Properties& fields, const char* key) {
    const auto found = fields.find(key);
    return found == fields.end() ? std::string{} : found->second;
}

void check_certbot_cli() {
    try {
        std::istringstream input(read_file("/etc/letsencrypt/cli.ini", 16384));
        static const std::regex allowed(R"((?:max-log-backups\s*=\s*[0-9]{1,3}|preconfigured-renewal\s*=\s*(?:True|False)))");
        for (std::string line; std::getline(input, line);) {
            line = trim(line);
            if (!line.empty() && line.front() != '#' && line.front() != ';' && !std::regex_match(line, allowed)) {
                throw Refused("unsupported_acme");
            }
        }
    } catch (const std::system_error& error) {
        if (error.code() != std::errc::no_such_file_or_directory) {
            throw Refused("unsupported_acme");
        }
    }
}

bool present(const fs::path& path) { return fs::symlink_status(path).type() != fs::file_type::not_found; }
} // namespace

Renewal::Renewal(const Host& host) : host_(host), state_path_(host_.state_dir / "state.json") {
    root_directory(host_.state_dir);
}

Json Renewal::state() const {
    try {
        auto result = load_json(state_path_, Json::object());
        check_system(result.is_object());
        return result;
    } catch (const std::exception&) {
        throw Refused("state_unavailable");
    }
}

void Renewal::audit(std::string_view action, std::string_view outcome, Json actor, Json error) const {
    const auto line = Json{{"at", now()}, {"action", action}, {"outcome", outcome},
                           {"actor_id", std::move(actor)}, {"error", std::move(error)}}.dump() + '\n';
    std::cerr << line << std::flush;
    try {
        const auto path = host_.state_dir / "audit.jsonl";
        const FileDescriptor output(::open(path.c_str(), O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600));
        struct stat status{};
        check_system(output && ::fstat(output.get(), &status) == 0 && S_ISREG(status.st_mode) &&
                     status.st_nlink == 1 && status.st_uid == 0 && (status.st_mode & 0077) == 0);
        operations::write_all(output.get(), line);
        check_system(::fsync(output.get()) == 0);
        operations::sync_directory(host_.state_dir);
    } catch (const std::exception&) {
        throw Refused("audit_unavailable");
    }
}

Certificate Renewal::bundle(const std::string& name, const Configuration& config) const {
    if (!std::regex_match(name, bundle_pattern)) {
        throw Refused("missing_baseline");
    }
    const auto directory = host_.served() / name;
    root_directory(directory);
    const auto group = host_.hub_identity().second;
    struct stat status{};
    if (::lstat(directory.c_str(), &status) != 0 || (status.st_mode & 07777) != 0750 || status.st_gid != group) {
        throw Refused("invalid_certificate");
    }
    const auto certificate = read_certificate(config, directory / "fullchain.pem", directory / "privkey.pem",
                                              host_.trust_file, false, group);
    if (certificate.bundle() != name) {
        throw Refused("invalid_certificate");
    }
    return certificate;
}

Certificate Renewal::current(const Configuration& config) const {
    try {
        root_directory(host_.served());
        return bundle(fs::read_symlink(host_.served() / "current").native(), config);
    } catch (const std::system_error& error) {
        if (error.code() == std::errc::no_such_file_or_directory) {
            throw Refused("missing_baseline");
        }
        throw Refused("invalid_certificate");
    }
}

void Renewal::stage(const Certificate& certificate) const {
    const auto directory = host_.served() / certificate.bundle();
    if (::mkdir(directory.c_str(), 0700) != 0) {
        check_system(errno == EEXIST);
        root_directory(directory);
    }
    const auto group = host_.hub_identity().second;
    check_system(::chown(directory.c_str(), 0, group) == 0);
    operations::replace_private_file(directory / "fullchain.pem", certificate.fullchain, 0640, group);
    operations::replace_private_file(directory / "privkey.pem", certificate.private_key, 0640, group);
    check_system(::chmod(directory.c_str(), 0750) == 0);
    operations::sync_directory(directory);
    operations::sync_directory(host_.served());
}

void Renewal::select(const std::string& name) const {
    if (!std::regex_match(name, bundle_pattern)) {
        throw Refused("invalid_certificate");
    }
    const auto path = host_.served() / (".current-" + operations::random_hex(12));
    fs::create_symlink(name, path);
    try {
        fs::rename(path, host_.served() / "current");
        operations::sync_directory(host_.served());
    } catch (...) {
        std::error_code ignored;
        fs::remove(path, ignored);
        throw;
    }
}

void Renewal::bootstrap() const {
    const auto operation = lock(host_);
    const auto config = configuration();
    if (::mkdir(host_.served().c_str(), 0750) != 0) {
        check_system(errno == EEXIST);
    }
    root_directory(host_.served());
    check_system(::chown(host_.served().c_str(), 0, host_.hub_identity().second) == 0 &&
                 ::chmod(host_.served().c_str(), 0750) == 0);
    const bool missing = !present(host_.served() / "current");
    const auto certificate = missing ? read_lineage(host_, config) : current(config);
    if (missing) {
        stage(certificate);
        select(certificate.bundle());
    }
    auto stored = state();
    stored["certificate"] = certificate.summary();
    stored["certificate_invalid"] = false;
    save_json(state_path_, stored);
    audit("bootstrap", "succeeded");
}

std::pair<std::string, std::optional<std::int64_t>> Renewal::schedule() const {
    try {
        const auto fields = host_.show(timer, {"LoadState", "ActiveState", "UnitFileState", "NextElapseUSecRealtime"});
        if (property(fields, "LoadState") != "loaded") {
            return {"unknown", std::nullopt};
        }
        const bool active = property(fields, "ActiveState") == "active";
        const auto unit = property(fields, "UnitFileState");
        if (active && unit == "enabled") {
            const auto time = property(fields, "NextElapseUSecRealtime");
            std::tm parsed{};
            const auto* end = ::strptime(time.c_str(), "%a %Y-%m-%d %H:%M:%S UTC", &parsed);
            return {"active", end && !*end ? std::optional<std::int64_t>(::timegm(&parsed)) : std::nullopt};
        }
        return {!active && unit == "disabled" ? "disabled" : "inconsistent", std::nullopt};
    } catch (const std::exception&) {
        return {"unknown", std::nullopt};
    }
}

Json Renewal::status(Json request_error) const {
    Json config_error;
    try {
        (void)configuration();
    } catch (const Refused& error) {
        config_error = error.what();
    }
    const auto stored = state();
    const auto [schedule_state, due] = schedule();
    const auto certificate = stored.value("certificate", Json{});
    std::string certificate_status = "unavailable";
    Json days;
    if (!certificate.is_null()) {
        const auto time = now();
        const auto expires = certificate.at("not_after").get<std::int64_t>();
        const auto left = std::ceil((static_cast<double>(expires) - static_cast<double>(time)) / 86400.0);
        days = static_cast<std::int64_t>(left);
        certificate_status = expires <= time ? "expired" : left <= 30 ? "expiring" : "valid";
    }
    if (stored.value("certificate_invalid", false) && certificate_status != "expired") {
        certificate_status = "invalid";
    }
    auto readiness = config_error.is_null() ? stored.value("readiness_error", Json{}) : config_error;
    if (pending(stored)) {
        readiness = "rollback_pending";
    } else if (schedule_state == "unknown" && readiness.is_null()) {
        readiness = "schedule_unavailable";
    }
    return {{"schema", 1}, {"configured", config_error.is_null()}, {"enabled", schedule_state == "active"},
        {"ready", !stored.value("checked_at", Json{}).is_null() && readiness.is_null() &&
            (certificate_status == "valid" || certificate_status == "expiring")},
        {"schedule", schedule_state}, {"certificate", certificate}, {"certificate_status", certificate_status},
        {"days_remaining", days}, {"next_check", due ? Json(*due) : Json{}}, {"checked_at", stored.value("checked_at", Json{})},
        {"last_attempt", stored.value("last_attempt", Json{})}, {"last_renewal", stored.value("last_renewal", Json{})},
        {"apache", stored.value("apache", Json("unavailable"))}, {"hub", stored.value("hub", Json("unavailable"))},
        {"readiness_error", readiness}, {"renewal_error", stored.value("renewal_error", Json{})},
        {"request_error", std::move(request_error)}};
}

std::pair<Configuration, Certificate> Renewal::check(Json& stored) const {
    stored.update({{"checked_at", now()}, {"hub", "unavailable"}, {"apache", "unavailable"}});
    try {
        auto result = [&] {
            auto config = configuration();
            if (pending(stored)) {
                throw Refused("rollback_pending");
            }
            auto certificate = [&] {
                try {
                    return current(config);
                } catch (const Refused& error) {
                    stored["certificate_invalid"] = std::string_view(error.what()) == "invalid_certificate";
                    throw;
                }
            }();
            stored.update({{"certificate", certificate.summary()}, {"certificate_invalid", false}});
            for (const auto& [service, key] : services) {
                stored[key] = host_.application(config, certificate, service);
            }
            if (::access(host_.certbot.c_str(), X_OK) != 0 || ::access(host_.hook.c_str(), X_OK) != 0) {
                throw Refused("certbot_unavailable");
            }
            check_certbot_cli();
            (void)read_lineage(host_, config);
            for (const auto* unit : {"certbot.timer", "snap.certbot.renew.timer"}) {
                const auto timer_state = host_.show(unit, {"ActiveState", "UnitFileState"});
                const auto active = property(timer_state, "ActiveState");
                if ((!active.empty() && active != "inactive" && active != "failed") ||
                    property(timer_state, "UnitFileState").starts_with("enabled")) {
                    throw Refused("competing_scheduler");
                }
            }
            host_.check_network(config);
            host_.check_hub(config);
            host_.check_apache(config);
            if (stored["hub"] != "applied" || stored["apache"] != "applied") {
                throw Refused("services_not_verified");
            }
            if (schedule().first == "unknown") {
                throw Refused("schedule_unavailable");
            }
            return std::pair{std::move(config), std::move(certificate)};
        }();
        stored["readiness_error"] = nullptr;
        save_json(state_path_, stored);
        return result;
    } catch (const std::exception& error) {
        const auto* refusal = dynamic_cast<const Refused*>(&error);
        const auto* reason = refusal ? refusal->what() : "state_unavailable";
        stored["readiness_error"] = reason;
        save_json(state_path_, stored);
        throw Refused(reason);
    }
}

Json Renewal::control(std::string_view operation, std::int64_t actor) const {
    if (operation == "status") {
        return status();
    }
    Json error;
    try {
        const auto locked = lock(host_);
        audit(operation, "started", actor);
        try {
            if (operation != "disable") {
                auto stored = state();
                (void)check(stored);
            }
            if (operation == "enable" || operation == "disable") {
                set_schedule(operation);
            }
        } catch (const Refused& refusal) {
            error = refusal.what();
        }
        audit(operation, error.is_null() ? "succeeded" : "failed", actor, error);
    } catch (const Refused& refusal) {
        error = refusal.what();
    }
    return status(std::move(error));
}

void Renewal::set_schedule(std::string_view operation) const {
    if (operation != "enable" && operation != "disable") {
        throw Refused("timer_change_failed");
    }
    const auto expected = operation == "enable" ? "active" : "disabled";
    if (schedule().first == expected) {
        return;
    }
    try {
        host_.systemctl({std::string(operation), "--now", timer}, false, 4s);
        if (schedule().first == expected) {
            return;
        }
    } catch (const std::exception&) {}
    if (operation == "enable") {
        try {
            host_.systemctl({"disable", "--now", timer}, false, 3s);
        } catch (const std::exception&) {}
    }
    throw Refused("timer_change_failed");
}

void Renewal::deploy_hook(std::string_view nonce, std::string_view lineage) const {
    static const std::regex syntax("[0-9a-f]{32}");
    if (!std::regex_match(nonce.begin(), nonce.end(), syntax)) {
        throw Refused("hook_missing");
    }
    const auto config = configuration();
    if (lineage != (host_.letsencrypt / "live" / config.lineage).native()) {
        throw Refused("hook_missing");
    }
    const auto certificate = read_lineage(host_, config);
    save_json(host_.state_dir / "receipt.json", {{"nonce", nonce}, {"fingerprint", certificate.fingerprint}});
}

std::string Renewal::observe(const Configuration& config, const Certificate& certificate, std::string_view service) const {
    std::string result;
    for (int attempt = 0; attempt < 8; ++attempt) {
        result = host_.application(config, certificate, service);
        if (result == "applied" || attempt == 7) {
            break;
        }
        std::this_thread::sleep_for(250ms);
    }
    return result;
}

void Renewal::restore(Json& stored, const Configuration& config) const {
    try {
        const auto old = bundle(stored.at("pending").get<std::string>(), config);
        select(old.bundle());
        for (const auto& [service, key] : services) {
            auto application = host_.application(config, old, service);
            if (application != "applied") {
                try {
                    host_.reload(service);
                } catch (const std::exception&) {}
                application = observe(config, old, service);
            }
            stored[key] = application;
        }
        if (stored["hub"] != "applied" || stored["apache"] != "applied") {
            throw Refused("rollback_failed");
        }
        stored["certificate"] = old.summary();
        auto restored = stored;
        restored.erase("pending");
        save_json(state_path_, restored);
        stored = std::move(restored);
    } catch (const std::exception&) {
        stored["renewal_error"] = "rollback_failed";
        save_json(state_path_, stored);
        throw Refused("rollback_failed");
    }
}

void Renewal::apply(Json& stored, const Configuration& config, const Certificate& previous, const Certificate& candidate) const {
    if (candidate.not_before < previous.not_before || candidate.not_after - now() < 86400) {
        throw Refused("invalid_certificate");
    }
    stage(candidate);
    stored["pending"] = previous.bundle();
    save_json(state_path_, stored);
    try {
        select(candidate.bundle());
        host_.configtest();
        for (const auto& [service, key] : services) {
            host_.reload(service);
            stored[key] = observe(config, candidate, service);
            if (stored[key] != "applied") {
                throw Refused("activation_failed");
            }
        }
    } catch (const std::exception&) {
        restore(stored, config);
        throw Refused("activation_failed");
    }
    stored.erase("pending");
    stored.update({{"certificate", candidate.summary()}, {"last_renewal", now()}, {"checked_at", now()},
                   {"renewal_error", nullptr}});
    save_json(state_path_, stored);
    for (const auto& entry : fs::directory_iterator(host_.served())) {
        const auto name = entry.path().filename().native();
        if (std::regex_match(name, bundle_pattern) && name != previous.bundle() && name != candidate.bundle()) {
            std::error_code error;
            fs::remove_all(entry.path(), error);
            if (error) {
                audit("prune", "failed", nullptr, "state_unavailable");
            }
        }
    }
}

void Renewal::recover() const {
    const auto locked = lock(host_, true);
    auto stored = state();
    if (pending(stored)) {
        restore(stored, configuration());
        audit("rollback", "succeeded");
    }
}

void Renewal::run() const {
    const auto locked = lock(host_, true);
    if (schedule().first != "active") {
        return;
    }
    auto stored = state();
    audit("renew", "started");
    stored["last_attempt"] = now();
    save_json(state_path_, stored);
    bool rotated = false;
    try {
        if (pending(stored)) {
            restore(stored, configuration());
            audit("rollback", "succeeded");
        }
        const auto [config, previous] = check(stored);
        const auto before = read_lineage(host_, config);
        const auto nonce = operations::random_hex(16);
        try {
            host_.renew(config, nonce);
        } catch (const std::exception&) {
            throw Refused("certbot_failed");
        }
        const auto candidate = read_lineage(host_, config);
        if (candidate.fingerprint != before.fingerprint && load_json(host_.state_dir / "receipt.json") !=
            Json{{"nonce", nonce}, {"fingerprint", candidate.fingerprint}}) {
            throw Refused("hook_missing");
        }
        rotated = candidate.fingerprint != previous.fingerprint;
        if (rotated) {
            apply(stored, config, previous, candidate);
        }
        stored["renewal_error"] = nullptr;
        save_json(state_path_, stored);
    } catch (const std::exception& error) {
        const auto* refusal = dynamic_cast<const Refused*>(&error);
        const auto* reason = refusal ? refusal->what() : "state_unavailable";
        auto latest = state();
        latest["renewal_error"] = reason;
        save_json(state_path_, latest);
        audit("renew", "failed", nullptr, reason);
        throw Refused(reason);
    }
    audit("renew", rotated ? "succeeded" : "not_due");
}
} // namespace dc24h::tls_renewal
