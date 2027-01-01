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
