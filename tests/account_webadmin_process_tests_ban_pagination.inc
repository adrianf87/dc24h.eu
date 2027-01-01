void check_ban_pagination(HttpClient& api, const Fixture& fixture, const MariaDb& database) {
    const auto insert = [&](int suffix) {
        database.sql("INSERT INTO dc24h.dc24h_bans(kind,subject,reason,created_at,created_by,revision) VALUES "
                     "('ip','198.51.100." + std::to_string(suffix) + "','Pagination fixture',1," + fixture.actor + ",1)");
    };
    for (int suffix = 1; suffix <= 16; ++suffix) {
        insert(suffix);
    }
    const auto full = api.get("/api/v1/bans?state=permanent");
    require(full.status == 200 && full.body.at("bans").size() == 16 && full.body.at("next_after").is_null());

    insert(17);
    const auto first = api.get("/api/v1/bans?state=permanent");
    require(first.status == 200 && first.body.at("bans") == full.body.at("bans"));
    const auto next = field(first.body, "next_after");
    require(next == field(first.body.at("bans").back(), "id"));
    const auto last = api.get("/api/v1/bans?after=" + next + "&state=permanent");
    require(last.status == 200 && last.body.at("bans").size() == 1 && last.body.at("next_after").is_null() &&
            last.body.at("bans").front().at("subject") == "198.51.100.17");
}

void check_stage4_ban_retries(const HttpClient& api, const std::string& session) {
    constexpr std::string_view path = "/api/v1/stage4/admin";
    auto entries = Json::array();
    for (int index = 0; index < 5; ++index) {
        std::string subject(39, 'A');
        subject.front() = static_cast<char>('B' + index);
        entries.push_back({{"kind", "cid"}, {"subject", subject}, {"reason", std::string(256, '"')},
            {"expiry", "duration:3600"}});
    }
    Form preview{{"operation", "bans.batch.preview"}, {"session_digest", session}, {"entries", entries.dump()}};
    const auto ready = api.post(path, preview);
    require(ready.status == 200 && ready.body.at("rows").size() == 5, "Full-size ban preview failed");
    for (const auto& item : ready.body.at("rows")) { require(item.at("state") == "ready"); }

    entries.at(0)["expiry"] = "duration:31536001";
    preview["entries"] = entries.dump();
    const auto mixed = api.post(path, preview);
    require(mixed.status == 200 && mixed.body.at("rows").at(0).at("state") == "invalid" &&
            mixed.body.at("rows").at(1).at("state") == "ready", "Ban preview did not preserve valid entries");

    using Clock = std::chrono::system_clock;
    const auto expires = std::chrono::floor<std::chrono::seconds>(Clock::now()) + 5s;
    const auto end = "until:" + std::to_string(expires.time_since_epoch().count());
    for (auto& entry : entries) { entry["expiry"] = end; }
    const std::string id = "27e11f87-28c3-4018-ace8-04da769de296";
    const Form batch{{"operation", "bans.batch"}, {"session_digest", session}, {"operation_id", id},
        {"entries", entries.dump()}};
    const auto saved = api.post(path, batch);
    require(saved.status == 200 && saved.body.at("bans").size() == 5, "Full-size ban batch failed");
    Form plan{{"operation", "bans.plan.submit"}, {"session_digest", session},
        {"operation_id", "afa03fc0-2fb3-41cb-8a64-52ad0189c5eb"}, {"starts_at", "0"}, {"expiry", end},
        {"kind", "cid"}, {"subject", "H" + std::string(38, 'A')}, {"reason", "Plan receipt fixture"}};
    const auto pending = api.post(path, plan);
    require(pending.status == 200 && pending.body.at("state") == "pending", "Ban plan was not saved");
    std::this_thread::sleep_until(expires + 100ms);
    const auto replay = api.post(path, batch);
    require(replay.status == 200 && replay.body.at("bans") == saved.body.at("bans"),
        "Replaying an expired ban batch lost its receipt");
    const auto receipt = api.post(path, {{"operation", "bans.batch.result"}, {"session_digest", session},
        {"operation_id", id}});
    require(receipt.status == 200 && receipt.body.at("bans") == saved.body.at("bans"));
    const auto plan_replay = api.post(path, plan);
    require(plan_replay.status == 200 && plan_replay.body.at("id") == pending.body.at("id"),
        "Replaying an expired ban plan lost its receipt");
    plan["reason"] = "Different plan";
    const auto conflict = api.post(path, plan);
    require(conflict.status == 409 && conflict.body.at("error") == "operation_conflict");
    plan["operation_id"] = "947e817b-ed8c-4363-a7c9-8682e51a6dec";
    require(api.post(path, plan).status == 400, "A new ban plan accepted a past end time");
}

std::int64_t ban_observed_at(const Json& response, std::int64_t event_time) {
    const auto& value = response.at("observed_at");
    require(value.is_number_integer(), "Stage IV ban observed_at must be an integer");
    const auto observed = value.get<std::int64_t>();
    require(observed >= event_time, "Stage IV ban observation precedes its event (observed " +
        std::to_string(observed) + ", event " + std::to_string(event_time) + ")");
    return observed;
}
