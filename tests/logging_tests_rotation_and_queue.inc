void connection_log_rotates_with_one_writer() {
    using namespace dc24h::logging;
    Fixture f;
    const auto json = f.dir / "connections.jsonl";
    const auto backup = f.dir / "connections.jsonl.1";
    seed_private_file(json, "PREVIOUS\n");
    {
        std::fstream file(json, std::ios::in | std::ios::out | std::ios::binary);
        file.seekp(managed_log_limit - 1);
        file.put('\n');
        require(file.good(), "could not seed complete log at rotation boundary");
    }
    seed_private_file(backup, "OLDER\n");
    const Options options{.file_path = (f.dir / "text.log").string(), .connection_json_path = json.string()};
    {
        Logger logger(options);
        require(logger.connection_json_enabled(), "private connection log refused");
        logger.event_json(JsonCategory::hub, "hub_ready");
        logger.flush();
        {
            auto second = options;
            second.file_path = (f.dir / "second.log").string();
            Logger other(second);
            require(!other.connection_json_enabled(), "second connection log writer acquired an active file");
        }
        logger.event_json(JsonCategory::hub, "hub_stopped");
    }
    const auto records = f.contents("connections.jsonl");
    require(records.find("\"event\":\"hub_ready\"") != std::string::npos &&
        records.find("\"event\":\"hub_stopped\"") != std::string::npos, "rotation lost new connection events");
    std::ifstream old(backup);
    std::string first;
    std::getline(old, first);
    require(first == "PREVIOUS" && fs::file_size(backup) == managed_log_limit, "rotation did not retain the previous log");
    require(f.contents("second.log").find("[WARN] Connection JSON sink unavailable at startup") != std::string::npos,
        "second JSON writer failure was not logged");
}

void connection_log_refuses_changed_rotation_paths() {
    using namespace dc24h::logging;
    for (const bool replace_active : {false, true}) {
        Fixture f;
        const auto json = f.dir / "connections.jsonl";
        const auto backup = f.dir / "connections.jsonl.1";
        const auto untouched = f.dir / "untouched";
        seed_private_file(json, "ACTIVE\n");
        seed_private_file(untouched, "KEEP\n");
        const auto level = replace_active ? Level::warning : Level::off;
        {
            Logger logger({.level = level, .file_path = (f.dir / "text.log").string(),
                           .connection_json_path = json.string()});
            require(logger.connection_json_enabled(), "connection log not opened");
            fs::resize_file(json, managed_log_limit);
            if (replace_active) {
                fs::rename(json, f.dir / "moved");
                seed_private_file(json, "REPLACEMENT\n");
            } else {
                fs::create_symlink(untouched, backup);
            }
            logger.event_json(JsonCategory::hub, "hub_ready");
            logger.flush();
            require(!logger.connection_json_enabled(), "rotation continued with a changed destination");
        }
        require(f.contents("untouched") == "KEEP\n", "rotation modified unrelated data");
        const auto text = f.contents("text.log");
        if (replace_active) {
            require(f.contents("connections.jsonl") == "REPLACEMENT\n" && !fs::exists(backup),
                "rotation moved a replacement file");
            require(text.find("[WARN] Connection JSON sink disabled after I/O error") != std::string::npos,
                "rotation error omitted the formatted warning");
        } else {
            require(fs::is_symlink(backup) && fs::file_size(json) == managed_log_limit,
                "rotation overwrote an unsafe backup path");
            require(text.empty(), "disabled text logger emitted a rotation warning");
        }
    }
}

void text_io_accounting_and_recovery() {
    using namespace dc24h::logging;
    Fixture f;
    const auto path = f.dir / "text.log";
    seed_private_file(path, "PREVIOUS\n");
    Logger logger({.file_path = path.string()});
    for (const int step : {-ENOSPC, -EDQUOT, -EIO, 0}) {
        const auto before = logger.sink_snapshot().text;
        inject_write_steps(path, {step});
        logger.info("LOST");
        logger.flush();
        const auto after = logger.sink_snapshot().text;
        require(after.state == SinkState::degraded && after.write_failed_total == before.write_failed_total + 1,
            "text sink did not count a failed write");
        require(after.partial_records_total == 0 && after.written_total == 0,
            "unwritten records were counted as partial or complete");
    }

    inject_write_steps(path, {-EINTR, 10});
    logger.info("RECOVERED");
    logger.flush();
    const auto complete = logger.sink_snapshot().text;
    require(complete.state == SinkState::healthy && complete.written_total == 1 &&
        complete.write_failed_total == 4 && complete.partial_records_total == 0, "short write or EINTR was counted as loss");
    inject_write_steps(path, {8, -EIO});
    logger.info("TRUNCATED");
    logger.flush();
    const auto partial = logger.sink_snapshot().text;
    require(partial.write_failed_total == 5 && partial.partial_records_total == 1 && partial.written_total == 1,
        "partial text record was not accounted once");
    logger.info("NEXT");
    logger.flush();
    const auto data = f.contents("text.log");
    require(data.starts_with("PREVIOUS\n") && data.find("[INFO] RECOVERED\n") != std::string::npos &&
        data.find("[INFO] NEXT\n") != std::string::npos && data.find("TRUNCATED") == std::string::npos,
        "append recovery overwrote or replayed a record");
    require(occurrences(data, "\n") == 4, "a partial record was not separated from the next record");
}

void text_eagain_on_stderr_is_retried() {
    using namespace dc24h::logging;
    int pipe[2]{};
    require(::pipe2(pipe, O_CLOEXEC) == 0, "could not create stderr test pipe");
    const dc24h::storage::FileDescriptor read_end(pipe[0]), write_end(pipe[1]);
    const ScopedStderr stderr_redirect(write_end.get());
    struct stat status{};
    require(::fstat(write_end.get(), &status) == 0, "could not inspect pipe");
    Logger logger;
    inject_write_steps(status, {-EAGAIN});
    logger.info("PIPE_RECOVERY");
    logger.flush();
    const auto snapshot = logger.sink_snapshot().text;
    require(snapshot.written_total == 1 && snapshot.write_failed_total == 0, "retryable stderr write was lost");
}

void json_io_failure_counts_partial_and_unavailable_records() {
    using namespace dc24h::logging;
    Fixture f;
    const auto json = f.dir / "connections.jsonl";
    const Options options{.level = Level::off, .file_path = (f.dir / "text.log").string(),
                          .connection_json_path = json.string()};
    {
        Logger logger(options);
        require(logger.sink_snapshot().text.state == SinkState::disabled, "off text sink has an active state");
        require(logger.sink_snapshot().json.state == SinkState::healthy, "JSON sink did not open");
        const BlockWrites block(json);
        inject_write_steps(json, {12, -EIO});
        logger.event_json(JsonCategory::hub, "partial");
        block.reached();
        logger.event_json(JsonCategory::hub, "already_queued");
        block.resume();
        logger.flush();
        logger.event_json(JsonCategory::hub, "offered_after_failure");
        const auto snapshot = logger.sink_snapshot().json;
        require(snapshot.state == SinkState::unavailable && !logger.connection_json_enabled(), "faulted JSON sink remained active");
        require(snapshot.written_total == 0 && snapshot.write_failed_total == 1 && snapshot.partial_records_total == 1 &&
            snapshot.unavailable_dropped_total == 2 && snapshot.queue_dropped_total == 0,
            "JSON failure did not account for the partial and skipped records");
    }
    const auto before = f.contents("connections.jsonl");
    require(before.size() == 12 && !before.ends_with('\n'), "partial JSON record was discarded or completed incorrectly");
    {
        Logger reopened(options);
        require(reopened.sink_snapshot().json.state == SinkState::unavailable, "incomplete JSON tail was accepted at startup");
        reopened.event_json(JsonCategory::hub, "after_restart");
    }
    require(f.contents("connections.jsonl") == before && f.contents("text.log").empty(),
        "reopening the JSON log modified the incomplete tail or bypassed text off");
}

void shutdown_accounts_for_pending_records() {
    using namespace dc24h::logging;
    using namespace std::chrono_literals;
    for (const bool recovers : {true, false}) {
        Fixture f;
        const auto path = f.dir / "text.log";
        Logger logger({.file_path = path.string(), .connections = true, .chat = true});
        const BlockWrites block(path);
        logger.info("ACTIVE");
        block.reached();
        for (int i = 0; i < 70; ++i) {
            logger.connection(Event::kicked, static_cast<std::uint64_t>(i), false);
            logger.chat_event(dc24h::chat::Event::rejected);
        }
        std::jthread unblock;
        if (recovers) { unblock = std::jthread([&] { std::this_thread::sleep_for(150ms); block.resume(); }); }
        const auto start = std::chrono::steady_clock::now();
        logger.stop();
        const auto elapsed = std::chrono::steady_clock::now() - start;
        const auto stats = logger.sink_snapshot();
        require(elapsed < 1500ms, "a blocked log write held up logger stop");
        constexpr auto records = 1U + 64U + 32U + 32U;
        // A blocked dispatcher never enqueues the three pending summaries.
        require(stats.text.written_total == (recovers ? records + 3 : 0) &&
            stats.text.shutdown_dropped_total == (recovers ? 0 : records) &&
            stats.text.queue_dropped_total == 0 && stats.text.write_failed_total == 0,
            "shutdown did not account for queued and in-flight records");
        const auto check = [recovers](const SuppressionSnapshot& summary, std::uint64_t suppressed) {
            require(summary.suppressed_total == suppressed && summary.reported_total == (recovers ? suppressed : 0) &&
                summary.undelivered_total == (recovers ? 0 : suppressed), "shutdown lost rate-limit counts");
        };
        check(stats.connection, 6);
        check(stats.security, 38);
        check(stats.chat, 38);
    }
}

void suppression_reports_survive_congestion_and_idle_windows() {
    using namespace dc24h::logging;
    using namespace std::chrono_literals;
    for (const bool congested : {false, true}) {
        Fixture f;
        const auto text = f.dir / "budget.log";
        Logger logger({.file_path = text.string(), .connections = true, .chat = true});
        std::optional<BlockWrites> block;
        if (congested) {
            block.emplace(text);
            logger.info("ACTIVE");
            block->reached();
            for (int i = 0; i < 256; ++i) { logger.error("FILL"); }
        }
        for (int i = 0; i < 80; ++i) { logger.connection(Event::kicked, static_cast<std::uint64_t>(i), true); }
        for (int i = 0; i < 50; ++i) { logger.chat_event(dc24h::chat::Event::rejected); }
        const auto totals = logger.sink_snapshot();
        require(totals.connection.suppressed_total == 16 && totals.security.suppressed_total == 48 &&
            totals.chat.suppressed_total == 18, "suppression totals depend on record delivery");
        if (block) {
            std::this_thread::sleep_for(1100ms);
            logger.connection(Event::kicked, 100, true);
            logger.chat_event(dc24h::chat::Event::public_dispatch);
            block->resume();
        }
        eventually([&] {
            const auto stats = logger.sink_snapshot();
            return stats.connection.reported_total == 16 && stats.security.reported_total == 48 &&
                stats.chat.reported_total == 18;
        }, "expired rate budgets did not report while idle or after congestion");
        logger.stop();
        const auto log = f.contents("budget.log");
        require(occurrences(log, "Connection log events suppressed=16") == 1 &&
            occurrences(log, "Suppressed security records=48") == 1 &&
            occurrences(log, "Chat log events suppressed=18") == 1, "suppression reports were lost or duplicated");
    }
}

void write_failure_keeps_suppression_totals() {
    using namespace dc24h::logging;
    Fixture f;
    const auto text = f.dir / "budget.log";
    Logger logger({.file_path = text.string(), .connections = true, .chat = true});
    for (int i = 0; i < 65; ++i) { logger.connection(Event::kicked, static_cast<std::uint64_t>(i), true); }
    for (int i = 0; i < 34; ++i) { logger.chat_event(dc24h::chat::Event::rejected); }
    logger.flush();
    inject_write_steps(text, {-ENOSPC, -ENOSPC, -ENOSPC});
    logger.stop();
    const auto stats = logger.sink_snapshot();
    require(stats.text.write_failed_total == 3 && stats.connection.suppressed_total == 1 &&
        stats.security.suppressed_total == 33 && stats.chat.suppressed_total == 2 &&
        stats.connection.undelivered_total == 1 && stats.security.undelivered_total == 33 &&
        stats.chat.undelivered_total == 2 && stats.chat.reported_total == 0 &&
        stats.security.reported_total == 0 && stats.connection.reported_total == 0,
        "an ENOSPC summary loss erased or duplicated the suppressed events");
}

void reports_a_second_outage_after_the_warning_interval() {
    using namespace dc24h::logging;
    using namespace std::chrono_literals;
    Fixture fixture;
    const auto text = fixture.dir / "text.log";
    Logger logger({.file_path = text.string(), .connection_json_path = (fixture.dir / "events.jsonl").string()});
    const auto fail_write = [&] {
        inject_write_steps(text, {-ENOSPC});
        logger.info("Write during outage");
        logger.flush();
        require(logger.sink_snapshot().text.state == SinkState::degraded, "Text sink did not report degraded state");
    };
    const auto reports = [&] { return occurrences(fixture.contents("events.jsonl"), "text_sink_degraded"); };
    fail_write();
    require(reports() == 1, "First text outage was not reported");
    const auto warning_interval = std::chrono::steady_clock::now() + 5s;
    logger.info("Write after recovery");
    logger.flush();
    require(logger.sink_snapshot().text.state == SinkState::healthy, "Text sink did not recover");
    fail_write();
    std::this_thread::sleep_until(warning_interval);
    fail_write();
    require(reports() == 2, "Continued text outage after recovery was not reported");
}

void disconnected_writer_accounts_for_chat_suppression() {
    using namespace dc24h::logging;
    Fixture fixture;
    const auto path = fixture.dir / "chat.log";
    Logger logger({.file_path = path.string(), .chat = true});
    const BlockWrites block(path);
    logger.info("ACTIVE");
    block.reached();
    for (int i = 0; i < 33; ++i) { logger.chat_event(dc24h::chat::Event::rejected); }
    inject_write_steps(path, {disconnect_writer});
    block.resume();
    logger.flush();
    const auto disconnected = logger.sink_snapshot();
    require(disconnected.text.state == SinkState::unavailable &&
        disconnected.chat.suppressed_total == 1 && disconnected.chat.undelivered_total == 1,
        "A permanently disconnected writer retained a pending chat summary");

    for (int i = 0; i < 33; ++i) { logger.chat_event(dc24h::chat::Event::rejected); }
    const auto degraded = logger.sink_snapshot().chat;
    require(degraded.suppressed_total > 1 && degraded.undelivered_total == degraded.suppressed_total &&
        degraded.reported_total == 0, "Chat suppression after disconnection waited for shutdown");
    logger.stop();
    require(logger.sink_snapshot().chat.undelivered_total == degraded.undelivered_total,
        "Shutdown counted a disconnected chat summary again");
}

void text_writer_survives_blocked_json_and_json_failure() {
    using namespace dc24h::logging;
    Fixture f;
    const auto text = f.dir / "text.log";
    const auto json = f.dir / "events.jsonl";
    Logger logger({.file_path = text.string(), .connection_json_path = json.string()});
    const BlockWrites block(json);
    inject_write_steps(json, {-EIO});
    logger.event_json(JsonCategory::hub, "blocked");
    block.reached();
    logger.info("TEXT_DURING_JSON_STALL");
    eventually([&] { return logger.sink_snapshot().text.written_total == 1; }, "blocked JSON starved text");
    block.resume();
    logger.flush();
    logger.info("TEXT_AFTER_JSON_FAILURE");
    logger.flush();
    const auto data = f.contents("text.log");
    require(data.find("TEXT_DURING_JSON_STALL") != std::string::npos &&
        data.find("TEXT_AFTER_JSON_FAILURE") != std::string::npos &&
        logger.sink_snapshot().json.state == SinkState::unavailable,
        "a failed JSON writer interfered with text");
}
