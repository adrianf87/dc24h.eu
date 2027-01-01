void updated_roster_limits() {
    LoginLimits limits;
    limits.output_per_client = 256;
    limits.welcome_text.reset();
    LoginHub hub(limits);
    const auto sid = handshake(hub, 1);
    hub.receive(1, identity(sid, 1, "Owner"));
    const auto original = drain(hub, 1);
    require(hub.ready(1) && original.size() == 2, "Roster limit fixture failed");
    const auto observer = handshake(hub, 2);
    hub.receive(2, identity(observer, 2, "Observer"));
    drain(hub, 2);
    drain(hub, 1);
    require(hub.ready(2), "Observer could not complete its initial roster");

    // The full roster entry fits exactly after escaping its new field.
    const auto padding = limits.output_per_client - original.back().size() - 3;
    std::string email;
    for (std::size_t n = 0; n < padding / 2; ++n) { email += R"(\s)"; }
    if (padding % 2 != 0) { email += 'x'; }
    const auto delta = "BINF " + sid + " EM" + email;
    hub.receive(1, parse(delta));
    require(drain(hub, 1) == std::vector<std::string>{delta + '\n'}, "Exactly fitting INF was rejected");
    require(drain(hub, 2) == std::vector<std::string>{delta + '\n'}, "Observer missed the fitting INF delta");

    const auto joining = handshake(hub, 3);
    hub.receive(3, identity(joining, 3, "Joining"));
    require(hub.overloaded(3) && hub.output(3).empty() && hub.users() == 2,
            "A single fitting INF left room for an oversized welcome");

    hub.receive(1, parse(delta + 'x'));
    const auto* model = hub.sessions().find(*dc24h::users::SessionId::from_value(1));
    require(hub.overloaded(1) && hub.must_close(1) && hub.output(2).empty() && model && model->user() &&
            model->user()->profile().data().email.size() == padding / 2 + padding % 2,
            "Over-limit roster entry committed or reached an observer");
    hub.disconnect(1);
    require(drain(hub, 2) == std::vector<std::string>{"IQUI " + sid + '\n'}, "Roster departure was not published");
}

void nickname_update_policy() {
    using namespace std::chrono_literals;
    LoginHub hub;
    const auto owner = handshake(hub, 1);
    const auto guest = handshake(hub, 2);
    hub.receive(1, identity(owner, 1, "Owner"));
    drain(hub, 1);
    hub.receive(2, identity(guest, 2, "Guest"));
    drain(hub, 2);
    drain(hub, 1);
    const auto now = dc24h::chat::FloodClock::now();
    hub.receive(2, parse("BINF " + guest + " NIOwner SS-1"), now);
    const auto invalid = drain(hub, 2);
    require(invalid.size() == 2 && invalid.front().starts_with("ISTA 243 ") && invalid.front().ends_with(" FBSS\n"),
            "Nickname policy took precedence over invalid metadata");
    hub.disconnect(2);
    drain(hub, 1);

    const auto replacement = handshake(hub, 3);
    hub.receive(3, identity(replacement, 3, "Guest"));
    drain(hub, 3);
    drain(hub, 1);
    for (unsigned index = 0; index < 8; ++index) {
        hub.receive(3, parse("BINF " + replacement + " SS" + std::to_string(index)), now);
    }
    drain(hub, 3);
    drain(hub, 1);
    const auto rename = parse("BINF " + replacement + " NIOwner");
    hub.receive(3, rename, now);
    const auto denied = drain(hub, 3);
    require(denied.size() == 1 && denied.front().starts_with("ISTA 100 ") && hub.ready(3) && hub.output(1).empty(),
            "Throttled rename reached nickname policy");
    hub.receive(3, rename, now + 250ms);
    const auto duplicate = drain(hub, 3);
    require(duplicate.size() == 2 && duplicate.front().starts_with("ISTA 222 ") && hub.output(1).empty(),
            "Admitted rename lost duplicate-nickname handling");
}

void snapshot_roster() {
    LoginLimits limits;
    limits.output_per_client = 4096;
    limits.welcome_text.reset();
    LoginHub hub(limits);
    const auto late = handshake(hub, 1);
    std::vector<std::string> sids;
    for (LoginHub::Id id = 2; id <= 8; ++id) {
        sids.push_back(handshake(hub, id));
        auto info = identity(sids.back(), static_cast<unsigned>(id), "User" + std::to_string(id));
        info.parameters[4] = "DE" + std::string(72, 'x');
        hub.receive(id, info);
        for (LoginHub::Id observer = 2; observer <= id; ++observer) { drain(hub, observer); }
        require(hub.ready(id), "Roster fixture login failed");
    }

    const auto joining = handshake(hub, 9);
    hub.receive(9, identity(joining, 9, "Joining"));
    const auto hub_info = hub.output_for_write(9);
    require(hub_info.starts_with("IINF ") && !hub.consume(9, hub_info.size()), "Hub INF ended synchronization");
    const auto staged = hub.output_for_write(9);
    require(staged.starts_with("BINF " + sids[0] + " "), "First roster entry is missing");
    const auto* address = staged.data();
    const std::string original(staged);
    hub.receive(2, parse("BINF " + sids[0] + " DEStaged"));
    hub.receive(4, parse("BINF " + sids[2] + " DELive"));
    hub.disconnect(3);
    hub.receive(1, identity(late, 1, "Late"));
    require(hub.output_for_write(9).data() == address && hub.output(9) == original,
            "Presence update changed the staged write");

    std::vector<std::string> lines;
    for (auto frame = hub.output_for_write(9); !frame.empty(); frame = hub.output_for_write(9)) {
        require(hub.queued_bytes() <= limits.output_total, "Roster exceeded the aggregate queue cap");
        lines.emplace_back(frame);
        const bool own = lines.back().starts_with("BINF " + joining + " ");
        require(hub.consume(9, frame.size()) == own, "Only the final own INF can finish synchronization");
    }
    require(hub.ready(9) && lines.size() == 12, "Snapshot or subsequent presence events were lost");
    for (std::size_t index = 0; index < sids.size(); ++index) {
        require(lines[index].starts_with("BINF " + sids[index] + " ") &&
                lines[index].find(" DE" + std::string(72, 'x')) != std::string::npos,
                "Initial entries changed after admission or went out of order");
    }
    require(lines[7].starts_with("BINF " + joining + " ") &&
        lines[8] == "BINF " + sids[0] + " DEStaged\n" && lines[9] == "BINF " + sids[2] + " DELive\n" &&
        lines[10] == "IQUI " + sids[1] + "\n" && lines[11].starts_with("BINF " + late + " "),
        "Presence updates did not follow the snapshot in FIFO order");
    drain(hub, 1);
    require(hub.ready(1), "Concurrent admission did not finish");
}

void nickname_reuse_during_welcome() {
    for (const bool disconnect : {false, true}) {
        LoginLimits limits;
        limits.welcome_text.reset();
        LoginHub hub(limits);
        const auto first = handshake(hub, 1);
        hub.receive(1, identity(first, 1, "Original"));
        drain(hub, 1);
        const auto second = handshake(hub, 2);
        hub.receive(2, identity(second, 2, "Second"));
        drain(hub, 2);
        drain(hub, 1);

        const auto joining = handshake(hub, 3);
        hub.receive(3, identity(joining, 3, "Joining"));
        require(!hub.consume(3, hub.output_for_write(3).size()), "Hub INF ended synchronization");
        const auto staged = hub.output_for_write(3);
        require(staged.starts_with("BINF " + first + " ") && staged.find(" NIOriginal") != staged.npos,
                "First roster entry is missing");
        const auto* remaining_data = staged.data() + 1;
        const std::string original(staged);
        require(!hub.consume(3, 1), "Partial roster entry ended synchronization");

        std::string release;
        if (disconnect) {
            hub.disconnect(1);
            release = "IQUI " + first + '\n';
        } else {
            release = "BINF " + first + " NIRenamed\n";
            hub.receive(1, parse(std::string_view(release).substr(0, release.size() - 1)));
        }
        hub.receive(2, parse("BINF " + second + " NIOriginal"));
        const auto remaining = hub.output_for_write(3);
        require(remaining.data() == remaining_data && remaining == std::string_view(original).substr(1),
                "Nickname reuse changed a partially written roster entry");
        require(!hub.consume(3, remaining.size()), "Roster entry ended synchronization");
        const auto frames = drain(hub, 3);
        require(hub.ready(3) && frames.size() == 4 &&
                frames[0].starts_with("BINF " + second + " ") && frames[0].find(" NISecond") != frames[0].npos &&
                frames[1].starts_with("BINF " + joining + " ") && frames[2] == release &&
                frames[3] == "BINF " + second + " NIOriginal\n",
                "Welcome published a reused nickname before releasing its previous owner");
    }
}

void late_nickname_reuse_during_welcome() {
    LoginLimits limits;
    limits.welcome_text.reset();
    limits.hub_profile.topic = "Old topic";
    LoginHub hub(limits);
    const auto first = handshake(hub, 1);
    hub.receive(1, identity(first, 1, "First"));
    drain(hub, 1);
    const auto second = handshake(hub, 2);
    hub.receive(2, identity(second, 2, "Second"));
    drain(hub, 2);
    drain(hub, 1);
    const auto joining = handshake(hub, 3);
    hub.receive(3, identity(joining, 3, "Joining"));
    require(!hub.consume(3, hub.output_for_write(3).size()), "Hub INF ended synchronization");

    const auto late = handshake(hub, 4);
    hub.receive(4, identity(late, 4, "Original"));
    drain(hub, 4);
    auto profile = limits.hub_profile;
    profile.name = "Renamed";
    profile.topic = "New topic";
    hub.update_hub_profile(profile);
    hub.receive(4, parse("BINF " + late + " NIRenamed"));
    hub.receive(2, parse("BINF " + second + " NIOriginal"));

    const auto frames = drain(hub, 3);
    require(hub.ready(3) && frames.size() == 8 && frames[0].starts_with("BINF " + first + " ") &&
            frames[1].starts_with("BINF " + second + " ") && frames[1].find(" NISecond") != frames[1].npos &&
            frames[2].starts_with("BINF " + joining + " ") &&
            frames[3].starts_with("BINF " + late + " ") && frames[3].find(" NIOriginal") != frames[3].npos &&
            frames[4].starts_with("IINF CT32 NIRenamed ") && frames[5] == "IMSG Topic:\\sNew\\stopic\n" &&
            frames[6] == "BINF " + late + " NIRenamed\n" && frames[7] == "BINF " + second + " NIOriginal\n",
            "Welcome reordered a live profile update or sent the previous topic");
}

void welcome_topic_under_queue_pressure() {
    LoginLimits limits;
    limits.welcome_text.reset();
    limits.hub_profile.topic = "Old topic";
    limits.output_per_client = limits.output_total = 512;
    LoginHub hub(limits);
    const auto observer = handshake(hub, 1);
    hub.receive(1, identity(observer, 1, "Observer"));
    drain(hub, 1);
    const auto joining = handshake(hub, 2);
    hub.receive(2, identity(joining, 2, "Joining"));
    drain(hub, 1);
    auto profile = limits.hub_profile;
    profile.topic = "Intermediate topic";
    hub.update_hub_profile(profile);
    require(drain(hub, 1) == std::vector<std::string>{"IMSG Topic:\\sIntermediate\\stopic\n"},
            "The intermediate topic did not enter the live queue");
    require(hub.queued_bytes() + 6 < limits.output_total, "Welcome already filled the hub queue");
    const auto backlog = hub.send_hub_message(std::string(limits.output_total - hub.queued_bytes() - 6, 'x'),
        dc24h::users::SessionId::from_value(1));
    require(std::get<dc24h::chat::DispatchReport>(backlog).queued == 1 && hub.queued_bytes() == limits.output_total,
            "Topic pressure fixture failed");

    profile.topic = "New topic";
    hub.update_hub_profile(profile);
    require(drain(hub, 1).size() == 1, "Topic unexpectedly fit in a full queue");
    const auto welcome = drain(hub, 2);
    require(hub.ready(2) && welcome.size() == 5 && welcome[3] == "IMSG Topic:\\sIntermediate\\stopic\n" &&
            welcome[4] == "IMSG Topic:\\sNew\\stopic\n", "Welcome reordered two live topic changes under queue pressure");
}

void closing_member() {
    LoginLimits limits;
    limits.welcome_text.reset();
    LoginHub hub(limits);
    const auto joining = handshake(hub, 1); // Older session ID, later admission.
    const auto closing = handshake(hub, 2);
    hub.receive(2, identity(closing, 2, "Closing"));
    drain(hub, 2);
    const auto observer = handshake(hub, 3);
    hub.receive(3, identity(observer, 3, "Observer"));
    drain(hub, 3);
    drain(hub, 2);

    hub.close(2, CloseReason::idle_timeout);
    hub.receive(1, identity(joining, 1, "Joining"));
    hub.disconnect(2);
    const auto frames = drain(hub, 1);
    require(hub.ready(1) && frames.size() == 3 && frames[1].starts_with("BINF " + observer + " ") &&
            frames.back().starts_with("BINF " + joining + " "), "Closing user appeared in a later roster or sent it a quit");
    const auto observed = drain(hub, 3);
    require(observed.size() == 2 && observed[0].starts_with("BINF " + joining + " ") &&
            observed[1] == "IQUI " + closing + "\n", "Existing observer missed the departure");
}

void global_output_pressure() {
    LoginLimits limits;
    limits.output_per_client = 640;
    limits.output_total = 640;
    limits.welcome_text.reset();
    LoginHub hub(limits);
    const auto first = handshake(hub, 1);
    const auto second = handshake(hub, 2);
    const auto third = handshake(hub, 3);
    hub.receive(1, identity(first, 1, "First"));
    drain(hub, 1);
    hub.receive(2, identity(second, 2, "Second"));
    drain(hub, 2);
    hub.receive(3, identity(third, 3, "Third"));
    for (LoginHub::Id id = 1; id <= 3; ++id) {
        drain(hub, id);
        require(hub.ready(id), "Pressure fixture login failed");
    }
    const auto congested = dc24h::users::SessionId::from_value(2);
    const auto healthy = dc24h::users::SessionId::from_value(3);
    const auto queued = std::get<dc24h::chat::DispatchReport>(hub.send_hub_message(std::string(628, 'x'), congested));
    const auto refused = std::get<dc24h::chat::DispatchReport>(hub.send_hub_message("Optional notice", healthy));
    require(queued.queued == 1 && refused.queued == 0 && hub.ready(3) && hub.output(3).empty(),
            "Aggregate pressure on ordinary output closed a healthy recipient");
    hub.receive(1, parse("BINF " + first + " DEUpdated"));
    require(hub.overloaded(2) && hub.must_close(2) && hub.ready(1) && hub.ready(3) &&
            hub.queued_bytes() <= limits.output_total, "Presence overflow did not reclaim the congested queue");
    hub.disconnect(2);
    for (const auto id : {1U, 3U}) {
        require(drain(hub, id) == std::vector<std::string>{"BINF " + first + " DEUpdated\n", "IQUI " + second + "\n"},
                "Presence update and departure did not reach a healthy client in order");
    }
    hub.disconnect(1, false);
    hub.disconnect(3, false);
    require(hub.queued_bytes() == 0, "Aggregate output accounting leaked");
}

void presence_reclaims_multiple_backlogs() {
    LoginLimits limits;
    limits.output_per_client = limits.output_total = 1024;
    limits.welcome_text.reset();
    LoginHub hub(limits);
    const auto first = handshake(hub, 1);
    hub.receive(1, identity(first, 1, "First"));
    const auto second = handshake(hub, 2);
    hub.receive(2, identity(second, 2, "Second"));
    const auto third = handshake(hub, 3);
    hub.receive(3, identity(third, 3, "Third"));
    for (const auto id : {1U, 2U, 3U}) {
        drain(hub, id);
        require(hub.ready(id), "Pressure fixture login failed");
    }
    const auto queue = [&](LoginHub::Id id, std::size_t length) {
        const auto result = hub.send_hub_message(std::string(length, 'x'), dc24h::users::SessionId::from_value(id));
        require(std::get<dc24h::chat::DispatchReport>(result).queued == 1, "Fixture notice did not fit");
    };
    queue(1, 194);
    queue(2, 294);
    queue(3, 344);
    const auto pinned = hub.output_for_write(1);
    const auto update = "BINF " + first + " DE" + std::string(550, 'x');
    hub.receive(1, parse(update));
    require(hub.ready(1) && hub.overloaded(2) && hub.overloaded(3) && hub.queued_bytes() <= limits.output_total,
            "Required presence did not reclaim the two larger backlogs");
    require(hub.output_for_write(1).data() == pinned.data(), "Reclamation moved a surviving peer's pinned output");
    require(drain(hub, 1) == std::vector<std::string>{"IMSG " + std::string(194, 'x') + '\n', update + '\n'},
            "The surviving peer missed a queued frame");
}
