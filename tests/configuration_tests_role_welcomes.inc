void saved_role_welcomes() {
    using namespace dc24h;
    using namespace configuration;
    using accounts::Role;
    const auto rejects_stale = [](auto&& change) {
        try { change(); }
        catch (const StaleReview&) { return true; }
        return false;
    };
    Fixture fixture;
    const std::string header = "name=Welcome Hub\r\ndescription=Direct Connect\r\ntopic=Test\r\n";
    Settings settings;
    settings.hub_profile_file = fixture.write(header + "welcome.guest=Welcome = guest", "profile.ini").string();
    HubProfile profile(settings);
    const auto guest = *security::role_rank(Role::guest);
    const auto administrator = *security::role_rank(Role::administrator);
    const auto before = profile.get();
    require(before->role_welcomes[guest] == "Welcome = guest" && !before->role_welcomes[administrator],
        "Saved role welcomes were not loaded");

    const auto changed = profile.set_role_welcome(Role::administrator, "Witamy administratora", "");
    require(changed->role_welcomes[guest] == before->role_welcomes[guest] &&
        changed->role_welcomes[administrator] == "Witamy administratora", "One role's edit changed another role");
    require(changed->user_limit_revision == before->user_limit_revision, "Welcome edit changed the capacity revision");
    require(rejects_stale([&] { (void)profile.set_role_welcome(Role::administrator, "Unreviewed change", ""); }) &&
        profile.get() == changed, "A stale welcome edit replaced the current profile");
    invalid([&] { (void)profile.set_role_welcome(Role::guest, "Second\nline", "Welcome = guest"); });
    invalid([&] { (void)profile.set_role_welcome(Role::pinger, "Welcome", ""); });
    invalid([&] { profile.edit([](auto& next) { next.saved_language = "Polish"; }); });
    require(profile.get() == changed, "An invalid welcome edit replaced the current profile");

    profile.edit([](auto& next) { next.topic = "New topic"; });
    (void)profile.set_role_welcome(Role::guest, "", "Welcome = guest");
    const HubProfile reopened(settings);
    require(reopened.get()->topic == "New topic" && !reopened.get()->role_welcomes[guest] &&
        reopened.get()->role_welcomes[administrator] == "Witamy administratora", "Role welcomes did not round-trip");
    require(before->role_welcomes[guest] == "Welcome = guest" && !before->role_welcomes[administrator],
        "Writing a role welcome modified an old snapshot");

    fixture.write(header + "welcome.guest=Manual edit\r\nwelcome.administrator=Witamy administratora\r\n", "profile.ini");
    const auto active = profile.get();
    require(rejects_stale([&] { (void)profile.set_role_welcome(Role::guest, "Proposed welcome", ""); }) &&
        profile.get() == active, "A live edit replaced a profile changed on disk");
    require(HubProfile(settings).get()->role_welcomes[guest] == "Manual edit", "The manual profile edit was lost");
    Hublist hublist(settings);
    reload_hub_files(settings, profile, hublist);
    const auto reloaded = profile.set_role_welcome(Role::guest, "After reload", "Manual edit");
    require(reloaded->role_welcomes[guest] == "After reload", "A profile reload did not renew the saved baseline");

    for (const auto* invalid_line : {"welcome.pinger=Message", "welcome.unknown=Message", "welcome.guest=",
                                     "welcome.guest=One\r\nwelcome.guest=Two", "welcome.guest=\xEF\xBB\xBFMessage"}) {
        fixture.write(header + invalid_line, "profile.ini");
        invalid([&] { (void)HubProfile(settings); });
    }

    settings.hub_profile_file.clear();
    settings.hub_name_file = fixture.write("Welcome Hub\n", "name.txt").string();
    HubProfile name_only(settings);
    invalid([&] { (void)name_only.set_role_welcome(Role::guest, "Guest welcome", ""); });
    invalid([&] { name_only.edit([&](auto& next) { next.role_welcomes[guest] = "Guest welcome"; }); });
}
