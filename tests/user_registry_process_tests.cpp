#include "user_process_test_support.hpp"

namespace {
using namespace process_test;

void check_registry(const char* binary, const char* openssl, bool encrypted) {
    AdcHub hub(binary, openssl, "dc24h-user-registry", {.log_connections = true});
    const auto identity = adc_identity(11);
    auto owner = hub.connect(encrypted);
    owner->login("Żółw", 11);
    const auto watcher = hub.connect(!encrypted);
    const auto roster = watcher->login("Watcher", 22);
    contains(owner->line(), " NIWatcher");
    const auto prefix = "BINF " + owner->sid + ' ';
    const auto owns = [&](const auto& frame) { return frame.starts_with(prefix); };
    require(std::ranges::count_if(roster, owns) == 1, "CID owner is missing or duplicated in public roster");
    contains(*std::ranges::find_if(roster, owns), " ID" + identity.cid);

    for (int attempt = 0; attempt < 2; ++attempt) {
        const auto duplicate = hub.connect(!encrypted);
        duplicate->handshake();
        duplicate->send(duplicate->identity("Candidate" + std::to_string(attempt), identity));
        expect_prefix(*duplicate, "ISTA 224 ");
        expect_quit(*duplicate, duplicate->sid);
        duplicate->expect_eof();
        watcher->send("DSTA " + watcher->sid + ' ' + duplicate->sid + " 100 Missing");
        expect_prefix(*watcher, "ISTA 140 ");
        const auto routed = "DSTA " + watcher->sid + ' ' + owner->sid + " 100 RegisteredOwner";
        watcher->send(routed);
        expect_line(*owner, routed);
        owner->send("BINF " + owner->sid + " NIŁoś DECurrentProfile");
        const auto update = owner->line();
        expect_line(*watcher, update);
        excludes(update, " ID");
        contains(update, " NIŁoś");
    }

    const auto previous_sid = owner->sid;
    owner.reset();
    expect_line(*watcher, "IQUI " + previous_sid);
    const auto fresh = hub.connect(encrypted);
    fresh->login("Reconnected", 11);
    require(fresh->sid != previous_sid, "Reconnection reused SID");
    const auto joined = watcher->line();
    require(joined.starts_with("BINF " + fresh->sid + ' '), "Owner not visible after reconnection");
    contains(joined, " ID" + identity.cid);

    watcher->send("DSTA " + watcher->sid + ' ' + previous_sid + " 100 OldLifetime");
    expect_prefix(*watcher, "ISTA 140 ");
    const auto routed = "DSTA " + watcher->sid + ' ' + fresh->sid + " 100 NewLifetime";
    watcher->send(routed);
    expect_line(*fresh, routed);
    fresh->send("BINF " + fresh->sid + " ID" + adc_identity(33).cid);
    expect_prefix(*fresh, "ISTA 2");
    expect_quit(*fresh, fresh->sid);
    fresh->expect_eof();
    expect_line(*watcher, "IQUI " + fresh->sid);
    const auto final = hub.connect(encrypted);
    final->login("Reconnected", 11);
    contains(watcher->line(), " ID" + identity.cid);
    const auto log = hub.stop();
    require(count_text(log, "event=login_ready") == 4, "Unexpected number of initialized users");
    expect_private_values_absent(log, {identity.pid, adc_identity(22).pid,
        "CurrentProfile", "RegisteredOwner", "NewLifetime"});
}
} // namespace

int main(int argc, char** argv) {
    return chat_process_test::run(argc, argv, [](const auto* binary, const auto* openssl) {
        for (const bool encrypted : {false, true}) {
            check_registry(binary, openssl, encrypted);
        }
    });
}
