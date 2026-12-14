#include "user_process_test_support.hpp"

namespace {
using namespace process_test;

void check_login(const char* binary, const char* openssl, bool encrypted) {
    AdcHub hub(binary, openssl, "dc24h-user-login", {.log_connections = true});
    const auto watcher = hub.connect(!encrypted);
    watcher->login("Watcher", 1);

    const auto candidate = hub.connect(encrypted);
    candidate->handshake();
    watcher->send("DSTA " + watcher->sid + ' ' + candidate->sid + " 100 BeforeIdentity");
    expect_prefix(*watcher, "ISTA 140 ");
    const auto identity = adc_identity(3);
    auto invalid = identity;
    invalid.cid = adc_identity(4).cid;
    candidate->send(candidate->identity("Unverified", invalid));
    expect_prefix(*candidate, "ISTA 227 ");
    expect_quit(*candidate, candidate->sid);
    candidate->expect_eof();

    watcher->send("BINF " + watcher->sid + " DECheckpoint");
    contains(watcher->line(), "DECheckpoint");
    const auto guest = hub.connect(encrypted);
    guest->login("GośćŻółw", 3, {.fragmented = true});
    const auto joined = watcher->line();
    require(joined.starts_with("BINF " + guest->sid + ' '), "Identified guest missing from roster");
    contains(joined, " ID" + identity.cid);

    const auto duplicate = hub.connect(!encrypted);
    duplicate->handshake();
    duplicate->send(duplicate->identity("Duplicate", identity));
    expect_prefix(*duplicate, "ISTA 224 ");
    expect_quit(*duplicate, duplicate->sid);
    duplicate->expect_eof();

    const auto routed = "DSTA " + watcher->sid + ' ' + guest->sid + " 100 AfterIdentity";
    watcher->send(routed);
    expect_line(*guest, routed);
    guest->send("HSTA 299 Done");
    guest->expect_eof();
    expect_line(*watcher, "IQUI " + guest->sid);
    const auto fresh = hub.connect(encrypted);
    fresh->login("GośćŻółw", 3);
    require(fresh->sid != guest->sid, "Reconnection reused the old SID");
    contains(watcher->line(), " ID" + identity.cid);

    const auto log = hub.stop();
    require(count_text(log, "event=login_ready") == 3 && count_text(log, "event=login_rejected") == 2,
            "Unexpected user admission event counts");
    expect_private_values_absent(log, {identity.pid, "Unverified", "AfterIdentity", "GośćŻółw"});
}
} // namespace

int main(int argc, char** argv) {
    return chat_process_test::run(argc, argv, [](const auto* binary, const auto* openssl) {
        for (const bool encrypted : {false, true}) {
            check_login(binary, openssl, encrypted);
        }
    });
}
