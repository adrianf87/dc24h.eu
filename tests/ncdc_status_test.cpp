#include "adc_process_test_hub.hpp"
#include "ncdc_test_support.hpp"
#include "process_test_command.hpp"

#include <iostream>

using namespace process_test;

int main(int argc, char** argv) try {
    require(argc == 4 || (argc == 5 && std::string_view(argv[4]) == "--tls"),
            "Usage: ncdc_status_test HUB NCDC OPENSSL [--tls]");
    ::signal(SIGPIPE, SIG_IGN);
    const bool encrypted = argc == 5;
    const TestDirectory directory("dc24h-ncdc-status");
    AdcHub hub(argv[1], argv[3], "dc24h-ncdc-duplicate",
               {.log_connections = true, .extra_sections = "[chat]\nmax_text_bytes=24\n"});
    auto owner = hub.connect();
    owner->login("dc24hStatusTest", 17);
    auto observer = hub.connect();
    observer->login("Observer", 18);
    expect_prefix(*owner, "BINF " + observer->sid + ' ');

    TerminalClient ncdc(argv[2], directory.path / "session");
    ncdc.command("/set nick dc24hStatusTest");
    ncdc.command("/open status_test " + ncdc_url(encrypted, encrypted ? hub.tls_port() : hub.plain_port()));
    ncdc.expect_text("Nickname already in use");
    ncdc.wait([&] { return count_text(hub.log(), "event=login_rejected") == 1; });
    require(count_text(hub.log(), "event=login_ready") == 2, "Duplicate nickname became visible");
    const auto update = "BINF " + owner->sid + " DEAlive";
    owner->send(update);
    expect_line(*owner, update);
    expect_line(*observer, update);
    const auto sid = owner->sid;
    owner.reset();
    expect_line(*observer, "IQUI " + sid);

    ncdc.command("/reconnect");
    ncdc.wait([&] { return count_text(hub.log(), "event=login_ready") == 3; });
    const auto joined = observer->line();
    contains(joined, " NIdc24hStatusTest");
    ncdc.expect_text("3 users");
    const auto checkpoint = ncdc.mark();
    ncdc.command("RecoverableStatusChatLimit");
    ncdc.expect_text("Chat text limit exceeded", checkpoint);
    ncdc.command("NormalAfterStatus");
    expect_prefix(*observer, "BMSG " + joined.substr(5, 4) + " NormalAfterStatus");
    ncdc.expect_text("NormalAfterStatus", checkpoint);
    ncdc.quit();
    expect_line(*observer, "IQUI " + joined.substr(5, 4));
    const auto log = hub.stop();
    require(count_text(log, "event=login_rejected") == 1, "Unexpected nickname rejection count");
    expect_private_values_absent(log, {"dc24hStatusTest", "RecoverableStatusChatLimit", "NormalAfterStatus"});
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
