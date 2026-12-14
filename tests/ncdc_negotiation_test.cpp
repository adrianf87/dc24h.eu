#include "adc_process_test_hub.hpp"
#include "ncdc_test_support.hpp"
#include "process_test_command.hpp"

#include <iostream>

using namespace process_test;

int main(int argc, char** argv) try {
    require(argc == 4 || (argc == 5 && std::string_view(argv[4]) == "--tls"),
            "Usage: ncdc_negotiation_test HUB NCDC OPENSSL [--tls]");
    ::signal(SIGPIPE, SIG_IGN);
    const bool encrypted = argc == 5;
    const TestDirectory directory("dc24h-ncdc-negotiation");
    AdcHub hub(argv[1], argv[3], "dc24h-ncdc-budget", {
        .log_connections = true,
        .extra_sections = "[security]\nmax_identity_checks_per_minute=2\n"
                          "max_identity_checks_per_second=100000\nmax_pending_logins=1\n"
    });
    auto rejected = hub.connect();
    rejected->handshake();
    auto invalid = adc_identity(1);
    invalid.cid = adc_identity(2).cid;
    rejected->send(rejected->identity("FailedProof", invalid));
    expect_prefix(*rejected, "ISTA 227 ");
    expect_prefix(*rejected, "IQUI " + rejected->sid);
    rejected->expect_eof();

    TerminalClient ncdc(argv[2], directory.path / "session");
    ncdc.command("/set nick dc24hSecurityTest");
    ncdc.command("/open security_test " + ncdc_url(encrypted, encrypted ? hub.tls_port() : hub.plain_port()));
    ncdc.wait([&] { return count_text(hub.log(), "event=login_ready") == 1; });
    ncdc.expect_text("2 users");
    ncdc.command("BudgetNormalProbe");
    ncdc.expect_text("BudgetNormalProbe");
    ncdc.command("/reconnect");
    ncdc.expect_text("Identity verification rate limit exceeded");
    ncdc.wait([&] { return count_text(hub.log(), "event=identity_limit") == 1; });
    ncdc.quit();
    const auto log = hub.stop();
    require(count_text(log, "event=login_ready") == 1, "ncdc reconnected despite exhausted identity quota");
    require(count_text(log, "event=identity_limit") == 1, "Unexpected identity limit event count");
    expect_private_values_absent(log, {"FailedProof", "dc24hSecurityTest", "BudgetNormalProbe", invalid.pid});
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
