#include "adc_process_test_hub.hpp"
#include "process_test_command.hpp"

#include <iostream>

namespace {
using namespace process_test;

void presence_limit(const char* binary, const char* openssl, bool encrypted) {
    AdcHub hub(binary, openssl, "dc24h-presence", {.log_connections = true});
    auto owner = hub.connect(encrypted);
    auto observer = hub.connect(!encrypted);
    owner->login("Owner", 1);
    observer->login("Observer", 2);
    expect_prefix(*owner, "BINF " + observer->sid + ' ');
    const auto share = "BINF " + owner->sid + " SS";
    for (unsigned index = 0; index < 8; ++index) {
        const auto frame = share + std::to_string(index);
        owner->send(frame);
        expect_line(*owner, frame);
        expect_line(*observer, frame);
    }
    owner->send(share + '8');
    const auto notice = owner->line();
    require(notice.starts_with(R"(ISTA 100 Presence\supdate\srate\slimit\sexceeded FCBINF)"),
            "Missing presence rate limit notice");
    excludes(notice, "SS8");
    require(!observer->input_ready(200ms), "Observer received a throttled update");
    owner->send(share + '9');
    require(!owner->input_ready(200ms), "Owner received a repeated notice");
    const auto message = "BMSG " + owner->sid + " ValidAfterSyntax";
    owner->send(message);
    expect_line(*owner, message);
    expect_line(*observer, message);
    hub.stop();
}
} // namespace

int main(int argc, char** argv) try {
    require(argc == 3, "Usage: presence_flood_process_tests HUB OPENSSL");
    presence_limit(argv[1], argv[2], false);
    presence_limit(argv[1], argv[2], true);
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
