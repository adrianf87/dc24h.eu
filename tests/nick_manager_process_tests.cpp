#include "adc_process_test_hub.hpp"
#include "process_test_command.hpp"

#include <array>
#include <iostream>

namespace {
using namespace process_test;

void rename_and_reuse(const char* binary, const char* openssl, bool encrypted) {
    AdcHub hub(binary, openssl, "dc24h-nicknames");
    auto first = hub.connect(encrypted);
    first->login("Original", 1);
    auto observer = hub.connect(!encrypted);
    observer->login("Observer", 2);
    contains(first->line(), " NIObserver");

    const std::string longest(64, 'N');
    for (const auto& target : std::array{std::string("Żółw"), std::string("Żółw"), longest}) {
        first->send("BINF " + first->sid + " NI" + target + " DEUpdated");
        const auto update = first->line();
        expect_line(*observer, update);
        contains(update, " NI" + target);
        contains(update, " DEUpdated");
    }

    auto replacement = hub.connect(encrypted);
    replacement->login("Original", 3);
    contains(first->line(), " NIOriginal");
    contains(observer->line(), " NIOriginal");
    replacement->send("BINF " + replacement->sid + " NI" + longest + " DEAttack");
    expect_prefix(*replacement, "ISTA 222 ");
    expect_prefix(*replacement, "IQUI " + replacement->sid + ' ');
    replacement->expect_eof();
    expect_line(*observer, "IQUI " + replacement->sid);
    expect_line(*first, "IQUI " + replacement->sid);
    const auto sid = first->sid;
    first.reset();
    expect_line(*observer, "IQUI " + sid);
    auto fresh = hub.connect(encrypted);
    for (const auto& frame : fresh->login(longest, 1)) {
        excludes(frame, " NIOriginal");
        excludes(frame, "DEAttack");
    }
    contains(observer->line(), " NI" + longest);
    hub.stop();
}

void invalid_names(const char* binary, const char* openssl, bool encrypted) {
    AdcHub hub(binary, openssl, "dc24h-invalid-nicknames");
    auto observer = hub.connect(!encrypted);
    observer->login("Observer", 1);
    unsigned seed = 2;
    for (const auto& invalid : std::array{std::string(R"(Bad\sName)"), std::string("Bad\xe2\x80\x8b"),
                                          std::string(65, 'X')}) {
        auto peer = hub.connect(encrypted);
        peer->login("Candidate", seed++);
        contains(observer->line(), " NICandidate");
        const auto prefix = "BINF " + peer->sid + " NI";
        peer->send(prefix + "e\xcc\x81");
        peer->send(prefix + "Candidate DEStillHere");
        const auto update = peer->line();
        expect_line(*observer, update);
        contains(update, " NICandidate");
        contains(update, " DEStillHere");
        peer->send(prefix + invalid);
        expect_prefix(*peer, "ISTA 2");
        expect_prefix(*peer, "IQUI " + peer->sid + ' ');
        peer->expect_eof();
        expect_line(*observer, "IQUI " + peer->sid);
    }
    auto fresh = hub.connect(encrypted);
    fresh->login("Candidate", 9);
    contains(observer->line(), " NICandidate");
    hub.stop();
}
} // namespace

int main(int argc, char** argv) try {
    require(argc == 3, "Usage: nick_manager_process_tests HUB OPENSSL");
    for (const bool encrypted : {false, true}) {
        rename_and_reuse(argv[1], argv[2], encrypted);
        invalid_names(argv[1], argv[2], encrypted);
    }
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
