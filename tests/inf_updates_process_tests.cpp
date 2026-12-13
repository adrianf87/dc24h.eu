#include "chat_process_test_support.hpp"

#include <map>
#include <sstream>

namespace {
using namespace chat_process_test;
using Roster = std::map<std::string, std::map<std::string, std::string>>;

void apply_inf(Roster& roster, const std::string& line) {
    if (!line.starts_with("BINF ")) {
        return;
    }
    std::istringstream frame(line);
    std::string command, sid, field;
    frame >> command >> sid;
    auto& user = roster[sid];
    while (frame >> field) {
        const auto key = field.substr(0, 2);
        if (field.size() == 2) {
            user.erase(key);
        } else {
            user[key] = field.substr(2);
        }
    }
}

void updates(const std::string& binary, const std::string& openssl) {
    for (const bool encrypted : {false, true}) {
        AdcHub hub(binary, openssl, "dc24h-inf-update", {.log_connections = true});
        auto owner = hub.connect(encrypted);
        auto observer = hub.connect(!encrypted);
        Roster roster;
        for (const auto& frame : owner->login("Owner", 1)) {
            apply_inf(roster, frame);
        }
        for (const auto& frame : observer->login("Observer", 2)) {
            apply_inf(roster, frame);
        }
        expect_prefix(*owner, "BINF " + observer->sid + ' ');

        const auto header = "BINF " + owner->sid;
        const std::string details = R"( NIŻółw DEZażółć\sgęślą SS0 SF3 SL2 SUTCP4,ADC0 I4)";
        const std::string suffix = " US4096 EMx@example.test APClient LOpl_PL";
        owner->send(header + details + "0.0.0.0" + suffix + " XXprivate");
        const auto delta = owner->line();
        require(delta == header + details + "127.0.0.1" + suffix, "Wrong incremental INF");
        expect_line(*observer, delta);
        require(delta.find(" ID") == delta.npos);
        apply_inf(roster, delta);

        owner->send(header + " DE EM SU US RF");
        const auto canceled = header + " DE EM SU US";
        expect_line(*owner, canceled);
        expect_line(*observer, canceled);
        apply_inf(roster, canceled);

        owner->send(header + " XXprivate YY");
        owner->send(header + " SS0");
        expect_line(*owner, header + " SS0");
        expect_line(*observer, header + " SS0");
        auto newcomer = hub.connect(encrypted);
        Roster newcomer_roster;
        for (const auto& frame : newcomer->login("Newcomer", 3)) {
            apply_inf(newcomer_roster, frame);
        }
        require(newcomer_roster.at(owner->sid) == roster.at(owner->sid), "New user roster differs from INF updates");
        expect_prefix(*owner, "BINF " + newcomer->sid + ' ');
        expect_prefix(*observer, "BINF " + newcomer->sid + ' ');

        owner->send(header + " NIUncommitted DEBad SS-1");
        expect_prefix(*owner, "ISTA 243 ");
        const auto quit = "IQUI " + owner->sid;
        const auto terminal = owner->line();
        require(terminal == quit || terminal.starts_with(quit + ' '));
        owner->expect_eof();
        expect_line(*observer, quit);
        expect_line(*newcomer, quit);
        auto replacement = hub.connect(encrypted);
        replacement->login("Żółw", 1);
        require(observer->line().find(" ID" + adc_identity(1).cid) != std::string::npos);
        expect_prefix(*newcomer, "BINF " + replacement->sid + ' ');

        const auto log = hub.stop();
        std::size_t count = 0;
        for (std::size_t at = 0; (at = log.find("event=login_ready", at)) != log.npos; ++at) {
            ++count;
        }
        require(count == 4, "Expected four successful logins");
        expect_private_values_absent(log, {"Uncommitted", "XXprivate", "Zażółć", adc_identity(1).pid});
    }
}
} // namespace

int main(int argc, char** argv) {
    return chat_process_test::run(argc, argv, updates);
}
