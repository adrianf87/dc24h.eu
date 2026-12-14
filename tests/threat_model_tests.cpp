#include "beta_source_checks.hpp"

#include <iomanip>
#include <regex>
#include <sstream>

namespace {
using namespace beta_test;

void check_model(SourceChecks& sources, const fs::path& path,
                 std::initializer_list<std::string_view> phrases) {
    const auto text = sources.check(path, phrases,
        {"HTTP/2 is implemented", "OCSP is implemented", "public gateway is implemented"});
    static const std::regex heading(R"(^### (T[0-9]{2})\b)", std::regex::multiline);
    std::vector<std::string> found;
    for (auto match = std::sregex_iterator(text.begin(), text.end(), heading);
         match != std::sregex_iterator(); ++match) {
        found.push_back((*match)[1]);
    }
    std::vector<std::string> expected;
    for (int number = 1; number <= 16; ++number) {
        std::ostringstream identifier;
        identifier << 'T' << std::setfill('0') << std::setw(2) << number;
        expected.push_back(identifier.str());
    }
    sources.expect(found == expected, path.string() + " must list T01–T16 in order");
    for (const std::string_view link : {"SECURITY_SESSIONS.md", "APACHE2_PROXY.md", "APACHE2_HTTPS.md",
             "ANTI_BRUTEFORCE.md", "AUDIT_LOGS.md", "ADC_AUTHENTICATION.md", "PERMISSIONS.md",
             "SEARCH_SECURITY.md", "TRANSFER_LIMITS.md", "API.md", "DATABASE.md"}) {
        const auto target = "](" + std::string(link) + ')';
        sources.expect(text.find(target) != text.npos, path.string() + " is missing " + target);
    }
    sources.check(path, {"dc24h-account-admin", "Require local", "X-Forwarded-For", "7872471"});
}
} // namespace

int main(int argc, char** argv) {
    using namespace beta_test;
    return test_main([&] {
        require(argc == 2, "Expected the project source directory");
        SourceChecks sources(argv[1]);
        check_model(sources, "doc/us/THREAT_MODEL.md", {
            "# Threat model — alpha-0.9.1", "Schema v9 is unchanged",
            "`configuration.manage` and `hub.manage` stay unimplemented",
            "This is not a public authenticated gateway",
            "HTTP/2, OCSP and automatic certificate renewal are not implemented",
            "The analysis does not add a protocol check, a schema migration, an Apache setting or a WebAdmin control.",
            "beta-0.2 does not mark any of them done.", "No MFA or supported public network exposure.",
            "[Remote gateway](REMOTE_GATEWAY.md)"});
        check_model(sources, "doc/pl/THREAT_MODEL.md", {
            "# Model zagrożeń — alpha-0.9.1", "Schemat v9 pozostaje bez zmian",
            "`configuration.manage` i `hub.manage` pozostają niezaimplementowane",
            "To nie jest publiczna uwierzytelniona brama",
            "HTTP/2, OCSP i automatyczne odnawianie certyfikatu nie są zaimplementowane",
            "Analiza nie dodaje sprawdzenia protokołu, migracji schematu, ustawienia Apache ani mechanizmu WebAdmin.",
            "beta-0.2 nie oznacza żadnego z nich jako ukończonego.", "Brak MFA i publicznego dostępu.",
            "[Brama WebAdmin](REMOTE_GATEWAY.md)"});
        sources.finish();
    });
}
