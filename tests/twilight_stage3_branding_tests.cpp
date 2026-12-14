#include "beta_source_checks.hpp"
#include "process_test_command.hpp"

#include <regex>

int main(int argc, char** argv) {
    using namespace beta_test;
    return test_main([&] {
        require(argc == 2, "Expected the project source directory");
        SourceChecks sources(argv[1]);
        sources.check("src/main.cpp", {R"(std::cout << "dc24h.eu ")"});
        sources.check("src/main/hub.cpp", {R"(std::string("Starting dc24h.eu "))"});
        for (const std::string language : {"us", "pl"}) {
            sources.check("languages/" + language + "/messages.hpp",
                          {"dc24h.eu", "dc24h [--language us|pl] --help | --version"});
        }
        for (const std::string name : {"dc24h", "dc24h-control", "dc24h-remote-gateway"}) {
            sources.check("config/" + name + ".service.example", {"Description=dc24h.eu"});
        }
        sources.check("src/api/server/status.cpp", {R"(\"name\":\"dc24h.eu\")", R"(\"product_id\":\"dc24h\")"});
        const auto status = sources.check("webadmin/src/lib/status.ts",
            {"server.product_id === PRODUCT_ID && server.name === PRODUCT_NAME"});
        sources.expect(count_text(status, "!hasStatusIdentity(root, server)") == 2,
                       "WebAdmin status parsers must both enforce the exact product identity");
        sources.check("webadmin/tests/status.test.ts", {"assert.throws(() => parseSnapshot(candidate)"});

        for (const std::string file : {"apache2-webadmin-https.conf.example", "apache2-webadmin-https-proxy.conf.example"}) {
            sources.check("config/" + file, {"ServerName dc24h.eu"}, {"ServerName dc24h.eu-twilight"});
        }
        sources.check("config/apache2-webadmin-https-proxy.conf.example", {"https://dc24h.eu"});
        sources.check("webadmin/server/remote-webauthn.ts",
            {"rpName: PRODUCT_NAME, rpID", "expectedOrigin: origin", "expectedRPID: rpID"},
            {"expectedRPID: PRODUCT_NAME"});

        sources.check("include/dc24h/chat/settings.hpp", {"default_welcome_message = dc24h::welcome_message;"});
        sources.check("cmake/version.hpp.in", {R"(welcome_message = "Welcome <user-login> to <hub-name>";)"});
        sources.check("config/dc24h.ini.example", {"welcome_message = Welcome <user-login> to <hub-name>"});
        const auto build = sources.check("CMakeLists.txt");
        std::smatch version;
        const std::regex setting(R"version(^set\(DC24H_VERSION "([^"]+)"\)$)version", std::regex::multiline);
        require(std::regex_search(build, version, setting), "Missing runtime version");
        const auto legacy_welcome = R"(HUB_SOFTWARE = b'IMSG Software:\\sdc24h.eu\\s)" + version[1].str() + '\'';
        sources.check("tests/adc_process_test_peer.py", {legacy_welcome});
        sources.check("tests/adc_process_test_peer.cpp", {R"(IMSG Software:\sdc24h.eu\s)", "std::string(dc24h::version)"});
        for (const auto* file : {"tests/user_session_process_tests.cpp", "tests/user_list_process_tests.cpp",
                 "tests/message_routing_process_tests.cpp", "tests/private_chat_process_tests.cpp"}) {
            sources.check(file, {"->read_welcome("});
        }
        sources.finish();
    });
}
