#include "apache_https_fixture.hpp"

#include <signal.h>
#include <unistd.h>

#include <iostream>

int main(int argc, char** argv) {
    using namespace process_test;
    try {
        require(argc >= 6, "Expected two Apache templates, assets and a browser test command");
        ::signal(SIGPIPE, SIG_IGN);
        const TestDirectory directory("dc24h-apache-preview-tls");
        const auto credentials = make_preview_certificate(directory.path, APACHE_TEST_OPENSSL);
        const ApacheFixture http({APACHE_TEST_EXECUTABLE, APACHE_TEST_MODULES, argv[1], argv[3]});
        const ApacheFixture https({APACHE_TEST_EXECUTABLE, APACHE_TEST_MODULES, argv[2], argv[3], credentials});
        std::vector<std::string> command{argv[4], argv[5],
            "http://127.0.0.1:" + std::to_string(http.http_port()),
            "https://127.0.0.1:" + std::to_string(https.https_port()), credentials.cert.string()};
        command.insert(command.end(), argv + 6, argv + argc);
        Child browser(std::move(command), STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO,
                      {"NODE_EXTRA_CA_CERTS=" + credentials.cert.string()}, true);
        try {
            require(browser.wait(75s, "Installed WebAdmin browser test") == 0, "Installed WebAdmin browser test failed");
        } catch (const std::exception&) {
            if (browser.pid() > 0) {
                ::kill(-browser.pid(), SIGKILL);
            }
            throw;
        }
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
