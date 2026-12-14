#include "adc_process_test_hub.hpp"
#include "ncdc_test_support.hpp"
#include "process_test_command.hpp"
#include "tls_support.hpp"

#include <iostream>

namespace {
using namespace process_test;

std::string keyprint(const fs::path& path) {
    const auto fingerprint = certificate_sha256(read_test_certificate(path).get());
    constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    std::string encoded;
    unsigned bits = 0;
    unsigned buffer = 0;
    for (const auto byte : fingerprint) {
        buffer = (buffer << 8) | byte;
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            encoded += alphabet[(buffer >> bits) & 31];
        }
    }
    if (bits != 0) {
        encoded += alphabet[(buffer << (5 - bits)) & 31];
    }
    return encoded;
}
} // namespace

int main(int argc, char** argv) try {
    require(argc == 4, "Expected hub, ncdc and OpenSSL executables");
    ::signal(SIGPIPE, SIG_IGN);
    const TestDirectory directory("stage5-ncdc-pin");
    AdcHub hub(argv[1], argv[3], "dc24h-pin-hub", {.plain = false, .log_connections = true});
    const auto other = directory.path / "another.pem";
    create_loopback_certificate(argv[3], other, directory.path / "another.key", directory.path / "openssl.log");
    const auto expected = keyprint(hub.cert());
    const auto different = keyprint(other);
    require(different != expected, "Disposable certificates have the same keyprint");

    const std::string nick = "StageVNcdc";
    const auto url = ncdc_url(true, hub.tls_port()) + "?kp=SHA256/";
    {
        TerminalClient ncdc(argv[2], directory.path / "wrong");
        ncdc.command("/set nick " + nick);
        const auto start = ncdc.mark();
        ncdc.command("/open stage5pin " + url + different);
        ncdc.expect_text("Old keyprint:", start);
        ncdc.quit();
    }
    {
        TerminalClient ncdc(argv[2], directory.path / "matching");
        ncdc.command("/set nick " + nick);
        const auto start = ncdc.mark();
        ncdc.command("/open stage5pin " + url + expected);
        ncdc.expect_text("Welcome " + nick + " to ", start);
        ncdc.wait([&] { return count_text(hub.log(), "event=login_ready") == 1; });
        ncdc.quit();
    }
    const auto log = hub.stop();
    require(count_text(log, "event=accepted") == 2 && count_text(log, "event=login_ready") == 1,
            "Expected two ncdc connections and one admitted login");
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
