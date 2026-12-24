#include "process_test_command.hpp"

#include <csignal>
#include <iostream>

namespace {
using namespace process_test;

void check_cli(const std::string& hub) {
    const auto cli = [&](const Arguments& args) { return capture(append({hub}, args)); };

    const auto version = cli({"--version"});
    version.expect(0);
    require(version.out == "dc24h.eu RC.2 Build 85 (0.9.20-rc.2+build.85)\n", "Unexpected CLI version");
    require(version.err.empty(), "Version wrote to stderr");

    const auto help = cli({"--help"});
    help.expect(0);
    contains(help.out, "SIGTERM");
    contains(help.out, "Run dc24h.eu in the foreground");
    require(help.err.empty(), "Help wrote to stderr");

    const auto polish = cli({"--language", "pl", "--help"});
    polish.expect(0);
    contains(polish.out, "Użycie:");
    contains(polish.out, "Program dc24h.eu działa");
    contains(cli({"--language", "us", "--help"}).out, "Usage:");
    require(cli({"--help", "--language", "pl"}).out == polish.out, "Help depends on language flag order");
    for (const Arguments& args : {Arguments{"--language"}, {"--language", "de"}, {"--language", "pl", "--listen"}}) {
        cli(args).expect(2);
    }
    contains(cli({"--language", "pl", "--unknown"}).err, "Nieprawidłowe argumenty");

    for (const Arguments& args : {Arguments{"--unknown"}, {"--help", "extra"}, {"--version", "extra"}}) {
        const auto result = cli(args);
        result.expect(2);
        contains(result.err, "Invalid arguments");
        require(result.out.empty(), "An invalid command wrote to stdout");
    }
}

std::string run_and_stop(const std::string& hub, std::string_view language, const std::vector<int>& signals) {
    const CommandStreams streams;
    Child child({hub, "--listen", "127.0.0.1:0", "--language", std::string(language)},
                streams.in.get(), streams.out.get(), streams.err.get());
    const auto ready = language == "pl" ? "Sieć nasłuchuje na" : "Core running";
    wait_for([&] {
        require(!child.poll(), "Core exited before shutdown was requested");
        return streams.errors().find(ready) != std::string::npos;
    }, 5s, "Core startup timed out");
    for (const int number : signals) {
        child.signal(number, "Signal hub");
    }
    const auto result = streams.wait(child, 5s);
    result.expect(0);
    require(result.out.empty(), "Core wrote to stdout");
    if (language == "pl") {
        contains(result.err, "Core zatrzymany");
        excludes(result.err, "Core stopped");
    } else {
        require(count_text(result.err, "Core stopping") == 1, "Expected one stopping message");
        require(count_text(result.err, "Core stopped") == 1, "Expected one stopped message");
        require(result.err.find("Core stopping") < result.err.find("Core stopped"), "Unexpected shutdown order");
        contains(result.err, "Received SIG");
    }
    return result.err;
}
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 2, "Expected the hub executable");
        const auto hub = fs::absolute(argv[1]).string();
        check_cli(hub);
        run_and_stop(hub, "pl", {SIGTERM});
        contains(run_and_stop(hub, "us", {SIGINT}), "Received SIGINT");
        contains(run_and_stop(hub, "us", {SIGTERM}), "Received SIGTERM");
        std::vector<int> repeated;
        for (int i = 0; i < 10; ++i) {
            repeated.insert(repeated.end(), {SIGTERM, SIGINT});
        }
        for (int i = 0; i < 10; ++i) {
            run_and_stop(hub, "us", repeated);
        }
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
