#include "beta_recovery_support.hpp"

#include <csignal>

using namespace beta_test;

int main() {
    ::signal(SIGPIPE, SIG_IGN);
    return test_main([] {
        const TestDirectory directory("dc24h-offline-capture");
        const auto client = directory.path / "client";
        const auto transcript = directory.path / "transcript";
        write_private_file(client, R"sh(#!/bin/sh
set -eu
printf 'started\n' > "$1"
IFS= read -r line
test "$line" = 'FLUSH TABLES WITH READ LOCK;'
IFS= read -r line
test "$line" = "SELECT 'CI_LOCKED';"
printf 'lock requested\n' >> "$1"
if test "$2" = timeout; then
    sleep 10
    exit 1
fi
printf '%s\n' "$2"
IFS= read -r line
test "$line" = 'UNLOCK TABLES;'
IFS= read -r line
test "$line" = quit
printf 'lock released\n' >> "$1"
)sh");
        fs::permissions(client, fs::perms::owner_all);
        const auto argv = [&](std::string mode) { return std::vector{client.string(), transcript.string(), mode}; };
        locked_offline_capture(true, argv("CI_LOCKED"), [&] {
            require(read_file(transcript) == "started\nlock requested\n", "SQL lock was released before the pair completed");
        });
        require(read_file(transcript) == "started\nlock requested\nlock released\n", "SQL lock was not released cleanly");

        for (const auto* marker : {"timeout", "not_locked"}) {
            bool captured = false;
            rejects([&] { locked_offline_capture(true, argv(marker), [&] { captured = true; }, 1s); }, "read lock");
            require(!captured && read_file(transcript) == "started\nlock requested\n", "Unverified offline capture started");
        }
        fs::remove(transcript);
        rejects([&] { locked_offline_capture(false, argv("CI_LOCKED"), [] {}, 1s); }, "not available");
        require(!fs::exists(transcript), "Disconnected database attempted to launch a client");
    });
}
