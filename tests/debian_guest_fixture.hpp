#pragma once

#include "process_test_support.hpp"

#include <cstdlib>
#include <sys/stat.h>

namespace debian_guest_fixture {
// Deliberately separate from native GitHub-hosted Ubuntu provenance. The
// root-owned, per-boot cloud-init marker exists only in Stage IV guests.
inline bool authorized() {
    const auto* opt_in = std::getenv("DC24H_DEBIAN_STAGE4");
    const auto* sha = std::getenv("SOURCE_SHA");
    const auto* actions = std::getenv("GITHUB_ACTIONS");
    const auto* runner = std::getenv("RUNNER_ENVIRONMENT");
    if (!opt_in || std::string_view(opt_in) != "1" || !sha ||
        (actions && std::string_view(actions) == "true") ||
        (runner && std::string_view(runner) == "github-hosted")) {
        return false;
    }
    const std::string_view revision(sha);
    if (revision.size() != 40 || revision.find_first_not_of("0123456789abcdef") != revision.npos ||
        revision.find_first_not_of('0') == revision.npos) {
        return false;
    }
    try {
        using namespace process_test;
        const auto version = os_release_value("VERSION_ID");
        struct stat info{};
        constexpr auto marker = "/run/dc24h-debian-stage4";
        if (os_release_value("ID") != "debian" || (version != "11" && version != "12" && version != "13") ||
            ::lstat(marker, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != 0 || info.st_gid != 0 ||
            (info.st_mode & 07777) != 0444 || info.st_size != 40 || read_file(marker) != revision ||
            read_file("/proc/1/comm") != "systemd\n") {
            return false;
        }
        const TestDirectory work("dc24h-debian-guest-identity");
        const auto log = work.path / "virt";
        Child check({"/usr/bin/systemd-detect-virt"}, log);
        return check.wait(5s, "Debian KVM identity") == 0 && read_file(log) == "kvm\n";
    } catch (...) {
        return false;
    }
}
} // namespace debian_guest_fixture
