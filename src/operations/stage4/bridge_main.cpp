#include "webadmin_bridge.hpp"

#include <chrono>
#include <cstdlib>
#include <iostream>
#include <pwd.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

namespace {
using namespace dc24h::stage4;
using namespace std::chrono_literals;

int reload(std::string_view operation, const Endpoint& endpoint, uid_t uid) {
    const auto* hostname = std::getenv("DC24H_TLS_RELOAD_HOSTNAME");
    if (!hostname || uid == 0 || ::geteuid() != uid) {
        return 1;
    }
    try {
        using nlohmann::json;
        const json expected{{"schema", 1}, {"hostname", hostname},
            {"certificate_chain", "/etc/dc24h-tls/served/current/fullchain.pem"},
            {"private_key_path", "/etc/dc24h-tls/served/current/privkey.pem"}};
        if (serving_tls("GET", endpoint) == expected &&
            (operation == "tls-probe" || serving_tls("POST", endpoint) == json{{"status", "reloaded"}})) {
            return 0;
        }
    } catch (const std::exception&) {}
    return 1;
}

std::string wait_for_authority(const Endpoint& endpoint, uid_t uid) {
    for (int attempt = 0;; ++attempt) {
        try {
            return checked_hub_credentials(endpoint, uid);
        } catch (const std::system_error& error) {
            if (error.code() != std::errc::no_such_file_or_directory || attempt >= 39) {
                throw;
            }
        }
        std::this_thread::sleep_for(250ms);
    }
}
} // namespace

int main(int argc, char** argv) {
    const auto* hub = ::getpwnam("dc24h-stage3");
    const auto uid = hub ? hub->pw_uid : 0;
    const auto paths = installed_bridge_paths();
    if (argc == 2 && (std::string_view(argv[1]) == "tls-probe" || std::string_view(argv[1]) == "tls-reload")) {
        const auto status = reload(argv[1], paths.live, uid);
        if (status != 0) {
            std::cerr << "dc24h ADCS TLS reload unavailable or refused\n";
        }
        return status;
    }
    if (argc != 1) {
        return 2;
    }
    const auto* web = ::getpwnam("dc24h-webadmin");
    if (!web || uid == 0 || web->pw_uid == 0 || uid == web->pw_uid || ::geteuid() != uid || ::getegid() != web->pw_gid) {
        std::cerr << "Stage IV bridge: service identity refused\n";
        return 1;
    }
    const auto web_uid = web->pw_uid;
    struct stat parent{};
    if (::lstat(paths.socket.parent_path().c_str(), &parent) != 0 || !S_ISDIR(parent.st_mode) ||
        parent.st_uid != uid || parent.st_gid != web->pw_gid || (parent.st_mode & 0777) != 0750) {
        std::cerr << "Stage IV bridge: unsafe runtime directory\n";
        return 1;
    }
    try {
        BridgeServer server(paths, web_uid, wait_for_authority(paths.authority, uid));
        server.run();
    } catch (const std::exception&) {
        std::cerr << "Stage IV bridge: private sockets unavailable\n";
        return 1;
    }
    return 0;
}
