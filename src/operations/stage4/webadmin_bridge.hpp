#pragma once

#include "maxminddb.hpp"
#include "dc24h/storage/file.hpp"

#include <filesystem>
#include <nlohmann/json.hpp>
#include <stop_token>
#include <sys/types.h>

namespace dc24h::stage4 {

struct Endpoint {
    std::filesystem::path socket;
    std::filesystem::path token;
};
struct BridgePaths {
    std::filesystem::path socket;
    Endpoint authority;
    Endpoint live;
};

BridgePaths installed_bridge_paths();
std::string checked_hub_credentials(const Endpoint& endpoint, uid_t uid);
nlohmann::json serving_tls(std::string_view method, const Endpoint& endpoint);

class BridgeServer {
public:
    BridgeServer(BridgePaths paths, uid_t webadmin_uid, std::string authority_token);
    ~BridgeServer();
    BridgeServer(const BridgeServer&) = delete;
    BridgeServer& operator=(const BridgeServer&) = delete;

    void run(std::stop_token stop = {}, bool automatic_updates = true);

private:
    void serve(int socket);

    const BridgePaths paths_;
    const uid_t webadmin_uid_;
    const std::string authority_token_;
    maxmind::Databases databases_;
    storage::FileDescriptor listener_;
};

} // namespace dc24h::stage4
