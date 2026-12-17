#include "renewal.hpp"

#include <csignal>
#include <cstdlib>
#include <iostream>
#include <unistd.h>

namespace {
std::string_view environment(const char* key) {
    const auto* value = std::getenv(key);
    return value ? value : "";
}
} // namespace

int main(int argc, char** argv) {
    using namespace dc24h::tls_renewal;
    if (::geteuid() != 0 || argc != 2) {
        return 1;
    }
    std::signal(SIGPIPE, SIG_IGN);
    try {
        const Host host;
        const Renewal renewal(host);
        const std::string_view operation(argv[1]);
        if (operation == "control") {
            serve(STDIN_FILENO, renewal, [&](int socket) { return allowed_peer(socket, host.hub_identity().first); });
        } else if (operation == "bootstrap") {
            renewal.bootstrap();
        } else if (operation == "run") {
            renewal.run();
        } else if (operation == "recover") {
            renewal.recover();
        } else if (operation == "deploy-hook") {
            renewal.deploy_hook(environment("DC24H_TLS_HOOK_NONCE"), environment("RENEWED_LINEAGE"));
        } else {
            return 1;
        }
        return 0;
    } catch (const std::exception&) {
        std::cerr << "dc24h TLS operation failed; see the root-only TLS audit and Certbot logs\n";
        return 1;
    }
}
