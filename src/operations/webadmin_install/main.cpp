#include "install.hpp"

#include <iostream>

int main(int argc, char** argv) {
    using namespace dc24h::webadmin_install;
    if (argc != 3 && (argc != 5 || std::string_view(argv[3]) != "--install")) {
        std::cerr << "Usage: dc24h-webadmin-install SOURCE VERSION [--install DESTINATION]\n";
        return 2;
    }
    try {
        const fs::path source = argv[1];
        const auto release = verify_release(source, argv[2]);
        if (argc == 5) {
            publish(source / "webadmin/dist", release, fs::absolute(argv[4]));
        }
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "WebAdmin: " << error.what()
                  << ". Run npm ci and npm run build in the matching Git checkout.\n";
        return 1;
    }
}
