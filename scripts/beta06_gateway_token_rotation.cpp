#include "beta_private_files.hpp"

#include <map>
#include <set>

using namespace beta_test;

int main(int argc, char** argv) {
    return test_main([&] {
        require(argc == 12, "Usage: beta06_gateway_token_rotation {prepare|commit|rollback} "
                "--token PATH --candidate PATH --backup PATH --rate-limits PATH --ack-stopped --ack-isolated");
        const std::string_view action(argv[1]);
        require(action == "prepare" || action == "commit" || action == "rollback", "Unknown offline rotation action");
        std::map<std::string, fs::path> paths;
        std::set<std::string> acknowledged;
        for (int i = 2; i < argc; ++i) {
            const std::string option(argv[i]);
            if (option == "--ack-stopped" || option == "--ack-isolated") {
                require(acknowledged.insert(option).second, "Duplicate offline acknowledgement");
            } else {
                require((option == "--token" || option == "--candidate" || option == "--backup" ||
                         option == "--rate-limits") && i + 1 < argc, "Unknown or incomplete offline rotation option");
                require(paths.emplace(option, argv[++i]).second, "Duplicate offline rotation path");
            }
        }
        require(paths.size() == 4 && acknowledged.size() == 2,
                "Stop all C++/Node writers and acknowledge isolated offline rotation");
        const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        std::string result;
        try {
            result = rotate_token(action, paths.at("--token"), paths.at("--candidate"), paths.at("--backup"),
                                  paths.at("--rate-limits"), now);
        } catch (const std::exception&) {
            throw std::runtime_error("Private token rotation refused; inspect owner-only files offline");
        }
        std::cout << "Offline gateway token rotation " << result << "; restart and verify the local services\n";
    });
}
