#include "api_support.hpp"

#include <iostream>
#include <system_error>

int main(int argc, char** argv) {
    using namespace process_test;
    try {
        require(argc == 4, "Expected enable INI DIRECTORY or get SOCKET TARGET");
        const std::string_view command(argv[1]);
        if (command == "enable") {
            const auto credentials = enable_api(argv[2], argv[3]);
            std::cout << credentials.token << '\n';
        } else {
            require(command == "get", "Unknown fixture API command");
            std::string token;
            require(static_cast<bool>(std::getline(std::cin, token)), "Missing fixture API token");
            std::cout << fetch_status(argv[2], token, argv[3]).dump() << '\n';
        }
        return 0;
    } catch (const std::system_error& error) {
        std::cerr << error.what() << '\n';
        return 2;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
