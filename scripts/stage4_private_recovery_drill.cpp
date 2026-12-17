#include "stage4_private_recovery.hpp"

int main(int argc, char** argv) {
    constexpr auto usage = "Usage: stage4_private_recovery_drill snapshot|verify|restore --source PATH "
        "--ack-isolated [--destination PATH --ack-stopped]";
    if (argc == 2 && std::string_view(argv[1]) == "--help") {
        std::cout << usage << '\n';
        return 0;
    }
    try {
        std::cout << beta_test::private_recovery_command({argv + 1, argv + argc}).dump() << '\n';
        return 0;
    } catch (const std::invalid_argument& error) {
        std::cerr << usage << '\n' << error.what() << '\n';
        return 2;
    } catch (const std::exception&) {
        std::cerr << "Private Stage IV recovery drill refused; inspect isolated state offline.\n";
        return 1;
    }
}
