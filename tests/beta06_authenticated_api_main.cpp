#include "beta_recovery_support.hpp"

#include <csignal>

using namespace beta_test;

int main(int argc, char** argv) {
    ::signal(SIGPIPE, SIG_IGN);
    return test_main([&] {
        require(argc == 5 || argc == 6,
                "Usage: beta06_authenticated_api_process_tests ROOT HUB SEEDER ADMIN [HISTORICAL_CHECKOUT]");
        run_authenticated_process(fs::canonical(argv[1]), fs::canonical(argv[2]), fs::canonical(argv[3]),
                                  fs::canonical(argv[4]), argc == 6 ? fs::canonical(argv[5]) : fs::path{});
    });
}
