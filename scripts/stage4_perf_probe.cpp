#include "stage4_performance.hpp"

#include <csignal>

int main(int argc, char** argv) {
    using namespace beta_test;
    constexpr auto usage = "Usage: stage4_perf_probe --profile adc|adcs|webadmin|api --port PORT --ack-isolated "
        "[--requests N] [--rate N] [--concurrency N] [--timeout SECONDS] "
        "[--ca-file PATH] [--cookie-file PATH] [--target-pid PID]";
    if (argc == 2 && std::string_view(argv[1]) == "--help") {
        std::cout << usage << '\n';
        return 0;
    }
    ProbeOptions options;
    try {
        options = probe_arguments({argv + 1, argv + argc});
    } catch (const std::exception& error) {
        std::cerr << usage << '\n' << error.what() << '\n';
        return 2;
    }
    try {
        require(std::signal(SIGPIPE, SIG_IGN) != SIG_ERR, "Cannot protect the probe from a closed connection");
        const auto report = run_stage4_probe(options);
        std::cout << report.dump() << '\n';
        return report.at("failure") == 0 ? 0 : 1;
    } catch (const std::exception&) {
        std::cerr << "Stage IV performance probe refused; check the local inputs.\n";
        return 1;
    }
}
