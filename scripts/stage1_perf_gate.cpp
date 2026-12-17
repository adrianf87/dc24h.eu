#include "stage4_performance.hpp"

int main(int argc, char** argv) {
    using namespace beta_test;
    constexpr auto usage = "Usage: stage1_perf_gate --policy FILE --evidence FILE";
    if (argc == 2 && std::string_view(argv[1]) == "--help") {
        std::cout << usage << '\n';
        return 0;
    }
    fs::path policy;
    fs::path evidence;
    for (int i = 1; i + 1 < argc; i += 2) {
        const std::string_view option(argv[i]);
        if (option == "--policy" && policy.empty()) {
            policy = argv[i + 1];
        } else if (option == "--evidence" && evidence.empty()) {
            evidence = argv[i + 1];
        } else {
            break;
        }
    }
    if (argc != 5 || policy.empty() || evidence.empty()) {
        std::cerr << usage << '\n';
        return 2;
    }
    try {
        const auto result = evaluate_stage1_performance(Json::parse(read_file(policy)),
                                                        Json::parse(read_file(evidence)));
        std::cout << result.dump() << '\n';
        return result.at("numerical_thresholds_met") == true ? 0 : 1;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
