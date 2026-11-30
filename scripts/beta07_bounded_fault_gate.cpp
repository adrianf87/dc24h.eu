// Redacted and bounded CTest slow-peer/drain fault evidence qualification.
#include "ci_fault_policy.hpp"
#include <iostream>

int main(int argc, char** argv) {
    try {
        const auto args = ci_tool::arguments(argc, argv,
            {"--junit", "--sha", "--os-image", "--output"});
        const auto result = ci_fault::evaluate(
            ci_tool::XmlDocument(ci_tool::read_file(args.at("--junit"), 10 * 1024 * 1024)),
            args.at("--sha"), args.at("--os-image"));
        ci_tool::write_exclusive(args.at("--output"), result);
        std::cout << "Bounded disposable ADC/ADCS/TLS/drain fault evidence qualified; no SLA\n";
        return 0;
    } catch (const std::exception&) {
        std::cerr << "Bounded fault evidence refused; private details suppressed\n";
        return 2;
    }
}
