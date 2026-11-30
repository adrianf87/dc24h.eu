// Synthetic, design-only five-store proposal arithmetic; never writes keys.
#include "ci_auth_proposal_policy.hpp"
#include <iostream>

int main(int argc, char** argv) {
    try {
        const auto args = ci_tool::arguments(argc, argv,
            {"--operation", "--request", "--output"});
        const auto data = ci_evidence::read_json(args.at("--request"), 24 * 1024 * 1024);
        const auto files = ci_auth_proposal::decode_stores(data.at("files"));
        const auto key = ci_auth_proposal::hex_decode(data.at("key").get<std::string>());
        const auto pair = data.at("pair_sha256").get<std::string>();
        const auto& op = args.at("--operation");
        ci_tool::Json result;
        if (op == "propose")
            result = ci_auth_proposal::propose(files, key,
                data.at("generation").get<std::int64_t>(), pair,
                data.value("previous_mac", std::string(64, '0')));
        else if (op == "inspect")
            result = ci_auth_proposal::inspect(data.at("candidate"), files, key,
                                               data.at("checkpoint"), pair);
        else if (op == "successor")
            result = ci_auth_proposal::inspect_successor(data.at("candidate"), files, key,
                                                         data.at("checkpoint"), pair);
        else throw std::runtime_error("Unknown detached proposal operation");
        ci_tool::write_exclusive(args.at("--output"), result);
        std::cout << "Synthetic five-store arithmetic evaluated; no runtime authorization\n";
        return 0;
    } catch (const std::exception&) {
        std::cerr << "Detached design proposal refused; no private bytes exported\n";
        return 1;
    }
}
