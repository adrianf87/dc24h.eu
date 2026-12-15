#include "twilight_evidence.hpp"
#include "twilight_evidence_cli.hpp"

#include <fstream>

int main(int argc, char** argv) {
    using namespace dc24h::twilight;
    return evidence_main(argc, argv, "--report", [](const fs::path& input, auto sha, auto image, const fs::path& output) {
        write_report(output, migration_gate(Json::parse(std::ifstream(input)), sha, image));
    });
}
