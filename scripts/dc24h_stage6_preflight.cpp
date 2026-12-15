#include "twilight_evidence.hpp"
#include "twilight_evidence_cli.hpp"
#include "../src/operations/command.hpp"

int main(int argc, char** argv) {
    using namespace dc24h::twilight;
    return evidence_main(argc, argv, "--root", [](const fs::path& root, auto sha, auto image, const fs::path& output) {
        const auto actual = dc24h::operations::command({"git", "-C", root.string(), "rev-parse", "HEAD"});
        if (!actual || *actual != sha) {
            throw std::invalid_argument("Source tree does not match the exact Git checkout head");
        }
        write_report(output, preflight(root, sha, image));
    });
}
