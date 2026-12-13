#include "beta09_stage2_auth_proposal.hpp"

using namespace beta_test;

int main() {
    return test_main([] {
        const std::string key(32, 'K'), pair(64, 'a');
        const proposal::Stores files{
            {"mfa.json", "{\"schema\":1,\"accounts\":{\"7\":\"" + std::string(32, 'A') + "\"}}\n"},
            {"replay.jsonl", "{\"actor\":\"7\",\"step\":4}\n"},
            {"audit.jsonl", "{\"synthetic\":\"hash-chain-placeholder\"}\n"},
            {"passkeys.json", "{\"schema\":1,\"credentials\":[{\"counter\":4}]}\n"},
            {"rate-limits.json", "{\"schema\":1,\"buckets\":[{\"count\":4}]}\n"}
        };
        const auto candidate = proposal::propose(files, key, 5, pair);
        const Json pin{{"generation", 5}, {"mac", candidate.at("mac")}};
        require(proposal::inspect(candidate, files, key, pin, pair) == Json{{"schema", 1}, {"design_only", true},
            {"files_matched", 5}, {"runtime_authenticity_activated", false}});
        require(candidate.at("stores").size() == files.size() && candidate.dump().find("AAAA") == std::string::npos);
        // Verify the canonical payload and MAC against the former standalone model.
        require(candidate.at("mac") == "cbc1d8a508ed2e8d52157fc94fb58f2468072e9a5ba3243b01a74131ce505339");
        struct Edit {
            std::string name;
            std::string old_bytes;
            std::string new_bytes;
        };
        const std::array edits{Edit{"mfa.json", std::string(32, 'A'), std::string(32, 'B')},
            Edit{"replay.jsonl", "\"step\":4", "\"step\":1"}, Edit{"passkeys.json", "\"counter\":4", "\"counter\":0"},
            Edit{"rate-limits.json", "\"count\":4", "\"count\":1"}, Edit{"audit.jsonl", "placeholder", "PLACEHOLDER"}};
        for (const auto& [name, old_bytes, new_bytes] : edits) {
            require(old_bytes.size() == new_bytes.size());
            auto changed = files;
            auto& data = changed.at(name);
            const auto offset = data.find(old_bytes);
            require(offset != data.npos);
            data.replace(offset, old_bytes.size(), new_bytes);
            rejects([&] { proposal::inspect(candidate, changed, key, pin, pair); }, "Torn or changed");
            changed.erase(name);
            rejects([&] { proposal::inspect(candidate, changed, key, pin, pair); }, "Five complete");
        }
        rejects([&] { proposal::inspect(candidate, files, key, pin, std::string(64, 'b')); }, "Torn or changed");
        rejects([&] { proposal::inspect(candidate, files, std::string(32, 'W'), pin, pair); }, "Unauthenticated");
        rejects([&] { proposal::inspect(candidate, files, "", pin, pair); }, "256-bit");
        rejects([&] { proposal::inspect(candidate, files, key, nullptr, pair); }, "independent Owner checkpoint");
        auto tampered = candidate;
        tampered["mac"] = std::string(64, '0');
        rejects([&] { proposal::inspect(tampered, files, key, pin, pair); }, "Unauthenticated");
        const auto mac = candidate.at("mac").get<std::string>();
        const auto successor = proposal::propose(files, key, 6, pair, mac);
        require(proposal::inspect_successor(successor, files, key, pin, pair).at("design_only") == true);
        const Json new_pin{{"generation", 6}, {"mac", successor.at("mac")}};
        rejects([&] { proposal::inspect(candidate, files, key, new_pin, pair); }, "Rollback");
        rejects([&] { proposal::inspect_successor(candidate, files, key, new_pin, pair); }, "Nonmonotonic");
        rejects([&] {
            proposal::inspect_successor(proposal::propose(files, key, 7, pair, mac), files, key, pin, pair);
        }, "Nonmonotonic");
        tampered = candidate;
        tampered["generation"] = 6;
        rejects([&] { proposal::inspect(tampered, files, key, pin, pair); }, "Unauthenticated");
        tampered = candidate;
        tampered["unenforced_backup"] = true;
        rejects([&] { proposal::inspect(tampered, files, key, pin, pair); }, "Invalid detached");
    });
}
