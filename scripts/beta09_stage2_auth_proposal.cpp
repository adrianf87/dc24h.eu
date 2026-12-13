#include "beta09_stage2_auth_proposal.hpp"

#include <openssl/crypto.h>

namespace beta_test::proposal {
namespace {

constexpr std::int64_t max_generation = 9007199254740991LL;

Json stores(const Stores& files) {
    constexpr std::array limits{std::pair{"audit.jsonl", 8 * 1024 * 1024}, std::pair{"mfa.json", 16384},
        std::pair{"passkeys.json", 1024 * 1024}, std::pair{"rate-limits.json", 65536},
        std::pair{"replay.jsonl", 1024 * 1024}};
    require(files.size() == limits.size(), "Five complete private components required");
    Json result = Json::object();
    for (const auto& [name, maximum] : limits) {
        require(files.contains(name), "Five complete private components required");
        const auto& value = files.at(name);
        require(value.size() <= static_cast<std::size_t>(maximum) &&
                (!value.empty() || std::string_view(name).ends_with(".jsonl")), "Invalid private component size");
        result[name] = {{"size", value.size()}, {"sha256", sha256(value)}};
    }
    return result;
}

void require_key(std::string_view key) {
    require(key.size() == 32, "Independent 256-bit test key required");
}

std::string mac(const Json& payload, std::string_view key) {
    const auto domain = std::string("dc24h-beta09-five-store-DESIGN-ONLY-v2") + '\0';
    return hmac_sha256(key, domain + payload.dump(-1, ' ', true));
}

bool valid_digest(const Json& value) {
    return value.is_string() && hex_string(value.get_ref<const std::string&>(), 64);
}

bool valid_generation(const Json& value) {
    if (value.is_number_unsigned()) {
        const auto generation = value.get<std::uint64_t>();
        return generation > 0 && generation <= static_cast<std::uint64_t>(max_generation);
    }
    return value.is_number_integer() && value > 0 && value <= max_generation;
}

} // namespace

Json propose(const Stores& files, std::string_view key, std::int64_t generation, std::string_view pair_hash,
             std::string_view previous_mac) {
    require_key(key);
    require(valid_generation(generation) && hex_string(pair_hash, 64) && hex_string(previous_mac, 64),
            "Invalid proposal generation or pair anchor");
    Json body{{"schema", 2}, {"generation", generation}, {"key_id", sha256(key).substr(0, 32)},
        {"pair_sha256", pair_hash}, {"previous_mac", previous_mac}, {"stores", stores(files)}};
    body["mac"] = mac(body, key);
    return body;
}

Json inspect(const Json& candidate, const Stores& files, std::string_view key, const Json& checkpoint,
             std::string_view pair_hash) {
    require_key(key);
    require(candidate.is_object() && candidate.size() == 7 && valid_digest(member(candidate, "mac")) &&
            candidate.contains("previous_mac"), "Invalid detached authenticity proposal");
    require(checkpoint.is_object() && checkpoint.size() == 2 && valid_generation(member(checkpoint, "generation")) &&
            valid_digest(member(checkpoint, "mac")), "Missing independent Owner checkpoint");
    auto body = candidate;
    body.erase("mac");
    const auto expected = mac(body, key);
    const auto& actual = candidate.at("mac").get_ref<const std::string&>();
    require(CRYPTO_memcmp(actual.data(), expected.data(), expected.size()) == 0, "Unauthenticated detached manifest");
    require(candidate.at("mac") == checkpoint.at("mac") && member(candidate, "generation") == checkpoint.at("generation"),
            "Rollback or unpinned manifest refused");
    // Validate stores before constructing the JSON initializer list so GCC 11 can unwind safely.
    auto expected_stores = stores(files);
    require(body == Json{{"schema", 2}, {"generation", checkpoint.at("generation")}, {"key_id", sha256(key).substr(0, 32)},
        {"pair_sha256", pair_hash}, {"previous_mac", candidate.at("previous_mac")}, {"stores", std::move(expected_stores)}},
        "Torn or changed five-store pair/generation");
    return {{"schema", 1}, {"design_only", true}, {"files_matched", 5}, {"runtime_authenticity_activated", false}};
}

Json inspect_successor(const Json& candidate, const Stores& files, std::string_view key, const Json& checkpoint,
                       std::string_view pair_hash) {
    const auto& generation = member(checkpoint, "generation");
    const auto& next = member(candidate, "generation");
    require(valid_generation(generation) && valid_generation(next) && valid_digest(member(checkpoint, "mac")) &&
            next == generation.get<std::int64_t>() + 1 && member(candidate, "previous_mac") == checkpoint.at("mac"),
            "Nonmonotonic or missing predecessor");
    return inspect(candidate, files, key, {{"generation", next}, {"mac", member(candidate, "mac")}}, pair_hash);
}
} // namespace beta_test::proposal
