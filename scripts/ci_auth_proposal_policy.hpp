#pragma once

#include "ci_evidence_policy.hpp"
#include <openssl/hmac.h>
#include <openssl/crypto.h>

namespace ci_auth_proposal {
using ci_evidence::Json;
using Stores = std::map<std::string, std::string>;
constexpr std::int64_t maximum_generation = (1LL << 53) - 1;
inline const std::map<std::string, std::size_t> files{
    {"audit.jsonl", 8 * 1024 * 1024}, {"mfa.json", 16384},
    {"passkeys.json", 1024 * 1024}, {"rate-limits.json", 65536},
    {"replay.jsonl", 1024 * 1024}};
constexpr std::string_view domain("dc24h-beta09-five-store-DESIGN-ONLY-v2\0", 39);

inline bool constant_equal(const std::string& a, const std::string& b) {
    return a.size() == b.size() && CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}
inline void key_check(const std::string& key) {
    ci_tool::require(key.size() == 32, "Independent 256-bit test key required");
}
inline std::string hex_decode(const std::string& value) {
    ci_tool::require(value.size() % 2 == 0 && value.size() <= 16 * 1024 * 1024,
                     "Invalid bounded binary fixture");
    std::string data;
    data.reserve(value.size() / 2);
    const auto digit = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < value.size(); i += 2) {
        const int high = digit(value[i]), low = digit(value[i + 1]);
        ci_tool::require(high >= 0 && low >= 0, "Invalid hex-encoded fixture");
        data.push_back(static_cast<char>(high * 16 + low));
    }
    return data;
}
inline Stores decode_stores(const Json& object) {
    ci_tool::require(object.is_object(), "Five complete private components required");
    Stores result;
    for (auto it = object.begin(); it != object.end(); ++it) {
        ci_tool::require(it.value().is_string(), "Invalid component encoding");
        result[it.key()] = hex_decode(it.value().get<std::string>());
    }
    return result;
}
inline Json stores_digest(const Stores& content) {
    ci_tool::require(content.size() == files.size(), "Five complete private components required");
    Json report = Json::object();
    for (const auto& [name, maximum] : files) {
        const auto it = content.find(name);
        ci_tool::require(it != content.end() && it->second.size() <= maximum &&
            (!it->second.empty() || name == "audit.jsonl" || name == "replay.jsonl"),
            "Invalid private component size/type");
        report[name] = {{"size", it->second.size()}, {"sha256", ci_evidence::sha256(it->second)}};
    }
    return report;
}
inline std::string mac(const Json& payload, const std::string& key) {
    key_check(key);
    // Ordered JSON, ASCII escaping and no whitespace: same detached wire form
    // as Python json.dumps(sort_keys=True, separators=(',', ':'), ensure_ascii=True).
    const auto canonical = payload.dump(-1, ' ', true);
    std::string input(domain);
    input += canonical;
    unsigned char result[EVP_MAX_MD_SIZE];
    unsigned length = 0;
    ci_tool::require(HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
        reinterpret_cast<const unsigned char*>(input.data()), input.size(), result, &length) != nullptr &&
        length == 32, "Cannot sign detached design proposal");
    std::ostringstream hex;
    hex << std::hex << std::setfill('0');
    for (unsigned i = 0; i < length; ++i) hex << std::setw(2) << static_cast<unsigned>(result[i]);
    return hex.str();
}
inline Json propose(const Stores& content, const std::string& key,
                    std::int64_t generation, const std::string& pair,
                    const std::string& previous = std::string(64, '0')) {
    key_check(key);
    ci_tool::require(generation > 0 && generation <= maximum_generation &&
        ci_evidence::hex64(pair) && ci_evidence::hex64(previous),
        "Invalid proposal generation or pair anchor");
    Json body = {{"schema", 2}, {"generation", generation},
        {"key_id", ci_evidence::sha256(key).substr(0, 32)},
        {"pair_sha256", pair}, {"previous_mac", previous},
        {"stores", stores_digest(content)}};
    const auto signature = mac(body, key);
    body["mac"] = signature;
    return body;
}
inline Json inspect(const Json& candidate, const Stores& content,
                    const std::string& key, const Json& checkpoint,
                    const std::string& pair) {
    using namespace ci_evidence;
    key_check(key);
    ci_tool::require(exact_keys(candidate, {"schema", "generation", "key_id",
        "pair_sha256", "previous_mac", "stores", "mac"}) &&
        hex64(get(candidate, "mac")), "Invalid detached authenticity proposal");
    ci_tool::require(exact_keys(checkpoint, {"generation", "mac"}) &&
        integer(get(checkpoint, "generation")) && hex64(get(checkpoint, "mac")),
        "Missing independent Owner checkpoint");
    auto body = candidate;
    body.erase("mac");
    ci_tool::require(constant_equal(candidate.at("mac").get<std::string>(), mac(body, key)),
                     "Unauthenticated detached manifest");
    ci_tool::require(constant_equal(candidate.at("mac").get<std::string>(),
        checkpoint.at("mac").get<std::string>()) &&
        get(candidate, "generation") == get(checkpoint, "generation"),
        "Rollback or unpinned manifest refused");
    const Json expected = {{"schema", 2}, {"generation", checkpoint.at("generation")},
        {"key_id", sha256(key).substr(0, 32)}, {"pair_sha256", pair},
        {"previous_mac", candidate.at("previous_mac")},
        {"stores", stores_digest(content)}};
    ci_tool::require(body == expected, "Torn or changed five-store pair/generation");
    return {{"schema", 1}, {"design_only", true}, {"files_matched", files.size()},
        {"runtime_authenticity_activated", false}};
}
inline Json inspect_successor(const Json& candidate, const Stores& content,
                              const std::string& key, const Json& checkpoint,
                              const std::string& pair) {
    using namespace ci_evidence;
    ci_tool::require(candidate.is_object() && checkpoint.is_object() &&
        integer(get(checkpoint, "generation")) && hex64(get(checkpoint, "mac")) &&
        integer(get(candidate, "generation")) &&
        get(checkpoint, "generation") < maximum_generation &&
        get(candidate, "generation") == get(checkpoint, "generation").get<std::int64_t>() + 1 &&
        get(candidate, "previous_mac") == get(checkpoint, "mac"),
        "Nonmonotonic or missing predecessor");
    return inspect(candidate, content, key,
        Json{{"generation", candidate.at("generation")}, {"mac", candidate.at("mac")}}, pair);
}
} // namespace ci_auth_proposal
