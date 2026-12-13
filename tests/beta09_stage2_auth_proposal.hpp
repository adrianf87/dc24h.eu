#pragma once

#include "beta_test_support.hpp"

#include <array>
#include <map>

namespace beta_test::proposal {
using Stores = std::map<std::string, std::string>;
Json propose(const Stores& files, std::string_view key, std::int64_t generation, std::string_view pair_hash,
             std::string_view previous_mac = std::string(64, '0'));
Json inspect(const Json& candidate, const Stores& files, std::string_view key, const Json& checkpoint,
             std::string_view pair_hash);
Json inspect_successor(const Json& candidate, const Stores& files, std::string_view key, const Json& checkpoint,
                       std::string_view pair_hash);
} // namespace beta_test::proposal
