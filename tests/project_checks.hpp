#pragma once

#include <algorithm>
#include <filesystem>
#include <iterator>
#include <set>
#include <utility>
#include <vector>

namespace project_checks {

using Paths = std::set<std::filesystem::path>;
using MissingPaths = std::vector<std::filesystem::path>;

inline std::pair<MissingPaths, MissingPaths> documentation_language_mismatches(const Paths& us, const Paths& pl) {
    MissingPaths us_only;
    MissingPaths pl_only;
    std::ranges::set_difference(us, pl, std::back_inserter(us_only));
    std::ranges::set_difference(pl, us, std::back_inserter(pl_only));
    return {us_only, pl_only};
}

} // namespace project_checks
