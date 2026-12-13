#pragma once

#include "beta_test_support.hpp"

namespace beta_test::deb {
inline constexpr auto package = "dc24h-ci-fixture";
inline constexpr auto legacy_package = "dc24h-high-starter-ci-fixture";
inline constexpr auto prior_version = "0.5.16+ci1";
inline constexpr auto current_version = "0.9.20+ci1";
inline constexpr auto preinst_version = "0.9.20+ci2";
inline constexpr auto postinst_version = "0.9.20+ci3";
inline constexpr auto unit_guard = "/__dc24h_ci_fixture_never_start__";

struct Layout {
    std::string name;
    std::string opposite;
    std::string unit;
    fs::path binary;
    fs::path admin;
    fs::path service;
    fs::path provenance;
};

Layout layout(bool legacy = false);
fs::path build(const fs::path& binary, const fs::path& stage, std::string_view version, std::string_view sha,
               const fs::path& admin = {}, bool preinst = false, bool postinst = false, bool legacy = false);
} // namespace beta_test::deb
