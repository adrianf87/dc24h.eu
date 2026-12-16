#include "twilight_evidence.hpp"
#include "../tests/beta07_ci_deb.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <stdexcept>
#include <system_error>

namespace dc24h::twilight {

bool lower_hex(std::string_view text, std::size_t length) {
    return text.size() == length && std::ranges::all_of(text, [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}

void write_report(const fs::path& path, const Json& report) {
    const auto text = report.dump() + "\n";
    auto* out = std::fopen(path.c_str(), "wx");
    if (!out) {
        throw std::system_error(errno, std::generic_category(), "create report");
    }
    const auto count = std::fwrite(text.data(), 1, text.size(), out);
    if (std::fclose(out) != 0 || count != text.size()) {
        throw std::runtime_error("could not write report");
    }
}

Json migration_gate(const Json& report, std::string_view sha, std::string_view image) {
    if (!lower_hex(sha, 40) || std::ranges::find(ubuntu_images, image) == ubuntu_images.end()) {
        throw std::invalid_argument("Exact source and supported hosted Ubuntu image are required");
    }
    if (!report.is_object() || report.value("schema", Json()) != 1 ||
        report.value("source_sha", Json()) != Json(sha) || report.value("previous_sha", Json()) != previous_sha ||
        report.value("os_image", Json()) != Json(image) ||
        report.value("legacy_package", Json()) != beta_test::deb::legacy_package ||
        report.value("twilight_package", Json()) != beta_test::deb::package ||
        report.value("production_deployment_or_migration_claim", Json()) != false) {
        throw std::invalid_argument("Stage IV migration proof has invalid provenance or production scope");
    }
    for (const auto* field : proofs) {
        if (report.value(field, Json()) != true) {
            throw std::invalid_argument("Missing executed Stage IV old/new transition or systemd proof: " + std::string(field));
        }
    }
    for (const auto* field : {"legacy_hub_sha256", "twilight_hub_sha256"}) {
        const auto digest = report.value(field, Json());
        if (!digest.is_string() || !lower_hex(digest.get_ref<const std::string&>(), 64)) {
            throw std::invalid_argument("Stage IV binary hash missing");
        }
    }
    if (report.at("legacy_hub_sha256") == report.at("twilight_hub_sha256")) {
        throw std::invalid_argument("Stage IV old/new binary identities must differ");
    }
    return {{"schema", 1}, {"source_sha", sha}, {"previous_sha", previous_sha}, {"os_image", image},
            {"two_distinct_package_names_transition_verified", true},
            {"negative_and_failed_transition_refused_without_silent_replacement", true},
            {"actual_old_new_old_package_and_unit_rehearsal_verified", true},
            {"github_hosted_ci_only", true}, {"production_upgrade_or_migration_authorized", false}};
}

} // namespace dc24h::twilight
