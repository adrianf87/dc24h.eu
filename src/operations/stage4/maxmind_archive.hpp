#pragma once

#include "maxmind_editions.hpp"
#include "maxminddb.hpp"

namespace dc24h::stage4::maxmind {

nlohmann::json metadata(const std::filesystem::path& path, const Edition& edition);
nlohmann::json read_json(const std::filesystem::path& path);
void prepare_archives(const Read& read, std::size_t length, const std::filesystem::path& generation);
std::pair<bool, bool> prepare_downloads(const nlohmann::json& settings, const std::filesystem::path& current,
                                       const std::filesystem::path& generation, const Check& check,
                                       const DownloadRequest& download);

} // namespace dc24h::stage4::maxmind
