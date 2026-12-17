#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <sys/types.h>

namespace dc24h::operations {

std::string random_hex(std::size_t bytes);
void sync_directory(const std::filesystem::path& path);
void write_all(int fd, std::string_view bytes);
std::string read_checked(const std::filesystem::path& path, std::size_t maximum, uid_t owner, mode_t forbidden,
                         std::optional<gid_t> group = std::nullopt);
void replace_private_file(const std::filesystem::path& path, std::string_view bytes, mode_t mode = 0600,
                          std::optional<gid_t> group = std::nullopt);

} // namespace dc24h::operations
