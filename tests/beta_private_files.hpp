#pragma once

#include "beta_test_support.hpp"

namespace beta_test {
void private_directory(const fs::path& path);
Fd open_private_directory(const fs::path& path);
std::string read_private(int directory, const fs::path& filename, std::size_t maximum, bool allow_empty = false,
                         const std::function<void()>& after_read = {});
std::string read_open_private(const Fd& fd, int directory, const fs::path& filename, std::size_t maximum,
                              bool allow_empty = false, const std::function<void()>& after_read = {});
void create_private(int directory, const fs::path& filename, std::string_view contents);
const Json& limiter_buckets(const Json& document);
std::string rotate_token(std::string_view action, const fs::path& token, const fs::path& candidate,
                         const fs::path& backup, const fs::path& limiter, std::int64_t now);
} // namespace beta_test
