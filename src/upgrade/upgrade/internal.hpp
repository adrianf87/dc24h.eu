#pragma once

#include "../upgrade.hpp"

#include "dc24h/storage/file.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cctype>
#include <fcntl.h>
#include <fstream>
#include <iomanip>
#include <iterator>
#include <map>
#include <memory>
#include <regex>
#include <sstream>
#include <tuple>
#include <unistd.h>

namespace dc24h::upgrade::upgrade_detail {

bool inside(const fs::path& path, const fs::path& root);
bool inside_lexically(const std::string& value, const fs::path& root);
void check_parents(const fs::path& path, bool allow_missing);
bool present(const fs::path& file);
std::string sql_token(const Json& value);

} // namespace dc24h::upgrade::upgrade_detail
