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

inline bool sync_file(int fd) noexcept {
    int result;
    do {
        result = ::fsync(fd);
    } while (result < 0 && errno == EINTR);
    return result == 0;
}

bool inside(const fs::path& path, const fs::path& root);
bool inside_lexically(const std::string& value, const fs::path& root);
void check_parents(const fs::path& path, bool allow_missing);
bool present(const fs::path& file);
std::string sql_token(const Json& value);
void journal_quarantine(const fs::path& folder, const fs::path& target);

} // namespace dc24h::upgrade::upgrade_detail
