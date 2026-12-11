#pragma once

#include "dc24h/storage/file.hpp"

#include <filesystem>
#include <string>

namespace dc24h::security {
// Pins an absolute directory through root/effective-UID owned ancestors.
// Each component is opened without following symlinks.
[[nodiscard]] storage::FileDescriptor open_trusted_directory(const std::filesystem::path& path);

// Effective-UID-owned regular file, no group/other access, one hard link,
// 1..4096 bytes. Opens through trusted root/effective-UID directories and
// rechecks the file and path after reading. Symlinks are refused at every step.
// Strips one final LF/CRLF and rejects controls/NUL.
// Diagnostic text never contains the path or file contents.
[[nodiscard]] std::string read_private_secret(const std::string& path);
} // namespace dc24h::security
