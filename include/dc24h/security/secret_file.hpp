#pragma once

#include <string>

namespace dc24h::security {
// Effective-UID-owned regular file, no group/other access, one hard link,
// 1..4096 bytes. Opens through trusted root/effective-UID directories and
// rechecks the file and path after reading. Symlinks are refused at every step.
// Strips one final LF/CRLF and rejects controls/NUL.
// Diagnostic text never contains the path or file contents.
[[nodiscard]] std::string read_private_secret(const std::string& path);
} // namespace dc24h::security
