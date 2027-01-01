#pragma once

#include "process_test_command.hpp"

namespace process_test {
enum class DatabaseFault { handshake, session_setup, write, commit_ack };

CapturedCommand database_fault_case(const fs::path& test, const fs::path& folder, const fs::path& database_socket,
                                    const fs::path& password, DatabaseFault fault, const Arguments& extra = {});
CapturedCommand database_fault_command(const Arguments& command, const fs::path& folder,
                                       const fs::path& database_socket, DatabaseFault fault);
} // namespace process_test
