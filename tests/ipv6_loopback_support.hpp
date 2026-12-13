#pragma once

#include <iosfwd>

namespace process_test {

bool ipv6_loopback_available();
bool ipv6_loopback_available(int probe_error);
bool ipv6_loopback_required();
// Returns true when the IPv6 cases can run. IPv4 cases always run.
bool cover_ipv6(bool available, bool required, std::ostream& diagnostics);

} // namespace process_test
