# Live ban policy — RC.1 Build 22 candidate

This candidate extends the existing MariaDB ban service. No SQL migration or privilege expansion is needed for this part. The API still authenticates writes using the existing administrative proof and hierarchy. It does not expose an unauthenticated write endpoint.

- Existing `kind=ip` accepts exact IPv4/IPv6 addresses and numeric CIDR, e.g. `192.0.2.0/24` and `2001:db8::/32`. Host bits are masked; full prefixes /32 and /128 normalize to exact addresses. IPv4-mapped IPv6 clients match IPv4 rules; mapped IPv6 CIDR input is refused. A /0 rule covers its address family, including staff and shared NAT. The 4096 active rule cap remains. Overlapping matches use permanent first, otherwise the latest expiry.
- On a database-enabled hub, a separate read-only SQL worker loads a complete consistent snapshot, normally every two seconds plus SQL and reactor latency. The reactor alone replaces its immutable policy. It closes matching online and pending connections and blocks new admission. No SQL is executed by the reactor. A committed revoke is picked up on the same refresh path; clients must reconnect.
- If the refresh fails, the last complete policy remains active and a fixed warning is logged. A newly committed ban is not guaranteed to take effect until SQL recovers. No retry of a write is performed.
- `GET /api/v1/status` has an aggregate `ban_refresh` object: enabled, degraded, reads, failures, applied, sessions_closed and last_success_at (UTC Unix seconds, 0 before the first successful background read). The counters are decimal strings and reset with the process. This reports refresh health, not an acknowledgment for an individual ban.
- Existing private maintenance and Stage IV create/revoke responses still return `restart_required: true` for compatibility with older hubs and because the account service cannot confirm consumption of an individual write. For a healthy Build 22 hub the refresh does not itself need a restart. Confirm enforcement in controlled tests; use maintenance/restart if refresh cannot be confirmed.
- Existing `+kick` remains live. This change does not add a live HTTP kick endpoint, ADC ban commands or durable kick history.

## Qualification

The native model tests cover CIDR canonicalization, IPv4-mapped addresses, overlap and expiry. Reactor tests cover account/CID/network matching, immediate loss of routing eligibility, and reconnection after removal. The disposable MariaDB process test adds and revokes a CID while the same hub serves TCP, and checks subnet admission. WebAdmin parser tests cover valid and invalid CIDR responses. Exact-head CI is required; this is not production approval.

Before downgrading, revoke CIDR bans or restore a compatible verified database backup. Older code rejects unsupported active CIDR subjects at startup rather than silently ignoring them.
