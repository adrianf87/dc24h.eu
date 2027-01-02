# Live moderation — RC.2 Build 96

Stage IV can warn, preview a specific session, schedule or cancel a kick,
observe flood and reconnect attempts, redirect to an approved hub, and kick
up to five selected sessions with individual outcomes. Its kick history
shows the original request and the result recorded for the specific hub instance.

Preview a ban target and its sampled impact, then read the database decision
and the revision applied by the serving process. Temporary cooldowns, atomic
replacements, grouped writes and imports use the same MariaDB policy. Owners
can require a second approval for permanent, long or wide bans. Plans keep
their original end time when activation is delayed.

Stage IV also provides case history, appeals, an account inbox with optional
email notifications, staff duty limits, scoped account restrictions and
temporary IP exceptions for explicitly authenticated ADCS accounts. When an
exception expires, the hub rechecks existing sessions against the last complete
policy, including during a ban refresh outage.
Build 96 uses native migration 15 and the existing Stage IV migration level 11.
[Upgrade instructions](SERVER_UPGRADE.md)

## Enforcement and earlier installations

This candidate extends the existing MariaDB ban service. Migration 0012 and narrowly scoped ban/audit table grants are required for live moderation. The API still authenticates writes using the existing administrative proof and hierarchy. It does not expose an unauthenticated write endpoint.

- Existing `kind=ip` accepts exact IPv4/IPv6 addresses and numeric CIDR, e.g. `192.0.2.0/24` and `2001:db8::/32`. Host bits are masked; full prefixes /32 and /128 normalize to exact addresses. IPv4-mapped IPv6 clients match IPv4 rules; mapped IPv6 CIDR input is refused. A /0 rule covers its address family, including staff and shared NAT. The 4096 active rule cap remains. Overlapping matches use permanent first, otherwise the latest expiry.
- Since Build 88 a separate read-only SQL worker on a database-enabled hub checks for a complete ban snapshot about once a second plus SQL latency. A change wakes the network reactor. It closes matching online and pending connections and blocks new admission. After a revoke or expiry, the client can reconnect.
- If the refresh fails, the last complete policy remains active and a fixed warning is logged. A newly committed ban is not guaranteed to take effect until SQL recovers. No retry of a write is performed.
- On a database-enabled hub, `GET /api/v1/status` has an aggregate `ban_refresh` object: enabled, degraded, reads, failures, applied, sessions_closed and last_success_at (UTC Unix seconds, 0 before the first successful background read). The counters are decimal strings and reset with the process. This reports refresh health, not an acknowledgment for an individual ban.
- The `database.ban_scheduler` status tracks the scheduled-ban worker. An error in this worker can occur while the active ban directory is still current. The hub logs `ban_scheduler_unavailable` and `ban_scheduler_recovered` on transitions.
- Build 88 returns `restart_required: false` for private maintenance and Stage IV bans. A successful write confirms the database commit. Use `ban_refresh` to check the running hub's refresh health.
- Existing `+kick` remains live. The private `POST /api/v1/stage4/kick` is now reachable through authenticated WebAdmin. It requires an Owner/Administrator session, CSRF, KICK confirmation, process instance and target lifetime ID. The reactor rechecks hierarchy and denies own account and equal/higher role. A bounded single-slot handoff avoids SQL in the reactor. The installer grants SELECT on `dc24h_account_credentials`, `dc24h_emails`, `dc24h_sessions`, and SELECT/INSERT/UPDATE on `dc24h_bans` and `dc24h_audit_events`; existing installations require the grant upgrade.

## ADC/ADCS commands

- `+ban Nick [reason]` — permanent account ban for an authenticated target, CID ban for a guest.
- `+tempban Nick 3600 [reason]` — duration in seconds (1–31536000).
- `+unban 42` — revoke record ID 42, returned in the private confirmation or WebAdmin.
- Explicit targets: `account:123`, `cid:<CID>`, `ip:192.0.2.0/24`, `ip:2001:db8::/32`. IP bans retain permission-only rules. Nicknames containing spaces require ID/CID.
- Operator, Administrator and Owner may ban; account/CID hierarchy is rechecked in SQL. Revocation checks creator or strictly lower creator rank. Reserved commands are not broadcast. Never put passwords in chat commands.
- Dedicated SQL worker accepts at most 32 pending jobs, one per account. SQL confirmation is distinct from policy application on the next refresh.

## Durable kick audit

Migration 14 moves the kick records introduced in v12 from `dc24h_audit_events` to `dc24h_live_kick_audit`. ADC and private HTTP commit an intent before the reactor applies the kick, then save the outcome. A crash or uncertain outcome leaves a `started` record. Database operators can review the actor ID, process-local target lifetime ID, timestamp and outcome in the kick table. A database-free hub retains in-memory kick only. Apply migration 14 and grant both the hub and Stage IV account service `SELECT, INSERT, UPDATE (outcome)` on the kick table. The installer applies these grants on managed SQL accounts. [Build 86 upgrade](SERVER_UPGRADE.md)

## Qualification

The native model tests cover CIDR canonicalization, IPv4-mapped addresses, overlap and expiry. Reactor tests cover account/CID/network matching, immediate loss of routing eligibility, and reconnection after removal. The disposable MariaDB process test adds and revokes a CID while the same hub serves TCP, and checks subnet admission. WebAdmin parser tests cover valid and invalid CIDR responses. Exact-head CI is required; this is not production approval.

Before downgrading, revoke CIDR bans or restore a compatible verified database backup. Older code rejects unsupported active CIDR subjects at startup rather than silently ignoring them.
