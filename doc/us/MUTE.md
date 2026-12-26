# Mute — alpha-0.8.7

**beta-0.1 Beta baseline:** [Release channel](BETA.md) reports `beta-0.1` and keeps the alpha-0.9.17 behavior. Schema v9 is unchanged.
**alpha-0.9.17 Dependencies:** [Library control and security tests](DEPENDENCIES.md) checks the hub binaries, the WebAdmin lockfile and the registered security tests. Schema v9 is unchanged.
**alpha-0.9.16 Stress testing:** [Overload and sustained operation](STRESS.md) repeats the existing frame, peer, login, chat and session limits for a fixed number of rounds. Refusals stay on. Occupancy returns to zero. Schema v9 is unchanged.
**alpha-0.9.15 Memory safety:** [AddressSanitizer, UBSan and ThreadSanitizer](MEMORY_SAFETY.md) are separate build modes. The hub behavior stays the same. Schema v9 is unchanged.
**alpha-0.9.14 Optimization:** [C++20 memory and routing](OPTIMIZATION.md) publishes each routed frame in one allocation and queues the welcome list from the encoding already measured. Protocol bytes stay the same. Schema v9 is unchanged.
**alpha-0.9.13 Profiling:** [Alpha 0.8 bottleneck profile](PROFILING.md) ranks a fixed in-process set of permission, moderation and role decisions. This is not a sampling profiler or a capacity claim. Schema v9 is unchanged.
**alpha-0.9.12 Benchmark:** [Alpha 0.8 performance measurements](BENCHMARK.md) times a fixed in-process set of permission and moderation decisions. This is not a capacity claim or a load test. Schema v9 is unchanged.
**alpha-0.9.11 Monitoring:** [CPU, memory, sessions and latency](MONITORING.md) publishes one process sample and session gauges on the existing bearer-only status route. This is not a host monitor or a stored history. Schema v9 is unchanged.
**alpha-0.9.10 Logging:** [Secure logs and event recording](LOGGING_SECURITY.md) keeps a log file private to its owner and records fixed security outcomes without peer data. This is not a production audit. Schema v9 is unchanged.
**alpha-0.9.9 System security:** [Debian and Ubuntu service hardening](SYSTEM_SECURITY.md) ships one systemd example that runs the hub as a locked system user with no new privileges and a strict filesystem. The build does not install or start that service. Schema v9 is unchanged.
**alpha-0.9.8 Database security:** [MariaDB backup and failure handling](DATABASE_SECURITY.md) writes one consistent owner-only snapshot when the operator asks, and restores it only into empty tables of the same schema. A lost acknowledgement is not replayed. Off-host copies stay with the operator. Schema v9 is unchanged.
**alpha-0.9.7 API security:** [Permissions, sessions and CSRF](API_SECURITY.md) requires the session id and the CSRF secret on every maintenance call except the password proof. A grant alone no longer reads. Copying all three values from page memory still works until the slot ends. Schema v9 is unchanged.
**alpha-0.9.6 Account security:** [Passwords, GPA/PAS and secret protection](ACCOUNT_SECURITY.md) refuses an ADC password identical to the account password and decrypts that password only after the account attempt budget and an account ban check. Online guessing, a captured PAS with require_tls off, and buckets cleared by restart remain. Schema v9 is unchanged.
**alpha-0.9.5 TLS security:** [ADCS certificate and cipher policy](TLS_SECURITY.md) checks the hub leaf before listen and limits ADCS to TLS 1.2 and 1.3 AEAD. Trust, hostname, HTTP/2, OCSP and automatic renewal stay separate. Schema v9 is unchanged.
**alpha-0.9.4 Traffic limits:** [Spam and excessive presence traffic](TRAFFIC_LIMITS.md) caps ready-session INF updates before fanout. Chat, search and transfer budgets stay. Schema v9 is unchanged. A bandwidth cap and a public gateway remain separate work.
**alpha-0.9.3 Network security:** [TCP connection protection, timeouts and buffer limits](NETWORK_SECURITY.md) caps the listen backlog, each accepted socket's kernel send and receive buffers, and the TCP user timeout. The existing application timeouts and output queues stay. Schema v9 is unchanged. A bandwidth cap and a public gateway remain separate work.
**alpha-0.9.2 ADC security:** [Parser validation, fuzzing and protocol control](ADC_SECURITY.md) checks every parsed client frame against the hub command profile before session state changes. A deterministic in-process fuzz campaign locks the parser, the stream decoder and that profile together. Schema v9 is unchanged. Coverage-guided fuzzing and a public gateway remain separate work.
**alpha-0.9.1 Threat model:** [Hub and WebAdmin threat analysis](THREAT_MODEL.md) records assets, actors, trust boundaries and residual risk for the current hub and local WebAdmin. It does not add a control, a schema change, a public gateway or a production audit. Remote administrator access remains separate work.
**alpha-0.8.15 Security sessions:** [Access control, CSRF, sessions and request limits](SECURITY_SESSIONS.md) binds each in-memory grant to a public session id and a separate CSRF secret. Maintenance writes require both on that same slot. Each session accepts 24 requests in 10 seconds. Reads stay grant-only. The values stay in process memory, not in SQL, cookies or web storage. A public authenticated gateway remains separate work.
**alpha-0.8.14 Apache2 HTTPS proxy:** [HTTPS reverse proxy and API protection](APACHE2_PROXY.md) forwards an allowlisted WebAdmin API to the loopback adapter. Client bearer tokens, cookies and forwarded identity are removed. The C++ Unix socket and the service token stay out of Apache. Local access remains the default.
**alpha-0.8.13 WebAdmin Management:** [Account, role and ban management](WEBADMIN_MANAGEMENT.md) shows which maintenance areas the current grant allows and links to the existing account, role and ban pages. The page does not perform those writes. Configuration writes, live hub administration and browser kick or mute stay outside this page.
**alpha-0.8.12 WebAdmin Users:** [Online users and moderation actions](WEBADMIN_USERS.md) publishes the ready-session directory and a bilingual page of kick, mute and unmute decisions. The page does not dispatch those commands, create bans or reveal CID, IP, account or profile fields. Browser kick controls remain on an authenticated Direct Connect client.
**alpha-0.8.11 WebAdmin Dashboard:** [Main panel and statistics](WEBADMIN_DASHBOARD.md) adds a fixed read-only summary of existing process counters to the authenticated status snapshot and a bilingual WebAdmin page. Account lists, ban records, audit rows, configuration writes and live hub administration stay outside this panel.
**alpha-0.8.10 Admin API:** [Proven administrative access](ADMIN_API.md) requires an active account password before maintenance reads and writes. The process token remains the transport credential. Configuration writes and live hub administration remain pending.
**alpha-0.8.9 Audit Logs:** [Successful maintenance history](AUDIT_LOGS.md) records completed account, ownership and ban maintenance in schema v9. An active account with audit.read lists that history. Live kick and mute, refusals, passwords and free-text reasons stay out. Configuration writes and hub administration remain pending.

**alpha-0.8.8 Moderation Rules:** [Shared permission and target checks](MODERATION_RULES.md) decide kick, mute, unmute and account, CID and IP bans, including revocation. Schema v8 is unchanged.

This increment adds live public/private chat moderation on top of
[Temporary Bans](TEMPORARY_BANS.md). It starts from main
`bcbba253074ad7dbba8aa75752c51b1e68767475`. There is no automatic merge.
The protocol-neutral Admin Core policy, session model and chat engine enforce the
change; the ADC adapter exposes commands to authenticated clients. SQL schema **v8**,
all migration files and the manifest remain unchanged.

## Commands and authority

Send one ordinary public BMSG from your authenticated Direct Connect client:

```text
+mute <nickname> [public|private|all]
+unmute <nickname> [public|private|all]
```

Names are exact and case-sensitive; this token syntax supports nicknames without
spaces. Default scope is `all`. Public and private scopes are independent: muting
public then private enables both; unmuting public leaves private muted. Repeated
operations are idempotent and count as successful operations. There is no duration
or reason argument in this stage. Unknown scopes, extra tokens, line breaks and MSG
flags are refused privately. Commands in DMSG/EMSG are ordinary private text and do not invoke
administration. Prefixes such as `+muted` remain ordinary chat.

The actor is the real current connection lifetime, never a client-supplied actor ID.
It must be ready and authenticated, have `users.mute`, and have a strictly higher
role than the target. Moderator, Operator, Administrator and Owner have this
permission. VIP requires explicit `roles.vip_permissions=users.mute` and can affect
Guest/Registered only. A `users.kick` grant alone does not grant mute, or vice versa.
Self/equal/higher targets, missing/closing sessions and invalid time/scope are
refused. Unknown roles and invalid policy masks fail closed. Both mute and unmute
check the actor's permission before reporting target availability. Any authorized
higher-role actor may clear a target's mute, regardless of who applied it. Muted
staff retain authorized moderation access.

State/source/MSG checks and the existing shared message/byte flood guard run before
command dispatch. Valid, malformed and denied reserved public commands are consumed
privately and excluded from ordinary chat counters; flood-limited commands never
reach the moderation policy. Actor acknowledgements do not include the target name,
message content or command text. Commands never enter public fanout.

## Enforcement and lifetime

| Scope | Blocked outgoing traffic |
| --- | --- |
| public | BMSG, including ME0/ME1 action variants and sender echo |
| private | DMSG/EMSG, including PM, action, self-target and private echo |
| all | Both scopes |

The session owns two fixed flags; no separate unbounded map, timer, account mutation
or SQL write is introduced. `MuteCore` checks authority and commits through
`SessionManager` without allocation. Target readiness and monotonic transition time
are checked before mutation. The chat engine checks flags during both preparation
and dispatch; an already prepared plan cannot bypass a later mute. Private denial
happens before destination lookup and produces no echo or recipient availability
information. Blocked traffic remains subject to existing flood/output limits.

Mute affects sending. Incoming public/private chat, hub notices, authenticated role,
presence, search and transfer permissions remain available. Generic ISTA 125 reports
a muted operation without disconnecting the sender. The target receives a fixed
scope notice (ISTA 000) and the actor a private success/refusal. The hub serializes
the target notice and the command acknowledgement before changing the flags.
A preparation failure leaves the flags as they were and reports temporary
unavailability. A post-commit notice failure does not roll back a successful change
or permit automatic replay. Existing
queue limits may close an overflowing peer. No mute subject, command or message text
is added to logs or the status API.

State follows the session lifetime through a guest nickname update. It clears when
the session begins closing and does not transfer to a replacement connection, SID,
CID or account session. Disconnect, reconnect and hub restart therefore end mute.
Persistent account mutes and timed mutes are future work. Mute does not cancel frames
already placed in recipient queues before commit; those may still arrive. No live
HTTP moderation endpoint or browser-selected privileged actor is added.

## Status API and WebAdmin

Private GET `/api/v1/status` adds optional-on-read `mute` aggregate counters. Each is
a canonical decimal string bounded by UINT64_MAX, saturates instead of wrapping,
and resets on server restart:

| Counter | Meaning |
| --- | --- |
| attempts | Moderation operations reaching dispatch, including syntax refusal |
| applied | Successful mute operations, including idempotent repeats |
| cleared | Successful unmute operations, including idempotent repeats |
| refused | Authorization, target, time, scope or command-shape refusal |
| errors | Notice preparation allocation failures before commit |
| notice_failures | Failed target notice after a committed change |
| public_blocked | Public MSG rejected by mute after validation/flood gates |
| private_blocked | Private MSG rejected by mute after validation/flood gates |

There is no current-muted-user gauge, target list or audit trail. Blocked ordinary
MSG also increments existing chat received/rejected counters, with no delivery
counts. Preparing or dispatching through the trusted protocol-neutral Core alone
does not change ADC adapter counters. Network publishes aggregate atomics; each
counter can be observed independently across a reactor update.

The EN/US and Polish Mute page documents commands and scope/lifetime behavior and
renders counters with exact BigInt precision. DTO normalization strips unknown
fields. Older servers without `mute` show unavailable counters; malformed or failed
status refresh clears stale values. The panel does not execute a moderation action.
The existing private socket/Bearer/same-UID protection and same-origin browser
adapter remain in force. Maintenance Admin Core's ten persistent actions are
unchanged; live mute is a separate authenticated session service, like kick.

## Verification

Native tests cover hierarchy and independent VIP delegation, guests/pending/closing
sessions, invalid scope/time/source, independent flags, malformed private commands,
flood gates, prepared-plan denial, no-allocation commit/dispatch, nickname/reconnect
lifetime, incoming notices/search continuity and allocation faults before/after
commit. Actual authenticated TCP/TLS tests exercise public/private denial and
restoration, no echo/leak, counters and secret-free logs. Real ncdc is muted and
unmuted on ADC and ADCS; a witness verifies suppressed content is absent and restored
chat arrives. Node/Chromium cover precision, redaction, older/malformed APIs, refresh
and Polish mobile; real C++ API → adapter → React covers the new status fields.
Local commands use eight CPU threads. GitHub CI retains Ubuntu 24.04 with four
logical CPUs per runner and `nproc` parallelism. Remote CI completion is not awaited.
