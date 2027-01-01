# Local administrative API

The private status response requires `api_version: "v1"`, `server.product_id: "dc24h"`, and `server.name: "dc24h.eu"`. `server.version` reports the software version. New WebAdmin status consumers reject Twilight and High Starter responses. Upgrade or roll back the hub and WebAdmin together. See [migration and rollback](REBRAND_MIGRATION.md).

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

**alpha-0.8.7 Mute:** [Live public/private chat moderation](MUTE.md) implements users.mute with authenticated hierarchy, session flags, +mute/+unmute and private aggregate monitoring. Schema v8 is unchanged. This supersedes earlier mute-pending statements.

**alpha-0.8.6 Temporary Bans:** [Relative duration, automatic expiry and server-clock UI](TEMPORARY_BANS.md) extend Ban Core while preserving schema v8 and SQL migrations 1–8. Use the new duration/filter API contract described there.

**alpha-0.8.5 Ban Core:** [Persistent account/CID/IP admission blocks](BAN_CORE.md) add explicit schema v8, proven create/revoke, startup enforcement and expiry. Admin Core now has ten maintenance actions; users.ban/blocks.manage are implemented. This supersedes earlier schema-v7/ban-pending statements.

**alpha-0.8.4 Kick:** [Live authenticated kick](KICK.md) adds the private +kick chat command, strict hierarchy, terminal notices, immediate routing cleanup and aggregate counters. Maintenance actions and schema v7 remain unchanged.

**alpha-0.8.3 Admin Core:** [Central maintenance command dispatch](ADMIN_CORE.md) now serves the account API and owner CLI, with entry-point isolation, fixed outcomes, private discovery and process counters. Existing proof/transaction rules and schema v7 remain.

**alpha-0.8.2 Operators:** [Staff directory and local ownership provisioning/transfer](OPERATORS.md) supersede earlier ownership-bootstrap/transfer limitations. Schema v7 and ordinary Owner protections remain.

**alpha-0.8.1 Permissions:** [the seven-role permission model](PERMISSIONS.md) adds exact capability keys, explicit rank checks, constrained VIP delegation, Guest-aware kicks and transactional maintenance role assignment. Explicit migration v7 broadens stored account roles without changing earlier SQL. Mute, bans, audit browsing and configuration writes remain policy definitions with engines pending. Global limits still apply to Owner.

**alpha-0.7.15 Configuration:** [database and login startup policy](DATABASE_AUTH_CONFIGURATION.md) adds shared effective timeout resolution, strict disabled-mode authentication bounds, a redacted --show-configuration preview and a bilingual read-only Configuration page. Secrets/private paths stay outside public snapshots; changes require validation and restart. CI verifies four logical CPUs per runner and derives parallelism from nproc, without a fixed test-worker cap or waiting for remote completion.

**alpha-0.7.14 WebAdmin Accounts:** [local account maintenance](WEBADMIN_ACCOUNTS.md) adds paginated checked metadata, disabled registration, activation, disable/reset and password changes through a separate non-serving executable. Stop serving hubs before writes; fresh administrator proof and revision checks protect changes. Schema v6 and startup authentication snapshots remain. CI uses four workers per command and is not awaited.

**alpha-0.7.13 Database Resilience:** [explicit recovery and independent timeouts](DATABASE_RESILIENCE.md) add one owner-thread reconnect attempt, fresh password-file validation and protection against SQL replay or live transaction replacement. Schema v6 and startup authentication snapshots remain. CI uses GitHub-hosted Ubuntu 24.04 runners; remote completion is not awaited. This entry supersedes earlier descriptions of reconnect as unavailable.

**alpha-0.7.12 Anti-Bruteforce:** [shared login attempt limits](ANTI_BRUTEFORCE.md) add bounded global/IP/account token buckets, automatic refill and generic terminal refusals across ADC/ADCS and reconnects. Success does not refund attempts; all roles are limited. Counters remain in memory and do not change account data.

**Current increment — alpha-0.7.2:** [Database Migrations](DATABASE_MIGRATIONS.md) adds an ordered compiled SQL catalog, exact checksums, read-only `--database-status`, preserved v1 upgrade and durable applying/applied history for future non-bootstrap changes. Migrations remain explicit; no application schema or automatic DDL replay.

**Increment delivered in alpha-0.7.1:** [Database Core](DATABASE_CORE.md) adds typed prepared values, bounded owning results, write metadata and thread-owned RAII transactions, with redacted errors, rollback-only failure handling and connection retirement without replay. Existing local-socket credentials/migrations and Ubuntu-only CI remain.

**Increment delivered in alpha-0.6.13:** [Transfer Configuration](TRANSFER_CONFIGURATION.md) adds an exact bounded `allowed_protocols` startup policy, shared Core CTM/RCM enforcement and read-only effective limits/protocols in the authenticated API and bilingual Connections page. Defaults preserve existing forwarding; changes require restart.

**Increment delivered in alpha-0.6.12:** [WebAdmin Transfer Monitoring](WEBADMIN_TRANSFERS.md) adds observed CTM/RCM, refusal and queue-copy rates, a bounded chart and accessible interval table on Connections. Browser-local observations reset after failures, detected restarts or long gaps; shared polling, pause/manual refresh, local clear and EN/PL support preserve cumulative statistics and credential isolation.

**Increment delivered in alpha-0.6.11:** [Transfer Statistics](TRANSFER_STATISTICS.md) adds fixed aggregate CTM/RCM outcome, queue/error and peer-report counters, the authenticated API extension and bilingual Connections monitoring.

**Current increment — alpha-0.6.5:** [Protocol Negotiation](PROTOCOL_NEGOTIATION.md) gives Transfer Core owning protocol values and explicit ADC/1.0 plaintext / ADCS/1.0 TLS intent. Pure preference/capability selection never downgrades required TLS. Live CTM/RCM preserve the selected name and extension compatibility; peer failure replies retain opaque tokens. Real ncdc tests cover certificate-checked TLS peer handshakes over both hub transports, alongside the terminal-backpressure regression.

**Increment delivered in alpha-0.6.4:** [Connection Routing](CONNECTION_ROUTING.md) consolidates D/E CTM and RCM admission and delivery into one SID router, one immutable packet type and one bounded queue path. Recipients are fixed ready-session lifetimes: D targets only, E targets then independently echoes to the source. Tokens never select recipients; existing roles, wire validation, errors and privacy remain. Mixed-pair tests use the same token without crossing audiences.

**Increment delivered in alpha-0.6.3:** [ADC RCM](ADC_RCM.md) adds owning D/E reverse-request validation and live target/echo routing through Transfer Core, with per-family passive-source/active-target checks, stable lifetime/address admission and shared bounded queues. CTM/RCM share wire-field validation. Real ncdc covers RCM→CTM and peer handshakes in both roles; no pending-token registry or file-data handling is claimed.

**Increment delivered in alpha-0.6.2:** [ADC CTM](ADC_CTM.md) adds owning D/E CTM validation and live target/echo routing over Transfer Core, with checked source TCP activity, lifetime/endpoint rechecks, shared bounded queues and real ncdc client-handshake interoperability. Protocol/port/token/extensions retain their checked spelling and privacy. RCM and file-data handling remain later stages.

**Increment delivered in alpha-0.6.1:** [Transfer Core](TRANSFER_CORE.md) adds an independent C++20 connection-coordination engine: bounded owning intents, active/passive IPv4/IPv6 roles and immutable session-bound one-attempt plans with cancellation and dispatch rechecks. Shared Users address classification preserves Search behavior. Live CTM/RCM routing and file data transfer remain future work.

**Increment delivered in alpha-0.5.13:** [WebAdmin Search Monitoring](WEBADMIN_SEARCH.md) adds browser-local query/result/refusal/queue rates, a bounded traffic chart and accessible recent-interval table. First samples, gaps, detected resets and failures start fresh baselines; pause/manual refresh and local clear preserve cumulative counters. Existing API/settings and credential isolation remain.

**Increment delivered in alpha-0.5.12:** [Search Configuration and Statistics](SEARCH_CONFIGURATION.md) exposes 19 cumulative hub SCH/RES counters, a lazy stored-token-window gauge and all 16 effective startup search settings through the authenticated read-only API and bilingual WebAdmin Search page. Queue acceptance is distinct from delivery; direct client UDP is excluded. No payload/history or configuration write endpoint is added.

**Increment delivered in alpha-0.5.11:** [Search Security](SEARCH_SECURITY.md) adds connection-lifetime query/sent-result/received-result count and byte quotas, bounded denial notices, guest/global permission policy, trusted session grants and configurable active-search limits. Admission precedes routing/token publication. Optional strict result-token policy supplements existing owner/generation checks; direct client UDP remains outside hub enforcement.

**Increment delivered in alpha-0.5.10:** [Active/Passive](ACTIVE_PASSIVE.md) projects checked I4/I6/U4/U6 into public Users and adds allocation-free per-family TCP/UDP reply-path metadata to Search Core and immutable plans. Passive DRES remains hub-routed; active URES travels directly between clients. Dynamic INF changes, endpoint ownership and real ncdc UDP sending/receiving are tested.

**Increment delivered in alpha-0.5.9:** [Result Routing](RESULT_ROUTING.md) forwards checked DRES only to its ready target over ADC/ADCS. Plans bind session lifetimes and, when TO is present, the target owner’s active search generation. Tokenless results remain supported. Shared bounded queues preserve original fields without public fanout, sender echo or administration payloads.

**Increment delivered in alpha-0.5.8:** [ADC RES](ADC_RES.md) adds owning typed DRES parsing and live ADC/ADCS validation of names, sizes, slots, opaque tokens and canonical TTH roots after session/source checks. Semantic errors are recoverable and private; valid results explicitly report pending result routing. Token correlation, result delivery and UDP remain future increments.

**Increment delivered in alpha-0.5.7:** [Feature Routing](FEATURE_ROUTING.md) compiles checked FSCH selectors once and uses current public INF SU for all-required/no-excluded matching. SUP negotiation is independent. Live capability changes, issuer membership, unknown revisions and limits are covered over ADC/ADCS and real ncdc. RES/result routing remains a later increment.

**Increment delivered in alpha-0.5.6:** [Search Routing](SEARCH_ROUTING.md) forwards checked SCH over real ADC/ADCS: B/F broadcasts and lifetime-bound D/E delivery share one immutable packet with independent bounded queues. Supplied TO is registered in Search Core; absent TO remains valid. Source/state/feature checks, one-attempt dispatch and token cleanup are enforced. RES/result routing remains a later increment.

**Increment delivered in alpha-0.5.5:** [Search Tokens](SEARCH_TOKENS.md) adds bounded session-lifetime/TO registration, local search generations, deadlines, cancellation and explicit active-search APIs in Core. Stateless preparation stays available; refused live SCH requests do not reserve tokens. Result correlation/routing and search administration remain later increments.

**Increment delivered in alpha-0.5.4:** [TTH Search](TTH_SEARCH.md) carries the full 192-bit file root from SCH into immutable Core queries/plans, descriptors and compiled filters. Hash-only and combined queries use exact equality and retain all additional criteria. Real ncdc ADC/ADCS TTH searches are tested; live request/result routing remains a later increment.

**Increment delivered in alpha-0.5.3:** [Search Filters](SEARCH_FILTERS.md) adds compiled Unicode case-insensitive name/path predicates, extension alternatives, inclusive/exact byte limits and file/directory types over checked descriptors. Filter-only queries and opaque NFC tokens now project to Search Core. Matching is allocation-free; routing/results, indexes and search administration remain later increments.

**Increment delivered in alpha-0.5.2:** [ADC SCH](ADC_SCH.md) adds owning typed SCH parsing and live ADC/ADCS reception after state/source checks. Known fields, selectors, limits and canonical TR are checked; valid requests receive an explicit routing-not-implemented response, malformed semantic requests are recoverably refused, and criterion-free requests are ignored. Routing/results remain later increments.

**Increment delivered in alpha-0.5.1:** [Search Core](SEARCH_CORE.md) adds an independent C++20 library for bounded immutable textual queries, ready-session/feature selection and lifetime/domain-bound dispatch. Live SCH/RES parsing, serialization and transport attachment remain future increments; the running server still returns an explicit unsupported response.

**Increment delivered in alpha-0.4.12:** [WebAdmin chat statistics](WEBADMIN_CHAT.md) adds a dedicated read-only Chat page showing all nine aggregate counters, separate message/recipient-queue sections, US/PL descriptions, refresh/error/restart behavior and safe export.

**Increment delivered in alpha-0.4.11:** [Chat Logging](CHAT_LOGGING.md) adds payload-free, opt-in rate-limited outcome logs and saturating aggregate counters for client B/D/E MSG, published through the authenticated API and US/PL WebAdmin. Queue acceptance is distinct from transport delivery.

**Increment delivered in alpha-0.4.10:** [Chat Configuration](CHAT_CONFIGURATION.md) groups startup chat settings and adds decoded-text limits, independent public/private/action switches and optional/custom welcome. Defaults preserve previous behavior; recoverable policy refusals retain protocol validation and Anti-Flood.

**Increment delivered in alpha-0.4.9:** [Anti-Flood](ANTI_FLOOD.md) adds enabled per-connection B/D/E message and decoded-byte buckets, configurable in `[chat]`. Excess messages are dropped before fanout with bounded recoverable notices; existing validation and general resource limits remain.

**Increment delivered in alpha-0.4.8:** [Chat Validation](CHAT_VALIDATION.md) centralizes client text, SID and sender readiness/ownership checks in both adapters. Recipient lifetime selection and dispatch revalidation remain authoritative; system IMSG stays separate.

**Increment delivered in alpha-0.4.7:** [Hub Messages](HUB_MESSAGES.md) adds trusted, lifetime-bound system IMSG delivery and a fixed welcome after own BINF. Client text cannot originate system messages; existing queue bounds and final-LF readiness remain.

**Increment delivered in alpha-0.4.6:** [Message Flags](MESSAGE_FLAGS.md) centralizes PM/ME decoding and canonical output for the codec and both chat adapters. Absent ME, ME0 and ME1 remain distinct; PM never grants delivery authority.

**Increment delivered in alpha-0.4.5:** [Message Routing](MESSAGE_ROUTING.md) centralizes MSG scope selection and bounded queue delivery. Plans are bound to their originating Chat Core domain and live session IDs; private intent never falls back to public delivery.

**Increment delivered in alpha-0.4.4:** [Private Chat](PRIVATE_CHAT.md) adds DMSG target-only and EMSG target-plus-sender delivery, deduplicated self-messages, lifetime-bound targets and PM origin checks. Public chat remains isolated; groups/history/moderation remain separate stages.

**Increment delivered in alpha-0.4.3:** [Public Chat](PUBLIC_CHAT.md) adds a dedicated BMSG policy/dispatch adapter and one immutable shared public frame per publication. Recipient offsets and logical queue charges remain independent; source/state/private-message gates and FIFO are preserved.

**Increment delivered in alpha-0.4.2:** [Chat Core](CHAT_CORE.md) adds a separate protocol-independent message engine and live public BMSG delivery, including sender echo and /me. Private/group/feature/hub chat, moderation and history remain separate increments.

**Increment delivered in alpha-0.4.1:** [ADC MSG](ADC_MSG.md) adds a dedicated MSG codec with typed PM/ME views, checked builders, bounded serialization and live state-machine validation. Chat delivery and conversation policy remain later increments.

**Increment delivered in alpha-0.3.13:** [Statistics](STATISTICS.md) adds constant-time lifecycle counts, online/peak users and completed-login totals, atomic transport statistics, authenticated API fields and bilingual WebAdmin metrics. Historical increments below retain their delivery scope.

**Increment delivered in alpha-0.3.12:** [Limits](LIMITS.md) adds configurable session/user ceilings shared by ADC/ADCS, bounded by the connection cap. SessionManager checks capacity transactionally; LoginHub rejects a full user registry before welcome/list preparation with ISTA 211 and own IQUI. Closing reservations count until cleanup. Earlier descriptions retain their historical scope.

**Increment delivered in alpha-0.3.5:** [User Core](USER_CORE.md) adds checked UTF-8/NFC Nickname values, shared ADC/User text validation, immutable rename candidates and explicit projection from validated ClientInfo/VerifiedIdentity. Users now links the neutral dc24h_text library using the existing utf8proc package. Manager ownership/uniqueness remains unchanged. Earlier descriptions retain their historical scope.

**Increment delivered in alpha-0.3.4:** [Session Manager](SESSION_MANAGER.md) owns SID/CID/nickname indexes together with live models. Const lookups and managed lifecycle/User mutations preserve uniqueness through admission, rename and cleanup. LoginHub retains protocol and output ownership. Earlier descriptions retain their historical delivery scope.

**Increment delivered in alpha-0.3.3:** [User Core](USER_CORE.md) adds an owning public guest identity/profile to Session, with validated full-INF projection and lifecycle-guarded updates. It was developed directly from main with Session Core; main now combines it with the previously merged alpha-0.3.2 Session Manager. Earlier descriptions retain their historical scope.

**Increment delivered in alpha-0.3.2:** [Session Manager](SESSION_MANAGER.md) centrally owns all registered lifecycle models, with bounded capacity, stable lookup, phase counts and ordered snapshot pages. Protocol peers borrow models; their queues and public routing indexes remain in ADC. Earlier descriptions retain their historical scope.

**Increment delivered in alpha-0.3.1:** [Session Core](SESSION_CORE.md) provides the independent Users model and stable lifetime IDs, with live readiness/closure/timeline integration. Earlier stage descriptions below retain their original delivery scope.

**Increment delivered in alpha-0.2.10:** [Negotiation security](NEGOTIATION_SECURITY.md) adds pending admission caps, cumulative pre-readiness input budgets and shared pre-INF/Tiger attempt limits. Earlier release descriptions below retain their original scope.

**Increment delivered in alpha-0.2.9:** [STA/QUI](ADC_STATUS.md) adds semantic status/quit validation, source-checked B/D/E/F status routing, precise errors and bounded terminal ISTA/own-IQUI output. Historical descriptions below retain the behavior of their original releases.

The opt-in HTTP/1.1 API serves JSON over a local Linux Unix socket. It provides hub status, health and readiness probes, and the administration routes listed below.

## Access and configuration

Every request requires the service's effective UID, verified with `SO_PEERCRED`, and `Authorization: Bearer TOKEN`. The token is a private service credential of 64 hexadecimal characters. Comparison uses `CRYPTO_memcmp`. Keep the token file outside served directories and pass it to the API through the configured file path.

| INI key under `[api]` | Default / contract |
| --- | --- |
| `enabled` | `off`; enabling requires `socket` and `token_file` |
| `socket` | absent; pathname only, up to 107 bytes, final component up to 64 bytes |
| `token_file` | absent; file path, relative to the INI directory |
| `max_connections` | 16; range 1..128 active API clients, independent of ADC limits |
| `request_timeout` | 2 seconds, range 1–30. Absolute accept-to-completion deadline for receiving input, with a separate deadline for sending the reply. |

INI paths resolve against the INI directory. The socket directory must exist, belong to the service UID and have private permissions, typically 0700. The API opens each path component through a trusted directory and refuses symlinks. It keeps an owner-only state directory named `.<socket-name>.dc24h` next to the socket, then publishes the listening socket with mode 0600. Both names require a local filesystem that supports hard links and atomic rename without replacement.

The token reader checks a single-link regular file owned by the service UID and accessible only to that UID. It opens through trusted directories, verifies the file and path again after reading and strips a final LF or CRLF. A malformed or unverifiable credential prevents API startup. Request buffers have fixed capacity, and the worker wipes its stored token and credential-bearing buffers when it releases them.

Disabled mode opens no API resources and does not read the token. `--check-config` checks settings and path collisions, but does not read API tokens, inspect runtime directory permissions or create sockets. Database check/migration modes also never start the API. Normal API startup failure returns code 1 before ADC listeners are opened; syntax/path collisions return code 2. Logs cannot target the token or API socket, including existing hard-link and symlink aliases. The socket cannot target the configuration, TLS credentials, database password/socket, token or configured log.

## Local example

Run these commands for initial setup as the same dedicated account that runs dc24h.

```sh
install -d -m 0700 .runtime
install -m 0600 /dev/null .runtime/admin.token
openssl rand -hex 32 > .runtime/admin.token
```

Add to `config/dc24h.ini` (replace an existing `[api]` section, do not duplicate keys):

```ini
[api]
enabled = on
socket = ../.runtime/admin.sock
token_file = ../.runtime/admin.token
max_connections = 16
request_timeout = 2
```

Then start with `./build/dc24h --config config/dc24h.ini`. Use curl's header input from stdin to avoid putting the credential in its command-line arguments:

```sh
{ printf 'Authorization: Bearer '; cat .runtime/admin.token; } |
  curl --silent --show-error --fail --unix-socket .runtime/admin.sock \
    --header @- http://localhost/api/v1/status
```

## Rotating the Bearer token

Create a private temporary file in the token directory and atomically replace the configured file.

```sh
(
  umask 077
  next=$(mktemp .runtime/.admin-token.XXXXXX) || exit 1
  trap 'rm -f -- "$next"' EXIT
  openssl rand -hex 32 > "$next" && mv -fT -- "$next" .runtime/admin.token
)
```

The worker revalidates the file once a second during normal operation. It switches to a valid replacement and rejects the old token on subsequent dispatch. If the file disappears or fails verification, authentication returns HTTP 401 until a valid file becomes available. The hub continues serving ADC and ADCS. Clients that cache the token at startup, such as the local Vite adapter, must reload their credentials. Use the same previously configured file path for rotation.

## Versioned endpoints

All routes require authentication. JSON keys/protocol errors remain EN/US regardless of operator language.

| Method / path | Result |
| --- | --- |
| `GET /api/v1/health` | 200 `{"status":"ok"}`: the API worker can process this request; not a database or full ADC readiness probe |
| `GET /api/v1/ready` | 200 `{"status":"ready"}` only when Core is running and all configured ADC/ADCS listeners are registered in epoll; otherwise 503 `{"error":"not_ready"}`. This is **transport readiness**, not a live SQL health, authenticated-user, or capacity guarantee. |
| `GET /api/v1/status` | 200: bounded snapshot below |
| `GET /api/v1/hub/name` | 200 with the public hub name and an `editable` flag |
| `POST /api/v1/hub/name` | 200 with the saved name when `[hub] profile_file` or `name_file` is configured |
| `GET /api/v1/hub/profile` | 200 with `name`, `description`, `topic`, `bot_nickname`, `bot_description`, `send_user_info` and `editable` |
| `POST /api/v1/hub/profile` | 200 with the saved profile when `[hub] profile_file` is configured |
| `GET /api/v1/hub/share-limits` | 200 with global and per-role share limits |
| `POST /api/v1/hub/share-limits` | 200 with the saved limits when `[hub] profile_file` is configured |
| `GET /api/v1/hub/user-limits` | 200 with global and per-role user count limits |
| `POST /api/v1/hub/user-limits` | 200 with the saved limits when `[hub] profile_file` is configured |
| `GET /api/v1/hublist` | 200 with directory settings and the latest registration results |
| `POST /api/v1/hublist` | 200 with saved settings when `[hublist] settings_file` is configured |
| `POST /api/v1/hublist/entry` | 200 with hublist settings after editing one numbered entry |
| `POST /api/v1/hublist/limit` | 200 with hublist settings after changing the number of positions |

During accept cooldown, shutdown or restart, `/api/v1/ready` returns 503. The hub API returns 503 with `{"error":"shutting_down"}` for new authenticated write requests until its socket closes.

`network.listeners_started` records completed listener startup and stays true while sockets are bound during cooldown. `network.accepting` requires all listeners to be watched. `network.accept_cooldown` indicates a scheduled retry, and `network.accept_pauses` counts entries into cooldown. `network.connection_capacity_available` reports space under the global connection and session ceilings. Listener flags reflect the current admission state. Counters and capacity come from the last reactor observation.

Build 54 returns decimal strings in `monitoring` for `tracked_ips`, `tracked_ipv6_64` and `tracked_ipv6_48`, plus `history_rejected`, `accept_rate_pauses`, `tls_rate_rejected`, `input_rate_closed` and `parser_work_closed`. The table gauges include active entries and inactive entries with retained history. Each gauge has a ceiling of 65536. Rate pauses count toward `network.accept_pauses`.

```json
{
  "api_version": "v1",
  "server": {"product_id": "dc24h", "name": "dc24h.eu", "version": "0.9.20-rc.1+build.29", "hub_name": "Polska", "hub_name_editable": true, "hub_description": "Direct Connect", "hub_topic": "Discussion", "hub_profile_editable": true, "core_running": true, "uptime_seconds": 3},
  "network": {"active_connections": 0, "accepted_connections": 1, "adc_frames": 1, "adcs_handshakes": 0, "security_rejected": 0, "security_closed": 0, "rejected_connections": 0, "closed_connections": 1, "received_bytes": 20, "sent_bytes": 32, "peak_connections": 1, "listeners_started": true, "accepting": true, "accept_cooldown": false, "connection_capacity_available": true, "accept_pauses": 0},
  "users": {"online": 0, "peak_online": 0, "successful_logins": 0},
  "database": {"enabled": false}
}
```

The optional `chat_configuration` object in `/api/v1/status` describes the policy applied in the reactor observation. `max_text_bytes` is an integer. The `public_enabled`, `private_enabled`, `actions_enabled`, `welcome_enabled` and `motd_enabled` fields are booleans. `anti_flood` contains the four numeric `[chat]` budget keys or is `null` when the guard is disabled. [Chat configuration](CHAT_CONFIGURATION.md)

The Unix API accepts `application/x-www-form-urlencoded` with `name` for a rename or all three fields for a profile update. The name can contain up to 64 UTF-8 bytes. The single-line `description` and `topic` can contain up to 256 UTF-8 bytes each and can be empty. The hub saves the change and sends it to connected ADC and ADCS clients.

The Stage IV WebAdmin uses `POST /stage4/v1/admin` with operation `hub.profile.set` and the three profile fields. Operation `hub.name.set` accepts `name`. Both require a WebAdmin session, its CSRF token and the configuration permission.

Both profile APIs accept `bot_nickname` and `bot_description` together with the hub fields. These settings are stored in `[hub] profile_file` and appear in the `server` object of the status response.

The bot nickname can contain up to 256 UTF-8 bytes. Names and descriptions must remain NFC when combined with their ADC field names (`NI` and `DE`). Invalid values are rejected before the profile is saved.

Both profile APIs also accept an optional `send_user_info` field alongside `name`, `description` and `topic`. Send the string `"0"` to disable the private login message or `"1"` to enable it. The saved value is returned as a number in `send_user_info` and in `server.hub_send_user_info` on status reads. Omitting the field preserves the saved value.

The share limits endpoint accepts form fields `scope`, `min_share` and `max_share`. Use `global` or a role key as the scope. It returns byte counts as decimal strings in `limits` and the edit capability in `editable`. The status response includes the same bounds under `server.share_limits`. The panel sends `hub.share.set` to `POST /stage4/v1/admin` with byte counts and a CSRF token. Writes require `configuration.manage`. HTTP 400 `invalid_share_limits` indicates an invalid value or conflicting bounds.

The user limits endpoint accepts form fields `scope` and `max_users`. Use `global` or a role key as the scope. Send a decimal string or `default` to remove that scope's profile override. A role value of `0` saves a disabled additional cap. The panel sends `hub.users.set` with a CSRF token. Writes require `configuration.manage`.

The optional `expected_override` field accepts the previous saved override or `default` if that scope had no override. HTTP 409 `stale` means the override changed since the read. Reads and writes include the INI and startup values in `configuration.defaults`. The `configuration.global_cli_ceiling` field shows whether `--max-users` sets an upper bound. Status includes these fields under `server.user_limit_configuration`.

The API returns the selected values after applying `--max-users` in `limits`, the raw values saved in the profile in `overrides`, and the edit capability in `editable`. Status exposes the settings as `server.user_limits` and `server.user_limit_overrides`. The top-level `user_capacity` status field contains one reactor sample with `sessions`, `global`, and `roles`. Each scope reports integer `maximum`, `reserved`, and `available` values. Role availability includes the shared headroom. After lowering a limit, `reserved` can temporarily exceed `maximum`, with `available` equal to `0`. [Limits](LIMITS.md)

Reads and writes return the profile's limit `revision` as a decimal string. Status reports the saved value in `server.user_limit_revision` and the version observed by the reactor in `user_capacity.applied_revision`. Both start at zero on startup. Writes to unrelated profile settings preserve the revision.

`user_capacity.denials` provides `connections`, `sessions`, `global`, `role_changes`, `welcome_output`, and `roles` with the seven role keys. Each counter reports `total` since startup and `last_minute` for the current second and the previous 59 seconds. Both values are decimal strings. The `global` counter takes precedence when the shared user pool and the role pool are both full. The `connections` counter takes precedence when the connection and session ceilings are equal. `role_changes` counts refusals to move a session to a full role. `welcome_output` counts logins refused because the initial user list exceeded the output queue budget.

`user_capacity.pressure` reports a `threshold_percent` of 90 and the cumulative time since startup with occupancy at or above that threshold. `sessions_seconds` and `global_seconds` report whole seconds as decimal strings. Each interval uses the limit that was active during that interval.

`user_capacity.output` reports the per-session limit in `per_client_bytes`, the shared limit in `total_bytes`, and the current queued bytes in `queued_bytes`. A shared frame is charged to each recipient's queue.

Operation `certificates.status` returns the domain, source and directory for the `hub` and `webadmin` listeners. The Owner can save a certificate source with `certificates.set`, and the fields `target`, `mode` and `directory`. Use mode `letsencrypt` with a Certbot directory or `custom` with an empty `directory` to use the listener's staged files. Changes take effect after the relevant service restart or reload.

The local hublist API accepts form fields `enabled`, `ping_enabled`, `register_on_startup`, `registration_interval`, `address`, `website`, `network`, `owner`, `targets` and `published`. Switches use `on` or `off`. Separate targets and published fields with spaces. WebAdmin uses `hublist.status` to read and `hublist.set` to write the same fields. Writes require an Owner session and CSRF token. Changes apply live.

Build 35 returns `max_entries` and an `entries` array of that length. An empty position is `null`. An occupied position has `address`, numeric `port` or `null`, and the complete `target` URL or `null`. The `targets` list contains complete URLs in position order. The legacy bulk write to `targets` accepts up to 1024 bytes.

Send form fields `action` (`add` or `del`), `slot` (`1` through the configured limit), `field` (`entry`, `address` or `port`) and `value` to `POST /api/v1/hublist/entry`. For `field=entry`, send an empty value. Deleting an address or port requires the saved value and returns 409 if that field has changed. Stage IV uses the same fields as strings with `operation=hublist.entry` at `POST /stage4/v1/admin`.

Send the form field `max_entries` with a value between 1 and 50 to `POST /api/v1/hublist/limit`. Stage IV uses `operation=hublist.limit.set` and `max_entries` as a string. Lowering the limit returns 409 `hublist_limit_in_use` when a higher position is still occupied. Use `hublist.settings.set` to save publication settings independently. [Hub commands](HUB_COMMANDS.md#numbered-hublist-entries)

Send `{"operation":"session.idle.get"}` or `{"operation":"session.idle.set","seconds":"1800"}` to `POST /stage4/v1/admin` with an active session and its CSRF token. Both operations require `configuration.manage` and return `data.seconds` as an integer. The private Stage IV account API uses the same operations at `POST /api/v1/stage4/admin` with form fields and a validated session digest. The range is 1 to 43,200 seconds (12 hours), and the default is 1,800.

Use `hub.language.get` or `hub.language.set` at the same public endpoint to read or change the hub's message language. Send `code` with a two-letter lowercase language pack code for writes. Both operations require `configuration.manage` and return `code`, `available` and `editable` under `data`. The private live hub endpoint is `POST /api/v1/stage4/hub/language` with the same operation and a session digest. [Hub commands](HUB_COMMANDS.md#hub-language)

alpha-0.8.11 adds a `dashboard` object on this same response. Its fixed fields and the WebAdmin page are specified in [WebAdmin Dashboard](WEBADMIN_DASHBOARD.md). The JSON example above is the alpha-0.4.4 shape and does not list later objects.

alpha-0.8.12 adds bearer-only `GET /api/v1/users`. Schema 1 lists at most 64 ready sessions. The fields and the WebAdmin page are specified in [WebAdmin Users](WEBADMIN_USERS.md). Status and health stay unchanged and still omit nicknames.

alpha-0.8.13 adds maintenance `GET /api/v1/management`. Any live grant can read which account, role and ban areas that grant allows. The page and fields are specified in [WebAdmin Management](WEBADMIN_MANAGEMENT.md). The hub process does not publish the route. The alpha-0.4.4 status example above is unchanged.

alpha-0.8.14 does not add a C++ route. The Apache reverse proxy forwards an allowlisted `/admin-api/v1` surface to the existing loopback adapter. The status JSON example above is unchanged. See [Apache2 HTTPS proxy](APACHE2_PROXY.md).

alpha-0.8.15 does not add a status field. A maintenance proof adds `session` and `csrf` beside the existing grant. Other maintenance writes require those values on the same in-memory slot. Each session accepts 24 requests in 10 seconds. Status and health stay bearer-only. The JSON example above is unchanged. See [Security sessions](SECURITY_SESSIONS.md).

alpha-0.9.1 does not add a route or a status field. The threat model records the existing bearer, grant and socket boundaries. The JSON example above is unchanged. See [Threat model](THREAT_MODEL.md).

alpha-0.9.2 does not add a route or a status field. Parser validation and protocol control stay inside the hub. The JSON example above is unchanged. See [ADC security](ADC_SECURITY.md).

alpha-0.9.3 does not add a route or a status field. TCP backlog, kernel buffer caps and the TCP user timeout stay inside the hub. The JSON example above is unchanged. See [Network security](NETWORK_SECURITY.md).

alpha-0.9.4 does not add a route or a status field. The ready-session INF budget stays inside the hub. The JSON example above is unchanged. See [Traffic limits](TRAFFIC_LIMITS.md).

alpha-0.9.7 does not add a route or a status field. Maintenance reads now require the same session id and CSRF secret as writes. The JSON example above is unchanged. See [API security](API_SECURITY.md).

alpha-0.9.6 does not add a route or a status field. Account password separation and sealed GPA/PAS decryption stay inside the hub. The JSON example above is unchanged. See [Account security](ACCOUNT_SECURITY.md).

alpha-0.9.5 does not add a route or a status field. The ADCS leaf and cipher policy stays inside the hub. The JSON example above is unchanged. See [TLS security](TLS_SECURITY.md).

beta-0.1 does not add a route or a status field. The reported version string is `beta-0.1`. WebAdmin accepts that beta form and the existing alpha form. The JSON example above is unchanged. See [Beta baseline](BETA.md).

beta-0.1.1 does not add a status field. It extends `GET /api/v1/management` to schema 2 and adds `POST /api/v1/management/authorize`. A permitted operation returns `not_implemented`. The JSON example above is unchanged. See [Management foundation](MANAGEMENT_FOUNDATION.md).

alpha-0.9.17 does not add a route or a status field. The dependency audit runs only inside its test. The JSON example above is unchanged. See [Dependencies](DEPENDENCIES.md).

alpha-0.9.16 does not add a route or a status field. The stress soak runs only inside its unit test. The JSON example above is unchanged. See [Stress testing](STRESS.md).

alpha-0.9.15 does not add a route or a status field. Sanitizer modes are build options. The JSON example above is unchanged. See [Memory safety](MEMORY_SAFETY.md).

alpha-0.9.14 does not add a route or a status field. Routing frames and the welcome list keep the same protocol bytes. The JSON example above is unchanged. See [Optimization](OPTIMIZATION.md).

alpha-0.9.13 does not add a route or a status field. The profile runs only inside its unit test. The JSON example above is unchanged. See [Profiling](PROFILING.md).

alpha-0.9.12 does not add a route or a status field. The benchmark runs only inside its unit test. The JSON example above is unchanged. See [Benchmark](BENCHMARK.md).

alpha-0.9.11 adds a `monitoring` object on this same status response. It is one process sample plus session and latency gauges. Health stays `{"status":"ok"}`. The JSON example above is unchanged. See [Monitoring](MONITORING.md).

Transport, session and capacity counters describe one reactor observation. Process and database measurements have their own sampling times. `core_running` reports the Core lifecycle only, not complete ADC login/readiness. Uptime uses a steady clock from transport/API composition after optional database setup; it is not wall-clock process age. `database.enabled` reports startup configuration. When the hub runs with MariaDB enabled, `database.reachable` reports the most recent availability observation from the database worker, and `database.checked_unix_ms` records its completion time in Unix milliseconds. No request runs SQL. Peer addresses, nicknames, frames, file paths, secrets and administrative settings are never returned. Unknown paths (including query strings) give 404 after authentication; other methods give 405 with `Allow: GET`. HEAD is unsupported (405), with no response body.

The `database.ban_scheduler` and `database.account_refresh` objects appear after
the first completed poll for that worker. Each reports `healthy` and `checked_unix_ms`.
`last_success_unix_ms` appears once a poll succeeds and retains that time
through later failures. These times use the wall clock in Unix milliseconds.
If the scheduler finds pending work and the moderation lock is held, it
reports the first observed deferral in `database.ban_scheduler_blocked_since_unix_ms`.
The hub reports elapsed wait time from its monotonic clock in
`database.ban_scheduler_blocked_for_ms`. Both fields clear on the next
completed poll, whether processing succeeds or fails. Account refresh is
reported when ADC account authentication is enabled.

Missing/incorrect authentication gives 401 and `WWW-Authenticate: Bearer realm="dc24h-admin"` before route/method lookup. Error bodies are fixed JSON such as `{"error":"unauthorized"}`, `not_found`, `method_not_allowed`, `bad_request` and `headers_too_large`; no input or exception text is echoed. The token's length/format is not secret, and no remote brute-force resistance is claimed for processes already running as the service UID.

On Linux and Windows, `observation.observed_unix_ms` records when the hub reactor last sampled its counters. The `observation` field appears after the first reactor sample. Local and Remote WebAdmin prefer the hub's `observation_age_ms`, measured with its monotonic clock. For earlier v1 hubs, the adapters subtract the sample timestamp from the host's current wall time and treat a sample up to 100 ms ahead as having an age of 0 ms. Local WebAdmin marks samples at least 15 seconds old as historical. Remote WebAdmin accepts samples up to 10 seconds old.

The private status optionally includes `server.instance_id` as 32 lowercase hexadecimal characters. It changes each time the hub starts, including restarts within the same process. Local WebAdmin starts new chart histories when the identifier changes, even when uptime and counters have increased since the previous sample. Earlier hubs can omit the field. The panel still uses uptime and counters to detect resets in that case. The Remote WebAdmin summary and status export omit the identifier.

`observation_uptime_ms` gives the elapsed monotonic time from hub startup to the reactor sample. The local adapter exposes this optional value as `observation.uptime_ms`. Search Monitoring uses it to measure the interval between samples.

## HTTP subset and resource limits

The parser incrementally validates HTTP/1.1 framing, origin-form paths and CRLF endings. It requires exactly one Host with a registered name, IPv4 address or bracketed IP literal, optionally followed by a numeric port through 65535. It rejects duplicate headers, folded lines, controls, non-ASCII bytes, Transfer-Encoding, Expect, Upgrade and received trailing bytes. The limits are 8192 request bytes, 32 headers and 1024 request-line bytes. The maintenance service and selected hub POST routes accept bounded URL-encoded forms with an exact Content-Length. Other requests may omit the length or use `0`. Each connection serves one request at most.

The nonblocking listener uses a token bucket with 64 queued admissions per second and an initial burst of 128. It pauses acceptance under resource pressure while existing peers remain in the poll loop. Connections awaiting Bearer authentication use at most half the configured slots, rounded down with a minimum of one. They have 500 ms to send their headers while the worker is available to read them. Time spent in another authenticated handler counts toward the absolute request timeout. Under contention, a new same-UID connection can replace the oldest unauthenticated peer. UID and capacity rejections close the connection.

## Ownership, shutdown and failures

`api::Server` reads the initial credential during construction and binds during its single call to `start()`. It locks the private per-socket state directory and pins the socket inode. The hard link in that directory lets a later instance confirm ownership and recover after SIGKILL. A live or unrecognized endpoint makes startup fail. Clean shutdown joins the worker and retires the owned socket. An orphan from Build 55 or earlier requires operator verification and removal before starting the API.

Runtime worker failures put the hub API into a degraded state. The supervisor closes its listener and peers and retries with backoff up to five seconds. Core continues serving ADC and ADCS. The standalone account maintenance process exits on a terminal worker failure so its service supervisor can restart it. Hub logs record `api_degraded` and `api_recovered` without credential or request data. The authenticated status response includes `api_security` counters for admission pauses, refusals, header timeouts, worker recovery and token reloads. The service UID and its private runtime directories form the trust boundary.

References: [RFC 9112 HTTP/1.1 framing](https://www.rfc-editor.org/rfc/rfc9112.html), [RFC 9110 HTTP semantics](https://www.rfc-editor.org/rfc/rfc9110.html), [Linux Unix sockets and peer credentials](https://man7.org/linux/man-pages/man7/unix.7.html).

## Internal C++ interfaces

`core::Server(Logger&, TcpServer* = nullptr)` uses non-owning dependencies. `run()` is blocking and single-use; `request_stop()` is thread safe and idempotent, including before startup; `state()` returns the mutex-protected lifecycle state. Network exceptions enter `stopped` before propagating.

`network::Options` includes plaintext/TLS endpoint vectors, TLS credential paths, maximum connections and idle timeout. `parse_endpoint` accepts numeric IPv4:port or bracketed IPv6:port. `TcpServer` validates limits in its constructor, then opens listeners in `run()`. Stop wakes eventfd without closing sockets from another thread. `statistics()` returns the last complete reactor observation with the current listener flags and ban-worker health.

`adc::parse_line`, `recognize_command`, `Message`, `ParseResult` and `StreamDecoder::feed/finish/buffered_bytes` are defined in `dc24h/adc/parser.hpp`. See [ADC_PROTOCOL.md](ADC_PROTOCOL.md) for ownership, limits and callback semantics.

`adcs::Context` owns the credential-bearing TLS context. `adcs::Connection` owns a session referencing that context and a non-owning fd. Both dependencies must outlive the connection. `handshake()` and `receive()` return `IoResult {status, bytes}` with complete/want_read/want_write/closed/error; `pending()` reports buffered decrypted bytes. Socket readiness and SIGPIPE disposition are the caller's responsibility. No send API exists yet.

All owners must stop and join callers before destroying dependencies. `Logger(Options = {})` and `i18n::parse_language/translate/help` provide built-in messages. Future administrative mutations and Apache integration need role checks and audit records beyond the local read-only foundation.

## Configuration and Logger

`configuration::Settings` contains network/logging/database/API options and parsing provenance (`source_file`, `implicit_plain_listener`). `load_file` parses syntax and individual fields, but does not validate all cross-field requirements. Call `validate(Settings)` on composed settings. `parse_arguments(argc, argv)` loads the explicit file, applies CLI and validates; `CommandLine` adds check/help/version flags. `logging::Options` contains level, file_path (empty = stderr), language and connections. `Logger(Options = {})` opens a file at construction; `Logger(Language)` remains available. The logger is noncopyable and must outlive callers. There is no mutation/reload API.

## Logger — alpha-0.1.6

`Level` includes info/warning/error/off. `info`, `warning` and `error` accept internal non-secret text and never throw. `connection(ConnectionEvent, uint64_t id, bool secure)` accepts only typed lifecycle values, preventing arbitrary event/payload strings. `connection_enabled()` reports the immutable opt-in and INFO threshold. The logger mutex protects the shared 64-event-per-second window and separate suppression counts. `sink_snapshot()` exposes sink health and totals for connection, security and chat. The logger attempts suppression summaries at window expiry and during shutdown. `Options` order is level, file_path, language, connections, preserving earlier aggregate initializers. Complete record bounds and limitations: [LOGGING.md](LOGGING.md).

## Security — alpha-0.1.7

`security::validate` checks the transport limits in `network::Options::security`. The reactor owns `PeerLimiter` and passes it the canonical kernel address and the prefix bytes for native IPv6. `admit` reserves active and pending slots. `cancel_admission` rolls back failed initialization and `release` frees a committed slot at disconnect. `FrameLimiter` and `TokenBucket` take monotonic timestamps. The address and prefix gauges are available in `network::Statistics::transport_security`. [Transport security](SECURITY.md)

## WebAdmin foundation — alpha-0.1.10

The read-only React panel and optional same-UID local Vite development adapter now exist; see [WEBADMIN.md](WEBADMIN.md). The private C++ API contract and permissions are unchanged. Static Apache serving does not provide an authenticated API gateway.

Since alpha-0.2.2, `Message::positional_count` identifies known BASE argument layouts (unknown commands remain opaque). `parse_named_parameter` returns borrowed name/value views; `parse_integer` returns optional signed 64-bit values. The same parse_line/StreamDecoder now reject malformed BASE argument syntax; see the complete [parser contract](ADC_PROTOCOL.md).

## ADC state API — alpha-0.2.3

`dc24h/adc/state.hpp` exposes `ConnectionStateMachine`, `ConnectionState`, `Direction`, `IdentityMode`, `StateError` and `StateResult`. `observe`, `keepalive`, `approve_protocol`, `approve_identity`, `approve_password` and terminal `disconnect` are detailed in [ADC_STATE.md](ADC_STATE.md). Results contain fixed error categories, never peer payloads. These are C++ module APIs; no HTTP routes/counters or live session enforcement are added.

## SUP negotiation API — alpha-0.2.4

`dc24h/adc/sup.hpp` exposes SupportPolicy, SupportNegotiation, SessionHash, SupportError and ProtocolConnection. The adapter returns optional `variant<StateError, SupportError>`; all rejected events preserve state/support. It exposes only const negotiated metadata and no manual protocol approval. Initial reply Message/string values own their data. No HTTP API routes or schema/counters change. See [ADC_SUP.md](ADC_SUP.md) for lifetimes, limits, errors and intended transport integration.

## SID API — alpha-0.2.5

`adc/sid.hpp` exposes Sid value parsing/encoding, SidPool and move-only SidLease. `adc/sid_session.hpp` composes pool ownership with protocol support/state in SidSession; it returns optional `variant<StateError, SupportError, SidError>`. Only the reserved SID may be committed. Preparation/encoding does not advance the protocol; completed-send observation does. Pool counters are reactor-confined, not HTTP telemetry. No API HTTP routes/schema change. See [ADC_SID.md](ADC_SID.md) for lifetime, capacity and release ordering.

## INF API — alpha-0.2.6

`adc/identity_hash.hpp` supplies Tiger/192 and canonical 39-symbol base32 helpers. `adc/inf.hpp` supplies InfValidator, read-only ClientInfo and ClientSession composition. Snapshots expose optional borrowed field views, checked integer values and an owning public BINF Message without PD. `observe` returns optional `variant<StateError, SupportError, SidError, InfError>`; failed input preserves state/metadata/reservations. Identity approval additionally requires validated INF but still delegates registry/admission and account decisions. HTTP routes/schema/counters remain unchanged. See [ADC_INF.md](ADC_INF.md).

## CID/PID API — alpha-0.2.7

`adc/tiger_identity.hpp` exposes TigerCid::parse/text/bytes and verify_tiger_identity(cid, pid, hash), returning variant<VerifiedIdentity, IdentityError>. Only public CID is retained. `ClientInfo::identity()` returns an optional owning copy of that result. `decode_tiger_base32` and `tiger192_into` write a caller-owned 24-byte destination and clear it on failure; existing optional-return helpers remain compatible. The final comparison uses CRYPTO_memcmp. No HTTP route/schema or authentication API changes. See [ADC_IDENTITY.md](ADC_IDENTITY.md).


## alpha-0.2.8

In alpha-0.2.8 the API v1 schema was unchanged (alpha-0.3.13 adds the fields in [Statistics](STATISTICS.md)). active_connections counts transport sockets, adc_frames counts parsed syntax; neither represents logged-in users. Guest login/readiness is internal reactor state and opt-in logging. See [ADC_LOGIN.md](ADC_LOGIN.md).

Current additive status fields, sampling and compatibility: [Statistics](STATISTICS.md).
