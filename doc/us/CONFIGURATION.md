# Configuration — alpha-0.1.11

**alpha-0.8.5 Ban Core:** [Persistent account/CID/IP admission blocks](BAN_CORE.md) add explicit schema v8, proven create/revoke, startup enforcement and expiry. Admin Core now has ten maintenance actions; users.ban/blocks.manage are implemented. This supersedes earlier schema-v7/ban-pending statements.

**alpha-0.8.1 Permissions:** [the seven-role permission model](PERMISSIONS.md) adds exact capability keys, explicit rank checks, constrained VIP delegation, Guest-aware kicks and transactional maintenance role assignment. Explicit migration v7 broadens stored account roles without changing earlier SQL. Mute, bans, audit browsing and configuration writes remain policy definitions with engines pending. Global limits still apply to Owner.

**alpha-0.7.15 Configuration:** [database and login startup policy](DATABASE_AUTH_CONFIGURATION.md) adds shared effective timeout resolution, strict disabled-mode authentication bounds, a redacted --show-configuration preview and a bilingual read-only Configuration page. Secrets/private paths stay outside public snapshots; changes require validation and restart. CI verifies four logical CPUs per runner and derives parallelism from nproc, without a fixed test-worker cap or waiting for remote completion.

**alpha-0.7.14 WebAdmin Accounts:** [local account maintenance](WEBADMIN_ACCOUNTS.md) adds paginated checked metadata, disabled registration, activation, disable/reset and password changes through a separate non-serving executable. Stop serving hubs before writes; fresh administrator proof and revision checks protect changes. Schema v6 and startup authentication snapshots remain. CI uses four workers per command and is not awaited.

**alpha-0.7.13 Database Resilience:** [explicit recovery and independent timeouts](DATABASE_RESILIENCE.md) add one owner-thread reconnect attempt, fresh password-file validation and protection against SQL replay or live transaction replacement. Schema v6 and startup authentication snapshots remain. CI uses GitHub-hosted Ubuntu 24.04 runners; remote completion is not awaited. This entry supersedes earlier descriptions of reconnect as unavailable.

**alpha-0.7.12 Anti-Bruteforce:** [shared login attempt limits](ANTI_BRUTEFORCE.md) add bounded global/IP/account token buckets, automatic refill and generic terminal refusals across ADC/ADCS and reconnects. Success does not refund attempts; all roles are limited. Counters remain in memory and do not change account data.

**alpha-0.7.8:** [ADC Authentication](ADC_AUTHENTICATION.md) implements account-backed GPA/PAS with separate AES-256-GCM encrypted ADC passwords and an external private key, while preserving scrypt. Explicit migration v6 and active exact nickname/CID mappings are required; ADCS is the default. The bounded startup directory requires restart for changes/revocations. Public provisioning/reset/rotation and role grants remain future work. This entry supersedes earlier stage descriptions of authentication as planned.

**Current increment — alpha-0.7.2:** [Database Migrations](DATABASE_MIGRATIONS.md) adds an ordered compiled SQL catalog, exact checksums, read-only `--database-status`, preserved v1 upgrade and durable applying/applied history for future non-bootstrap changes. Migrations remain explicit; no application schema or automatic DDL replay.

**Increment delivered in alpha-0.7.1:** [Database Core](DATABASE_CORE.md) adds typed prepared values, bounded owning results, write metadata and thread-owned RAII transactions, with redacted errors, rollback-only failure handling and connection retirement without replay. Existing local-socket credentials/migrations and Ubuntu-only CI remain.

**Increment delivered in alpha-0.6.13:** [Transfer Configuration](TRANSFER_CONFIGURATION.md) adds an exact bounded `allowed_protocols` startup policy, shared Core CTM/RCM enforcement and read-only effective limits/protocols in the authenticated API and bilingual Connections page. Defaults preserve existing forwarding; changes require restart.

**Current increment — alpha-0.6.11:** [Transfer Statistics](TRANSFER_STATISTICS.md) adds fixed aggregate CTM/RCM outcome, queue/error and peer-report counters, the authenticated API extension and bilingual Connections monitoring.

**Current increment — alpha-0.6.10:** [Transfer Limits](TRANSFER_LIMITS.md) adds shared CTM/RCM source and aggregate target count/byte budgets, bounded private refusals and monotonic refill. Settings are validated at startup; session-lifetime cleanup and existing security checks remain.

**Current increment — alpha-0.6.8:** [Connection Security](CONNECTION_SECURITY.md) adds startup CTM/RCM and guest permissions, trusted ready-lifetime grants and preparation/dispatch/echo authorization rechecks. Shared binary IP and port validation preserve managed-profile behavior. Native, mixed ADC/ADCS and real ncdc cases cover denials, spoofing and recovery.

**Current increment — alpha-0.6.5:** [Protocol Negotiation](PROTOCOL_NEGOTIATION.md) gives Transfer Core owning protocol values and explicit ADC/1.0 plaintext / ADCS/1.0 TLS intent. Pure preference/capability selection never downgrades required TLS. Live CTM/RCM preserve the selected name and extension compatibility; peer failure replies retain opaque tokens. Real ncdc tests cover certificate-checked TLS peer handshakes over both hub transports, alongside the terminal-backpressure regression.

**Increment delivered in alpha-0.6.4:** [Connection Routing](CONNECTION_ROUTING.md) consolidates D/E CTM and RCM admission and delivery into one SID router, one immutable packet type and one bounded queue path. Recipients are fixed ready-session lifetimes: D targets only, E targets then independently echoes to the source. Tokens never select recipients; existing roles, wire validation, errors and privacy remain. Mixed-pair tests use the same token without crossing audiences.

**Increment delivered in alpha-0.6.3:** [ADC RCM](ADC_RCM.md) adds owning D/E reverse-request validation and live target/echo routing through Transfer Core, with per-family passive-source/active-target checks, stable lifetime/address admission and shared bounded queues. CTM/RCM share wire-field validation. Real ncdc covers RCM→CTM and peer handshakes in both roles; no pending-token registry or file-data handling is claimed.

**Increment delivered in alpha-0.6.2:** [ADC CTM](ADC_CTM.md) adds owning D/E CTM validation and live target/echo routing over Transfer Core, with checked source TCP activity, lifetime/endpoint rechecks, shared bounded queues and real ncdc client-handshake interoperability. Protocol/port/token/extensions retain their checked spelling and privacy. RCM and file-data handling remain later stages.

**Increment delivered in alpha-0.6.1:** [Transfer Core](TRANSFER_CORE.md) adds an independent C++20 connection-coordination engine: bounded owning intents, active/passive IPv4/IPv6 roles and immutable session-bound one-attempt plans with cancellation and dispatch rechecks. Shared Users address classification preserves Search behavior. Live CTM/RCM routing and file data transfer remain future work.

**Increment delivered in alpha-0.5.13:** [WebAdmin Search Monitoring](WEBADMIN_SEARCH.md) adds browser-local query/result/refusal/queue rates, a bounded traffic chart and accessible recent-interval table. First samples, gaps, detected resets and failures start fresh baselines; pause/manual refresh and local clear preserve cumulative counters. Existing API/settings and credential isolation remain.

**Increment delivered in alpha-0.5.12:** [Search Configuration and Statistics](SEARCH_CONFIGURATION.md) exposes 19 cumulative hub SCH/RES counters, a lazy stored-token-window gauge and all 16 effective startup search settings through the authenticated read-only API and bilingual WebAdmin Search page. Queue acceptance is distinct from delivery; direct client UDP is excluded. No payload/history or configuration write endpoint is added.

**Increment delivered in alpha-0.5.11:** [Search Security](SEARCH_SECURITY.md) adds connection-lifetime query/sent-result/received-result count and byte quotas, bounded denial notices, guest/global permission policy, trusted session grants and configurable active-search limits. Admission precedes routing/token publication. Optional strict result-token policy supplements existing owner/generation checks; direct client UDP remains outside hub enforcement.

**Current increment — alpha-0.4.12:** [WebAdmin chat statistics](WEBADMIN_CHAT.md) adds a dedicated read-only Chat page showing all nine aggregate counters, separate message/recipient-queue sections, US/PL descriptions, refresh/error/restart behavior and safe export.

**Increment delivered in alpha-0.4.11:** [Chat Logging](CHAT_LOGGING.md) adds payload-free, opt-in rate-limited outcome logs and saturating aggregate counters for client B/D/E MSG, published through the authenticated API and US/PL WebAdmin. Queue acceptance is distinct from transport delivery.

**Increment delivered in alpha-0.4.10:** [Chat Configuration](CHAT_CONFIGURATION.md) groups startup chat settings and adds decoded-text limits, independent public/private/action switches and optional/custom welcome. Defaults preserve previous behavior; recoverable policy refusals retain protocol validation and Anti-Flood.

**Increment delivered in alpha-0.4.9:** [Anti-Flood](ANTI_FLOOD.md) adds enabled per-connection B/D/E message and decoded-byte buckets, configurable in `[chat]`. Excess messages are dropped before fanout with bounded recoverable notices; existing validation and general resource limits remain.

**Increment delivered in alpha-0.3.12:** [Limits](LIMITS.md) adds configurable session/user ceilings shared by ADC/ADCS, bounded by the connection cap. SessionManager checks capacity transactionally; LoginHub rejects a full user registry before welcome/list preparation with ISTA 211 and own IQUI. Closing reservations count until cleanup. Earlier descriptions retain their historical scope.

**Increment delivered in alpha-0.2.10:** [Negotiation security](NEGOTIATION_SECURITY.md) adds pending admission caps, cumulative pre-readiness input budgets and shared pre-INF/Tiger attempt limits. Earlier release descriptions below retain their original scope.

**Increment delivered in alpha-0.2.9:** [STA/QUI](ADC_STATUS.md) adds semantic status/quit validation, source-checked B/D/E/F status routing, precise errors and bounded terminal ISTA/own-IQUI output. Historical descriptions below retain the behavior of their original releases.

Settings are composed in this order: built-in defaults, one explicit `--config FILE`, then command-line overrides regardless of where `--config` appears. There is no automatic file search, environment substitution, include directive, reload or remote configuration.

```sh
cp config/dc24h.ini.example config/dc24h.ini
./build/dc24h --config config/dc24h.ini --check-config
./build/dc24h --config config/dc24h.ini --max-connections 512
```

## INI format

Use UTF-8 with an optional BOM and LF or CRLF line endings. The final line may have no terminator. The file is limited to 65536 bytes and each physical line to 4096 bytes, including any CR. A `[chat] welcome_message` line can use up to 8192 bytes to accommodate the key, whitespace and a full 4096-byte value. The reader opens a regular file and refuses final-component symlinks, FIFOs and devices. It rejects control characters other than tab and supported line endings, as well as Unicode line and paragraph separators. Diagnostics report syntax errors by line number and omit values.

Section and key names are case-sensitive. The parser ignores blank lines and full-line `#` or `;` comments. It trims ASCII spaces and tabs around keys and values. Values treat spaces, `#`, `;`, quotes and backslashes literally. Unknown sections or keys are errors. Only listener keys accept repeated entries.

The BOM is allowed at the start of the file. The reader rejects subsequent U+FEFF, as well as U+202A–U+202E (directional embeddings and overrides), including in comments. Section and key names use the documented ASCII spellings. Technical values and paths reject Unicode formatting characters except ZWNJ and ZWJ (U+200C and U+200D). Comments, `welcome_message` and MOTD may use joiners, zero-width spaces and directional isolates. Welcome and MOTD keep their existing NFC and byte limits. Hub profile fields keep their stricter field validators.

| Section | Key | Default | Meaning |
| --- | --- | --- | --- |
| `general` | `language` | `us` | `us` or `pl` operator messages |
| `network` | `listen` | `127.0.0.1:1511` | Numeric IPv4:port / [IPv6]:port, or `none` |
| `network` | `adcs_listen` | None | TLS endpoint or `none` |
| `network` | `max_connections` | 1024 | Shared limit 1..65535 |
| `users` | `max_sessions` | 65535 | Session ceiling 1..65535; effective cap also obeys max_connections |
| `users` | `max_users` | 65535 | Registered-user ceiling 1..65535; effective cap also obeys sessions/connections |
| `network` | `idle_timeout` | 600 | 1..86400 seconds since the last read or, after login, the last read or write. `0` disables idle expiry for logged-in clients. |
| `tls` | `certificate` | None | Full PEM chain |
| `tls` | `private_key` | None | Matching unencrypted PEM key |
| `logging` | `level` | `info` | `info`, `warning`, `error`, `off` |
| `logging` | `connections` | `off` | `on` or `off`; per-peer INFO events |
| `logging` | `file` | `stderr` | `stderr` or append-file path |

The first explicit listener removes implicit plaintext. Thus an INI containing only `adcs_listen` enables TLS only. Repeated addresses build that transport's list; `none` must be its only entry. At least one total listener is required, at most 16 across both transports. Equivalent numeric IPv6 duplicates are rejected; repeated port 0 requests independent ephemeral sockets. Wildcards must be explicit. Wildcard/specific-address bind conflicts are detected at actual startup, not by the syntax check.

Configure IPv4 addresses with IPv4 syntax because IPv6 listeners use IPv6-only sockets.

INI paths are relative to the directory of the file opened by the hub. CLI and launcher paths are relative to the working directory. INI, CLI and launcher paths must be valid UTF-8 after resolving their base, including `DC24H_CONNECTION_LOG`, `DC24H_WEBADMIN_AUTH_SOCKET` and `DC24H_WEBADMIN_AUTH_TOKEN_FILE`. The hub preserves spelling and leaves NFC and NFD filenames distinct. Paths containing raw invalid UTF-8 bytes must be renamed or replaced with valid paths before upgrading.

The hub uses existing directories. Certificate and key paths require ADCS listeners, and ADCS requires both paths. Remove all three settings to disable ADCS. Scalar syntax and ranges are checked in the file. The hub checks relationships between settings after CLI overrides, so the file may omit a TLS key later supplied by CLI.

## Command line

| Option | Meaning |
| --- | --- |
| `--config FILE` | Read one explicit INI file |
| `--check-config` | Validate merged settings and load/check TLS credentials; exit without binding ports, starting Core or opening/creating a log |
| `--listen ENDPOINT/none` | Replace the plaintext list on first occurrence; append subsequent entries |
| `--adcs-listen ENDPOINT/none` | Replace the TLS list on first occurrence; append subsequent entries |
| `--tls-cert PATH`, `--tls-key PATH` | Override TLS paths |
| `--max-connections N`, `--idle-timeout SECONDS` | Override connection limits. `--idle-timeout 0` has the same meaning as the INI value. |
| `--log-level info/warning/error/off` | Set verbosity threshold |
| `--log-connections on/off` | Opt into lifecycle records at INFO |
| `--log-file PATH/-` | Append to PATH or use stderr with `-` |
| `--language us/pl` | Override file language |
| `--help`, `--version` | May combine only with language selection |

CLI listener overrides preserve the other explicitly configured transport. The first explicit listener removes the implicit plaintext default. Repeated CLI scalars use their last value. Prefix a relative filename beginning with `--` with `./`.

`--check-config` checks path collisions and loads the TLS chain and matching private key. It checks certificate validity and, when `DC24H_TLS_RELOAD_HOSTNAME` is set, also verifies the DNS SAN and chain trust. Startup checks port availability and opens the configured logs.

Exit code 0 covers a successful check, help, version output or a normal stop. Code 2 covers invalid arguments, settings or a failed configuration check. Code 1 covers startup and runtime failures. Fatal diagnostics use stderr at every text log level and include a known cause or a generic failure message. An explicit `--language` also selects the language for argument errors. The default is US until the file language is loaded.

## Logging and paths

`info` emits INFO, WARN and ERROR. `warning` emits WARN and ERROR. `error` emits ERROR. The hub validates and opens a configured text file at every level, including `off`. A dedicated writer process appends UTC records in the format `YYYY-MM-DDTHH:MM:SSZ [INFO|WARN|ERROR] message`. A new file gets mode `0600` even with a restrictive umask. Existing files must be regular, have one link, belong to the effective user and have mode `0600`. Keep log directories under the control of the service user.

Use separate paths for the text log, the private JSONL log configured by `DC24H_CONNECTION_LOG` and both `.1` backups. The path checks reject collisions with the active INI, configuration editor files, hub profile, hublist settings, MOTD, service sockets and credential files. They cover existing hard links and symlinked directory aliases. Keep the public MOTD in its own file.

The hub opens the INI and log leaves relative to open directory descriptors and compares the identity of each open file with the named entry. Log open and rotation compare device and inode against the INI that was read and known protected files. Managed TLS paths may continue to use symlinks for certificate renewal. The INI, certificate and log directories must be writable only by trusted service or deployment users. Name checks and rename are separate operations. Another process with write access to those directories can change a name between them. The implementation uses Linux `openat`, `fstatat` and `renameat` for the supported distributions and preserves parent directory symlinks.

See [ADCS/TLS](ADCS_TLS.md), [security](SECURITY.md), and the tracked [INI example](../../config/dc24h.ini.example).

See the logging guide for event names, queue limits and rotation of both files. [Logging](LOGGING.md)

## Security — alpha-0.1.7

Defaults apply even when the security section is omitted. Numeric limits use positive integers. The optional IPv6 /48 switch takes `on` or `off`. INI syntax/ranges must be valid before CLI overrides, and merged values are checked by `security::validate`.

| INI key in `[security]` | CLI override | Default | Range | Meaning |
| --- | --- | --- | --- | --- |
| `max_connections_per_ip` | `--max-per-ip` | 128 | 1..65535 | Concurrent active peers per IP |
| `max_accepts_per_minute` | `--accepts-per-minute` | 256 | 1..100000 | Admission token refill per IP per minute |
| `max_frames_per_second` | `--frames-per-second` | 1024 | 1..100000 | Frame token refill per connection per second |
| `max_invalid_frames` | `--max-invalid-frames` | 512 | 1..65535 | Invalid results/connection lifetime |
| `tls_handshake_timeout` | `--tls-handshake-timeout` | 10 | 1..3600 | Absolute TLS deadline, seconds |
| `max_tls_handshakes` | INI only | 128 | 1..65535 | Pending TLS handshakes across all listeners |
| `max_tls_handshakes_per_ip` | INI only | 16 | 1..65535 | Pending TLS handshakes from one source IP |
| `partial_frame_timeout` | `--partial-frame-timeout` | 10 | 1..3600 | Absolute unfinished-frame deadline, seconds |
| `discard_timeout` | `--discard-timeout` | 5 | 1..3600 | Time to discard an oversized frame through LF, seconds |

| Additional INI settings | Defaults | Range | Scope |
| --- | --- | --- | --- |
| `accept_attempts_per_second`, `accept_attempt_burst` | 512, 128 | 1..100000 each | Attempt rate and burst across ADC and ADCS |
| `tls_starts_per_second`, `tls_start_burst` | 128, 32 | 1..100000 each | New TLS sessions across ADCS listeners |
| `accept_burst_per_ip`, `frame_burst` | Lower of the configured rate and 128 or 1024, respectively | 1..100000 each | Per-IP admission and per-connection frame bursts |
| `identity_burst_per_ip`, `identity_burst` | Lower of the configured rate and 64 or 128, respectively | 1..100000 each | Initial INF bursts per IP and per hub |
| `input_bytes_per_second`, `input_byte_burst` | 1048576, 262144 | Rate 1..67108864, burst 16385..67108864 | Plaintext bytes per connection |
| `ip_input_bytes_per_second`, `ip_input_byte_burst` | 4194304, 1048576 | Rate 1..67108864, burst 16385..67108864 | Plaintext bytes across connections from one IP |
| `parser_work_per_second`, `parser_work_burst` | 16777216, 1048576 | Rate 1..67108864, burst 65600..67108864 | Estimated work across ADC and ADCS |
| `ipv6_64_max_connections`, `ipv6_64_max_pending` | 512, 128 | 1..65535 each | Active and pending slots per /64 |
| `ipv6_64_admissions_per_minute`, `ipv6_64_admission_burst` | 1024, 256 | 1..100000 each | Admission rate and burst per /64 |
| `ipv6_48_enabled` | off | on, off | Additional /48 quota for native IPv6 |
| `ipv6_48_max_connections`, `ipv6_48_max_pending` | 2048, 192 | 1..65535 each | Active and pending slots per /48 when enabled |
| `ipv6_48_admissions_per_minute`, `ipv6_48_admission_burst` | 4096, 512 | 1..100000 each | Admission rate and burst per /48 when enabled |

All listeners share IP admission state. The frame rate is per connection, including keepalives and invalid decoder results. The invalid threshold counts invalid results over the lifetime of the connection. The partial-frame deadline starts at the first byte. After the size cap is crossed, the earlier of the original deadline and the discard deadline applies. A frame that finishes decoding at or after its deadline is discarded. The next frame after LF starts its own timer.

Successful reads, including ADC keepalives, restart the idle timer. Once the client completes login, successful writes restart it too. With `idle_timeout = 0`, quiet logged-in sessions can occupy slots indefinitely and pending logins use the default 600-second idle limit. The TLS handshake, login, partial-frame, output and close deadlines apply independently. Linux `TCP_USER_TIMEOUT` is fixed at 120 seconds. [Network security](NETWORK_SECURITY.md) · [Local operator procedure](CONFIGURATION_EDITOR.md)

## Database — alpha-0.1.8

INI-only `[database]`: `enabled=off`, `socket=/run/mysqld/mysqld.sock`, `name=dc24h`, `user=dc24h`, `timeout=5`, optional `password_file` (required when enabled), optional `host` and `port`. The default transport is a local Unix socket. TCP is used when `socket` is empty and `host` is set; `port` defaults to 3306. `--check-database` connects/pings; `--migrate-database` explicitly applies/verifies metadata. These actions and `--check-config` are mutually exclusive. Dry-run never reads SQL credentials or contacts MariaDB. Log destinations cannot alias the database password. See [DATABASE.md](DATABASE.md) for exact ranges, private-file rules and exit codes.

## Local API — alpha-0.1.9

INI-only `[api]` options: `enabled=off`, no default `socket`/`token_file`, `max_connections=16` (1..128), `request_timeout=2` seconds (1..30). Enabling requires both paths; relative paths use the INI directory. No token values, remote addresses or CLI overrides are supported. `--check-config` checks syntax/collisions but does not read the token, inspect private runtime directories or bind the socket; database maintenance actions never start API. Normal startup requires a private owner-controlled directory and 64-hex-character private token file. Log/socket collisions with configuration/credentials are rejected. Complete setup and behavior: [API.md](API.md).

## WebAdmin development configuration

Frontend settings are separate from INI: server-only `DC24H_API_SOCKET`/`DC24H_API_TOKEN_FILE` configure the optional same-UID local Vite adapter; both must be absolute, with the token outside WebAdmin. There is no new C++ runtime setting. The static production build contains neither adapter nor token. See [WEBADMIN.md](WEBADMIN.md).

## Apache2 HTTPS template

The new `apache2-webadmin-https.conf.example` is independent of the INI. Set the actual hostname, static asset directory and external certificate/key paths in the Apache copy. It contains no Listen directives, relying on distro ports.conf, and defaults to local static access/API denial. No native C++ runtime setting is added. See [APACHE2_HTTPS.md](APACHE2_HTTPS.md).

`apache2-webadmin-https-proxy.conf.example` is also independent of the INI. It proxies an allowlisted API to `127.0.0.1:4173` and does not add a C++ setting, a service token or a Unix-socket upstream. See [APACHE2_PROXY.md](APACHE2_PROXY.md).


## alpha-0.2.8

[security] adds login_timeout (default 30 seconds) and output_timeout (default 10 seconds), both 1–3600. INI/library only; no new CLI switches. Login has an absolute accept-to-own-INF deadline, including TLS; output uses time since last send progress. Compiled queue limits: 256 KiB/client, 16 MiB/hub. See [ADC_LOGIN.md](ADC_LOGIN.md).


## alpha-0.2.9

INI `[security] close_timeout=2` accepts 1–3600 seconds. It is the absolute terminal-drain deadline, without renewal from I/O; no new CLI switch. See [ADC_STATUS.md](ADC_STATUS.md).

## Session and user capacity — alpha-0.3.12

INI `[users] max_sessions` and `max_users` accept 1..65535, defaulting to 65535. CLI `--max-sessions N` and `--max-users N` override them. Effective sessions = min(max_connections, max_sessions); effective users = min(effective sessions, max_users). Larger ceilings are valid and do not raise smaller caps; zero never disables a cap. Every retained model counts as a session, including anonymous TLS. Registered users count from identification through closing/closed until removal, including pending welcome. A full session/connection cap closes the excess socket before TLS allocation; a full user cap sends bounded ISTA 211 → own IQUI before any welcome/user list. Startup logs report effective limits. See [Limits](LIMITS.md) for accounting, typed gates and tests.

## Chat Anti-Flood — alpha-0.4.9

The actual Network enables these per-connection limits for BMSG, DMSG and EMSG. Rates use continuous token refill; count and decoded-text-byte credits are debited together. Unknown/duplicate keys, zero and out-of-range values fail validation. There is no disable setting or new CLI flag. See [Anti-Flood](ANTI_FLOOD.md) for ranges, scope, recoverable ISTA 100, notice suppression and reconnect semantics.

```ini
[chat]
max_messages_per_second = 5
message_burst = 10
max_bytes_per_second = 32768
byte_burst = 131072
```

## Client chat policy and welcome — alpha-0.4.10

The existing `[chat]` section now additionally accepts `max_text_bytes` (1–16384, default 16384), `public_enabled`, `private_enabled`, `actions_enabled` and `welcome_enabled` (strict on/off, all default on), plus literal `welcome_message` (UTF-8/NFC, at most 4096 bytes). Empty welcome text is valid only while disabled. Values are checked before startup and copied into immutable adapter policy; restart to apply changes. These settings do not add CLI overrides or WebAdmin editing. See [Chat Configuration](CHAT_CONFIGURATION.md) for the full ten-key example, scope, fixed recoverable diagnostics and custom/disabled welcome behavior.
