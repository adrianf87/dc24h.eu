# Logging — alpha-0.1.6

**Increment delivered in alpha-0.3.12:** [Limits](LIMITS.md) adds configurable session/user ceilings shared by ADC/ADCS, bounded by the connection cap. SessionManager checks capacity transactionally; LoginHub rejects a full user registry before welcome/list preparation with ISTA 211 and own IQUI. Closing reservations count until cleanup. Earlier descriptions retain their historical scope.

**Increment delivered in alpha-0.2.10:** [Negotiation security](NEGOTIATION_SECURITY.md) adds pending admission caps, cumulative pre-readiness input budgets and shared pre-INF/Tiger attempt limits. Earlier release descriptions below retain their original scope.

**Increment delivered in alpha-0.2.9:** [STA/QUI](ADC_STATUS.md) adds semantic status/quit validation, source-checked B/D/E/F status routing, precise errors and bounded terminal ISTA/own-IQUI output. Historical descriptions below retain the behavior of their original releases.

The current logger writes bounded UTC records to stderr or to a rotating regular file. Text and optional JSONL output use independent queues and writer processes. Stop and join callers before destroying the logger. Operator messages use the US catalog by default. Choose PL for Polish. Protocol data and event keys keep their original spelling.

## Levels and configuration

| Setting | Emitted levels |
| --- | --- |
| `info` (default) | INFO, WARN, ERROR |
| `warning` | WARN, ERROR |
| `error` | ERROR |
| `off` | None |

INFO reports version/startup, non-secret settings counts/limits, listener readiness, Core lifecycle, signals and shutdown counters. WARN reports invalid/truncated ADC frames, excess connections, idle expiry, TLS failure/deadline and peer I/O problems. ERROR reports startup/fatal infrastructure errors and resource pressure. Check-only and argument diagnostics go directly to stdout/stderr before constructing a logger; `off` does not hide those diagnostics.

```ini
[logging]
level = info
file = stderr
connections = off
```

```sh
./build/dc24h --config config/dc24h.ini.example \
  --log-level info --log-file /var/log/dc24h/hub.log --log-connections on
```

Use `--log-file -` for stderr. File permissions, aliases, relative paths and INI/CLI precedence follow [CONFIGURATION.md](CONFIGURATION.md). A new file is mode `0600`. An existing file is appended only when it is already mode `0600`, owned by this user, and has one link. See the [logging security history](LOGGING_SECURITY.md). A configured file is opened/validated even at `off`. No directory is created automatically.

## Connection events and privacy

Per-peer INFO records require `connections=on` or `--log-connections on`, and `level=info`. They are disabled by default. Each record has only an internal reactor token, transport and a fixed event name:

```text
2026-11-09T00:00:00Z [INFO] Connection id=2 transport=ADCS event=tls_ready
```

Public `ConnectionEvent` values are accepted, peer_closed, tls_ready, tls_handshake_failed, tls_closed, tls_read_error, tcp_read_error, socket_error, idle_timeout, handshake_timeout, shutdown, security_quota and partial_frame_timeout. The API takes the enum, numeric ID and secure flag, not an arbitrary event string. IDs are temporary and process-local, not authenticated user identities. A successful TLS negotiation is not an ADC login. The `tls_closed` event records a peer's TLS close notification.

No remote addresses, ports, nicknames, CID/PID, PAS hashes or ADC frame bodies are passed to these records. Listener readiness still reports the explicitly configured local bind address. Startup settings report listener counts, connection/timeout limits and whether connection logging is enabled, without configuration/log/key paths. Generic info/warning/error callers must also avoid secrets: sanitization does not redact arbitrary sensitive text.

Security outcomes are WARN records and can be emitted with connection logging off. They supply a fixed outcome name through `Security record=`, with no connection ID or transport. Examples include login rejection, quota rejection, TLS handshake failure, kick and ban.

## Bounds and flood behavior

The clock for all three budgets is monotonic. Each budget opens its own one-second window on the first event and rolls over on demand. Adjacent windows can allow a short burst. Each window allows 64 connection records, 32 security records and 32 [chat](CHAT_LOGGING.md) records. A WARN summary becomes due when a window with suppressed events expires, even when no more events arrive. While an output can progress, the dispatcher enqueues a due summary as soon as WARN capacity is available. If the queue is full, counts accumulate until there is room. Each category can enqueue one summary per second during normal operation. Shutdown attempts to report the final counts within its drain budget.

The text queue holds at most 256 records, with 16 places reserved for WARN or ERROR and another 16 for ERROR. INFO is admitted while fewer than 224 records are queued, WARN below 240 and ERROR below 256. The dispatcher preserves the order of admitted records. A queue-loss summary reports the total and the INFO, WARN and ERROR counts separately. The JSONL queue maintains its own capacity. Each dispatcher can have one record awaiting acknowledgement. Diagnostic logs use best-effort retention.

The Network reactor separately emits at most one warning every five seconds per category: invalid frames (including truncated EOF), connection limits, ordinary idle expiry, TLS initialization/handshake failure, handshake deadline and peer I/O. Categories are independent, so a limit warning does not hide an idle timeout. Suppressed warning occurrences are not individually queued/reported; aggregate transport/parser counters remain available at INFO shutdown. Accept/watch resource errors retain the existing one-second listener cooldown. Direct Logger warning/error calls are not globally rate limited.

The message body is at most 1024 bytes including `...[truncated]` when needed, plus the fixed timestamp/severity prefix and final LF. Input is clipped before localization so large input views do not cause unbounded copying. utf8proc decodes UTF-8 and classifies controls: invalid bytes, Unicode Cc/Cf controls (including ESC, CR/LF/NUL and bidi formatting), line and paragraph separators become `?`. Other valid text, including Polish and emoji, remains UTF-8. Truncation preserves codepoint boundaries, not necessarily whole grapheme clusters. See [utf8proc](https://juliastrings.github.io/utf8proc/doc/utf8proc_8h.html).

## Operational limits

The reactor formats and enqueues bounded records. Each writer process handles only its own destination. It retries interrupted operations and resumes short writes at the remaining byte. After a partial text record, the next successful append starts on a new line. A failure opening a configured text file aborts initial startup.

On shutdown, both dispatchers share a one-second drain budget. At expiry the hub discards queued or unconfirmed records, closes its IPC endpoints and sends SIGKILL to workers still running. Logging never waits for blocked file I/O during shutdown. The supervisor allows 15 seconds for its children. The shipped systemd units allow 20 seconds and use `KillMode=mixed` to kill any remaining processes in the unit. A child in uninterruptible kernel sleep can outlive SIGKILL until the kernel operation returns. An abrupt hub exit can lose queued records. Run the blocking `Logger::flush()` off the reactor. [systemd kill policy](https://www.freedesktop.org/software/systemd/man/latest/systemd.kill.html), [Linux scheduler wait states](https://docs.kernel.org/6.11/driver-api/basics.html), [Testing](TESTING.md)

### File retention

Each managed file retains one active file and one `.1` backup. The writer rotates before an append would exceed 16 MiB. The previous active file becomes the backup. A pre-existing oversized file can exceed the limit while it is retained as the first backup. Active files are locked exclusively. The writer checks directory identity, owner, mode `0600`, link count, the active name and protected file identities before rotation. If rotation moves the active file and creation fails, the text writer keeps the backup and retries an exclusive reopen at the original name. If that path is occupied, the write fails. Stop the hub before moving managed logs for external maintenance.

The shipped systemd units route stderr to journald. The host sets retention for persistent journals through `SystemMaxUse` and for runtime journals through `RuntimeMaxUse`. journald sets bounded defaults for both. When running outside systemd, configure retention for any external stderr file or collector. [journald retention](https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html)

## Sink health and fatal diagnostics

`Logger::sink_snapshot()` returns separate sink states and saturating 64-bit totals. `disabled` means the output is intentionally off. `healthy` means the sink opened or most recently acknowledged a write. `degraded` means the text writer will retry on a subsequent record after an I/O failure. `unavailable` means the sink failed to open, its process disconnected or JSONL halted after an I/O failure.

Each sink counts successful records and losses from queue capacity, formatting, write failure, unavailability and shutdown. An incomplete record increments both `partial_records_total` and `write_failed_total`. Use the latter once in the loss total. The shutdown count includes queued records and any record without an acknowledgement at the deadline. The unavailable count includes already queued records and records offered to an unavailable sink. Producers that skip generating an event for an inactive sink contribute no record to count.

The snapshot includes `suppressed_total`, `reported_total` and `undelivered_total` per connection, security and chat category. The first increases as soon as the rate budget rejects an event. The other two count the events represented by acknowledged or lost summaries. The logger retains pending counts while it can still queue a summary. If the writer disconnects permanently, the logger immediately counts pending and subsequent suppressions as undelivered. Shutdown also counts pending suppressions that could not be delivered. Severity filtering and rate suppression have separate accounting from queue and write losses.

The first text failure is reported via stderr for file logging. A healthy JSONL sink also receives text sink state events, including when stderr itself is failing. A reported text failure can produce one recovery message when writes resume. Failure notifications are at least five seconds apart. JSONL open and write failures receive a best-effort stderr warning at every text log level. Output health reports use fixed messages.

Fatal start and runtime failures go to stderr even at `off`. The hub reports recognized operator causes and system error numbers with bounded, localized messages. It uses a generic cause for unknown exception text. The emergency path retries short writes, EINTR and temporary backpressure for up to 25 ms. The caller waits up to 100 ms in total, including worker scheduling, sink setup and any blocked write. A fault after a short write can leave a partial line. The optional JSONL `hub_failed` record has its own output.

## Security — alpha-0.1.7

Admission quotas, frame quotas and partial-frame expiry each have their own five-second warning category. Existing ordinary-idle and TLS-deadline categories remain independent. The new typed close events are security_quota and partial_frame_timeout; TLS expiry retains handshake_timeout. Shutdown adds Security stopped; rejected=N closed=N, with exact meanings in [SECURITY.md](SECURITY.md). Source IPs remain absent from logs, even though admission state uses them in memory.


## alpha-0.2.8

`login_ready`, `login_rejected`, `login_timeout`, `output_timeout`, `output_limit`, `write_error`: new fixed opt-in INFO events, without nicknames, addresses or payloads. Login/output timeout warnings have US/PL translations and separate five-second budgets. Wire status descriptions remain English. See [ADC_LOGIN.md](ADC_LOGIN.md).

## Private hub diagnostics (JSONL)

The installer sets `DC24H_CONNECTION_LOG` to `<HUB_HOME>/logs/connections.jsonl`. For manual starts, give each hub process its own file in a service-user-controlled directory. The hub takes an exclusive lock on the active JSONL file. The file and its backup use mode `0600`. JSONL output runs independently of `--log-level` and `--log-connections`.

Every line contains a JSON object with a millisecond UTC `timestamp`, `category` and `event`. Group connection records by `pid`, `run_id` and `connection_id`. The `pid` field is the operating system process ID, and `run_id` distinguishes hub runs within that process.

- `connection` records admission, refusal, login, TLS and disconnect events, including endpoints, declared user and client metadata, login role, error codes, frame counts and byte counts. ADCS `transport_*` counters include TLS records measured by OpenSSL. `received_bytes` and `sent_bytes` count application data.
- `adc` records received frames and complete frames handed to the transport, parser errors, keepalives, quota rejections and applied user updates. Frame records contain protocol metadata such as command, byte length, SIDs and status code. Chat, searches and connection requests also report routing outcomes and counts of queued copies. Direct client-to-client traffic bypasses the hub.
- `admin` records moderation outcomes, owner command results and TLS reloads. `api` records a fixed local API operation label, method and HTTP status. `hub` records startup, listener state, shutdown totals and hublist registration outcomes.

On Linux and Windows, `listener_ready` records each bound ADC or ADCS endpoint after the entire listener set starts. For a failed TCP listener operation, `listener_failed` records the configured `local_endpoint`, `transport`, `operation` and numeric `socket_error` from the operating system.

On `handshake_timeout`, `tls_timeout_stage` reports `no_tls_bytes_read` or `handshake_incomplete`. On disconnect, `terminal_cause` reports the session or transport reason for closing. The `tls_close_notify_sent` and `tls_close_notify_received` flags record each side of the TLS shutdown. The `tls_error_kind` field distinguishes `protocol`, `transport`, `unexpected_eof` and `internal` errors. The `network_stopped` record totals these errors, TLS handshake-limit rejections and shutdowns without a peer alert. The text log rate limits connection failure warnings.

The sink records metadata and omits payloads, credentials, tokens and ADC CID/PID values. Each record is capped at 64 KiB including its final LF. The queue holds 2,048 records and reserves 256 places for events outside ADC and API traffic. `records_dropped` reports overflow through its `count` field. The file follows the managed file retention policy above. A partial write leaves the incomplete tail on disk and stops the JSONL writer. A later startup refuses to append to a nonempty log ending without LF.
