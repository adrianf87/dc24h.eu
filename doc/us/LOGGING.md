# Logging — alpha-0.1.6

**Increment delivered in alpha-0.3.12:** [Limits](LIMITS.md) adds configurable session/user ceilings shared by ADC/ADCS, bounded by the connection cap. SessionManager checks capacity transactionally; LoginHub rejects a full user registry before welcome/list preparation with ISTA 211 and own IQUI. Closing reservations count until cleanup. Earlier descriptions retain their historical scope.

**Increment delivered in alpha-0.2.10:** [Negotiation security](NEGOTIATION_SECURITY.md) adds pending admission caps, cumulative pre-readiness input budgets and shared pre-INF/Tiger attempt limits. Earlier release descriptions below retain their original scope.

**Increment delivered in alpha-0.2.9:** [STA/QUI](ADC_STATUS.md) adds semantic status/quit validation, source-checked B/D/E/F status routing, precise errors and bounded terminal ISTA/own-IQUI output. Historical descriptions below retain the behavior of their original releases.

`dc24h_logging` provides bounded, asynchronous, best-effort UTC records to stderr or a regular append file. The logger must outlive its callers; stop/join all callers before destruction. Operator messages use US by default, or PL through the compiled catalogs. Protocol data and event keys are not translated. This follow-up fixes the historical alpha-0.1 blocking producer path; older release descriptions are preserved as history.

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

Use `--log-file -` for stderr. File permissions, aliases, relative paths and INI/CLI precedence follow [CONFIGURATION.md](CONFIGURATION.md). A new file is mode `0600`. An existing file is appended only when it is already mode `0600`, owned by this user, and has one link. See [Logging security](LOGGING_SECURITY.md). A configured file is opened/validated even at `off`. No directory is created automatically.

## Connection events and privacy

Per-peer INFO records require `connections=on` or `--log-connections on`, and `level=info`. They are disabled by default. Each record has only an internal reactor token, transport and a fixed event name:

```text
2026-11-09T00:00:00Z [INFO] Connection id=2 transport=ADCS event=tls_ready
```

Public `ConnectionEvent` values are accepted, peer_closed, tls_ready, tls_handshake_failed, tls_closed, tls_read_error, tcp_read_error, socket_error, idle_timeout, handshake_timeout, shutdown, security_quota and partial_frame_timeout. The API takes the enum, numeric ID and secure flag, not an arbitrary event string. IDs are temporary and process-local, not authenticated user identities. A successful TLS negotiation is not an ADC login. The `tls_closed` event records a peer's TLS close notification.

No remote addresses, ports, nicknames, CID/PID, PAS hashes or ADC frame bodies are passed to these records. Listener readiness still reports the explicitly configured local bind address. Startup settings report listener counts, connection/timeout limits and whether connection logging is enabled, without configuration/log/key paths. Generic info/warning/error callers must also avoid secrets: sanitization does not redact arbitrary sensitive text.

## Bounds and flood behavior

A logger emits at most 64 connection lifecycle records in each one-second steady-clock window shared by all its peers and transports. The window starts with the first event and rolls over on demand; it is not a rolling-window guarantee, so adjacent windows can burst at their boundary. Excess lifecycle records are counted without enqueuing them. One WARN summary reports suppression at the next event after rollover, or during logger destruction. The shared output queue holds at most 256 bounded records; when the sink stalls, additional records are dropped and a separate WARN count is emitted after the writer progresses. Both counters saturate at uint64 max. These logs are not a complete audit trail.

The Network reactor separately emits at most one warning every five seconds per category: invalid frames (including truncated EOF), connection limits, ordinary idle expiry, TLS initialization/handshake failure, handshake deadline and peer I/O. Categories are independent, so a limit warning does not hide an idle timeout. Suppressed warning occurrences are not individually queued/reported; aggregate transport/parser counters remain available at INFO shutdown. Accept/watch resource errors retain the existing one-second listener cooldown. Direct Logger warning/error calls are not globally rate limited.

The message body is at most 1024 bytes including `...[truncated]` when needed, plus the fixed timestamp/severity prefix and final LF. Input is clipped before localization so large input views do not cause unbounded copying. utf8proc decodes UTF-8 and classifies controls: invalid bytes, Unicode Cc/Cf controls (including ESC, CR/LF/NUL and bidi formatting), line and paragraph separators become `?`. Other valid text, including Polish and emoji, remains UTF-8. Truncation preserves codepoint boundaries, not necessarily whole grapheme clusters. See [utf8proc](https://juliastrings.github.io/utf8proc/doc/utf8proc_8h.html).

## Operational limits

The reactor formats and queues bounded records. A writer handles regular-file or stderr I/O outside the producer mutex. It retries interrupted writes and continues short writes from the remaining bytes. After a partial text record, the next successful append starts on a new line. The hub treats a configured text file that fails to open as a startup error.

The shutdown drain has a one-second budget. The writer checks it between filesystem calls. A regular-file `write()` already blocked in the kernel can outlive that budget. An abrupt exit can lose queued records. Run the blocking `Logger::flush()` only off the reactor. [Testing](TESTING.md)

## Sink health and fatal diagnostics

`Logger::sink_snapshot()` returns separate text and JSONL states and saturating 64-bit totals. `disabled` means the output is intentionally off. `healthy` means writes can proceed. `degraded` means a text write failed and the writer will try the next record. `unavailable` means the configured output could not open or the JSONL writer stopped after a failure.

Each snapshot counts completed records and losses from queue capacity, formatting failures, write failures, unavailable sinks and shutdown. An incomplete record increments both `partial_records_total` and `write_failed_total`. Use the latter once in the loss total. The shutdown total covers queued records discarded at the deadline and attempts that expire before writing bytes. The unavailable total covers records already queued or offered after a sink becomes unavailable. Producers that skip generating an event for an inactive sink contribute no record to count. Severity filters and connection-event sampling are outside these counters. The C++ snapshot contains numeric totals and states.

The first text failure is reported via stderr for file logging. A healthy JSONL sink also receives text sink state events, including when stderr itself is failing. A reported text failure can produce one recovery message when writes resume. Failure notifications are at least five seconds apart. JSONL open and write failures receive a best-effort stderr warning at every text log level. Output health reports use fixed messages.

Fatal start and runtime failures go to stderr even at `off`. The hub reports recognized operator causes and system error numbers with bounded, localized messages. It uses a generic cause for unknown exception text. The emergency write to pipes and sockets is nonblocking. For a stderr file the caller waits for at most 25 ms for a separate attempt. The optional JSONL `hub_failed` record is independent of stderr delivery.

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

On `handshake_timeout`, `tls_timeout_stage` reports `no_tls_bytes_read` or `handshake_incomplete`. On disconnect, `terminal_cause` reports the session or transport reason for closing. The `tls_close_notify_sent` and `tls_close_notify_received` flags record each side of the TLS shutdown. The `tls_error_kind` field distinguishes `protocol`, `transport`, `unexpected_eof` and `internal` errors. The `network_stopped` record totals these errors, TLS handshake-limit rejections and shutdowns without a peer alert. The text log rate limits connection failure warnings.

The sink records metadata and omits payloads, credentials, tokens and ADC CID/PID values. The queue holds 2,048 records and reserves 256 places for events outside ADC and API traffic. `records_dropped` reports overflow through its `count` field. At 16 MiB the hub verifies that the active path still names the open file and rotates it into the reserved `.1` path. It checks the existing backup's type, ownership, permissions and link count before replacement. A partial write leaves the incomplete tail on disk and stops the JSONL writer. A later startup refuses to append to a nonempty log ending without LF. Retention and overflow make this a best-effort diagnostic log.
