#pragma once

#include <string_view>

namespace dc24h::i18n::us {
inline constexpr std::string_view help = R"HELP(Usage: dc24h [--config FILE] [--check-config | --check-database | --database-status | --migrate-database | --backup-database FILE | --restore-database FILE | --verify-database-backup FILE]
             [--listen IPv4:port | [IPv6]:port | none] ...
             [--adcs-listen IPv4:port | [IPv6]:port | none] ...
             [--tls-cert CHAIN.pem --tls-key KEY.pem]
             [--max-connections N] [--max-sessions N] [--max-users N] [--idle-timeout SECONDS]
             [--log-level info|warning|error|off] [--log-file PATH|-] [--language us|pl]
             [--log-connections on|off] [--log-chat on|off]
             [--max-per-ip N] [--accepts-per-minute N]
             [--frames-per-second N] [--max-invalid-frames N]
             [--tls-handshake-timeout SECONDS] [--partial-frame-timeout SECONDS]
             [--discard-timeout SECONDS]
       dc24h [--language us|pl] --help | --version
Configuration order: built-in defaults, optional INI file, then CLI overrides.
Paths inside INI are relative to its directory; CLI paths use the working directory.
First explicit listener removes implicit plaintext; CLI lists replace their transport.
ADCS requires a matching PEM chain and key; TLS >= 1.2. At most 16 total listeners.
--check-config validates settings/TLS without binding ports or creating a log file.
Defaults: 127.0.0.1:1511, 1024 connections, 600 seconds idle, info to stderr, us.
Connection limit: 1..65535. Idle timeout: 1..86400 seconds, or 0 for logged-in clients to stay connected while idle.
User/session ceilings: 1..65535, default 65535; effective caps also obey connections.
Run dc24h.eu in the foreground; stop with SIGINT (Ctrl+C) or SIGTERM.
Security defaults: 128 peers/IP, 256 admissions/IP/minute, 1024 frames/s/peer,
512 invalid frames/peer, 10 seconds for TLS and each unfinished frame.
ADC guest login, public presence, public and private chat are implemented.
MSG flags: PM selects the private reply SID; ME1 marks a third-person action.
The hub sends a system IMSG welcome after your own INF; clients cannot originate IMSG.
Client chat checks UTF-8/NFC text, source SID ownership and session readiness.
Anti-flood [chat]: 5 messages/s (burst 10), 32768 text bytes/s (burst 131072).
Excess B/D/E messages are dropped; the recoverable notice is limited to once per second.
Chat [chat]: max_text_bytes=16384; public_enabled=on, private_enabled=on,
actions_enabled=on, welcome_enabled=on. Switches accept only on/off.
welcome_message is literal UTF-8/NFC INI text (up to 4096 bytes); restart to apply settings.
Search [search]: checked startup policy, count/byte quotas and token-window limits.
SCH routing and hub DRES are implemented; client-direct UDP is outside hub counters.
The authenticated status API exposes aggregate search statistics and effective settings.
Restart to apply search configuration; WebAdmin Search is read-only.
Transfer Core coordinates checked DCTM target / ECTM target+sender delivery.
Only TCP-active sources may send CTM; peer protocol/port/token are preserved.
RCM routes passive requests to active TCP peers, with D target / E target+sender delivery.
One Connection Router selects CTM/RCM recipients by ready SID lifetime, never by token.
Peer protocols: ADC/1.0 means plaintext; ADCS/1.0 requires TLS between clients.
The hub preserves explicit requests and opaque failure tokens; peer TLS is independent of hub TLS.
Peers preserve protocol/token in CTM replies; the hub never supplies their listener port.
Client capabilities track TCP4/TCP6 separately; UDP and hub TLS do not grant TCP activity.
Connection tokens: 1..128 decoded NFC UTF-8 bytes; exact case, spaces and backslashes preserved.
Transfers [transfers]: ctm_enabled, rcm_enabled, guest_initiate, guest_receive (on/off, default on).
allowed_protocols: any (default), none, or up to 16 exact comma-separated names.
Restart to apply transfer settings; the API and WebAdmin expose effective startup policy.
Source initiation and target receipt permissions are checked again before dispatch.
Transfer quotas: request_rate/burst/byte_rate/byte_burst and incoming_rate/burst/byte_rate/byte_burst.
CTM/RCM share source and recipient budgets; excess is dropped with at most one private notice/s.
Peer STA errors retain explicit protocol/token; routed fatal severity does not close hub sessions.
STA uses shared bounded output; validation/queue/terminal memory faults isolate affected connections.
Pending negotiation correlation and file-data handling remain planned.
Group chat remains planned.
--show-configuration prints redacted startup settings as JSON without reading credentials or contacting SQL.
Database settings use [database] in INI; disabled by default.
--check-database connects/pings; --database-status reads version/latest/pending/dirty.
--migrate-database explicitly applies the ordered compiled SQL catalog; dirty history requires operator recovery.
--backup-database FILE writes one consistent owner-only snapshot and removes a partial file on failure.
--restore-database FILE reloads that snapshot into empty application tables of the same schema and does not migrate.
--verify-database-backup FILE checks a native archive offline and reports its schema, bytes and application rows.
Database Core provides typed bound parameters, bounded results and owner-thread RAII transactions.
SQL/result errors require rollback; lost connections are retired without reconnect or write replay.
--check-config never connects to MariaDB or reads the password file.
Local API: INI [api], disabled by default; Unix socket and private Bearer token.
GET /api/v1/health and /api/v1/status only. No administrative mutations.
)HELP";
} // namespace dc24h::i18n::us
