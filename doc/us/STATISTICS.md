# Statistics — alpha-0.3.13

**Current increment — alpha-0.6.5:** [Protocol Negotiation](PROTOCOL_NEGOTIATION.md) gives Transfer Core owning protocol values and explicit ADC/1.0 plaintext / ADCS/1.0 TLS intent. Pure preference/capability selection never downgrades required TLS. Live CTM/RCM preserve the selected name and extension compatibility; peer failure replies retain opaque tokens. Real ncdc tests cover certificate-checked TLS peer handshakes over both hub transports, alongside the terminal-backpressure regression.

**Increment delivered in alpha-0.6.4:** [Connection Routing](CONNECTION_ROUTING.md) consolidates D/E CTM and RCM admission and delivery into one SID router, one immutable packet type and one bounded queue path. Recipients are fixed ready-session lifetimes: D targets only, E targets then independently echoes to the source. Tokens never select recipients; existing roles, wire validation, errors and privacy remain. Mixed-pair tests use the same token without crossing audiences.

**Increment delivered in alpha-0.6.3:** [ADC RCM](ADC_RCM.md) adds owning D/E reverse-request validation and live target/echo routing through Transfer Core, with per-family passive-source/active-target checks, stable lifetime/address admission and shared bounded queues. CTM/RCM share wire-field validation. Real ncdc covers RCM→CTM and peer handshakes in both roles; no pending-token registry or file-data handling is claimed.

**Increment delivered in alpha-0.6.2:** [ADC CTM](ADC_CTM.md) adds owning D/E CTM validation and live target/echo routing over Transfer Core, with checked source TCP activity, lifetime/endpoint rechecks, shared bounded queues and real ncdc client-handshake interoperability. Protocol/port/token/extensions retain their checked spelling and privacy. RCM and file-data handling remain later stages.

**Increment delivered in alpha-0.6.1:** [Transfer Core](TRANSFER_CORE.md) adds an independent C++20 connection-coordination engine: bounded owning intents, active/passive IPv4/IPv6 roles and immutable session-bound one-attempt plans with cancellation and dispatch rechecks. Shared Users address classification preserves Search behavior. Live CTM/RCM routing and file data transfer remain future work.

**Increment delivered in alpha-0.5.13:** [WebAdmin Search Monitoring](WEBADMIN_SEARCH.md) adds browser-local query/result/refusal/queue rates, a bounded traffic chart and accessible recent-interval table. First samples, gaps, detected resets and failures start fresh baselines; pause/manual refresh and local clear preserve cumulative counters. Existing API/settings and credential isolation remain.

**Increment delivered in alpha-0.5.12:** [Search Configuration and Statistics](SEARCH_CONFIGURATION.md) exposes 19 cumulative hub SCH/RES counters, a lazy stored-token-window gauge and all 16 effective startup search settings through the authenticated read-only API and bilingual WebAdmin Search page. Queue acceptance is distinct from delivery; direct client UDP is excluded. No payload/history or configuration write endpoint is added.

Built directly from main `59b7b3a048b6d00504038a6a0d0b6580f3c04907`, which already includes alpha-0.3.1–alpha-0.3.12. Earlier branches and history are preserved.

## Session ownership and accounting

`users::Statistics` is a value snapshot owned by SessionManager. `statistics()` and `counts()` are O(1), allocation-free, noexcept owner-thread queries. No mutable models escape. Every successful phase change updates the two affected gauges after model commit. Failed validation, stale IDs, capacity refusals and allocation rollback leave statistics unchanged. Repeated close/finish does not count another event; rename/profile updates do not count another login.

| Field | Meaning |
| --- | --- |
| `sessions.total` | All currently owned models, including closed models awaiting removal |
| `sessions.accepted/negotiating/identified/ready/closing/closed` | Disjoint current phases; their sum equals total |
| `online()` | Exactly `sessions.ready` |
| `peak_online` | Highest simultaneous ready gauge in this manager lifetime |
| `created_sessions` | Successful model additions, counted after allocation/insertion |
| `successful_logins` | First transition to ready for each lifetime |
| `completed_sessions` | First transition to closed, including anonymous failures and shutdown |

A verified identity awaiting welcome is identified, consumes user capacity, and is not online. Ready begins only when transport accepts the final LF of the own INF welcome. Closing immediately leaves online while identity reservations remain until removal. Direct EOF/forced cleanup from any phase also updates the gauges. Removal only reduces total/closed; historical counters remain. Integer cumulative Users counters saturate at UINT64_MAX rather than wrap. Stats reset with a new manager/process; they are not persisted to MariaDB.

## Network publication and API

The reactor publishes transport counters, session phases, capacity usage and observation time together before waiting for socket activity. Under reader contention Linux retains the last complete observation and retries on the next turn. The API reads `users.online` and `monitoring.sessions_ready` from the same ready gauge. Listener readiness and database worker health are read separately. The final observation clears live gauges and preserves historical totals, including after a reactor error. The HTTP worker stops during process shutdown.

`GET /api/v1/status` keeps existing v1 fields and adds:

| JSON field | Meaning |
| --- | --- |
| `users.online` | Current ready users, ADC and ADCS combined |
| `users.peak_online` | Peak ready users since startup |
| `users.successful_logins` | Completed welcomes since startup, including reconnects |
| `network.rejected_connections` | Sockets refused before transport admission, including security refusals and fatal setup errors |
| `network.closed_connections` | Admitted transport sockets released, including anonymous/TLS failures and shutdown |
| `network.peak_connections` | Most concurrently admitted sockets, including anonymous and closing peers |
| `network.received_bytes/sent_bytes` | Application bytes actually read/written, including ADC framing; excludes TLS handshake/record overhead |

Existing `active_connections` counts admitted sockets; `accepted_connections` is cumulative admitted sockets, not raw accept4 attempts and not logins. A failed ADC identity after admission increments accepted/closed, not transport rejected. A refused socket never increments closed. API HTTP sockets are excluded from all hub connection/user counters. Existing ADCS and security counters retain their meaning. Byte counters measure hub protocol traffic, not peer-to-peer file transfers. Within one observation, accepted equals active plus closed.

The additive fields use numeric JSON values and are protected by the same-UID Unix socket and Bearer requirements. When a byte total exceeds JavaScript's safe integer range, WebAdmin displays and exports the exact decimal string from the dashboard summary. Larger byte totals require that decimal counterpart. The other numeric fields still require safe integers.

## WebAdmin and compatibility

The local WebAdmin uses a 24 KiB status response limit for the Unix socket, Windows bridge, and browser polling. This leaves room for complete configuration and capacity data alongside cumulative counters.

Overview shows online, peak online, successful logins and closed connections. Connections shows peak peers, all admission refusals and raw received/sent byte totals. Labels and hints are EN/US by default with PL available. Existing monitoring/navigation/chart behavior stays available. Unknown response fields are stripped before browser rendering/export. Missing/invalid counters make the snapshot unavailable, clear stale values and disable export.

Older v1 consumers can ignore the added fields. Deploy this WebAdmin with alpha-0.3.13 or later implementing these fields; the stricter new parser intentionally does not invent zero statistics for an older backend. There are no new configuration options, dependencies, SQL migrations or ADC wire commands. Accounts, long-term metrics storage, rates, histograms, per-user statistics and remote administrative access remain future work.

## Validation

`users.statistics` reconciles cached counts against owned model snapshots across all phases, errors, allocation failures, repeated operations and teardown. It tests partial final-LF completion and canceled welcomes through LoginHub. `users.statistics.process` uses mixed real ADC/ADCS sockets plus authenticated API readers: anonymous TLS, transport refusal, invalid proof, INF rename, EOF, reconnect, fatal close, peak/totals/bytes and private-data exclusion. Actual ncdc ADC/ADCS verifies completed login, reconnect and post-quit online counts. Existing lifecycle, limits, TLS, database and Apache regressions remain required. WebAdmin parser, browser and live C++ API tests cover presentation, US/PL and safe export.

Protocol reference: [official ADC specification](https://adc.sourceforge.io/ADC.html). Client reference: [ncdc](https://dev.yorhel.nl/ncdc). This increment adds observation only; existing ADC login rules remain in force.
