# Traffic limits — alpha-0.9.4

Spam and excessive presence traffic. This increment caps ready-session INF updates before they are applied and fanned out. The branch starts from main `2daeb20`. The branch name is `alpha-0.9.4`.

Chat messages already have a token bucket. Search queries and results have one. Outgoing and incoming connection requests have one. A generic frame quota still applies. This increment does not replace those budgets and does not mix presence updates into the chat bucket.

## Ready-session INF

Each connection has one fixed `PresenceGuard`. It is not an INI key. The bucket starts full: 8 updates, then 4 updates per second. The hub checks the connection state, message type and source SID before charging the bucket. Login INF uses the identify state and a separate admission policy.

Every ready-state INF that passes those checks is charged, including unknown-only updates. The hub validates admitted fields before checking nickname policy and commits only updates whose full public INF fits in the per-client output limit. A rate-limited update leaves the session connected and changes no public data. The sender receives at most one recoverable `ISTA 100` per second, `Presence update rate limit exceeded`, with the offending fourcc. A repeated denial in that same second is silent. The guard keeps no field text.

STA stays outside this bucket, so a peer can still report a connection result inside the existing frame quota. Keepalives stay on that frame quota. An ordering test that needs many markers uses STA rather than INF.

Since RC.2 Build 88, the hub skips the INF limit notice if the per-client
or total output queue has insufficient space. The pending output and session
stay available. `adc.presence` exercises the per-client queue case.

## Unchanged

Schema v9 is unchanged. No status counter, WebAdmin page, language string, INI key or Apache setting is added. Check status stays on GitHub-hosted Ubuntu 24.04. This is not a bandwidth cap, not DDoS protection, and it does not close residual threat T13. A client that passes admission can still spend CPU on TLS and password hashing. HTTP/2, OCSP, automatic renewal and a public authenticated gateway remain unimplemented.

`adc.presence` checks the burst, fractional refill, one notice per second, a backwards clock, and that one chat message still flows after presence denial. `adc.presence.process` checks the same cap on ADC and ADCS, including a silent second denial and an independent chat message.
