# Result Routing — alpha-0.5.9

**Current increment — alpha-0.6.5:** [Protocol Negotiation](PROTOCOL_NEGOTIATION.md) gives Transfer Core owning protocol values and explicit ADC/1.0 plaintext / ADCS/1.0 TLS intent. Pure preference/capability selection never downgrades required TLS. Live CTM/RCM preserve the selected name and extension compatibility; peer failure replies retain opaque tokens. Real ncdc tests cover certificate-checked TLS peer handshakes over both hub transports, alongside the terminal-backpressure regression.

**Increment delivered in alpha-0.6.4:** [Connection Routing](CONNECTION_ROUTING.md) consolidates D/E CTM and RCM admission and delivery into one SID router, one immutable packet type and one bounded queue path. Recipients are fixed ready-session lifetimes: D targets only, E targets then independently echoes to the source. Tokens never select recipients; existing roles, wire validation, errors and privacy remain. Mixed-pair tests use the same token without crossing audiences.

**Increment delivered in alpha-0.6.3:** [ADC RCM](ADC_RCM.md) adds owning D/E reverse-request validation and live target/echo routing through Transfer Core, with per-family passive-source/active-target checks, stable lifetime/address admission and shared bounded queues. CTM/RCM share wire-field validation. Real ncdc covers RCM→CTM and peer handshakes in both roles; no pending-token registry or file-data handling is claimed.

**Increment delivered in alpha-0.6.2:** [ADC CTM](ADC_CTM.md) adds owning D/E CTM validation and live target/echo routing over Transfer Core, with checked source TCP activity, lifetime/endpoint rechecks, shared bounded queues and real ncdc client-handshake interoperability. Protocol/port/token/extensions retain their checked spelling and privacy. RCM and file-data handling remain later stages.

**Increment delivered in alpha-0.6.1:** [Transfer Core](TRANSFER_CORE.md) adds an independent C++20 connection-coordination engine: bounded owning intents, active/passive IPv4/IPv6 roles and immutable session-bound one-attempt plans with cancellation and dispatch rechecks. Shared Users address classification preserves Search behavior. Live CTM/RCM routing and file data transfer remain future work.

**Increment delivered in alpha-0.5.13:** [WebAdmin Search Monitoring](WEBADMIN_SEARCH.md) adds browser-local query/result/refusal/queue rates, a bounded traffic chart and accessible recent-interval table. First samples, gaps, detected resets and failures start fresh baselines; pause/manual refresh and local clear preserve cumulative counters. Existing API/settings and credential isolation remain.

**Increment delivered in alpha-0.5.12:** [Search Configuration and Statistics](SEARCH_CONFIGURATION.md) exposes 19 cumulative hub SCH/RES counters, a lazy stored-token-window gauge and all 16 effective startup search settings through the authenticated read-only API and bilingual WebAdmin Search page. Queue acceptance is distinct from delivery; direct client UDP is excluded. No payload/history or configuration write endpoint is added.

**Increment delivered in alpha-0.5.11:** [Search Security](SEARCH_SECURITY.md) adds connection-lifetime query/sent-result/received-result count and byte quotas, bounded denial notices, guest/global permission policy, trusted session grants and configurable active-search limits. Admission precedes routing/token publication. Optional strict result-token policy supplements existing owner/generation checks; direct client UDP remains outside hub enforcement.

**Increment delivered in alpha-0.5.10:** [Active/Passive](ACTIVE_PASSIVE.md) projects checked I4/I6/U4/U6 into public Users and adds allocation-free per-family TCP/UDP reply-path metadata to Search Core and immutable plans. Passive DRES remains hub-routed; active URES travels directly between clients. Dynamic INF changes, endpoint ownership and real ncdc UDP sending/receiving are tested.

Local verification on 2026-11-13: **110/110 CTest suites passed in each of Debug, Release and ASan/UBSan**, with required integration tools and default leak detection. This includes mixed ADC/ADCS result delivery, allocation faults, actual ncdc receiving/producing results, MariaDB and Apache HTTPS. No compiler warnings. WebAdmin production build/typecheck, 4 Node tests, 6 Chromium tests and real C++ API integration passed. Release metadata, UTF-8, language file parity/local documentation links, changed Python syntax, shipped INI and whitespace checks passed. These are local results; remote CI, the full supported OS/client matrix and production load remain unverified.

Based directly on main `c837ecaec3d803953c083e23d78dd621c346c19f`, after the alpha-0.5.8 merge. Existing code, branches and history remain preserved. This branch adds actual result delivery through the hub and is published separately from main.

## Routing contract

In Build 84, the router checks the recipient and token before creating an owned result frame. Dispatch retains the original frame for the entire queue callback.

`adc/result_routing.hpp` defines ResultRouter, RoutedResult, an immutable ResultFrame and typed ResultRoutingError. The adapter borrows Search Core and uses its existing ready-session and active-token lookups; it does not create a new search/result registry. Core and SessionManager must outlive the adapter and its dispatch calls. All calls occur on the owning reactor thread.

Preparation validates responder readiness and source SID ownership before invoking the [ADC RES parser](ADC_RES.md). Only DRES is supported. It resolves the target SID to a ready session lifetime; an absent, identified-only or closing recipient fails without fallback. A self-directed result is queued once. There is no broadcast, feature fanout, sender echo or automatic UDP forwarding.

The checked original Message and wire data are owned by one immutable shared frame. The plan reads decoded TO from the retained frame during revalidation. Field order, unknown fields/repeats, numeric spellings, decoded opaque token and canonical root survive normal ADC escaping/serialization. FN/SI/SL/TO/TR semantics and byte/field limits remain those of alpha-0.5.8. The hub treats parsed file names as opaque metadata.

### Tokens and search windows

When TO is supplied, it must resolve exactly to an active search owned by the target's session lifetime. The same decoded token value can be used independently by different owners; no case folding or Unicode rewriting occurs. Unknown, expired, canceled and other-owner tokens fail with a recoverable fixed diagnostic. The plan records the local ActiveSearch generation and expiry; dispatch rejects a canceled/replaced generation even if its owner and token have been reused. Result arrival does not renew the deadline or complete the search, so multiple responses remain possible until expiry/cancellation/disconnect.

TO remains optional for compatibility with existing tokenless SCH. Such results use checked DRES target/source routing without search correlation. Removing TO cannot be distinguished from a legitimate tokenless response; this is an explicit compatibility policy, not an unsolicited-result defense. Presence of an active TO proves only a correlation window, not that the responder received the query, matched its filters or possesses the file. The token is not a credential. No responder allowlist, file/filter authentication, per-search count policy or deduplication is added. An incoming delayed wire result with a reused identical TO cannot be distinguished from a new-generation response; the local generation protects already prepared plans only.

These choices build on [ADC message routing and SCH/RES](https://adc.sourceforge.io/ADC.html), with file roots from [TIGR](https://adc.sourceforge.io/ADC-EXT.html). Active-token checking, the DRES-only profile and application limits are local server policy.

## Dispatch, queues and failures

A plan belongs to its originating ResultRouter domain, including across object-address reuse. Copies share one dispatch attempt. Foreign-router and missing-sink checks do not consume the attempt; otherwise an attempt is consumed before revalidation/callback. Retrying after a refused, stale or throwing sink is not supported. Sinks must not reenter dispatch or throw; exceptions propagate after the attempt has been consumed.

Dispatch rechecks source ownership/readiness, target lifetime/readiness and optional active-search generation. It allocates nothing after sink construction. A DispatchReport distinguishes one queued result from a refused enqueue; success means accepted by the queue, never delivered or read by the client. Checks apply at queue admission; already queued FIFO results are not retracted when a search expires later.

LoginHub holds SharedResultFrame in its bounded output queues. Partial TCP/TLS sends retain the pinned front and independent offset. The full frame counts toward the limit until consumption or cleanup, including during TLS retries. A terminal status discards untouched DRES frames and lets an already pinned frame finish first. Exceeding the per-client cap or failing to allocate a queue entry closes the affected recipient. The aggregate cap refuses the enqueue when the recipient still has room in its own queue. These failures require no response allocation on the responder. Preparation allocation failure closes the source. For a self-directed result, both roles belong to the same session.

| Condition | Wire behavior |
| --- | --- |
| Valid DRES with eligible target and optional active TO | Queue original checked frame only to target; no success acknowledgment or source echo. |
| Invalid semantic result/unsupported B/F/E result profile | `ISTA 100 Invalid\ssearch\sresult FC<FOURCC>` |
| Missing/unready target | `ISTA 140 Search\sresult\srecipient\sunavailable FCDRES` |
| Supplied TO is not active for target | `ISTA 100 Search\sresult\stoken\sis\snot\sactive FCDRES` |
| Wrong state/source | Existing fatal 244/240 precedence, including malformed payloads. |
| Syntax/UTF-8/escape failure | Existing transport/parser policy; no reflected result data. |

No diagnostic reflects names, roots, tokens or target keys. Search traffic remains excluded from chat counters. Query/result payloads are not stored in SQL, logs, the private status API or WebAdmin. General frame/rate caps remain; there is no new result-specific flood limiter, runtime setting, operator catalog entry, migration, endpoint or frontend search control. Runtime languages remain `languages/us` and `languages/pl`; documentation remains mirrored in `doc/us` and `doc/pl`.

## Verification and future work

`search.results` covers exact target/self routing, original fields and ownership, active/other-owner/missing/case-sensitive tokens, cancellation/reuse/expiry, sender/target closure and SID reuse, router-domain and shared-attempt restrictions, refused/throwing sinks, allocation-free dispatch and preparation/source/recipient allocation failures. LoginHub checks cover pinned fronts, partial-send accounting, queue saturation, failure isolation and cleanup.

`search.results.process` sends fragmented frames over mixed ADC/ADCS connections with a bystander. It verifies independent owner namespaces, no echoes/fanout/duplicates, tokenless/file/directory compatibility, recoverable errors, disconnect/reconnect cleanup, source/state priority and API/log/chat privacy. Existing `adc.res.process` now verifies actual delivery for valid results while retaining malformed-result checks.

Real `adc.feature.ncdc` / `adcs.feature.ncdc` verify both directions: ncdc's active search receives a result visible in its search UI (its current wire query omits TO, exercising tokenless compatibility), and an indexed ncdc share responds to FSCH with a DRES delivered to the issuing raw client. TLS proxy captures remain encrypted. Existing name/filter/TTH, login/chat/reconnect and search regression tests remain enabled.

Future stages include responder eligibility, stricter tokenless/unsolicited-result policy, result count/rate limits, deduplication/history, UDP/SUDP, transfer negotiation and search administration. This release does not claim those capabilities or production-load validation.
