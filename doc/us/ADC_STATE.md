# ADC State — alpha-0.2.3

alpha-0.9.2 calls the hub command profile through [ADC security](ADC_SECURITY.md) before state and sequence checks. `control_message` is that same direction, type and command gate. Argument syntax stays in the parser.

**Current increment — alpha-0.4.10:** [Chat Configuration](CHAT_CONFIGURATION.md) groups startup chat settings and adds decoded-text limits, independent public/private/action switches and optional/custom welcome. Defaults preserve previous behavior; recoverable policy refusals retain protocol validation and Anti-Flood.

**Increment delivered in alpha-0.4.9:** [Anti-Flood](ANTI_FLOOD.md) adds enabled per-connection B/D/E message and decoded-byte buckets, configurable in `[chat]`. Excess messages are dropped before fanout with bounded recoverable notices; existing validation and general resource limits remain.

**Increment delivered in alpha-0.4.8:** [Chat Validation](CHAT_VALIDATION.md) centralizes client text, SID and sender readiness/ownership checks in both adapters. Recipient lifetime selection and dispatch revalidation remain authoritative; system IMSG stays separate.

**Increment delivered in alpha-0.4.7:** [Hub Messages](HUB_MESSAGES.md) adds trusted, lifetime-bound system IMSG delivery and a fixed welcome after own BINF. Client text cannot originate system messages; existing queue bounds and final-LF readiness remain.

**Increment delivered in alpha-0.4.6:** [Message Flags](MESSAGE_FLAGS.md) centralizes PM/ME decoding and canonical output for the codec and both chat adapters. Absent ME, ME0 and ME1 remain distinct; PM never grants delivery authority.

**Increment delivered in alpha-0.4.5:** [Message Routing](MESSAGE_ROUTING.md) centralizes MSG scope selection and bounded queue delivery. Plans are bound to their originating Chat Core domain and live session IDs; private intent never falls back to public delivery.

**Increment delivered in alpha-0.4.4:** [Private Chat](PRIVATE_CHAT.md) adds DMSG target-only and EMSG target-plus-sender delivery, deduplicated self-messages, lifetime-bound targets and PM origin checks. Public chat remains isolated; groups/history/moderation remain separate stages.

**Increment delivered in alpha-0.4.3:** [Public Chat](PUBLIC_CHAT.md) adds a dedicated BMSG policy/dispatch adapter and one immutable shared public frame per publication. Recipient offsets and logical queue charges remain independent; source/state/private-message gates and FIFO are preserved.

**Increment delivered in alpha-0.4.2:** [Chat Core](CHAT_CORE.md) adds a separate protocol-independent message engine and live public BMSG delivery, including sender echo and /me. Private/group/feature/hub chat, moderation and history remain separate increments.

**Increment delivered in alpha-0.4.1:** [ADC MSG](ADC_MSG.md) adds a dedicated MSG codec with typed PM/ME views, checked builders, bounded serialization and live state-machine validation. Chat delivery and conversation policy remain later increments.

**Increment delivered in alpha-0.3.12:** [Limits](LIMITS.md) adds configurable session/user ceilings shared by ADC/ADCS, bounded by the connection cap. SessionManager checks capacity transactionally; LoginHub rejects a full user registry before welcome/list preparation with ISTA 211 and own IQUI. Closing reservations count until cleanup. Earlier descriptions retain their historical scope.

**Increment delivered in alpha-0.2.10:** [Negotiation security](NEGOTIATION_SECURITY.md) adds pending admission caps, cumulative pre-readiness input budgets and shared pre-INF/Tiger attempt limits. Earlier release descriptions below retain their original scope.

**Increment delivered in alpha-0.2.9:** [STA/QUI](ADC_STATUS.md) adds semantic status/quit validation, source-checked B/D/E/F status routing, precise errors and bounded terminal ISTA/own-IQUI output. Historical descriptions below retain the behavior of their original releases.

**Integration delivered in alpha-0.2.8:** [Guest login](ADC_LOGIN.md) attaches the state/SUP/SID/INF/Tiger stack to the actual C++ TCP/TLS reactor with bounded ordered output, nickname/CID admission, public presence and complete ncdc NORMAL/reconnect tests. Historical stage descriptions below retain their original scope; statements that transport attachment/output/login were still planned describe those earlier versions. Registered-user authentication, chat, search and transfer dispatch remain planned.

Since alpha-0.2.7, [CID/PID verification](ADC_IDENTITY.md) is a dedicated shared module with TigerCid/VerifiedIdentity values, direct cleansed output buffers and a constant-time final digest comparison. INF snapshots retain only a public verified result. Basic verification introduced in alpha-0.2.6 remains compatible; live transport attachment and account/registry policy remain separate.

Since alpha-0.2.6, [ADC INF](ADC_INF.md) supplies ClientSession, combining this lower-level stack with intrinsic INF validation and Tiger PID/CID verification. It requires validated metadata before external identity admission and never retains/exports PD. Registry uniqueness and actual Network attachment remain planned; older APIs/fixtures retain their original scope.

Since alpha-0.2.5, [ADC SID](ADC_SID.md) supplies a shared hub pool and SidSession composition with checked ISID ownership and automatic reservation cleanup. Parser/state SID syntax uses the same codec; AAAA remains valid syntax but is reserved by the pool as local policy. The original lower-level APIs and historical fixtures remain available. Network still uses only the parser.

Since alpha-0.2.4, [ADC SUP](ADC_SUP.md) supplies `ProtocolConnection`, composing this low-level machine with feature/hash negotiation and automatic protocol approval only after valid SUP. Identity/password decisions remain external. This document describes the original standalone state API; Network attachment still requires ordered output.

## Scope and ownership in RC.2 Build 75

`dc24h/adc/state.hpp` defines the hub-side `ConnectionStateMachine`. It consumes parsed messages and explicit application decisions. The TCP/TLS reactor uses it through `LoginHub` and `ClientSession`. The latter composes the state machine with SID reservation, feature negotiation and client identity validation.

The model follows hub login ordering in ADC 1.0.4. The local `synchronizing` phase represents the initial roster delivery described at the start of NORMAL. The local `closing` phase permits one final own IQUI after a hub fatal status on a connection with an assigned SID. [ADC 1.0.4 §5.1](https://adc.sourceforge.io/ADC.html#_state_management)

Each connection owns a noncopyable, nonmovable instance on the reactor thread. It stores a phase, a SID and negotiation flags. `sid()` returns a borrowed view tied to the instance and SID assignment.

## Ordered transitions

| Current state | Accepted event / decision | Result |
| --- | --- | --- |
| PROTOCOL | Client HSUP | Mark negotiation pending; remain PROTOCOL |
| PROTOCOL | `approve_protocol()` after successful external checks | Permit hub reply; remain PROTOCOL |
| PROTOCOL | Completed hub ISUP, then completed ISID | Bind SID and enter IDENTIFY |
| IDENTIFY | Optional hub IINF | Remain IDENTIFY |
| IDENTIFY | Client BINF with this SID | Mark identity pending; remain IDENTIFY |
| IDENTIFY | `approve_identity(guest)` | Enter SYNCHRONIZING |
| IDENTIFY | `approve_identity(password_required)` | Enter VERIFY |
| VERIFY | Completed hub IGPA, then client HPAS | Mark password pending; remain VERIFY |
| VERIFY | `approve_password()` after successful external verification | Enter SYNCHRONIZING |
| SYNCHRONIZING | Hub IINF and roster BINF describing other users | Remain SYNCHRONIZING |
| SYNCHRONIZING | Completed BINF with this connection's SID | Enter NORMAL and publish application readiness |
| Live state | Keepalive or nonfatal peer/hub STA | Remain in current state |
| Live state with SID | Completed fatal ISTA | Enter CLOSING |
| IDENTIFY / VERIFY / SYNCHRONIZING / NORMAL / CLOSING | Completed IQUI naming this connection's SID | Enter DISCONNECTED |
| Live state | Fatal HSTA, fatal ISTA before SID assignment, or `disconnect()` | Enter DISCONNECTED |

Approvals are trusted application decisions, not validators. The caller must check feature/hash compatibility before protocol approval, PID/CID and required fields/IP/nickname/CID uniqueness before identity approval, and the challenge response against the selected account before password approval. No test approval is an implemented authentication service. Reject failed checks with a sanitized response when output is available, then disconnect. There is no reject-to-NORMAL path, timeout renewal, automatic retry or reset. A new connection needs a new instance.

SUP, approval, reply, initial INF, challenge and password replays are rejected while their step is pending/completed. INF and PAS alone never advance the state. A success STA never substitutes for any approval. NORMAL SUP updates and INF changes pass sequencing checks but still require an external semantic consumer. IQUI about a different user and routed fatal STA do not close this connection.

## Supported command profile

`check_outbound(const Message&)` and `observe(Direction, const Message&)` return `StateResult` (`optional<StateError>`). An empty result means accepted. Error values include `invalid_type`, `invalid_state`, `invalid_sequence`, `wrong_source` and `wrong_target`. Rejections leave state and SID intact.

| State | Commands |
| --- | --- |
| PROTOCOL | STA, SUP, outbound SID |
| IDENTIFY | STA, INF, outbound QUI |
| VERIFY | STA, outbound GPA, inbound PAS, outbound QUI |
| SYNCHRONIZING | HSTA, ISTA, outbound INF and QUI |
| NORMAL | STA, SUP, INF, MSG, SCH, RES, CTM, RCM, outbound QUI |
| CLOSING | Own outbound IQUI |
| DISCONNECTED | None, including keepalives and approvals |

Direction/type policy is an explicit BASE hub subset, not complete extension authorization:

- Inbound SUP/PAS use H; outbound SUP uses I. SID/GPA/QUI are outbound I only; PAS is inbound only.
- Inbound INF uses B; outbound INF uses I or B. Before identity approval only outbound IINF is permitted.
- STA/MSG accept B/D/E/F and H inbound or I outbound. Before NORMAL status uses HSTA/ISTA only.
- SCH/RES/CTM/RCM admit B/D/E/F at the command-profile layer. Dispatchers enforce supported routing forms, permissions, availability and command semantics.
- The state machine binds every inbound B/D/E/F source to the connection's assigned SID. An outbound D frame requires the receiving SID to match the target. An outbound E frame requires it to match the target or source. Dispatchers select ready session lifetimes and apply F selectors to each recipient's INF SU features.
- Unknown commands and GET/GFI/SND return unsupported_command without side effects. The parser still preserves their syntax; negotiated extension dispatch and binary framing require separate design.

The receive path supplies parser-produced messages. The send path supplies serialized messages. The module additionally guards command/kind mismatch and SID/STA/QUI positional accesses. Pass `KeepAlive` to `keepalive()` and handle `ParseError` through the invalid-frame policy.

## Ordered TCP and TLS output

`LoginHub::output_for_write` checks the next serialized frame at the head of the queue before exposing bytes to TCP or TLS. It uses the same state and sequence rules as `observe(Direction::to_client, ...)`. The reactor keeps the frame and byte range stable for a TLS retry and commits the transition after sending the terminating LF. A rejected preflight or failed transport write closes the connection. The SID stays reserved through terminal output and is released during connection cleanup.

## Verification

`adc.state` checks every parser header type for all 15 BASE commands and an unknown command in both directions. It asserts the specific error for rejected frames and checks both outbound preflight and send completion. Login tests cover guest and password approvals, partial own BINF, and readiness after its LF. The process tests exercise partial-write failure, TCP/TLS ordering and ncdc login. [Test guide](TESTING.md)
