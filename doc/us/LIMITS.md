# Limits — alpha-0.3.12

This increment starts directly from main `4e54b2e0c18f39542cb550d07d4a527ca11a1e10` after the alpha-0.3.11 User Disconnect merge. Earlier stages/history are retained; alpha-0.3.12 is not merged automatically.

## Settings and effective capacity

Each accepted connection has one session and can occupy one user slot. All ADC and ADCS listeners share the same limits.

| Setting | Default | Range | Ownership/counting |
| --- | --- | --- | --- |
| `[network] max_connections`, `--max-connections N` | 1024 | 1..65535 | Existing Network connection objects, including pending TLS |
| `[users] max_sessions`, `--max-sessions N` | 65535 | 1..65535 | All SessionManager models until removal |
| `[users] max_users`, `--max-users N` | 65535 | 1..65535 | Public registrations from identification until removal |
| `[users] max_users_0` through `max_users_6` | 0 | 0..65535 | Additional cap for each role from identification until removal |

The session limit is the smaller of `max_connections` and `max_sessions`. The user limit is the smaller of `max_users` and the session limit. All three global settings require positive values. The effective session and user limits default to 1024.

Starting with Build 34, `max_users_0` through `max_users_6` correspond in order to Guest, Registered, VIP, Moderator, Operator, Administrator and Owner. A zero or omitted value disables the additional limit for that role. Every role, including Owner, counts toward the global limit and its own limit when configured. Changes to user limits through WebAdmin or `!reload` apply to subsequent admissions. Connection and session limit changes require a hub restart.

With sufficient connection and session capacity, this configuration allows up to 200 users overall, including up to 150 guests and one Owner.

```ini
[users]
max_users = 200
max_users_0 = 150
max_users_6 = 1
```

For example, max_connections=100, max_sessions=60 and max_users=40 allow at most 60 retained connections/models and 40 public registrations. The remaining session slots can negotiate, but successful identity validation alone cannot bypass the user cap. max_connections=2 with both new values at 65535 remains limited to two sessions/users.

Configuration applies defaults, then INI settings, then CLI options. A saved hub profile can set the user limit above the INI value. An explicit `--max-users` replaces the INI value and sets an upper bound on the saved profile limit. The profile can lower the running limit and retains its saved value for launches without the flag. Each value is validated before clamping. The startup log reports the effective limits.

## Reading capacity and restoring configuration

WebAdmin shows the saved limit and the effective capacity from the last refresh. Reservations count from identification until session removal, including welcome and closing phases. Each role's availability includes its cap and the shared headroom. After lowering a limit below current occupancy, availability is zero while existing reservations are released normally. An already negotiating session can use an available user slot even when all session slots are occupied. [Web API](API.md)

Choose **Restore configured limit** to remove the override for the selected scope from an editable profile. In hub chat, `!webadmin set users.max_users_0 default` restores the Guest limit. The fallback comes from the INI file or startup flag. Saving a role value of zero explicitly disables its additional cap across reloads. [Hub commands](HUB_COMMANDS.md)

The WebAdmin preview shows the effective cap and available places at the last sampled occupancy. It also indicates when the reactor is waiting to apply the saved revision. The counters identify the gate that refused an attempt and report time at or above 90% session and user occupancy. The pressure timer uses the monotonic session timeline and counts reservations through cleanup.

When the initial user list exceeds the output queue, the hub closes the connection before reserving a user slot. Set `output_per_client_bytes` in `[network]` and restart the hub to accommodate a larger queue. The default is 262144 bytes and the accepted range is 128 through 16777216. Windows also accepts the numeric field in a standalone JSON profile. The shared output budget across all sessions is 16 MiB.

## Admission and release

Network checks its connection cap and SessionManager's effective session cap after accept, before per-IP admission, a transport token, TLS session, watch, protocol peer or Session allocation. Excess sockets are closed immediately without application output or a connection lifecycle record. This works equally for plaintext and incomplete TLS. The kernel TCP connection may already have succeeded. Rejections increment the existing generic rejected count and use rate-limited warnings; they do not count as security-quota rejections or successful per-IP admissions.

`users::Limits::bounded_by` computes the effective session and user caps. `SessionManager` owns the total user count and the slots assigned to each role. `SessionManager::add` returns `capacity_reached` before allocating a model or advancing its ID watermark. The `SessionManager(capacity)` constructor sets equal session and user caps.

`SessionManager::identify` validates state, time, identity, and SID/CID/nickname collisions. When a shared or role limit is full, it returns `user_capacity_reached` or `role_capacity_reached` before allocating indexes or mutating the model. The session ceiling bounds `UserRegistry` and `NickManager`, leaving room to raise the user limit at runtime. An index insertion failure rolls back reservations so a retry can use the same available slot. Existing registered users can update or rename at capacity without consuming a second slot.

`LoginHub` checks the global user limit after validating the initial INF. Before preparing the welcome and user list, it checks the global limit again and checks the client's verified role. `SessionManager` reserves the role slot at registration and releases it on removal. A full hub or role receives `ISTA 211` and its own `IQUI` before the connection closes. [ADC STA](https://adc.sourceforge.io/ADC.html#_sta)

Session slots include accepted, negotiating, identified, ready, closing and finalized models until remove. User slots include identified users awaiting welcome, ready users, and closing/closed registrations until remove. Losing readiness, entering a terminal drain or merely finishing lifecycle does not free capacity. Historical readiness and pending-per-IP accounting remain independent. UserDisconnect releases protocol/SID, queued output and public indexes in its existing order; removing the model returns the corresponding capacity. Anonymous failure releases only its session slot. Rejected admission never acquires a user slot.

## Existing protections and limits

Per-IP active/pending caps, global pending login caps, admission/identity/frame rates, cumulative negotiation budgets, output byte caps and lifecycle deadlines continue to apply. These controls can reject a connection before the new user gate; increasing one ceiling never disables the others. Each current CID remains unique, and local SessionIds are never reused. There are no account-based multisession rules, persistent quotas, resource autoscaling or reserved operator slots in this increment.

The hub defaults to EN/US. `languages/us` and `languages/pl` include warnings, validation diagnostics, help, and ADC refusal descriptions. An authenticated Pinger holds a session slot while reading statistics and skips the public user registration gate.

## Verification

`users.limits` checks checked bounds/defaults/clamping, programmatic rejection before clamping, legacy construction, session refusal without ID consumption, and user admission at identified/ready/closing/closed boundaries. It proves no-allocation user-capacity rejection without partial indexes, reservation retention until removal, rename/collision behavior at capacity, allocation rollback/retry with an unrelated user retained, and LoginHub refusal before any welcome/list with a stable unrelated pinned buffer. A later admission reuses released capacity and includes no rejected/old user.

`users.limits.process` uses real mixed ADC/ADCS sockets. It independently makes network and session caps the smaller ceiling, holds pending anonymous TLS, rejects excess sockets from both listeners without TLS admission, verifies API active/accepted/security counts and rate-limited warnings, then proves cleanup/reuse. The user-cap fixture repeatedly gets ISTA 211 → own IQUI without public join/quit, keeps existing users functional at capacity, closes an owner and admits the same CID/nickname again with a new SID. Every accepted lifetime receives exactly one terminal event; private rejected nicknames do not enter logs.

Configuration tests cover INI/CLI bounds, duplicate/missing/invalid values, precedence, direct Settings validation and US/PL help/warning text. Network tests reject invalid raw limits. Actual ncdc ADC/ADCS operates with max_sessions=3/max_users=2, fills the user cap with its observer, performs a live update and reconnects after cleanup. Earlier security/pending, timeout, list/update, disconnect, MariaDB, API and Apache regressions remain. C++ fault injection covers exercised registry allocations, not arbitrary OS or allocator failures. See [TESTING.md](TESTING.md) for local validation commands/results.
