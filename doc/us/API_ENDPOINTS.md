# Local API endpoints

[Back to the guide](API.md)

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

`chat_configuration.guest_slow_mode` contains the `mode` and numeric `interval_seconds`. `chat.slow_mode_observed` and `chat.slow_mode_limited` are decimal strings with counts since startup. They record simulated and enforced refusals respectively.

`server.adcs_keyprint` contains the leaf certificate keyprint for new ADCS connections. It uses `SHA256/` and 52 Base32 characters. `server.pinned_adcs_url` appears when an ADCS address is configured in the hublist identity and the resulting address fits that format. Both values use the same active TLS context. [ADCS certificates](ADCS_TLS.md)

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

Live hub directory edits return 409 if the saved file changed after the hub loaded it. Apply manual edits using `!reload` before making further changes in WebAdmin.

Send `{"operation":"session.idle.get"}` or `{"operation":"session.idle.set","seconds":"1800"}` to `POST /stage4/v1/admin` with an active session and its CSRF token. Both operations require `configuration.manage` and return `data.seconds` as an integer. The private Stage IV account API uses the same operations at `POST /api/v1/stage4/admin` with form fields and a validated session digest. The range is 1 to 43,200 seconds (12 hours), and the default is 1,800.

Use `hub.language.get` or `hub.language.set` at the same public endpoint to read or change the hub's message language. Send `code` with a two-letter lowercase language pack code for writes. Both operations require `configuration.manage` and return `code`, `available` and `editable` under `data`. The private live hub endpoint is `POST /api/v1/stage4/hub/language` with the same operation and a session digest. [Hub commands](HUB_COMMANDS.md#hub-language)

Send `hub.welcome.get` or `hub.welcome.set` with `role` to `POST /stage4/v1/admin`. A write also supplies `message` and the value reviewed in `expected`. Use an empty string in either field to represent the general welcome. A stale write returns 409. Both operations require `configuration.manage` and return `data.role`, `data.message` (text or `null`) and `data.editable`. The private live endpoint uses the same fields as a form with a session digest at `POST /api/v1/stage4/hub/welcome`. [Welcome by role](HUB_COMMANDS.md#welcome-by-role)

Message actions use `POST /stage4/v1/admin` with session CSRF validation and the `configuration.manage` permission. The private endpoint `POST /api/v1/stage4/hub/messages` accepts form fields and a session digest. `hub.messages.list` returns the rules, revision, editability and commands with unavailable server files. Use the latest revision wherever an operation accepts `expected`. A conflict returns 409.

| Operation | Fields and result |
| --- | --- |
| `hub.messages.add`, `hub.messages.set` | `command`, `definition`, `description`, `sender`, `minimum`, `maximum`, `flags`, `interval_seconds`, `expected` and optional UTC `schedule_window` such as `08:00-22:00` or `08:00-22:00@MO,WE` |
| `hub.messages.delete`, `hub.messages.pause`, `hub.messages.resume`, `hub.messages.reload_source` | `command` and `expected` |
| `hub.messages.copy` | `source`, `command` and `expected` |
| `hub.messages.check` | `command` for the saved template and loaded files |
| `hub.messages.check_draft` | Rule definition fields through `interval_seconds`, plus optional `schedule_window`. Validates the draft and reads the files currently on disk |
| `hub.messages.preview_draft` | Same fields as `hub.messages.check_draft`. Returns `command` and the draft `message` rendered with live hub data and the default file, or null when unavailable |
| `hub.messages.status` | `command` and `expected`. Returns live schedule and cooldown in seconds, audience counts, the last run with delivery failures by reason, and cumulative delivery counters as decimal strings |
| `hub.messages.preview` | `command`, `expected`, `topic` and `country`. An empty `topic` uses the current topic. An empty `country` uses the default file. The result contains `command` and `message`, with a null message when the preview is unavailable |

Template checks return `command`, `warnings`, `truncated` and a `source` inventory with `kind`, `available` and `countries`. Each warning has `code`, `field`, and `variable`, with `country` for a country file or the `XX` fallback. Checks return up to 24 warnings. A true `truncated` indicates more warnings. A preview from a country file also returns the `file_variant` it used. [Hub message actions](HUB_COMMANDS.md#hub-message-actions)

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
