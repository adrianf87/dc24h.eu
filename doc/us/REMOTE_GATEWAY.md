# Remote WebAdmin — dc24h.eu RC.2 Build 96

Build `0.9.20-rc.2+build.96` provides the loopback HTTPS gateway and its five
core routes for sign-in, session inspection, aggregate monitoring and logout.
The existing passkey routes manage authentication devices. Each call to the
private C++ API has a four-second deadline. A successful response must contain
one `Content-Type` header with `application/json` and an optional UTF-8 charset.
Invalid, oversized or interrupted status responses return 503 without metrics.
For password plus TOTP login, the gateway returns a fixed 503 response if
the password authority is unreachable or sends an invalid proof response.
The local Vite adapter and the native Stage IV bridge enforce the same JSON
media type. Both erase their buffered response bytes when releasing them.

A login challenge is bound to the session present when it was issued, including
when the browser was signed out. A change to that session requires a fresh
challenge for TOTP or passkey login. Logout and challenge consumption take effect
on the server. Their responses leave shared browser cookies alone so a late
response cannot erase a newer login or challenge. [WebAdmin setup](../../webadmin/README.md)

The gateway checks the durable audit and attempt budgets again after C++
authorization. Losing either store invalidates browser sessions and withholds
the result. Device writes require fresh authentication at the time of the
write. The gateway rejects WebAuthn ceremonies from cross-origin contexts.
The Apache vhost requires `localhost` SNI and the `localhost:8443` Host header.
It rejects query delimiters on API routes and uses an explicit loopback proxy
mapping for the allowed routes. The gateway verifies the format of its own
audit records before accepting an existing log or publishing an archive.

The installer ships `remote-private-init.mjs`, `remote-mfa-tool.mjs` and
`remote-passkey-recovery.mjs` in `/opt/dc24h/webadmin/dist/`. With the gateway
stopped, the owner of the private files runs
`/opt/dc24h/node24/bin/node /opt/dc24h/webadmin/dist/<tool>.mjs` with the
options in the corresponding procedure. [TOTP maintenance](BETA_0.4_STAGE_I.md) · [Passkey recovery](BETA_0.4_STAGE_II.md)

## Native Windows Server, Build 94

The optional `dc24h-remote` service exposes the private read-only portal at `https://localhost:8443`. Run the database-enabled package with Node.js 24 LTS in `%ProgramFiles%\nodejs` and the [Stage IV account service](STAGE_IV_DEDICATED_SERVICE.md). The remote service uses its own Windows virtual identity and separate authenticated named pipes for C++ password proof, authorization and read-only live metrics. The browser uses the same password plus TOTP or password plus WebAuthn sign-in and device management.

Build 96 accepts TLS 1.3 and TLS 1.2 with ECDHE and AES-GCM or ChaCha20-Poly1305.

1. In a maintenance window, stop the hub, the Stage IV account service and its public gateway. Prepare private UTF-8 JSON with a `tls` object containing `certificate` and `key` as PEM strings. Use a valid dedicated server certificate with DNS SAN `localhost`, and establish certificate trust on any client that uses the portal. Run elevated PowerShell on the server.

   ```powershell
   & "$env:ProgramFiles\dc24h\maintenance\install-remote.ps1" -RuntimeJson C:\Private\remote.json
   ```

2. The installer provisions a stopped manual service, a Windows Firewall egress block for non-loopback destinations scoped to its service identity, and private state in `%ProgramData%\dc24h-remote`. Under that NTFS directory, create `mfa.json` with `schema: 1` and an `accounts` object mapping each eligible numeric account ID to its independent Base32 TOTP seed. Keep the enrollment, replay ledger, passkeys, attempt budgets and audit together in the private directory. Protect the NTFS permissions for `NT SERVICE\dc24h-remote`, SYSTEM and Administrators. Initialize the four empty catalogs once for a fresh installation.

   ```powershell
   $state = Join-Path $env:ProgramData 'dc24h-remote'
   $node = Join-Path $env:ProgramFiles 'nodejs\node.exe'
   $tools = Join-Path $env:ProgramFiles 'dc24h\webadmin'
   & $node "$tools\remote-private-init.mjs" --directory $state --rp-id localhost --offline-ack --first-install-ack
   ```

3. If the optional `incidentJournal` field is `true`, prepare its private history file with `& $node "$tools\remote-incident-journal.mjs" --initialize "$state\incidents.json" --offline-ack`. In `remote-runtime.json`, set `activation` to `OWNER_REMOTE_WEBADMIN_ACTIVATION_GO` only after approval. Start `dc24h` and `dc24h-stage4` before `dc24h-remote`. Connect to `https://localhost:8443` and enter an active Owner or Administrator's account ID, password and enrolled TOTP code. In **Passkeys / trusted devices**, choose **Add passkey** within 60 seconds of sign-in. Subsequent **Sign in with passkey** requests still require the account password.
4. For an approved remote pilot, verify the SSH host key and establish a local OpenSSH forward from the client. Keep the browser origin and RP ID `localhost` and verify the HTTPS certificate at the forwarded endpoint.

   ```powershell
   ssh -N -L 127.0.0.1:8443:127.0.0.1:8443 operator@windows-server.example.org
   ```

The packaged offline tools include `remote-mfa-tool.mjs`, `remote-passkey-recovery.mjs`, and `remote-audit-archive.mjs` under `%ProgramFiles%\dc24h\webadmin`. Stop `dc24h-remote` before using them. Windows holds an exclusive state-directory lease while the gateway runs or an offline command changes its catalogs. The audit and replay ledgers are retained across restarts. Restore a matching private backup if an established deployment loses a catalog. [TOTP maintenance](BETA_0.4_STAGE_I.md) · [Passkey recovery](BETA_0.4_STAGE_II.md) · [SSH pilot](REMOTE_PILOT.md)

The service job limits its child processes to 512 MiB of committed memory in total. The Windows Application log source `dc24h-remote` mirrors fixed audit events, warnings and bounded outage diagnostics. The private audit file records the durable audit chain.

## Historical beta-0.2–beta-0.3.12 scope

**Development-only.** The beta-0.2 gateway, hardened through beta-0.3.12, is an **independent** WebAdmin entry
point: /remote.html and five precisely defined /remote/v1 routes. It is
**local-only** on 127.0.0.1 and requires HTTPS, an active **administrator**
or **Owner** account, a valid account password and an enrolled TOTP code. This is **not phishing-resistant MFA**; exposing this gateway on a public network, through a forwarding proxy
or an Internet-facing tunnel is **not supported**. Nothing is deployed or
enabled by the build. The existing public Apache configuration is unchanged.

Stage III provides only an **operator-initiated, SSH-forwarded, private**
read-only pilot. It is never a public proxy or listener: read the separate
[SSH pilot procedure](REMOTE_PILOT.md) and verify both the SSH host key and
the Apache HTTPS certificate before any test.

Stage IV adds bounded concurrency/failure regression tests and a reviewed
allowlisted audit-event formatter. Read the [manual release gate](RELEASE_BETA_0.3.md)
before considering any deployment or merge; this remains a development build.

## Scope and trust boundaries

Browser (loopback HTTPS) → dedicated Apache vhost (127.0.0.1:8443) →
separate Node gateway (127.0.0.1:4182) → private C++ API Unix socket.
The gateway uses its own server-side service token from a private file,
never sends it to the browser and never accepts a browser process token,
maintenance grant or forwarded identity. The account password is accepted
only on login, checked by the existing C++ password-proof route and not saved
in the gateway session. The resulting grant, API session and API CSRF are
held in server memory only; the browser gets an independent random opaque
session cookie (Secure, HttpOnly, SameSite=Strict, scoped to /remote/v1).

The gateway rechecks the live authenticated management catalog on **every**
session or summary read. An inactive account, revoked grant or reduced role
fails closed. Upstream timeouts/errors cause 503 with no cached metrics.
In beta-0.2.3, login additionally verifies that the authenticated account ID
returned by C++ exactly matches the ID supplied by the operator. Other IDs,
disabled accounts and ineligible roles receive the same generic refusal as
invalid credentials. A session revoked by a concurrent request cannot deliver
a late status response or regain authority from a previously started read.
Sessions expire after at most 10 minutes, 2 minutes idle; at most four
concurrent sessions, short one-time login challenges and rate-limited login
attempts. Logout requires same-origin Origin and an independent CSRF secret.
The `beta-0.2.3-fix` follow-up checks one-time challenge expiry **after**
receiving the complete login body, and checks session deadlines after the
asynchronous authorization and status reads. A request that began while valid
cannot bypass the deadline by completing after expiry. No route, version or
read-only permission changes.
Audit events contain only fixed event names (login_ok, login_refused, mfa_ok,
mfa_refused, logout, session_revoked, route_refused, api_unavailable), never passwords, session
secrets, IP addresses or response payloads.

### beta-0.3.4–beta-0.3.7 MFA, session enforcement and audit

The server requires a second factor *after* the existing C++ password proof,
account identity check and live role/permission check. Login JSON now has
exactly `actor_id`, `password`, `otp` (six ASCII digits). The browser demands
`mfa: true` in both successful login and session responses; the code is
cleared from the form on submission and never persisted. An old or forged
session response lacking MFA is rejected. No new HTTP routes were added.

TOTP seeds use RFC 6238 HMAC-SHA1, a 30-second period and ±1 step for
clock skew. Each account must have an independent random secret of at least
160 bits. The verifier loads a privately owned, 0600 JSON enrollment file
from an owner-only 0700 directory. An append-only 0600 replay ledger records
consumed time steps and synchronizes them to disk before login succeeds;
the verifier rechecks the ledger and uses ordered unique append markers so
two processes with an already-open local ledger cannot both accept one code.
Existing two-field ledger rows are supported. Use a **local filesystem**
(not a network/shared filesystem) for atomic append ordering; a single gateway
service remains the supported deployment. Codes cannot be reused even if the
process restarts. Unknown account,
missing verifier, malformed input, unsafe file, ledger corruption/full disk
or write failure fails closed. No seed recovery, WebAuthn/passkeys enrollment
or browser enrollment route is provided.

The gateway emits structured JSON event lines to stdout for journald, with
only a fixed event name and timestamp. `journalctl -u dc24h-remote-gateway`
can inspect them if the example unit is installed under that name. The
operator must configure journal persistence, access controls, retention and
alerts. This local event stream is **not** tamper-evident or an immutable
audit trail. No account IDs, codes, IPs, cookies, tokens or raw requests are
logged. All previous session constraints still apply: at most four sessions,
two-minute idle, ten-minute absolute life, revocation checks, CSRF and
Secure/HttpOnly/SameSite=Strict cookies.

### beta-0.2.7–beta-0.2.12 consolidated hardening — High Starter

The visible name is **dc24h.eu High Starter**, while the private API's
protocol identity remains `dc24h.eu`. This is one Git branch and one final
version string `beta-0.2.12`, not six separately shipped releases.

The private Unix-socket API response must have the exact JSON media type
(optional Content-Type parameters are permitted). Its total deadline is four
seconds even if bytes keep arriving, and any accumulated private response
buffers are scrubbed on success, abort, oversize or truncation. Failed reads
return 503 without cached metrics. Socket-free tests now cover eviction of a
session while its summary is pending, and 12 concurrent summary reads whose
grant is revoked in flight: no stale metrics escape, and a fresh login can
recover after permissions return.

The example Apache TLS vhost additionally rejects cross-site Fetch Metadata
(`Sec-Fetch-Site: cross-site` or `same-site`) before proxying to Node. Missing,
`same-origin` or `none` values remain supported for local clients; the Node
gateway independently performs the same boundary check. Tests exercise the
actual disposable TLS proxy. The five routes stay strictly local/read-only.

### beta-0.2.6 minimal status projection and API failures

The Node gateway now uses `parseRemoteSummary`, a dedicated parser independent
of the full local-admin `parseSnapshot`. The browser receives a newly built
allowlist: server version/running/uptime, active/accepted connections,
online/peak user counts, received/rejected chat totals and optionally two
search plus two transfer counters. Account IDs, nicknames, CID/IP, messages,
configuration, audit rows, grants, secrets, private paths, monitoring and raw
JSON never enter the projection. Unknown upstream fields and malformed
*unrelated* status sections are ignored rather than exposed or parsed.

The root still requires the known `v1` schema, valid server identity/version,
the correct types and nonnegative safe integers for every published counter.
Malformed or absent required fields and malformed present optional public
metrics fail closed with a generic 503, never partial metrics or cached
previous responses. The same generic denial applies to API/socket/DB faults
and private upstream timeouts. Deterministic tests cover sensitive additions,
format drift, missing fields, invalid numeric values and recovery; no new
endpoint, permission or local-admin parser behavior is introduced.

A follow-up race fix checks live permissions **again after** the status API
responds, then checks that the original browser session is still active and
not expired before sending any metrics. If a grant is withdrawn during the
read, the response is 403 without metrics; if the recheck cannot reach the
private API, it is 503 without cached data. Tests reproduce both races.
The gateway also wipes the assembled JSON body Buffer after parsing login,
including parse failures, in addition to its original streamed chunks;
JavaScript strings remain subject to normal runtime garbage collection.

### beta-0.2.5 Apache2, HTTPS and loopback boundary

The separate sample vhost listens on **127.0.0.1:8443 only** with TLS 1.2/1.3
and a locally trusted certificate; `DC24H_REMOTE_ORIGIN` must match
`https://localhost:8443`. The Apache `rewrite` module now denies unexpected
browser `Host`, remote-API query strings and wrong GET/POST methods before
proxying. Nonempty Origin must match that exact HTTPS origin; login/logout
POST requires it. The Node gateway still performs its own independent exact
route, method, framing, CSRF, account and permission checks. Only the five
fixed `/remote/v1/*` routes may reach the loopback Node service.

The remote document root is shared with the Vite build, but the remote vhost
now explicitly forbids the ordinary writable WebAdmin `index.html` and
`local-*` JavaScript/CSS bundles. `/` and `/remote.html` show the remote
portal; its separate `remote-*` assets remain available. The sample also
sets Apache `LimitRequestBody 2048` and explicitly refuses remote POST
requests without a bounded numeric Content-Length or with Transfer-Encoding;
the explicit rewrite guard is needed because proxy streaming may bypass the
general body limit. The three GET-only endpoints additionally reject
Transfer-Encoding and any nonzero Content-Length before proxying.
Disposable Apache TLS integration tests exercise wrong
Host, methods, query strings, Origin, direct admin and secret file paths,
2048/2049-byte body boundaries, framed GET bodies, chunked framing and plaintext HTTP, checking
that rejected API requests never contact the mock backend. Static tests
verify the example still binds loopback and requires the service sandbox.

This is defense in depth, **not** an Internet-ready configuration: an
operator-supplied public proxy/tunnel or a local attacker with access to
secrets remains out of scope. The existing public Apache vhost is untouched;
the example is not automatically installed, enabled or deployed.

Additional session race hardening blocks re-authentication with a browser
cookie while a CSRF-validated logout using that cookie is still receiving its
request body. A malformed concurrent logout cannot clear this in-flight guard.
Previously the slow logout could return success while a replacement session
remained valid. A socket-free deterministic test reproduces and prevents it.

### beta-0.2.4 session lifecycle and CSRF verification

The absolute (10-minute) and idle (2-minute) session deadlines now start only
after the private password proof and management permission checks complete. A
delayed upstream authorization cannot return a successful login with an
already-expired cookie. Successful re-login with an existing session cookie
invalidates that old server-side session and issues an independent random
cookie and CSRF token; failed re-login does not revoke a valid session.
Other browsers keep their own sessions (up to four active; the oldest is
evicted on a fifth successful login). Closing/restarting the gateway loses all
in-memory sessions and challenges by design.

Cookies remain `Secure; HttpOnly; SameSite=Strict; Path=/remote/v1`. Login
uses an independent, two-minute, one-use challenge bound to the init cookie,
and logout requires both the current session CSRF token and the exact HTTPS
Origin. A logged-out cookie cannot be replayed. Unit regressions exercise
same-browser rotation, cross-browser isolation, concurrent challenges,
session eviction, absolute and idle deadlines, invalid CSRF and Origin,
logout during a delayed status read and process restart. A Playwright UI
regression checks removal of stale metrics after expiration. The secret
service token, private API grant, session and CSRF never enter browser
storage or URL parameters; only the browser-specific CSRF needed for logout
appears in authorized session JSON. No new route or write capability exists.

Follow-up race protection requires a previously valid browser session to
still be current when a concurrent re-login finishes its private permission
check. If logout or another re-login revoked it first, the late login is
refused without issuing an orphan cookie. The read-only UI also invalidates
pending summary responses when its authentication state changes, so a stale
success cannot replace newer metrics and a stale denial cannot expire a new
login. Logout hides metrics at once; failed login challenges clear the
entered password. Regression tests cover these interleavings.

Successful login, session inspection, summary and passkey device list responses
report the remaining session lifetime in milliseconds in
`X-DC24H-Remote-Expires-In-Ms`. The gateway uses the earlier of the idle
and absolute deadlines. Successful summary reads renew the idle deadline.
The browser counts down from the request start to include delivery time.
It hides the summary and passkey details while waiting for verification
once that estimate runs out.

### Exactly allowed endpoints

| Route | Method | Effect |
| --- | --- | --- |
| /remote/v1/challenge | GET | Short-lived login CSRF challenge; no hub data |
| /remote/v1/login | POST | Password proof, role recheck and mandatory TOTP |
| /remote/v1/session | GET | Revalidate current account/role, return session status |
| /remote/v1/summary | GET | Revalidate, return explicit aggregate projection |
| /remote/v1/logout | POST | CSRF-protected session invalidation |

### beta-0.2.2 request validation

The gateway compares the raw request target against the five exact names and
their methods. Extra segments, double slashes, percent-encoded alternatives,
query strings, case changes and all mismatched methods are refused. GET does
not accept a request body. POST requires a bounded JSON body with a valid
Content-Length and no Transfer-Encoding; malformed JSON and oversize bodies
are refused. Untrusted Authorization, Proxy-Authorization, Forwarded,
all `X-Forwarded-*`, X-Real-IP, X-Original-URL and X-Rewrite-URL headers are
rejected by the Node gateway before any private API call. Apache also strips
common proxy spoofing headers. Failures contain generic error codes, not
tokens, passwords or private API output. The five successful route contracts
remain unchanged.

The `beta-0.2.2-fix` follow-up consumes an issued login challenge even if the
POST body fails JSON, length or type validation, and clears its initialization
cookie. Buffered request chunks are zeroed even when the stream exceeds its
limit or aborts before completing; a rejected proof cannot be replayed with
the same challenge. This does not change the five public route contracts.

The dedicated Apache vhost explicitly uses `MergeSlashes Off` (Apache 2.4.39+)
so repeated slashes cannot be silently normalized into a proxy-allowlisted
path. The disposable Apache integration tests verify this boundary separately
from the Node request checks.

The summary includes only version, hub-running state, uptime, aggregate
connection/user/chat counters and optional aggregate search/transfer counts.
No account list, nicknames, peer IP/CID, credentials, configuration, audit
rows, raw API data or administrative command response is exposed. There
is **no writable API**: no users, roles, bans, config, Start/Stop/Restart,
systemd, SQL, migrations or ADC/ADCS changes. A login is not a grant to the
existing local WebAdmin or its maintenance routes.

## Optional isolated local setup (not automatic)

1. Build the existing UI with Node.js as in webadmin/README.md:
   run npm ci and npm run build inside webadmin/. The output includes
   remote.html alongside the ordinary index.html.
2. Provide the existing **private** DC24H_API_SOCKET and
   DC24H_API_TOKEN_FILE for the independent maintenance API, readable by
   the selected gateway user. Keep credentials outside the WebAdmin root,
   HTTP headers, Vite variables and Git.
3. Enroll every permitted numeric account ID **out of band**. Use a distinct
   securely generated Base32 secret of 32 characters (160 bits) or more,
   e.g. locally run `openssl rand -hex 20 | xxd -r -p | base32 -w0` in a
   private terminal; provision the same secret into a trusted TOTP app.
   Create the example unit's `/var/lib/dc24h-remote` directory with owner
   `dc24h-maintenance` and mode `0700`. Write `mfa.json` owned by that
   account at mode `0600`, using this **schema only**, replacing the placeholder
   with a unique random secret per user (never commit real secrets):

   ```json
   {"schema":1,"accounts":{"7":"REPLACE_WITH_PRIVATE_BASE32_SECRET"}}
   ```

   Configure `DC24H_REMOTE_MFA_FILE` and `DC24H_REMOTE_MFA_REPLAY_FILE` as
   absolute paths in that same private directory. On first installation,
   initialize the replay, audit, passkey and rate-limit files offline before
   starting the gateway. The state directory and its files must be owned by
   the gateway UID. [Private state initialization](BETA_0.5_STAGE_II.md)
   Enrollment edits require gateway restart. **Never reset/roll back the replay
   ledger** while retaining a secret: this permits old TOTP reuse. At the
   1 MiB ledger limit, fail closed and schedule a controlled offline
   compaction preserving the greatest consumed step for each account; do
   not simply truncate it. Align the host clock with trusted time.
4. Set `DC24H_REMOTE_ORIGIN=https://localhost:8443`. Run
   `npm run remote:local` inside `webadmin/` for a source checkout, or use the
   example unit from `/opt/dc24h/config` with the Stage IV installed bundle.
   The installer ships the bundle and examples for manual setup. The listener
   binds to `127.0.0.1` and defaults to port `4182`. [Build 88 upgrade](SERVER_UPGRADE.md)
5. Review config/apache2-webadmin-remote.conf.example, install a trusted
   **local** HTTPS certificate and key outside the web root, enable
   mod_ssl, mod_headers, mod_proxy and mod_proxy_http, and start a
   dedicated localhost-only vhost. Its origin must match the gateway.
   Load this vhost only after independently checking your Apache layout.
6. Visit https://localhost:8443/remote.html **on the same machine**.
   Use the numeric account ID, password and current authenticator code for an active
   administrator or Owner. Switch EN/PL at the top; Logout invalidates
   the session. The old local WebAdmin and its admin actions are separate.

If the local C++ API, account store, HTTPS certificate, loopback listener or
Apache protection is unavailable, stop and correct that component. Do not
weaken the bind or proxy an unprotected port to make the feature reachable.

## Tests / known limitations

- Node gateway tests cover proof and account-role revalidation, including
  beta-0.2.3 identity mismatches and beta-0.2.4 session/CSRF regressions,
  role/grant revocation, DB/API outages,
  concurrent reads, delayed requests crossing expiry and per-actor limits. Socket-free cases exercise these
  rules even where opening test sockets is disallowed. Other tests cover CSRF,
  malformed input and length, denied methods/encoded paths/proxy headers,
  no private API calls on refusal, expiry and status projection.
- Browser tests cover EN/PL UI, TOTP login, summary, logout and refusal.
- TOTP tests cover RFC vectors, account binding, same-step replay, restart
  replay protection and private-file/symlink/ledger refusal.
- Apache integration launches a disposable localhost HTTPS server and checks
  the exact allowlist, secret header stripping, private-file denial and TLS.
- CTest checks the static configuration, documentation, metadata and unchanged
  database migration catalog. The normal C++ and WebAdmin suites remain.

Residual risks: localhost users/processes with access to the socket or token,
compromised browsers or servers, stolen account passwords and TOTP codes, phishing, and local TLS trust
configuration. The current gateway stores login limits locally across restarts
and supports password plus TOTP or an enrolled passkey. The gateway serves only
the loopback interface. Build 88 uses hub migration 14 and WebAdmin migration 11.
