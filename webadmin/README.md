# dc24h.eu WebAdmin

[Windows Server read-only adapter (EN)](../doc/us/WINDOWS.md) · [PL](../doc/pl/WINDOWS.md)

WebAdmin 0.9.20-rc.2+build.96 (dc24h.eu RC.2 Build 96, testing only) provides local, remote read-only, and public Stage IV interfaces for dc24h.eu. The private local and remote administration flows use password plus passkey or TOTP. The public interface uses password plus an eight-digit email code and a MariaDB-backed session. C++ determines account grants. Use a matched hub and WebAdmin build when upgrading or rolling back the v1 status identity. See the [migration and rollback guide](../doc/us/REBRAND_MIGRATION.md).

The public sign-in and terms pages include titles, descriptions, canonical links and content in the initial HTML for Google and Bing. Private panel entry points use a `noindex` meta tag, and Stage IV JSON responses use `X-Robots-Tag: noindex, nofollow`.

alpha-0.8.1: see [Permissions](../doc/us/PERMISSIONS.md) for the seven-role catalog, pending-action flags, safe VIP delegation and stopped-hub role changes.

Account maintenance in alpha-0.7.14: see [WebAdmin Accounts](../doc/us/WEBADMIN_ACCOUNTS.md). Use the separate non-serving maintenance executable; the ordinary hub API remains read-only.

React + TypeScript + Vite, with responsive layouts and EN/US and PL translations.
The panel displays an explicit unavailable state when an API cannot supply data.

## Navigation and API coverage

| Interface | Browser controls | API |
| --- | --- | --- |
| Local monitoring | Dashboard, connections, chat, search, security, database, users and API status | `/admin-api/v1/status`, `users` and `health` |
| Local maintenance | Accounts and staff, roles, bans, audit, access proof, configuration review/validate/write/restore and hub service status/start/stop/restart | `/admin-api/v1/accounts`, `bans`, `audit`, `admin`, `admin/access`, `management` and its configuration and hub routes |
| Stage IV monitoring | Account overview, hub probes and metrics, active sessions, chat, search, transfers and moderation counters | `/stage4/v1/identity-summary` and `hub/{status,health,ready,users}` |
| Stage IV administration | Account and staff management, bans, audit, permissions and session kicks | `/stage4/v1/admin` with the corresponding account, ban, audit, management and live moderation operations |
| Stage IV settings | Hub profile, effective startup configuration, directory registration, automatic and manual GeoLite2 updates, certificate sources and TLS renewal | `/stage4/v1/hub/status`, `admin` with profile, hublist and certificate operations, `maxminddb`, `maxminddb/automatic`, `tls/renewal` and `tls/renewal/check` |
| Stage IV account | Email-code sign-in, registration, account service status, password change and recovery, session renewal/revocation and logout | `/stage4/v1/challenge`, `login/{send,verify}`, `register/{send,verify}`, `summary`, `password/change`, `password/reset/{send,confirm}`, `session`, `sessions/revoke` and `logout` |
| Remote read-only | Hub summary, incident signals, password + TOTP or passkey sign-in and trusted-device management | `/remote/v1/challenge`, `login`, `session`, `summary`, `logout` and the passkey routes |

Stage IV views support direct links such as `#profile`, `#hublist`, `#maxminddb` and `#renewal`.
The MaxMindDB view shows the installed GeoLite2 versions. The Owner can save a MaxMind license for automatic updates or upload all three source archives. [Installation steps](../doc/us/STAGE_IV_DEDICATED_SERVICE.md#install-geolite2-databases)
The hublist view shows numbered registration positions and separate publication
settings. Owners can change how many positions are available, create a position,
edit or clear its address and port, or delete the entire position. [Hublist API and commands](../doc/us/HUB_COMMANDS.md#numbered-hublist-entries)
The hublist editor displays the six reserved publication flags separately.
The API persists those flags for future hub publication support.
The Unix API handles internal bridge and TLS reload traffic.
Ownership bootstrap and transfer use `dc24h-owner`. The legacy
`management/authorize` route reports authorization without executing a command.

The Chat navigation item (`#chat`) shows all nine aggregate chat counters from the
existing authenticated API, with US/PL labels and separate message/recipient queue
sections. Overview keeps its four-counter summary and links to the full page.
Totals are cumulative since server startup and reset on restart. A queued copy
is not a delivery/read receipt. Missing or invalid API data clears values to dashes
and disables export; live zeros remain zeros. See [chat statistics](../doc/us/WEBADMIN_CHAT.md).

```sh
npm ci
npm run build
npm run dev
```

Requires Node.js `^20.19.0 || >=22.12.0`. Default: http://127.0.0.1:5173.
Optional real C++ connection: server-only `DC24H_API_SOCKET` and
`DC24H_API_TOKEN_FILE` absolute paths, same effective UID; keep the token outside
this WebAdmin root. Keep the Vite listener on a trusted workstation because
other local users can reach the read-only API. Use `DC24H_DEV_ADMIN=1` only for
the existing authenticated local maintenance flows. Restart Vite after a hub
restart or token rotation. Keep credentials out of `VITE_*` variables.

Vite writes the browser bundle to `dist/` for the CMake `WebAdmin` component.
The TypeScript service builds write to `dist-server/`. The Stage IV installer
copies these bundles into `/opt/dc24h/webadmin/dist/` and records them in the
installation inventory.

`npm run preview` displays the static monitoring preview. Use
`npm run test:static-preview` after a clean build to check the optional CMake
install and both Apache2 and Vite previews. beta-0.2 adds
an optional independent loopback gateway with server-side sessions:
set private DC24H_API_SOCKET, DC24H_API_TOKEN_FILE,
DC24H_REMOTE_MFA_FILE, DC24H_REMOTE_MFA_REPLAY_FILE,
DC24H_REMOTE_AUDIT_FILE, DC24H_REMOTE_PASSKEY_FILE,
DC24H_REMOTE_RATE_LIMIT_FILE,
DC24H_REMOTE_RP_ID=localhost and DC24H_REMOTE_ORIGIN=https://localhost:8443,
then use npm run remote:local.
The localhost HTTPS Apache example exposes the fixed `/remote/v1` routes of
this private gateway. Local password plus TOTP or passkey is available. Keep
the passkey file in the same private
owner-only location as the TOTP/replay/audit files, never the static root.

Public Stage IV uses its own password and email OTP gateway and MariaDB-backed
sessions. The approved Ubuntu port is 7178, and the historical Debian port is
7278. [Stage IV operations (EN)](../doc/us/STAGE_IV_DEDICATED_SERVICE.md) ·
[PL](../doc/pl/STAGE_IV_DEDICATED_SERVICE.md)

Public self-registration requires the current hub terms and a verified email address. Before enabling public registration, supply the operator's legal identity and contact details in the [Polish notice](public-stage4/zasady.html). Verify the listed purposes, data recipients, retention, international transfers and complaint handling against the deployment. When the terms change, publish the revised notice, update the registration checkbox value and `registrationTermsVersion` together, and keep a copy of the previous text. Completed registrations record the accepted version and time in `dc24h_audit`.

See [setup and architecture (US)](../doc/us/WEBADMIN.md) or
[instrukcja PL](../doc/pl/WEBADMIN.md) for API connection, Apache2, installation
and verification. Do not expose the Vite development server to a network.

alpha-0.8.2 adds a filtered staff directory with proven maintenance operations; local ownership tooling is documented in [Operators](../doc/us/OPERATORS.md) ([PL](../doc/pl/OPERATORS.md)).

alpha-0.8.3 adds the read-only [Admin Core](../doc/us/ADMIN_CORE.md) ([PL](../doc/pl/ADMIN_CORE.md)) command catalog and process outcomes through the private maintenance adapter.

alpha-0.8.4 adds a read-only [Kick](../doc/us/KICK.md) ([PL](../doc/pl/KICK.md)) statistics page. Issue live kicks from your authenticated Direct Connect client.

alpha-0.8.5 adds private maintenance [Ban Core](../doc/us/BAN_CORE.md) ([PL](../doc/pl/BAN_CORE.md)) create/revoke forms with restart guidance.
