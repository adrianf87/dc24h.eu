# Local setup for Remote WebAdmin

[Back to the guide](REMOTE_GATEWAY.md)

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
