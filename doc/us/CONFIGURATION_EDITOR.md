# WebAdmin configuration editor — beta-0.1.4

This stage connects the **beta-0.1.3 local maintenance API** to the WebAdmin Configuration page. It does not change the C++ INI writer, MariaDB schema v10, live hub settings or systemd. The editor works only with the separate `dc24h-account-admin` maintenance process on the configured Unix socket. The serving hub must be stopped first.

## Operator procedure

1. Make independent INI/database backups, stop the hub and verify the private INI with `--check-config`. Apply schema migration v10 before running the separate maintenance process.
2. Open the **loopback-only** WebAdmin. Prove an active Administrator or Owner account in **Admin Core**. The short-lived grant, session and CSRF secret remain in page memory, never in browser storage.
3. Open **Configuration → Maintenance configuration editor** and load the saved INI. The four settings are the connection limit (1–65535), application idle timeout, log level and server language. The editor shows saved values beside the maintenance process's startup values.
4. Edit the fields and choose **Validate and preview changes**. The C++ parser checks the candidate, serialized INI size limits and opaque HMAC revision without writing. The preview shows only changed keys; another edit invalidates it.
5. Confirm the reviewed changes and click **Save configuration**. The atomic backend creates a private one-generation backup. To restore the previous INI, confirm **Restore backup**. The current INI is kept in an undo copy. Refresh after restoration.
6. Verify the resulting INI, stop maintenance and restart the hub using the existing controlled operator procedure. The editor cannot control the service.

## Idle disconnect policy

Use **Disconnect idle clients automatically** to select the policy. With On, enter 1–86400 seconds. An Owner can select Off and acknowledge the connection capacity risk in the preview before saving. Quiet logged-in clients can occupy connection and session slots indefinitely. The app preserves the draft duration while editing. If you load an INI with Off saved, the editor starts at 120 seconds when you re-enable the limit.

If the backup contains Off, restoring it also requires an Owner and a separate acknowledgment before the backup is applied. Schema 2 of the configuration review response supports Off. Upgrade the maintenance process and the local WebAdmin together. Public Stage IV WebAdmin has no access to the editor or its maintenance routes. [Maintenance API contract](CONFIGURATION_WRITE.md)

## Security boundary

The example Apache configuration retains `Require local` and exact host, origin, method, form and path checks. It permits GET/POST `/admin-api/v1/management/configuration` and POST `/admin-api/v1/management/configuration/write` or `/restore` only. The loopback Node adapter checks grant/session/CSRF headers, injects its own process bearer for the Unix socket, validates and redacts every response, and refuses unexpected query/path shapes. C++ rechecks the actor's active role and `configuration.manage` each time. Do not remove the localhost restriction or expose a public remote administrator.

Passwords, tokens, TLS keys, file paths, complete INI contents and arbitrary keys never enter browser JavaScript. The broad `management/authorize` compatibility contract remains unimplemented; this narrower editor uses independently authorized routes.

A `409 stale` clears the loaded revision; read the INI again. A `422` refuses invalid proposals. A network error or `503 outcome_unknown` must **not** cause automatic retry: inspect the INI, `.dc24h.bak`, `.dc24h.undo` and audit first. A single backup generation is not a substitute for operator backups. Every saved change requires a controlled restart.

Unit, adapter, Apache and browser tests cover input validation, redaction, grant/CSRF/origin checks, exact routes, preview, confirmation and both languages. Full C++/WebAdmin CI and CodeQL are required before merge. No live reload or service controller is included.
