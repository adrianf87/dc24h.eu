# MariaDB migrations

Schema v6 adds separate encrypted ADC credentials; SQL 1–5 remains unchanged. See [ADC Authentication](../../doc/us/ADC_AUTHENTICATION.md) for the external-key requirement and explicit provisioning.

`manifest.json` declares the ordered SQL catalog. Migration 1 remains the
immutable alpha-0.1.8 metadata baseline; migration 2 adds the migration state
column; migration 3 adds checked account metadata storage and migration 4 adds
separate registration credential storage. CMake validates and embeds exact LF SQL/SHA-256 and installs the manifest
and listed SQL under `share/dc24h/migrations`. Each file is one prepared statement;
multiple files run in manifest order without splitting on semicolons.

Use `dc24h --config FILE --database-status` for read-only version inspection and
`--migrate-database` for explicit upgrades; normal startup never migrates. All
versions 3+ record applying before SQL and refuse replay after partial failure.
An empty registry or a v2 state column without its matching record requires
operator recovery. Keep an SQL backup of the schema and the migration ledger.
See [English](../../doc/us/DATABASE_MIGRATIONS.md) and
[Polish](../../doc/pl/DATABASE_MIGRATIONS.md) for extension/recovery and privileges.

Schema v5 adds immutable account/nickname/CID bindings in `0005_account_identities.sql`. Existing migrations 1–4 are unchanged. Upgrade explicitly after backup; no identities are inferred from account names. See [Identity Mapping](../../doc/us/IDENTITY_MAPPING.md).

Migration v7 widens the stored account-role CHECK to six persistent roles. Guest is session-only. Migration SQL 1–6 remains immutable; see [Permissions](../../doc/us/PERMISSIONS.md).

Migration v13 adds the persistent `pinger` role to the account-role constraint. See [Pinger accounts](../../doc/us/HUB_COMMANDS.md#pinger-accounts).

alpha-0.8.5 adds explicit v8 `0008_bans.sql` for account/CID/exact-IP blocks. Earlier SQL files 1–7 are unchanged. See [Ban Core](../../doc/us/BAN_CORE.md) ([PL](../../doc/pl/BAN_CORE.md)).

alpha-0.8.9 adds explicit v9 `0009_audit_events.sql` for successful maintenance history. Earlier SQL files 1–8 are unchanged. See [Audit Logs](../../doc/us/AUDIT_LOGS.md) ([PL](../../doc/pl/AUDIT_LOGS.md)).

RC.1 Build 22 adds v12 `0012_live_kick_audit.sql` for durable kick intents and outcomes; SQL files 1–11 remain immutable. See [live moderation](../../doc/us/LIVE_BANS.md).

RC.2 Build 86 adds v14 `separate_live_kick_audit`. It moves kick records, including pending intents, to `dc24h_live_kick_audit` and restricts `dc24h_audit_events` to maintenance, configuration and hub service events. The manifest lists the four v14 statements in execution order.

RC.2 Build 95 adds v15 `moderation`. It preserves existing kick and ban rows,
adds kick details and a ban-policy index, and creates the tables for request
receipts, ban replacements, plans, reviews, restrictions, cases, redirects,
duties, exceptions and the email queue. The native backup reader accepts
schema 14 archives when restoring into an empty, migrated schema 15 database.
