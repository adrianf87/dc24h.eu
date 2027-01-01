# Stage IV WebAdmin recovery

[Back to the guide](STAGE_IV_DEDICATED_SERVICE.md)

## Backup, restore and rollback

Store backups encrypted and limit access to the recovery operator. Include
MariaDB data and procedures, the private Stage IV runtime files, the exact
deployed binaries, the reviewed Apache site, its enabled state, and the
systemd units and drop-ins. Record the public port and the matched activation
file. Keep the database backup and runtime credential archive together as a
matched pair.

```sh
umask 077
backup="/root/stage4-production-$(date -u +%Y%m%dT%H%M%SZ).sql"
mariadb-dump --protocol=socket --single-transaction --routines \
  --databases dc24h_stage4_production >"$backup"
```

Rehearse restoration on a separate disposable MariaDB server before
production recovery. A recovery operator must identify the incident and
account out of band and record the decision in the protected incident log.
Do not mark an address verified by editing the database. If mailbox access is
lost, keep the affected account suspended until mailbox control is recovered
or an audited ownership transfer is completed through the existing C++
maintenance tooling. Use the operator's backup process or recover the mailbox
first. The public panel offers no email-only recovery path. After restoring a
matched backup and checking migrations, invalidate restored capabilities by
clearing `dc24h_sessions` and `dc24h_challenges` before enabling ingress.
The latter also clears pending registration reservations.

To withdraw the Stage IV release, disable only its vhost and units:

```sh
a2dissite dc24h-stage4-webadmin
apache2ctl configtest && systemctl reload apache2
systemctl disable --now dc24h-stage4-webadmin.service
systemctl stop dc24h-stage4-bridge.service dc24h-stage4-auth.service
systemctl is-active dc24h-stage3-adcs.service
```

For rollback, restore the previous matched Stage IV binaries, Apache site,
activation file, and systemd definitions from the backup. Verify the
`Listen` and `VirtualHost` port, Host and Origin rules, and the matched Node
Origin. Verify `apache2ctl configtest` before restoring the recorded enabled
state. Recheck the HTTPS page, password and OTP login, roles, logout, and
ADCS afterward. Restore the database only when needed under a separate recovery
decision that accounts for new registrations. Keep the live certificate and
Stage III service in place.

## Acceptance

The hosted test workflow runs `stage4_test_install` on a disposable
runner for vhost preservation, reinstall, failure, and rollback. It runs
`stage4_test_database 7178` with a separate local database. The test exercises native SQL migrations, owner initialization,
the C++ proof path, session and challenge transactions, signup, SMTP rejection
with a mock sender, backup/restore and restart of the disposable MariaDB.
GitHub qualification covers hosted Ubuntu 22.04, 24.04 and 26.04 on the
exact implementation SHA tested. Production activation requires its own
Owner decision. The OWNER reported a successful live
Administrator email-OTP login and working password change on November 27,
2026. Record the corresponding deployed SHA, actual mailbox receipt and
service state separately from independent external TLS, denied-route,
role/session, restart and rollback acceptance. New documentation commits
require their own exact-head CI verification; green CI or operator evidence
alone is not `OWNER STAGE IV ACCEPTANCE` or `OWNER MERGE GO`.


The public WebAdmin session expires after 30 minutes of inactivity by default. The Owner and Administrator can change the limit in **My account and sessions**. The browser renews the session on user activity, and the WebAdmin gateway and C++ API enforce the deadline stored in MariaDB. Authorized operations use the active session after password and email-code login.
