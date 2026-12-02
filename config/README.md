# Configuration

The integrated installer renders `dc24h.eu.service.example` for the hub,
private account API, Unix bridge and WebAdmin. The Node process uses the
dedicated `dc24h-webadmin` account from `dc24h-stage4-webadmin.sysusers.example`.
On a new installation, the hub and WebAdmin read their configuration from
`hub/` and `webadmin/` under the public hub name in `/var/lib/dc24h.eu/` or the selected
`HUB_HOME`.
See the installation guides for service activation and upgrades.
[US](../doc/us/INSTALLATION.md) | [PL](../doc/pl/INSTALLATION.md)

Copy `dc24h.ini.example` to a local INI, edit settings, then run:

```sh
./build/dc24h --config config/dc24h.ini --check-config
./build/dc24h --config config/dc24h.ini
```

Nothing is loaded implicitly. CLI overrides file settings; INI paths resolve against the file directory. Keep keys outside Git. See [English (US)](../doc/us/CONFIGURATION.md) | [Polski](../doc/pl/CONFIGURATION.md).

Logging: `level=info|warning|error|off`, `connections=on|off` (default off). See [logging](../doc/us/LOGGING.md).

Security limits are in `[security]`: per-IP active/admission quotas, per-connection frame/invalid budgets and absolute TLS/partial-frame timeouts. All have CLI overrides; see [security](../doc/us/SECURITY.md).

systemd examples use `dc24h.service`, `dc24h-control.service`, and `dc24h-remote-gateway.service`. The hub, controller, and remote gateway examples conflict with and are ordered after their Twilight counterparts. They require the Owner's `/etc/dc24h/dc24h-unit-migration-approved` marker. Review the service accounts and the narrow Polkit example together with the [migration and rollback guide](../doc/us/REBRAND_MIGRATION.md).

Apache2: `apache2-webadmin.conf.example` is the separate loopback HTTP preview. `apache2-webadmin-https.conf.example` adds HTTP→HTTPS, TLS and certificate paths for static assets and still denies the API. `apache2-webadmin-https-proxy.conf.example` proxies an allowlisted API to the loopback adapter and does not contain the service token. No sample activates a service. Setup: [HTTPS US](../doc/us/APACHE2_HTTPS.md) | [HTTPS PL](../doc/pl/APACHE2_HTTPS.md) | [proxy US](../doc/us/APACHE2_PROXY.md) | [proxy PL](../doc/pl/APACHE2_PROXY.md).
