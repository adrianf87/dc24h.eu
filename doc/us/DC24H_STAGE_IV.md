# dc24h.eu-twilight — Stage IV: technical identity inventory and OWNER decision

Status: **OWNER approved the technical naming policy on 2026-11-25; the code-only PR #6 was merged to `main`**. Separate branch `rebrand/stage-iv-migration-rollback-proof` adds isolated old/new *test-package and service-name* transition evidence, pending CI and separate OWNER acceptance. **No production migration or activation.** Service users, private-state paths, API/DB, DNS/TLS and WebAuthn trust identities remain unchanged.

## Former names → approved target names

| Area | Existing | Proposal / policy |
| --- | --- | --- |
| Product UI and v1 `server.name` | `dc24h.eu-twilight` | **Keep**; completed in Stages II–III. |
| CMake project and executable targets | `project(dc24h)`; `dc24h`, `dc24h-owner`, `dc24h-account-admin`, `dc24h-service-controller` | OWNER-approved outputs: `dc24h-twilight`, `dc24h-twilight-owner`, `dc24h-twilight-account-admin`, `dc24h-twilight-service-controller`; keep the internal target names and update consumers. |
| npm identity | `dc24h-webadmin` in `webadmin/package.json` and two lockfile fields | OWNER-approved `dc24h-twilight-webadmin`, synchronized without dependency updates. |
| Main systemd service | `dc24h.service`; `config/dc24h.service.example` | Proposed `dc24h-twilight.service` only with explicitly tested upgrades, no simultaneous old/new activation, and rollback. |
| systemd controller | `dc24h-control.service` and example; `dc24h-service-controller` | Proposed `dc24h-twilight-control.service` and renamed binary, with an independently checked least-privilege Polkit allowlist and socket. |
| Remote Node gateway service | `dc24h-remote-gateway.service` and example | Proposed `dc24h-twilight-remote-gateway.service`, preserving isolation, Origin, `rpID` and restart semantics. |
| Service users/groups | `dc24h`, `dc24h-control`, `dc24h-maintenance`, `dc24h-admin`; `config/*.sysusers.example` | **Keep** existing identities, UID/GID and permissions absent a separate account-migration decision. |
| Installation/state paths | `/etc/dc24h`, `/var/lib/dc24h`, `/run/dc24h`, `/var/log/dc24h`, `/opt/dc24h/webadmin`, `/usr/local/share/dc24h/webadmin` | **Keep** until a separately authorized backed-up state migration/rollback. Never create two active writers. |
| Internal/protocol identities | `DC24H_*`, C++ `dc24h` namespace and `include/dc24h`, MariaDB `dc24h` schema, ADC/ADCS | **Keep**; branding does not imply protocol, database or API-key migration. |
| CI-only `.deb` | `dc24h-high-starter-ci-fixture` and inert service, in `beta_evidence deb-fixture` | Proposed `dc24h-twilight-ci-fixture`; a different Debian `Package:` is **not** an in-place upgrade. Require dedicated transition, conflict and downgrade tests. |
| Trust and public networking | `dc24h.eu` example hosts/Origin, TLS/certificates, WebAuthn `rpID` | **Keep**; requires separate infrastructure authority. |

## OWNER-approved P1 naming decision

1. Adopt `dc24h-twilight` for **new executable and systemd unit names**, retaining stable C++ target/library names, data paths, DB/API names, UID/GID, trust identifiers and domains.
2. Rename the private npm package to `dc24h-twilight-webadmin` in both manifest and lockfile without changing dependency versions.
3. Fail closed if a legacy hub service/process or conflicting state writer exists. Renaming must never broaden Polkit rights or allow the legacy and new services to run together.
4. Test clean install, controlled upgrade, injected failure refusal, actual old/new package distinction, rollback and service hardening on GitHub-hosted Ubuntu 22.04/24.04/26.04 at the exact source SHA.

## Scope and acceptance boundary

- Stage IV kickoff approval does **not** authorize touching production installs, moving private state, reassigning users/groups, changing DNS/TLS/WebAuthn `rpID`/Origin, migrating SQL or activating a public listener.
- OWNER approved `dc24h-twilight` for output executables and unit filenames plus `dc24h-twilight-webadmin` for npm. New `dc24h-twilight.service` explicitly conflicts with `dc24h.service` and requires the separately provided `/etc/dc24h/twilight-unit-migration-approved` marker. Operators must stop the old hub and review the transition before supplying this marker; the build and CI never create it. Controller and remote units exclude their legacy counterparts.
- The existing `.deb` fixture is explicitly CI-only and inert; its package-name change alone cannot validate production migration. Model a real old/new package transition separately and refuse concurrent service activation.
- Preserve historical source/tag provenance including `v0.9.20-rc.1`.
- Each migration/failure/rollback invariant needs negative tests, exact-head CI and separate OWNER acceptance before merging; CI is never production GO.

## Dedicated name-transition rehearsal — GitHub-hosted CI only

- `beta_evidence deb-fixture` builds two distinct, inert `dc24h-high-starter-ci-fixture` and `dc24h-twilight-ci-fixture` packages with symmetric `Conflicts`, without `Replaces`, maintainer scripts on normal fixtures or auto-activation. Their payloads use exact historical and current built C++ binaries.
- `dc24h_stage4_migration_process_tests.cpp` requires a clean old-name install; rejects the new package until the old one is explicitly purged; rehearses injected pre-install failure and recovery of the old name; explicitly switches to the new name, rejects accidental legacy reinstall and actually rolls back to the old name. It checks dpkg ownership, installed SHA-256 and dormant non-enabled fixture units.
- Unique synthetic, non-network `sleep` units validate systemd's operator marker, `Conflicts` stopping the old unit and old-unit restart after the new unit stops. They never touch the actual hub units, state, or `/etc/dc24h` approval marker.
- `dc24h_stage4_migration_gate` refuses wrong source/OS, missing positive or negative proofs, inconsistent executable hashes and any production authorization. Evidence is attached to the existing Ubuntu VM artifacts at the exact tested SHA.
- **Limit:** proof applies only to synthetic package and service names on disposable Ubuntu runners. It is **not** proof of a live-host migration, downtime bounds, deployed installer or real private-state upgrade. Production engineering/acceptance remains separately gated.
