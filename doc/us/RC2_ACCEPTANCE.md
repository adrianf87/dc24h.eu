# RC.2 Build 59–64 acceptance plan

The follow-up to [alpha-0.1](AUDIT_ALPHA_0.1.md) and
[alpha-0.2.1](ROADMAP.md) starts at [Build 58](https://github.com/adrianf87/dc24h.eu/commit/908bf0b745bf2a354b2305703146788458838acb).
Record the candidate SHA, workflow run and attempt, test environment, result
and any operational sign-off for each gate. Production activation requires
evidence for the target installation and a decision by the Owner.

## Status of the historical findings

| Finding | Current evidence and remaining acceptance |
| --- | --- |
| A01, A03 | CTest `project.metadata` verifies version metadata, matching EN/PL guides and the upgrade manifest. The WebAdmin browser tests check the documentation revision and language. |
| A02 | Required integration configuration checks MariaDB, Apache, systemd and ncdc availability. `CI (C++ and WebAdmin)` requires the full Ubuntu matrix, Chromium preview, ASan and UBSan, plus the synthetic merge check on PRs. |
| A04 | The historical [roadmap](ROADMAP.md) records the alpha-0.2 milestones. The checklist below covers the current release line. |
| A10, A11 | The [guest login](ADC_LOGIN.md), [logging](LOGGING.md) and transport tests cover the implemented ADC/ADCS exchange, bounded output and asynchronous logging. Sustained service behavior needs Build 63 evidence. |
| A12 | [Readiness](API.md) is a private bearer-authenticated check of Core and the complete configured ADC/ADCS listener set. Readiness for SQL, SMTP and user workflows has dedicated qualification gates below. |
| A13 | [Stage V](STAGE-V-SECURITY-E2E-ACCEPTANCE.md) covers isolated sessions, permissions and transport. Independent target-ingress evidence, real SMTP and recovery remain open. |
| A14 | Native migrations implement persisted [accounts](DATABASE_MIGRATIONS.md). Build 61 requires recovery of both databases, access material and matched runtime files. |
| A15 | [Sanitizers and fuzzing](../../.github/workflows/beta08-hardening.yml), [CodeQL](../../.github/workflows/beta07-codeql.yml) and the [main workflow](../../.github/workflows/build.yml) cover the Ubuntu matrix. External client and Debian qualifications need fresh evidence. |

## Build 59 — WebAdmin installation

- [x] Verify file and directory synchronization, and retry after failures before and after the exchange.
- [x] Verify publication preserves old browser asset URLs through their grace period.
- [x] Verify bounded backup retention protects the most recent usable rollback tree.
- [x] Exercise an active Chromium tab and delayed asset requests during publication.

Local Ubuntu 24.04 verification passed `webadmin.install` and the Chromium
static preview suite. The required `webadmin-static-preview` CI job repeats
the browser checks. The installer tests inject synchronization failures and
process exits on an isolated filesystem. Qualification on deployment storage
requires a host-level recovery drill. [WebAdmin guide](WEBADMIN.md)

## Build 60 — CI and artifact integrity

- [ ] Capture a passing merge-result run alongside the passing PR-head checks.
- [x] Verify required contexts and up-to-date branch enforcement on `main`.
- [ ] Download the provenance and SBOM-attested WebAdmin archive from a successful `main` run and verify both attestations by source digest and workflow.

The [active ruleset](https://github.com/adrianf87/dc24h.eu/rules/28044788)
requires strict up-to-date status checks. It lists `CI (C++ and WebAdmin)`,
the Stage III evidence gate, and Stage IV, private storage and CodeQL checks
on Ubuntu 22.04, 24.04 and 26.04. Build 59 adds the synthetic merge job to
the aggregate CI check and the [WebAdmin provenance workflow](../../.github/workflows/webadmin-provenance.yml).
Qualify independent rebuilds under a recorded toolchain before claiming
reproducibility.

## Build 61 — database and disaster recovery

- [ ] Restore a matched backup of both MariaDB schemas, native/WebAdmin files, installation inventory, configuration, grants and required keys in isolation. Compare history, counts and relations.
- [ ] Rehearse a cross-version upgrade and rollback, including interruption at each publication phase. Verify that the previous binary, UI, database and authentication work together after recovery.
- [ ] Run the approved lost-Owner-mailbox recovery procedure and verify restored access, session invalidation and audit records.

Use the [offline upgrade guide](SERVER_UPGRADE.md), [upgrade audit](SERVER_UPGRADE_AUDIT.md)
and [Stage V acceptance record](STAGE-V-SECURITY-E2E-ACCEPTANCE.md).

## Build 62 — public security validation

- [ ] Obtain an independent Internet-facing WebAdmin access and privacy review for the intended hostname and routes.
- [ ] Verify actual SMTP delivery, OTP expiry and login over HTTPS at the target installation.
- [ ] Record scheduled Certbot renewal, deploy-hook execution, adoption of the renewed certificate and continued client service.

The release decision requires target evidence for the
[TLS renewal workflow](TLS_AUTO_RENEWAL.md) and
[Stage V controls](STAGE-V-SECURITY-E2E-ACCEPTANCE.md).

## Build 63 — interoperability and durability

- [ ] Record exact-version login, presence, search, chat and transfer negotiation for DC++, AirDC++ and ncdc on ADC and ADCS.
- [ ] Run sustained workload and controlled overload on an isolated host. Measure service latency, resource ceilings and recovery to baseline.
- [ ] Qualify Debian 12 and 13 in separate disposable test installations with recorded package versions and the same candidate SHA.

Use the [Stage III matrix](PUBLIC_STAGE_III_QUALIFICATION.md) and
[load test guide](STRESS.md) for reproduction. The automatic workflows use
isolated GitHub-hosted Ubuntu runners.

## Build 64 — release decision

- [ ] Review the current PL and EN operator documentation against the final SHA.
- [ ] Collect the complete exact-head CI matrix, including CTest, Chromium, CodeQL, ASan, UBSan, TSAN, fuzz, storage and fault tests.
- [ ] Close all P0/P1 acceptance items with evidence from the intended deployment.
- [ ] Record the Owner's explicit GO/NO-GO decision.

The [ADC regression contract](ADC_PROTOCOL.md#rc2-build-59-parser-contract)
covers BASE layouts, names and numeric syntax, selector budgets, NFC
comparison, serialization and recovery to NORMAL over TCP and TLS.
