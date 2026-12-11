# dc24h.eu technical documentation

**Current dc24h.eu code:** 0.9.20-rc.2+build.55 (dc24h.eu RC.2 Build 55), derived from the [High Starter RC1](https://github.com/adrianf87/dc24h.eu-high-starter/releases/tag/v0.9.20-rc.1) baseline and [Twilight development work](https://github.com/adrianf87/dc24h.eu-twilight/issues/1). This label denotes testing only. Release and production activation require Owner approval.

## Start here (current repository)

| Topic | English (US) | Polski |
| --- | --- | --- |
| Documentation navigation | [EN/US index](us/README.md) | [Indeks PL](pl/README.md) |
| Install and configure | [Installation](us/INSTALLATION.md) | [Instalacja](pl/INSTALLATION.md) |
| Hub commands and Web API | [Hub commands](us/HUB_COMMANDS.md) | [Polecenia huba](pl/HUB_COMMANDS.md) |
| Upgrade and rollback | [Migration guide](us/REBRAND_MIGRATION.md) · [Experimental offline upgrade](us/SERVER_UPGRADE.md) | [Migracja i wycofanie](pl/REBRAND_MIGRATION.md) · [Eksperymentalna aktualizacja offline](pl/SERVER_UPGRADE.md) |
| Architecture and security | [Architecture](us/ARCHITECTURE.md) · [Security](us/SECURITY.md) | [Architektura](pl/ARCHITECTURE.md) · [Bezpieczeństwo](pl/SECURITY.md) |
| Testing and CI | [Testing](us/TESTING.md) · [GitHub Actions](us/GITHUB_CI.md) | [Testy](pl/TESTING.md) · [GitHub Actions](pl/GITHUB_CI.md) |
| Current-source preflight (not a release approval) | [Stage VI](us/DC24H_STAGE_VI.md) | [Etap VI](pl/DC24H_STAGE_VI.md) |

The documents below retain their **historical milestone** status, branches, issue numbers, and CI/Owner decisions. An older page saying a run was pending does not describe today's `main`. Do not treat historical acceptance as approval for production use of this repository.

## Historical milestones and records

[Historical High Starter beta-0.9.17–beta-0.9.20 Stage V: independent ZIP verification and RC1 evidence](us/BETA_0.9_STAGE_V.md) · [PL historical runbook](pl/BETA_0.9_STAGE_V.md). Original pre-release approval applied only to the High Starter source and controlled evaluation.

[Beta-0.8 Fix Pass 5: stale CI head, artifact attempt, full npm audit and fuzz containment review](us/BETA_0.8_FIX_PASS_5.md) · [PL Owner notes](pl/BETA_0.8_FIX_PASS_5.md). Source disposition only; hosted CI remains unverified.

[Beta-0.8.17–beta-0.8.20 Stage V: authenticated CI evidence, benchmark identity, TSAN/fuzz and operator handoff](us/BETA_0.8_STAGE_V.md) · [PL operator notes](pl/BETA_0.8_STAGE_V.md). No production approval or automatic merge.

[Beta-0.7.17–beta-0.7.20 Stage V: hosted performance, bounded faults, supply-chain and release handoff](us/BETA_0.7_STAGE_V.md) · [PL runbook](pl/BETA_0.7_STAGE_V.md). No production approval or automatic merge.

[Beta-0.6.1–beta-0.6.16 Stage I: implementation evidence, boundaries and risks](us/BETA_0.6_STAGE_I.md) · [PL recovery/operator runbook](pl/BETA_0.6_STAGE_I.md). Final-head CI is not assumed green; Stage II remains a separate full-series fix pass.

[Beta-0.5.13–beta-0.5.16 Stage IV: adversarial tests, Ubuntu endurance, recovery and release-candidate review](us/BETA_0.5_STAGE_IV.md) · [PL](pl/BETA_0.5_STAGE_IV.md)

[Beta-0.5.9–beta-0.5.12 Stage III: recovery integrity, local systemd/Apache bounds, ADC/ADCS restart and remote WebAdmin UX](us/BETA_0.5_STAGE_III.md) · [PL](pl/BETA_0.5_STAGE_III.md)

[Beta-0.5.5–beta-0.5.8 Stage II: security boundaries, passkey metadata, fail-closed state and private bootstrap](us/BETA_0.5_STAGE_II.md) · [PL](pl/BETA_0.5_STAGE_II.md)

[Beta-0.5.1–beta-0.5.4 Stage I: Ubuntu CI, deferred Debian, performance evidence and matched recovery](us/BETA_0.5_STAGE_I.md) · [PL](pl/BETA_0.5_STAGE_I.md)

[Beta-0.4.13–beta-0.4.16 Stage IV: security regressions, measurements, recovery and release gates](us/BETA_0.4_STAGE_IV.md) · [PL](pl/BETA_0.4_STAGE_IV.md)

[Beta-0.4.9–beta-0.4.12 Stage III: sessions, private abuse budgets, HTTPS and security monitoring](us/BETA_0.4_STAGE_III.md) · [PL](pl/BETA_0.4_STAGE_III.md)

[Beta-0.4.5–beta-0.4.8 Stage II: WebAuthn passkeys, enrollment, login and recovery](us/BETA_0.4_STAGE_II.md) · [PL](pl/BETA_0.4_STAGE_II.md)

[Beta-0.4.1–beta-0.4.4 Stage I: CI, architecture, MFA rotation and durable audit](us/BETA_0.4_STAGE_I.md) · [PL](pl/BETA_0.4_STAGE_I.md)

[Beta-0.3.11–beta-0.3.12 Stage IV: stress, failures, audit and release review](us/BETA.md) · [PL](pl/BETA.md)

[Beta-0.3.12 manual release-candidate checklist](us/RELEASE_BETA_0.3.md) · [PL](pl/RELEASE_BETA_0.3.md)

[Beta-0.3.8–beta-0.3.10 Stage III: HTTPS, systemd and private pilot](us/BETA.md) · [PL](pl/BETA.md)

[Optional private SSH read-only pilot](us/REMOTE_PILOT.md) · [PL](pl/REMOTE_PILOT.md)

[Beta-0.3.4–beta-0.3.7 Stage II: local MFA and audit](us/BETA.md) · [PL](pl/BETA.md)

[Beta-0.3.1–beta-0.3.3 Stage I: CI, API safety and security tests](us/BETA.md) · [PL](pl/BETA.md)

[Combined beta-0.2.7–beta-0.2.12 hardening](us/BETA.md) · [PL](pl/BETA.md)

[Beta-0.2.6 status projection privacy](us/BETA.md) · [PL](pl/BETA.md)

[Beta-0.2.5 Apache2, HTTPS and loopback hardening](us/BETA.md) · [PL](pl/BETA.md)

[Beta-0.2.3 authentication and revalidation](us/BETA.md) · [PL](pl/BETA.md)

[Beta-0.2.2 HTTP request hardening](us/BETA.md) · [PL](pl/BETA.md)

[Beta-0.2.1 maintenance baseline](us/BETA.md) · [PL](pl/BETA.md)

[Remote WebAdmin read-only gateway — beta-0.2](us/REMOTE_GATEWAY.md) · [PL](pl/REMOTE_GATEWAY.md)

[Beta-0.1.8 development baseline](us/BETA.md) · [PL](pl/BETA.md)

[Local WebAdmin hub service controls — beta-0.1.7](us/HUB_WEBADMIN.md) · [PL](pl/HUB_WEBADMIN.md)

[Owner-gated service operations — beta-0.1.6](us/SERVICE_OPERATIONS.md) · [PL](pl/SERVICE_OPERATIONS.md)

[Service controller — beta-0.1.5](us/SERVICE_CONTROLLER.md) · [PL](pl/SERVICE_CONTROLLER.md)

[Configuration editor — beta-0.1.4](us/CONFIGURATION_EDITOR.md) · [PL](pl/CONFIGURATION_EDITOR.md)

[Configuration write — beta-0.1.3](us/CONFIGURATION_WRITE.md) · [PL](pl/CONFIGURATION_WRITE.md)

[Configuration review — beta-0.1.2](us/CONFIGURATION_REVIEW.md) · [PL](pl/CONFIGURATION_REVIEW.md)

[Management foundation — beta-0.1.1](us/MANAGEMENT_FOUNDATION.md) · [PL](pl/MANAGEMENT_FOUNDATION.md)

[Beta baseline — beta-0.1](us/BETA.md) · [PL](pl/BETA.md)

[Dependencies — alpha-0.9.17](us/DEPENDENCIES.md) · [PL](pl/DEPENDENCIES.md)

[Stress testing — alpha-0.9.16](us/STRESS.md) · [PL](pl/STRESS.md)

[Memory safety — alpha-0.9.15](us/MEMORY_SAFETY.md) · [PL](pl/MEMORY_SAFETY.md)

[Optimization — alpha-0.9.14](us/OPTIMIZATION.md) · [PL](pl/OPTIMIZATION.md)

[Profiling — alpha-0.9.13](us/PROFILING.md) · [PL](pl/PROFILING.md)

[Benchmark — alpha-0.9.12](us/BENCHMARK.md) · [PL](pl/BENCHMARK.md)

[Monitoring — alpha-0.9.11](us/MONITORING.md) · [PL](pl/MONITORING.md)

[Logging security — alpha-0.9.10](us/LOGGING_SECURITY.md) · [PL](pl/LOGGING_SECURITY.md)

[System security — alpha-0.9.9](us/SYSTEM_SECURITY.md) · [PL](pl/SYSTEM_SECURITY.md)

[Database security — alpha-0.9.8](us/DATABASE_SECURITY.md) · [PL](pl/DATABASE_SECURITY.md)

[API security — alpha-0.9.7](us/API_SECURITY.md) · [PL](pl/API_SECURITY.md)

[Account security — alpha-0.9.6](us/ACCOUNT_SECURITY.md) · [PL](pl/ACCOUNT_SECURITY.md)

[TLS security — alpha-0.9.5](us/TLS_SECURITY.md) · [PL](pl/TLS_SECURITY.md)

[Traffic limits — alpha-0.9.4](us/TRAFFIC_LIMITS.md) · [PL](pl/TRAFFIC_LIMITS.md)

[Network security — alpha-0.9.3](us/NETWORK_SECURITY.md) · [PL](pl/NETWORK_SECURITY.md)

[ADC security — alpha-0.9.2](us/ADC_SECURITY.md) · [PL](pl/ADC_SECURITY.md)

[Threat model — alpha-0.9.1](us/THREAT_MODEL.md) · [PL](pl/THREAT_MODEL.md)

[Security sessions — alpha-0.8.15](us/SECURITY_SESSIONS.md) · [PL](pl/SECURITY_SESSIONS.md)

[Apache2 HTTPS proxy — alpha-0.8.14](us/APACHE2_PROXY.md) · [PL](pl/APACHE2_PROXY.md)

[WebAdmin Management — alpha-0.8.13](us/WEBADMIN_MANAGEMENT.md) · [PL](pl/WEBADMIN_MANAGEMENT.md)

[WebAdmin Users — alpha-0.8.12](us/WEBADMIN_USERS.md) · [PL](pl/WEBADMIN_USERS.md)

[WebAdmin Dashboard — alpha-0.8.11](us/WEBADMIN_DASHBOARD.md) · [PL](pl/WEBADMIN_DASHBOARD.md)

[Admin API — alpha-0.8.10](us/ADMIN_API.md) · [PL](pl/ADMIN_API.md)

[Audit Logs — alpha-0.8.9](us/AUDIT_LOGS.md) · [PL](pl/AUDIT_LOGS.md)

[Moderation Rules — alpha-0.8.8](us/MODERATION_RULES.md) · [PL](pl/MODERATION_RULES.md)

[Mute — alpha-0.8.7](us/MUTE.md) · [PL](pl/MUTE.md)

[Temporary Bans — alpha-0.8.6](us/TEMPORARY_BANS.md) · [PL](pl/TEMPORARY_BANS.md)

[Ban Core — alpha-0.8.5](us/BAN_CORE.md) · [PL](pl/BAN_CORE.md)

[Kick — alpha-0.8.4](us/KICK.md) · [PL](pl/KICK.md)

[Admin Core — alpha-0.8.3](us/ADMIN_CORE.md) · [PL](pl/ADMIN_CORE.md)

[Operators — alpha-0.8.2](us/OPERATORS.md) · [PL](pl/OPERATORS.md)

[Permissions — alpha-0.8.1](us/PERMISSIONS.md) · [PL](pl/PERMISSIONS.md)

[Database and Login Configuration — alpha-0.7.15](us/DATABASE_AUTH_CONFIGURATION.md) · [PL](pl/DATABASE_AUTH_CONFIGURATION.md)

[WebAdmin Accounts — alpha-0.7.14](us/WEBADMIN_ACCOUNTS.md) · [PL](pl/WEBADMIN_ACCOUNTS.md)

[Database Resilience — alpha-0.7.13](us/DATABASE_RESILIENCE.md) · [PL](pl/DATABASE_RESILIENCE.md)

[Anti-Bruteforce — alpha-0.7.12](us/ANTI_BRUTEFORCE.md) · [PL](pl/ANTI_BRUTEFORCE.md)

[Account Management — alpha-0.7.11](us/ACCOUNT_MANAGEMENT.md) · [PL](pl/ACCOUNT_MANAGEMENT.md)

[Roles — alpha-0.7.10](us/ROLES.md) · [PL](pl/ROLES.md)

[Auth Sessions — alpha-0.7.9](us/AUTH_SESSIONS.md) · [PL](pl/AUTH_SESSIONS.md)

[ADC Authentication — alpha-0.7.8](us/ADC_AUTHENTICATION.md) · [PL](pl/ADC_AUTHENTICATION.md)

[Password Security — alpha-0.7.7](us/PASSWORD_SECURITY.md) · [PL](pl/PASSWORD_SECURITY.md)

[Identity Mapping — alpha-0.7.6](us/IDENTITY_MAPPING.md) · [PL](pl/IDENTITY_MAPPING.md)

[GitHub Actions CI](us/GITHUB_CI.md) · [PL](pl/GITHUB_CI.md)

[Registration — alpha-0.7.5](us/REGISTRATION.md) · [PL](pl/REGISTRATION.md)

[Account Repository — alpha-0.7.4](us/ACCOUNT_REPOSITORY.md) · [PL](pl/ACCOUNT_REPOSITORY.md)

[Account Model — alpha-0.7.3](us/ACCOUNT_MODEL.md) · [PL](pl/ACCOUNT_MODEL.md)

[Database Migrations — alpha-0.7.2](us/DATABASE_MIGRATIONS.md) · [PL](pl/DATABASE_MIGRATIONS.md)

[Database Core — alpha-0.7.1](us/DATABASE_CORE.md) · [PL](pl/DATABASE_CORE.md)

[Transfer Configuration — alpha-0.6.13](us/TRANSFER_CONFIGURATION.md) · [PL](pl/TRANSFER_CONFIGURATION.md)

[WebAdmin Transfer Monitoring — alpha-0.6.12](us/WEBADMIN_TRANSFERS.md) · [PL](pl/WEBADMIN_TRANSFERS.md)

[Transfer Statistics — alpha-0.6.11](us/TRANSFER_STATISTICS.md) · [PL](pl/TRANSFER_STATISTICS.md)


[Transfer Limits — alpha-0.6.10](us/TRANSFER_LIMITS.md) · [PL](pl/TRANSFER_LIMITS.md)

[Error Handling — alpha-0.6.9](us/ERROR_HANDLING.md) · [PL](pl/ERROR_HANDLING.md)

[Connection Security — alpha-0.6.8](us/CONNECTION_SECURITY.md) · [PL](pl/CONNECTION_SECURITY.md)

[Transfer Tokens — alpha-0.6.7](us/TRANSFER_TOKENS.md) · [PL](pl/TRANSFER_TOKENS.md)

[Client Capabilities — alpha-0.6.6](us/CLIENT_CAPABILITIES.md) · [PL](pl/CLIENT_CAPABILITIES.md)

[Protocol Negotiation — alpha-0.6.5](us/PROTOCOL_NEGOTIATION.md) · [PL](pl/PROTOCOL_NEGOTIATION.md)

[Connection Routing — alpha-0.6.4](us/CONNECTION_ROUTING.md) · [PL](pl/CONNECTION_ROUTING.md)

[ADC RCM — alpha-0.6.3](us/ADC_RCM.md) · [PL](pl/ADC_RCM.md)

[ADC CTM — alpha-0.6.2](us/ADC_CTM.md) · [PL](pl/ADC_CTM.md)

[Transfer Core — alpha-0.6.1](us/TRANSFER_CORE.md) · [PL](pl/TRANSFER_CORE.md)

[WebAdmin Search Monitoring — alpha-0.5.13](us/WEBADMIN_SEARCH.md) · [PL](pl/WEBADMIN_SEARCH.md)

[Search Configuration and Statistics — alpha-0.5.12](us/SEARCH_CONFIGURATION.md) · [PL](pl/SEARCH_CONFIGURATION.md)

[Search Security — alpha-0.5.11](us/SEARCH_SECURITY.md) · [PL](pl/SEARCH_SECURITY.md)

[Active/Passive — alpha-0.5.10](us/ACTIVE_PASSIVE.md) · [PL](pl/ACTIVE_PASSIVE.md)

[Result Routing — alpha-0.5.9](us/RESULT_ROUTING.md) · [PL](pl/RESULT_ROUTING.md)

[ADC RES — alpha-0.5.8](us/ADC_RES.md) · [PL](pl/ADC_RES.md)

[Feature Routing / routing funkcji — alpha-0.5.7](us/FEATURE_ROUTING.md) · [PL](pl/FEATURE_ROUTING.md)

Default documentation language: EN/US UTF-8. The alpha-0.6.11 entry above is a historical milestone, not the current development version.

- [English (US)](us/README.md)
- [Polski](pl/README.md)

All Markdown documents in doc/us and doc/pl must have matching relative paths. Historical public-qualification records are available in both languages: [Stage II Debian 13](us/PUBLIC_STAGE_II_DEBIAN13.md), [Stage III ADCS](us/PUBLIC_STAGE_III_ADCS.md), [Stage III qualification](us/PUBLIC_STAGE_III_QUALIFICATION.md) and [Stage III pre-merge](us/PUBLIC_STAGE_III_PREMERGE.md). Runtime operator catalogs are kept separately in `languages/us` and `languages/pl`.

[Project](../README.md) | [Changelog](../CHANGELOG.md)
