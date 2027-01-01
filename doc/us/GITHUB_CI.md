# GitHub Actions CI

[Windows Server 2019, 2022 and 2025 x64 — installation and upgrade](WINDOWS.md)

The ncdc cross-interface fixtures reserve ports on both loopback addresses, retaining the conflicting listener until the client is ready. Allocation-only EADDRINUSE collisions choose a fresh pair with bounded retries; test failures are never retried. `integration.ncdc_ports` covers deterministic TCP/UDP collisions and cleanup.

The `Check status` workflow runs on GitHub-hosted `ubuntu-22.04`, `ubuntu-24.04`, and `ubuntu-26.04`. It runs on pushes to `main` and the configured release branches, including `0.9.20-rc.2+build.96`, on pull requests targeting `main`, and on manual dispatch. It uses read-only repository permissions and disables persisted checkout credentials. [Workflow definition](../../.github/workflows/build.yml)

The application job builds C++ Release, runs the full CTest inventory including hosted systemd tests, builds and tests WebAdmin with Node.js 24, and runs Chromium/Playwright on each Ubuntu image. It runs both a runtime-only audit and `npm audit --include=dev --include=prod --audit-level=high`. ASan and UBSan run on all three images and jointly gate `CI (C++ and WebAdmin)`. Separate workflows cover CodeQL, bounded TSAN and fuzzing, Stage III offline and loopback qualification, and Stage IV storage and integration tests. Public Stage III probes run on Ubuntu 22.04 only after manual Owner dispatch. [Dependencies](DEPENDENCIES.md) · [Beta baseline](BETA.md)

The Stage V security and end-to-end workflow runs isolated checks for C++, WebAdmin, Chromium, and the MariaDB-backed public gateway on all three Ubuntu images. Pull requests with relevant source, configuration, or test changes use the PR head. Pushes to `main` qualify the resulting main commit. Every required native test must appear in the CTest JUnit report with a passing result. The reports include the source SHA, a SHA-256 manifest, and separate outcomes for service installation, MariaDB-backed C++ authorization, ncdc certificate pins, loopback endurance, and SMTP. After the runner image and checkout pass verification, `qualification.json` records the GitHub Actions run ID, attempt number, and Ubuntu image. [Stage V workflow](../../.github/workflows/stage5-security-e2e.yml) · [Required native tests](../../.github/stage5-ubuntu-native-tests.json)

The Stage IV installer test builds the native programs the installation inventory requires, including `dc24h-service-controller`. It checks install, reinstall, refusal and rollback on all three Ubuntu images. [Stage IV workflow](../../.github/workflows/public-stage4-design.yml)

Concurrency uses one group per workflow and ref with `cancel-in-progress: false`. The application job has a 120-minute timeout and sanitizer jobs have 90 minutes. Each run qualifies its recorded source SHA. [Current GitHub Actions results](https://github.com/adrianf87/dc24h.eu/actions)

## Windows Server 2022 and 2025 x64

The `Windows Server` workflow runs on pushes and pull requests targeting `main`
or the Build 92–96 release branches. Both images test the native hub, MariaDB,
a Build 95 upgrade with rollback, and Local, Stage IV and Remote WebAdmin.
The Windows services use the Node.js 24 runtime selected by CI.
[Windows workflow](../../.github/workflows/windows.yml)

The `Main Branch Protection` ruleset requires both GitHub Actions checks on the current PR commit.

- `Native hub and WebAdmin / windows-2022`
- `Native hub and WebAdmin / windows-2025`

GitHub requires a successful run for each check in the repository within the last
seven days. [GitHub required checks](https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks)

## Windows Server 2019 — QEMU/KVM qualification

The `Windows Server 2019 qualification` workflow installs an x64 evaluation guest
from a SHA-256-pinned Microsoft ISO on a GitHub-hosted Ubuntu 24.04 runner with KVM.
It runs on pushes and pull requests targeting `main` or the Build 92–96 release
branches and supports manual dispatch. The guest verifies Windows build 17763 and
the source SHA. It runs the portable MSVC tests, WebAdmin builds, contract and
Chromium tests, native CTest and the database-free build. It also runs the shared
Windows installer, ADC, ADCS, MariaDB, upgrade, rollback and Local, Stage IV and
Remote WebAdmin checks. The fixture on build 17763 verifies and copies the original
Build 95 payload and starts the old hub through SCM. The candidate installer runs
the upgrade plan, rolls back a failed service startup, and applies a successful upgrade.
[Workflow](../../.github/workflows/windows-2019-qualification.yml) · [Microsoft evaluation media](https://www.microsoft.com/en-us/evalcenter/download-windows-server-2019)

The [QEMU script](../../.github/scripts/windows-vm.sh) starts with the host CPU
profile. If the disk modification time stays unchanged for 12 minutes before
SSH is ready and the bootstrap log is empty, the script retries Setup on a fresh
disk using Hyper-V enlightenments. Both attempts share a 55-minute boot limit.

After Setup, the guest runs one scheduled qualification task per source SHA, run
and attempt. The host polls its phase over SSH and can resume supervision of the
same task after a connection loss. The polling loop allows up to 10 minutes for
SSH to return, within the 120-minute qualification limit. A completed task must
return success before the host collects the reports and ZIP.

Windows Server 2019, 2022 and 2025 use a [shared validator](../../.github/scripts/windows-ctest-report.ps1)
that requires both MSVC tests and seven native UCRT64 tests. It checks each
test name and result, including `adc.login`. Missing, skipped or duplicate cases
fail qualification. [Package tests](../../.github/scripts/windows-native.ps1)
also cover console options with and without database support, installer
configuration before service registration, the database schema version and
both TLS 1.2 and 1.3 after failed and successful ADCS certificate rotation.

Use the check name `Windows Server 2019 QEMU/KVM — Full Qualification` in the
`Main Branch Protection` ruleset. The check verifies the source SHA, run ID and
attempt, host and guest identity, and checksums for both reports and the CTest
results. The guest report records how Build 95 was prepared and its inventory
checksum. The check publishes `qualification.json` and `SHA256SUMS` in the
`windows-2019-full-qualification-<run-id>-<attempt>` artifact. The tested ZIP is in
`dc24h-windows-2019-x64-<attempt>`. To regenerate evidence, rerun all workflow jobs together.
On failure, `failure.log` in the `windows-2019-boot-diagnostics-<attempt>` artifact
records the failed phase and exit code. The WebAdmin phases identify Node.js
installation, npm dependency installation, bundle builds, contract tests,
Chromium setup and browser tests. The QEMU host downloads and verifies the
Node.js installer before boot. The guest verifies its SHA-256 before installation.

## Debian 11, 12 and 13 — QEMU/KVM qualification

[Stage V](../../.github/workflows/debian-vm-stage5.yml) runs Stages I–IV for all three distributions in 24 guest jobs. It runs automatically on pull requests targeting `main` and pushes to `main` or a configured release branch. The tests cover security boundaries, ncdc certificate pins and three 32-request ADC and ADCS windows per profile. All guests require KVM and use available vCPUs (`nproc`).

Each `Full Qualification` check requires Stages I–IV to pass across the matrix and eight reports for its distribution with matching source SHA, run ID and attempt. Rerun the whole workflow after a failure. JSON evidence includes a SHA-256 manifest. CI downloads the dated build for each distribution and verifies its SHA-512 against the official manifest and `.github/debian-cloud-images.json`. Updating an image requires updating both the build ID and digest in that file.

Initial isolated endurance limits: ADC p99 ≤ 200 ms, ADCS ≤ 500 ms, minimum 3.2 successful requests/s and RSS growth ≤ 32 MiB. Reports establish a Debian observation baseline, not a production capacity claim. Add the ruleset checks after successful Stage V and merging the workflow. CI qualification does not approve a release or VPS deployment.

## Debian 11 Bullseye

The [Stage I–V workflows](../../.github/workflows/debian-vm-stage5.yml) test
Debian 11 amd64 on Ubuntu 24.04 with KVM. The pilot builds
the release inventory and reports guest tool versions, the source commit
and the image digest. Stage II runs CTest, ASan, UBSan, TSAN and bounded
fuzz jobs. The guest builds ncdc from its pinned source.
[Debian image manifest](https://cloud.debian.org/images/cloud/bullseye/20260821-2577/SHA512SUMS)

The locked Playwright release downloads its Debian 12 Chromium headless
shell for Bullseye. The browser and its launch and WebAuthn checks run
inside the Debian 11 guest with native Bullseye libraries. Manual Stage V
runs include all three distributions by default. Set `include_bullseye=false`
to test Debian 12 and 13 in a manual run. Once a PR run passes and the workflow
is merged, the existing ruleset can require `Debian 11 QEMU/KVM — Full Qualification`.
[Playwright system requirements](https://playwright.dev/docs/intro#system-requirements)
