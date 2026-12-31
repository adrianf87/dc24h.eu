# WebAdmin — 0.9.20-rc.2+build.96

[Windows Server 2019, 2022 and 2025 x64 — installation and upgrade](WINDOWS.md)

The language switch opens the corresponding guide from the Git revision used
to build the UI. See the [WebAdmin development history](WEBADMIN_HISTORY.md)
for previous milestones and their original scope.

## Choose an interface

- Use the [local Vite adapter](API.md) on a trusted workstation as the same
  effective UID as the hub. The development adapter defaults to read-only
  monitoring. The API socket and token stay in private paths outside the
  WebAdmin source and document root. Follow [API security](API_SECURITY.md)
  for authenticated local maintenance.
- Use the [Apache HTTPS preview](APACHE2_HTTPS.md) for a loopback demo that serves
  static content. The [HTTPS proxy guide](APACHE2_PROXY.md) covers the separate
  local API adapter.
- Use the [remote read-only gateway](REMOTE_GATEWAY.md) for its dedicated
  authenticated interface. The [Stage IV guide](STAGE_IV_DEDICATED_SERVICE.md)
  covers the distinct public email-code interface with MariaDB-backed sessions.
  Follow the [security acceptance gates](STAGE-V-SECURITY-E2E-ACCEPTANCE.md)
  before production exposure.

## Build and install the static preview

Use Node.js 24 to match CI. Run the following in a clean checkout.

```sh
npm --prefix webadmin ci
npm --prefix webadmin run build
cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release -DDC24H_INSTALL_WEBADMIN=ON
cmake --install build-release --component WebAdmin --prefix "$preview_prefix"
```

Set `preview_prefix` to the desired installation path before running the
commands. Configure the [Apache example](../../config/apache2-webadmin.conf.example)
or its [HTTPS counterpart](APACHE2_HTTPS.md) with the resulting
`share/dc24h/webadmin` path. Run `apache2ctl configtest` before applying the
configuration. Use the [offline upgrade guide](SERVER_UPGRADE.md) to update
an existing matched hub, WebAdmin and database installation.

The optional CMake component checks the Git revision, versions and SHA-256 file
inventory during configuration and installation. It synchronizes the staged
files and directories before the atomic directory exchange, then synchronizes
both parent directories. The current preview also serves verified JavaScript
and CSS from up to two previous verified generations. Installations with
conflicting bytes under the same asset name fail before publication. The
installer keeps the newest verified rollback tree for each of up to two
distinct releases other than the active one. It also keeps the newest
legacy or locally modified tree. Those backups sit outside the document root.

## Verify the published archive

Get the archive from a successful [WebAdmin provenance workflow](https://github.com/adrianf87/dc24h.eu/actions/workflows/webadmin-provenance.yml)
run for the exact `main` revision you are installing. In a clean checkout at
that revision with an empty `webadmin/dist`, set `run_id` to the Actions run
ID and run the following.

```sh
sha=$(git rev-parse HEAD)
gh run download "$run_id" --repo adrianf87/dc24h.eu --name "dc24h-webadmin-$sha"
for predicate in https://slsa.dev/provenance/v1 https://cyclonedx.org/bom; do
  gh attestation verify dc24h-webadmin.tar.gz --repo adrianf87/dc24h.eu \
    --signer-workflow adrianf87/dc24h.eu/.github/workflows/webadmin-provenance.yml \
    --source-ref refs/heads/main --source-digest "$sha" --deny-self-hosted-runners \
    --predicate-type "$predicate" || exit 1
done
tar -xzf dc24h-webadmin.tar.gz -C webadmin -- dist
```

The archive holds the lockfile-based CycloneDX WebAdmin dependency inventory
and the static build. Sigstore attestations bind both to the archive digest and
the signing workflow. After verification and extraction, start with the CMake
configuration step above. [GitHub attestation verification](https://cli.github.com/manual/gh_attestation_verify)

## Test

Build `webadmin_live_process_tests` in the CMake test build and run
`npm --prefix webadmin run test:integration -- ../build/dc24h` from the repository root.
The test starts an isolated hub and exercises WebAdmin in Playwright Chromium.

`npm --prefix webadmin test` exercises the TypeScript suites. Use
`npm --prefix webadmin run test:static-preview` after building in a clean
checkout and installing Chromium through Playwright. The latter runs
temporary HTTP and HTTPS Apache previews and checks browser requests spanning
an upgrade. See [integration prerequisites](TESTING.md).
