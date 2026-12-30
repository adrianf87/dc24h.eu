# Dependencies — alpha-0.9.17

Build 88 checks the direct package versions and requires the npm registry URL and SHA-512 integrity for each locked package. The existing CI application job also checks registration of the account, database and systemd integration tests.

Library control and automatic security tests. The branch starts from main `6940992`. The branch name is `alpha-0.9.17`.

Configuration requires OpenSSL 3 and libcurl 7.68 or later. All three native executables directly link OpenSSL, libgcrypt, MariaDB and one utf8proc SONAME. The serving `dc24h` executable also links libcurl for hublist registration. The audit checks exact npm versions, lockfile integrity and the required security test names.

## Build 43 dependency-policy update

The current CMake build requires MaxMindDB for native network location lookups. The shared configuration/network libraries link it into all three audited executables. `libmaxminddb-dev` is required at build time and `libmaxminddb.so.0` is the required runtime SONAME (`libmaxminddb0`). The audit rejects a missing library, an alternative or additional MaxMindDB SONAME, unrelated libraries and unselected sanitizer runtimes. This is a narrow update to the exact dependency policy, not a bypass; the existing real ELF, npm and security-test checks remain mandatory. The historical alpha baseline and schema statements below describe that earlier work, not the current release schema.

## Hub binaries

`dependencies.audit` reads the dynamic section of `dc24h`, `dc24h-owner` and `dc24h-account-admin`. Each one must need all of these libraries:

- `libssl.so.3`
- `libcrypto.so.3`
- `libgcrypt.so.20`
- `libmaxminddb.so.0` (Build 43)

Builds with `DC24H_ENABLE_DATABASE=ON` also require `libmariadb.so.3`. In builds with MariaDB support disabled, the audit rejects that library.

Each binary must also need exactly one utf8proc library: `libutf8proc.so.2` or `libutf8proc.so.3`. Ubuntu 22.04 provides `libutf8proc.so.2`. Debian 12, Debian 13, Ubuntu 24.04 and Ubuntu 26.04 provide `libutf8proc.so.3`.

The C++ runtime may also need `libc.so.6`, `libstdc++.so.6`, `libgcc_s.so.1` and `libm.so.6`. Any other shared library fails the test. The binaries must not have `RPATH` or `RUNPATH`.

An AddressSanitizer build may also need `libasan.so.8`. An UndefinedBehaviorSanitizer build may also need `libubsan.so.1`. A ThreadSanitizer build may also need `libtsan.so.2`. A normal build fails if one of those runtimes is present. The selected sanitizer runtime must be present in that build. The normal Debug and Release builds leave `DC24H_SANITIZER` empty.

## WebAdmin

`package.json` dependencies and devDependencies are exact `major.minor.patch` versions. They must match the root package in `package-lock.json`. Every locked package that has a download URL must use `https://registry.npmjs.org/` and a `sha512` integrity. The audit does not install packages and does not ask the registry whether a later version exists.

## Security tests

`tests/security_tests.manifest` names the security tests that CMake always registers. `dependencies.audit` fails when one of those names is absent from the build. CMake 3 writes each CTest name as a bracket argument. CMake 4.4 quotes a name that contains no quote, dollar sign or backslash. The audit accepts both forms. `systemd.sandbox` stays conditional on the systemd tools, as it already was. The manifest is not a claim that those tests cover every threat.

## Limits

GitHub Check status builds Debug and Release on public runners `ubuntu-22.04`, `ubuntu-24.04` and `ubuntu-26.04`. The audit runs inside that existing test step. It does not add a job, a sanitizer matrix, or a network scan. Schema v9 is unchanged. `configuration.manage` and `hub.manage` stay unimplemented. Browser kick and mute stay undispatched. Status and health stay bearer-only. `Require local` stays. No residual threat is closed.
