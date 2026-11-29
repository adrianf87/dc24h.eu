# Stage III native C++ qualification runner

The four former Python modules in this directory (`run.py`, `evidence.py`,
`fixtures.py`, `public_checks.py`) are replaced with native C++20 sources.
No Python entrypoint remains in `scripts/stage3`.

From the repository root:

```sh
bash scripts/stage3/build.sh
./build/stage3-tool/stage3 run sandbox --sha "$(git rev-parse HEAD)" \
  --image local --output /tmp/stage3-sandbox --sudo-result unavailable
./build/stage3-tool/stage3 report --mode pr --sha "$(git rev-parse HEAD)" \
  --run-id 123 --attempt 1 --input /tmp/stage3-bundles --output /tmp/stage3-report
```

Dependencies: C++20 compiler, OpenSSL development libraries, libcrypto,
libgcrypt20 (runtime for native ADC identities), POSIX/Linux, and the external
commands required by each qualification group (CMake, CTest, OpenSSL,
systemd-analyze, packaged ncdc). The required JSON parser is vendored in
`third_party/json.hpp` under its MIT license; no network fetch occurs at build
time. No elevated access is required to compile or run the qualification
binary itself.

The existing independent `public_stage3_qualification_external.py` client
still provides the narrow ncdc/ADC PTY interoperability probe from **outside**
this directory. The native runner invokes that isolated test helper, receives
only sanitized case statuses and timestamps, and never stores terminal output
or network frames in public artifacts. `stage3_compat.py` keeps generated
certificate utilities available to existing Python integration tests elsewhere
in the repository; it is not used to run Stage III job orchestration.

The native runner preserves these artifacts: `results.json`, `summary.log`,
`junit.xml`, `SHA256SUMS`, plus `qualification.json`, `qualification.md` and
their manifest for the evidence gate. It retains the exact-checkout SHA guard,
credential environment scrubbing, fixed public endpoint, OWNER-only manual
dispatch checks, and *fail-closed* missing/invalid case behavior. Full public
checks must run only under the explicit OWNER GitHub Actions workflow dispatch;
never use the local CLI to bypass the guard.

Automatic CI runs on the approved GitHub-hosted Ubuntu 22.04/24.04/26.04
matrix. An opened PR is **not** a production activation or OWNER acceptance.
