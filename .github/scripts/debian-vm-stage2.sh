#!/usr/bin/env bash
# Stage II: execute native C++ compatibility tests inside the verified guest.
# No hosted Ubuntu provenance is asserted; live privileged qualification is Stage IV.
set -Eeuo pipefail
umask 077
mode=$1
export SOURCE_SHA=$2
expected_version=$3
expected_vcpus=$4
. /etc/os-release
test "$ID" = debian && test "$VERSION_ID" = "$expected_version"
test "$(systemd-detect-virt)" = kvm
test "$(ps -p 1 -o comm=)" = systemd
test "$(id -u)" != 0
test "$(git rev-parse HEAD)" = "$SOURCE_SHA"
test "$(nproc)" = "$expected_vcpus"
case "$mode" in release|address|undefined|thread|fuzz) ;; *) exit 2 ;; esac
jobs=$(nproc)
export CMAKE_BUILD_PARALLEL_LEVEL="$jobs" CTEST_PARALLEL_LEVEL="$jobs"
build="$HOME/stage2-build"
work="$HOME/stage2-private"
mkdir -p "$work"
common=(build-essential cmake python3 pkg-config
  libutf8proc-dev libgcrypt20-dev libssl-dev libcurl4-openssl-dev
  libmaxminddb-dev libarchive-dev zlib1g-dev libmariadb-dev nlohmann-json3-dev libexpat1-dev libzip-dev openssl)
extra=()
case "$mode" in
  release) extra=(mariadb-server apache2 ncdc libsqlite3-dev msmtp certbot pebble iproute2) ;;
  fuzz) extra=(clang libclang-rt-dev) ;;
esac
bash .github/scripts/install-ci-deps.sh "${common[@]}" "${extra[@]}"
printf 'Stage II mode=%s Debian=%s SHA=%s jobs=%s\n' "$mode" "$VERSION_ID" "$SOURCE_SHA" "$jobs"
c++ --version
cmake --version
openssl version

if [[ "$mode" == release ]]; then
  # The host's pinned setup-node action provisions Node 24, then the
  # distribution is transferred to the guest. npm executes only in the guest.
  mkdir -p "$HOME/node24"
  tar -xzf "$HOME/node24.tar.gz" -C "$HOME/node24"
  export PATH="$HOME/node24/bin:$PATH"
  test "$(node -p 'process.versions.node.split(".")[0]')" = 24
  node --version
  (cd webadmin && npm ci --no-audit --no-fund)
fi

if [[ "$mode" == fuzz ]]; then
  cmake -S . -B "$build" -DCMAKE_BUILD_TYPE=Debug \
    -DCMAKE_CXX_COMPILER=clang++ -DBUILD_TESTING=OFF -DDC24H_ENABLE_LIBFUZZER=ON
  cmake --build "$build" --parallel "$(nproc)" \
    --target adc_parser_fuzzer adc_fragment_fuzzer api_http_fuzzer
  # Match the existing bounded smoke profiles without falsely attributing
  # results to the Ubuntu-only beta08 evidence reporter.
  python3 - "$build" "$work" <<'PY'
import json
import pathlib
import re
import shutil
import subprocess
import sys
import time

build, work = map(pathlib.Path, sys.argv[1:])
profiles = [
    ("adc_parser", "adc_parser_fuzzer", "adc-corpus", 32768),
    ("adc_fragments", "adc_fragment_fuzzer", "adc_fragments-corpus", 32768),
    ("api_http", "api_http_fuzzer", "api-http-corpus", 4096),
]
results = []
for profile, binary, corpus_name, limit in profiles:
    source = build / corpus_name
    seeds = list(source.iterdir())
    if not 1 <= len(seeds) <= 16 or any(
        p.is_symlink() or not p.is_file() or not 1 <= p.stat().st_size <= limit for p in seeds
    ):
        sys.exit(f"Invalid seed corpus: {profile}")
    sandbox = work / profile
    sandbox.mkdir()
    corpus = sandbox / "corpus"
    shutil.copytree(source, corpus)
    log = sandbox / "private.log"
    started = time.monotonic()
    with log.open("wb") as stream:
        result = subprocess.run(
            ["prlimit", "--fsize=1048576", "--", str(build / binary),
             "-runs=1024", "-seed=424242", f"-max_len={limit}", "-timeout=5",
             "-rss_limit_mb=512", f"-artifact_prefix={sandbox}/", str(corpus)],
            cwd=sandbox, stdin=subprocess.DEVNULL, stdout=stream, stderr=stream, timeout=180,
        )
    if result.returncode or log.stat().st_size >= 1048576:
        sys.exit(f"Fuzzer failed or exceeded diagnostic limit: {profile} (exit {result.returncode})")
    observed = [int(x) for x in re.findall(rb"(?m)^#(\d+)\s+DONE\b", log.read_bytes())]
    if not observed or observed[-1] < 1024:
        sys.exit(f"Fuzzer did not complete required runs: {profile}")
    results.append({"profile": profile, "seed": 424242, "runs": observed[-1],
                    "input_max_bytes": limit, "rss_limit_mib": 512,
                    "seconds": round(time.monotonic() - started, 3)})
    print(f"{profile}: {observed[-1]} runs PASS")
(work / "results.json").write_text(json.dumps({"fuzz": results}))
PY
else
  args=(-DBUILD_TESTING=ON)
  selection=()
  targets=()
  if [[ "$mode" == release ]]; then
    args+=(-DCMAKE_BUILD_TYPE=Release -DDC24H_REQUIRE_INTEGRATION_TESTS=ON -DDC24H_REQUIRE_APACHE_TESTS=ON)
  else
    args+=(-DCMAKE_BUILD_TYPE=Debug "-DDC24H_SANITIZER=$mode")
  fi
  if [[ "$mode" == thread ]]; then
    targets=(--target dc24h core_tests process_tests shutdown_process_tests api_test_client logging_tests
      adc_tests adc_syntax_tests network_tests adc_security_tests adc_sch_tests adc_rcm_tests
      adc_ctm_tests protocol_negotiation_tests transfer_token_tests)
    selection=(-R '^(core\.(lifecycle|process|shutdown\.process)|logging\.unit|adc\.(parser|syntax|security|sch|rcm|ctm)|network\.unit|transfers\.(protocol|tokens))$')
  fi
  cmake -S . -B "$build" "${args[@]}"
  cmake --build "$build" --parallel "$(nproc)" "${targets[@]}"
  ctest --test-dir "$build" "${selection[@]}" --show-only=json-v1 > "$work/selected.json"
  timeout 45m ctest --test-dir "$build" "${selection[@]}" \
    --parallel "$(nproc)" --output-on-failure --timeout 180 \
    --no-tests=error --output-junit "$work/ctest.xml"
  python3 - "$work" "$mode" <<'PY'
import json
import pathlib
import sys
import xml.etree.ElementTree as ET

work = pathlib.Path(sys.argv[1])
mode = sys.argv[2]
names = [test["name"] for test in json.loads((work / "selected.json").read_text())["tests"]]
cases = ET.parse(work / "ctest.xml").getroot().findall(".//testcase")
actual = [case.get("name") for case in cases]
if not names or len(names) != len(set(names)) or sorted(names) != sorted(actual):
    sys.exit("CTest evidence missing, duplicate or incomplete")
if mode == "thread":
    required = {"core.lifecycle", "core.process", "core.shutdown.process", "logging.unit",
                "adc.parser", "adc.syntax", "adc.security", "adc.sch", "adc.rcm", "adc.ctm",
                "network.unit", "transfers.protocol", "transfers.tokens"}
    if set(names) != required:
        sys.exit("TSAN regression selection mismatch")
elif mode == "release":
    required = {"core.lifecycle", "adc.parser", "adc.ncdc", "adcs.ncdc",
                "database.process", "apache2.https", "systemd.sandbox",
                "beta.08.postrollback.state"}
    if len(names) < 250 or not required <= set(names):
        sys.exit("Required Release integration tests missing")
else:
    if len(names) < 150 or not {"core.lifecycle", "adc.parser", "memory.safety"} <= set(names):
        sys.exit("Sanitizer test coverage incomplete")
if any(case.find("failure") is not None or case.find("error") is not None for case in cases):
    sys.exit("CTest reported a failure")
skipped = sorted(case.get("name") for case in cases if case.find("skipped") is not None or
                 case.get("status") in {"notrun", "disabled"})
# The existing Ubuntu-only rollback gate is Stage IV; sanitizer jobs
# deliberately follow the minimal native dependency matrix without Node.
allowed = {"beta.05.stage4.rollback"} if mode == "release" else (
    {"beta.08.postrollback.state", "beta.05.stage4.rollback"} if mode in {"address", "undefined"} else set()
)
if not set(skipped) <= allowed:
    sys.exit(f"Unexpected skipped tests: {skipped}")
result = {"registered": len(names), "passed": len(names) - len(skipped), "skipped": skipped,
          "failed": 0, "live_systemd_qualification": False}
(work / "results.json").write_text(json.dumps(result))
print(json.dumps(result, sort_keys=True))
PY
fi

# Export only structured statistics, never private JUnit/fuzzer logs or keys.
python3 - "$work" "$mode" "$SOURCE_SHA" "$VERSION_ID" "$jobs" <<'PY'
import json
import pathlib
import platform
import sys

work, mode, sha, version, jobs = sys.argv[1:]
summary = json.loads((pathlib.Path(work) / "results.json").read_text())
summary.update({"schema": 1, "source_sha": sha, "guest_os": "debian",
                "guest_version": version, "guest_kernel": platform.release(),
                "architecture": platform.machine(), "virtualization": "kvm",
                "mode": mode, "guest_vcpus": int(jobs), "scope": "stage2-cpp"})
(pathlib.Path.home() / "stage2-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
PY
