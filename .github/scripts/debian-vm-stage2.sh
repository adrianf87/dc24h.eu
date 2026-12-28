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
test "$ID" = debian
test "$VERSION_ID" = "$expected_version"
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
common=(build-essential jq pkg-config libutf8proc-dev libgcrypt20-dev libcurl4-openssl-dev
  libmaxminddb-dev libarchive-dev zlib1g-dev libmariadb-dev libexpat1-dev libzip-dev openssl)
compiler=c++
if [[ "$expected_version" == 11 ]]; then
  compiler=clang++-19
else
  common+=(cmake libssl-dev nlohmann-json3-dev)
fi
extra=()
case "$mode" in
  release)
    extra=(mariadb-server apache2 libsqlite3-dev msmtp certbot pebble iproute2)
    if [[ "$expected_version" == 11 ]]; then
      extra+=(libglib2.0-dev libgnutls28-dev libncursesw5-dev libbz2-dev)
    else
      extra+=(ncdc)
    fi
    ;;
  fuzz)
    if [[ "$expected_version" != 11 ]]; then
      extra=(clang libclang-rt-dev)
      compiler=clang++
    fi
    ;;
esac
bash .github/scripts/install-ci-deps.sh "${common[@]}" "${extra[@]}"
printf 'Stage II mode=%s Debian=%s SHA=%s jobs=%s\n' "$mode" "$VERSION_ID" "$SOURCE_SHA" "$jobs"
"$compiler" --version
cmake --version
openssl version

if [[ "$mode" == release ]]; then
  if [[ "$expected_version" == 11 ]]; then
    # Bullseye has no ncdc binary package. Build the client used by the
    # protocol fixtures from its pinned upstream release.
    mkdir "$work/ncdc"
    (
      cd "$work/ncdc"
      curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
        --retry 2 --connect-timeout 20 --max-time 120 \
        https://dev.yorhel.nl/download/ncdc-1.23.1.tar.gz -o ncdc.tar.gz
      printf '%s  ncdc.tar.gz\n' 95881214077a5b3c24fbbaf020ada0d084ee3b596a7c3cc1e0e68aaac4c9b5e6 \
        | sha256sum --check --strict
      tar -xzf ncdc.tar.gz --strip-components=1
      ./configure --prefix="$HOME/stage2-tools"
      make -j"$jobs"
      make install
    )
    export PATH="$HOME/stage2-tools/bin:$PATH"
  fi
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
    "-DCMAKE_CXX_COMPILER=$compiler" -DBUILD_TESTING=OFF -DDC24H_ENABLE_LIBFUZZER=ON
  cmake --build "$build" --parallel "$(nproc)" \
    --target adc_parser_fuzzer adc_fragment_fuzzer api_http_fuzzer
  # Match the existing bounded smoke profiles without falsely attributing
  # results to the Ubuntu-only beta08 evidence reporter.
  shopt -s nullglob dotglob
  while read -r profile binary corpus limit; do
    seeds=("$build/$corpus/"*)
    (( ${#seeds[@]} >= 1 && ${#seeds[@]} <= 16 ))
    sandbox="$work/$profile"
    mkdir -p "$sandbox/corpus"
    for seed in "${seeds[@]}"; do
      [[ -f "$seed" && ! -L "$seed" ]]
      size=$(stat -c '%s' "$seed")
      (( size >= 1 && size <= limit ))
      cp -- "$seed" "$sandbox/corpus/"
    done
    log="$sandbox/private.log"
    start=$SECONDS
    (
      cd "$sandbox"
      timeout --kill-after=5s 180s prlimit --fsize=1048576 -- "$build/$binary" \
        -runs=1024 -seed=424242 "-max_len=$limit" -timeout=5 -rss_limit_mb=512 \
        "-artifact_prefix=$sandbox/" "$sandbox/corpus"
    ) </dev/null > "$log" 2>&1 || { echo "Fuzzer failed: $profile" >&2; exit 1; }
    test "$(stat -c '%s' "$log")" -lt 1048576
    runs=$(awk '$1 ~ /^#[0-9]+$/ && $2 == "DONE" {last = substr($1, 2)} END {print last}' "$log")
    [[ "$runs" =~ ^[0-9]+$ ]] && (( runs >= 1024 )) || { echo "Incomplete fuzzer runs: $profile" >&2; exit 1; }
    jq -n --arg profile "$profile" --argjson limit "$limit" --argjson runs "$runs" \
      --argjson elapsed "$((SECONDS - start))" '
      {profile: $profile, seed: 424242, runs: $runs, input_max_bytes: $limit, rss_limit_mib: 512, seconds: $elapsed}
    ' > "$sandbox/summary.json"
    printf '%s: %s runs PASS\n' "$profile" "$runs"
  done <<'PROFILES'
adc_parser adc_parser_fuzzer adc-corpus 32768
adc_fragments adc_fragment_fuzzer adc_fragments-corpus 32768
api_http api_http_fuzzer api-http-corpus 4096
PROFILES
  jq -s '{fuzz: .}' "$work"/{adc_parser,adc_fragments,api_http}/summary.json > "$work/results.json"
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
    targets=(--target dc24h core_tests process_tests shutdown_process_tests api_test_client logging_tests beta_evidence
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
  "$build/beta_evidence" ci-ctest-selection --junit "$work/ctest.xml" \
    --selection "$work/selected.json" --output "$work/results.json"
  jq -e --arg mode "$mode" --slurpfile selection "$work/selected.json" '
    [$selection[0].tests[].name] as $names
    | if $mode == "thread" then
        .registered == 13 and .skipped == []
      elif $mode == "release" then
        .registered >= 250 and (.skipped - ["beta.05.stage4.rollback"] == [])
        and (["core.lifecycle", "adc.parser", "adc.ncdc", "adcs.ncdc", "database.process",
              "apache2.https", "systemd.sandbox", "beta.08.postrollback.state"] - $names == [])
      else
        .registered >= 150 and (.skipped - ["beta.08.postrollback.state", "beta.05.stage4.rollback"] == [])
        and (["core.lifecycle", "adc.parser", "memory.safety"] - $names == [])
      end
  ' "$work/results.json" >/dev/null
fi

# Export only structured statistics, never private JUnit/fuzzer logs or keys.
jq --arg sha "$SOURCE_SHA" --arg version "$VERSION_ID" --arg mode "$mode" \
  --arg kernel "$(uname -r)" --arg architecture "$(uname -m)" --argjson jobs "$jobs" '
  . + {schema: 1, source_sha: $sha, guest_os: "debian", guest_version: $version, guest_kernel: $kernel,
       architecture: $architecture, virtualization: "kvm", mode: $mode, guest_vcpus: $jobs, scope: "stage2-cpp"}
' "$work/results.json" > "$HOME/stage2-summary.json"
