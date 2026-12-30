#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 5 ]]; then
  echo "Usage: $0 EVIDENCE_DIR OUTPUT_DIR SOURCE_SHA RUN_ID RUN_ATTEMPT" >&2
  exit 2
fi

evidence=$1
output=$2
source_sha=$3
run_id=$4
run_attempt=$5
if [[ ! $source_sha =~ ^[0-9a-f]{40}$ || ! $run_id =~ ^[1-9][0-9]*$ || ! $run_attempt =~ ^[1-9][0-9]*$ ]]; then
  echo 'Invalid Windows Server 2019 source or workflow identity' >&2
  exit 2
fi

reports=(host.json guest.json msvc.xml native.xml)
for file in "${reports[@]}" SHA256SUMS; do
  if [[ ! -f $evidence/$file || -L $evidence/$file || ! -s $evidence/$file ]]; then
    echo "Missing Windows Server 2019 evidence file: $file" >&2
    exit 1
  fi
done

(
  cd -- "$evidence"
  if ! sha256sum -- "${reports[@]}" | cmp -s -- SHA256SUMS -; then
    echo 'Windows Server 2019 evidence manifest does not match the reports' >&2
    exit 1
  fi
)

identity=(--arg sha "$source_sha" --arg run "$run_id" --arg attempt "$run_attempt")
iso_sha256=$(jq -er '.windows_server_2019.iso.sha256 | select(test("^[0-9a-f]{64}\\z"))' \
  "$(dirname -- "$0")/../windows-vm-downloads.json")
if ! jq -es "${identity[@]}" --arg iso "$iso_sha256" '
  length == 1 and (.[0] |
    .schema == 1 and .source_sha == $sha and .run_id == $run and .run_attempt == $attempt
    and .host_image == "ubuntu-24.04" and .accelerator == "kvm" and .iso_sha256 == $iso)
' "$evidence/host.json" >/dev/null; then
  echo 'Windows Server 2019 host evidence has unexpected identity, virtualization or install media' >&2
  exit 1
fi
if ! jq -es "${identity[@]}" '
  length == 1 and (.[0] |
    .schema == 1 and .source_sha == $sha and .run_id == $run and .run_attempt == $attempt
    and .architecture == "X64" and .build == "17763" and .product_type == 3
    and (.caption | type == "string" and test("^Microsoft Windows Server 2019\\b"))
    and .build95_sha == "d3321c731d1e1ae204a3b117bd0c3b41ac806b15"
    and .build95_fixture_guest_build == .build
    and (.package_sha256 | type == "string" and test("^[0-9a-f]{64}\\z"))
    and .checks == {portable_msvc: "success", web_build: "success", web_contracts: "success",
      web_browser: "success", native_db: "success", native_no_db: "success",
      build95_package: "success", windows_native: "success"})
' "$evidence/guest.json" >/dev/null; then
  echo 'Windows Server 2019 guest evidence has unexpected identity or incomplete checks' >&2
  exit 1
fi

python3 - "$evidence" <<'PY'
from pathlib import Path
import sys
from xml.etree import ElementTree

evidence = Path(sys.argv[1])
portable = {"security.unit", "security.negotiation"}
native = portable | {"adc.identity", "adc.authentication", "logging.windows", "maxmind.platform"}

for filename, expected in (("msvc.xml", portable), ("native.xml", native)):
    try:
        suite = ElementTree.parse(evidence / filename).getroot()
    except (OSError, ElementTree.ParseError) as error:
        sys.exit(f"Invalid CTest evidence {filename}: {error}")
    cases = suite.findall("testcase")
    if (suite.tag != "testsuite" or suite.get("tests") != str(len(expected))
        or any(suite.get(result) != "0" for result in ("failures", "disabled", "skipped"))
        or len(cases) != len(expected) or {case.get("name") for case in cases} != expected
        or any(case.get("status") != "run" or any(child.tag in ("failure", "error", "skipped")
               for child in case) for case in cases)):
        sys.exit(f"Failed or incomplete CTest evidence: {filename}")
PY

mkdir -- "$output"
jq -n --slurpfile host "$evidence/host.json" --slurpfile guest "$evidence/guest.json" \
  --rawfile manifest "$evidence/SHA256SUMS" '
  $host[0] as $h | $guest[0] as $g |
  {schema: 1, source_sha: $h.source_sha, run_id: $h.run_id, run_attempt: $h.run_attempt,
   host: {image: $h.host_image, accelerator: $h.accelerator, iso_sha256: $h.iso_sha256},
   guest: {caption: $g.caption, build: $g.build, architecture: $g.architecture, product_type: $g.product_type},
   build95_sha: $g.build95_sha, build95_fixture_guest_build: $g.build95_fixture_guest_build,
   package_sha256: $g.package_sha256, checks: $g.checks,
   evidence_sha256: ($manifest | split("\n") | map(select(length > 0) | split("  ") |
     {key: .[1], value: .[0]}) | from_entries)}
' > "$output/qualification.json"
(
  cd -- "$output"
  sha256sum -- qualification.json > SHA256SUMS
)
echo "Windows Server 2019 QEMU/KVM qualification passed for $source_sha (run $run_id, attempt $run_attempt)"
