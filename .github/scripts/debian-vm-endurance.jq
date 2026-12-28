def metric($name):
  .[$name] | if type == "number" and isfinite and . >= 0 then . else error("Invalid endurance metric: " + $name) end;

def window($profile; $max_p99):
  if {schema, profile, target, requests, success, failure, error_rate, capacity_claim, concurrency,
      configured_rate_per_second} !=
     {schema: 1, profile: $profile, target: "127.0.0.1 only", requests: 32, success: 32, failure: 0,
      error_rate: 0, capacity_claim: false, concurrency: 4, configured_rate_per_second: 8}
  then error("Incorrect endurance workload") else . end
  | metric("p50_ms") as $p50 | metric("p95_ms") as $p95 | metric("p99_ms") as $p99
  | metric("max_ms") as $max | metric("elapsed_seconds") as $elapsed
  | metric("successful_requests_per_second") as $rps
  | if $p50 <= $p95 and $p95 <= $p99 and $p99 <= $max and $p99 <= $max_p99 and $elapsed > 0 and $rps >= 3.2
       and ((($rps - 32 / $elapsed) | fabs) <= ([0.005, 0.01 * ([$rps, 32 / $elapsed] | max)] | max))
       and metric("target_rss_before_kib") > 0 and metric("target_rss_after_kib") > 0
    then {p99: $p99, rps: $rps, before: metric("target_rss_before_kib"),
          after: metric("target_rss_after_kib"), cpu: metric("target_cpu_mean_percent_one_core")}
    else error("Debian endurance policy failed") end;

def summarize($profile; $max_p99):
  if type == "array" and length == 3 then map(window($profile; $max_p99))
  else error("Incomplete endurance windows") end
  | ([0, (map(.after) | max) - (map(.before) | min)] | max) as $growth
  | if $growth <= 32768
    then {windows: 3, requests: 96, failures: 0, observed_max_p99_ms: (map(.p99) | max),
          observed_min_rps: (map(.rps) | min), observed_rss_growth_kib: $growth,
          max_ci_p99_ms: $max_p99, min_ci_rps: 3.2, max_ci_rss_growth_kib: 32768}
    else error("Debian endurance memory-growth limit exceeded") end;

if .schema == 1 and .source_sha == $sha and .os_image == ("debian-" + $version)
   and (.windows | keys) == ["adc", "adcs"]
then {adc: (.windows.adc | summarize("adc"; 200)), adcs: (.windows.adcs | summarize("adcs"; 500))}
else error("Wrong Debian endurance evidence") end
