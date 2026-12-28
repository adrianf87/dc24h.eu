# Extract only aggregate test counts. Never publish TAP or browser transcripts.
debian_tap_counts() {
  jq -Ren '
    [inputs | capture("^# (?<key>tests|pass|fail|skipped|cancelled|todo) (?<value>[0-9]+)\\s*$")
      | .value |= tonumber] | from_entries
    | if length == 6 and .tests > 0 and .pass > 0 and .fail == 0 and .cancelled == 0
         and .tests == (.pass + .skipped + .todo)
      then . else error("Incomplete Node TAP results") end
  ' "$1"
}

debian_browser_counts() {
  jq -e --argjson allow_skips "$2" '
    .stats | {expected, unexpected, flaky, skipped}
    | if all(.[]; type == "number" and isfinite and . >= 0 and floor == .)
         and .expected > 0 and .unexpected == 0 and .flaky == 0 and ($allow_skips or .skipped == 0)
      then . else error("Incomplete or flaky Playwright results") end
  ' "$1"
}
