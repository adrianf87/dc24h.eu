# WebAdmin chat statistics — alpha-0.4.12

Based directly on main `be34e21e3ebad17b3f75cd5277a3dd6023c043d2`, after Chat Logging. This increment consumes the existing `/api/v1/status.chat` fields. Server behavior, counter definitions, wire protocol and API schema remain those described in [Chat Logging](CHAT_LOGGING.md).

## Operator view

Open **Chat** in the monitoring navigation, use the **View all chat statistics** link on Overview, or load `#chat` directly. Browser reload/back/forward retains hash-based navigation. The shared language preference switches all labels and hints between EN/US and Polish; numeric formatting uses `en-US` or `pl-PL`. The mobile menu closes after navigation and supports scrolling on short screens.

The page contains nine values, directly from the validated API snapshot:

| Section | Label | API field | Meaning |
| --- | --- | --- | --- |
| Message attempts | Received attempts | `received` | Eligible decoded public/direct/echo client MSG attempts entering chat handling |
| Message attempts | Public chat | `public_dispatches` | Public dispatches returning a report, including actions |
| Message attempts | Private chat | `private_dispatches` | Direct/echo dispatches returning a report, including self messages |
| Message attempts | Rejected chat | `rejected` | Validation, policy or unavailable target failures before successful dispatch |
| Message attempts | Chat rate limits | `flood_limited` | Anti-Flood refusals, including silent ones |
| Message attempts | Internal errors | `errors` | Attempts interrupted by internal preparation/dispatch errors |
| Recipient queues | Queued copies | `queued` | Recipient output queue acceptances |
| Recipient queues | Unavailable recipients | `unavailable` | Dispatch-report recipients that became unavailable before queueing |
| Recipient queues | Refused copies | `refused` | Recipient queue refusals, including capacity/allocation failures |

The scope text explains that totals start at server startup and reset on restart, and exclude welcomes/system messages. Raw parser failures and transport/security refusals before chat handling are also excluded; see the owner model's precise boundaries in [Chat Logging](CHAT_LOGGING.md). A message can produce multiple recipient copies. Queue acceptance does not mean delivery or client read. A dispatch may have no accepted recipients. The page displays raw totals; it does not manufacture delivery rates, per-second traffic, percentages or transcript data.

Overview retains the existing four-counter summary and now links to the complete view. A shared Metric component preserves the established layout and styles. The dedicated page separates the six attempt counters from three recipient counters, adapts its grid to desktop/tablet/mobile widths, and wraps large values without page overflow. Real zero values remain `0`; unavailable counters use `—`.

## Effective settings

Both Chat views show the decoded byte limit, public and private chat switches, action switch, welcome and MOTD switches, and the per-connection Anti-Flood budgets when the hub reports them. The values come from the same reactor observation as the counters. WebAdmin shows settings as unavailable when a hub response omits `chat_configuration`. [Chat configuration](CHAT_CONFIGURATION.md)

## Refresh, failures and export

Both local WebAdmin and the authenticated Stage IV panel offer manual refresh and five-second automatic refresh on Chat. Turning automatic refresh off leaves manual refresh available. Stage IV's background refresh observes the existing session idle timeout. Each valid snapshot replaces the totals, including lower values or zeros after a server restart.

The bounded API reader and `parseSnapshot` check all nine counters. Missing or invalid counters and failed API requests discard the snapshot. The page shows the connection state, clears the counters to dashes and disables export until a valid response arrives. Live all-zero responses remain connected and exportable. For totals above JavaScript's safe-integer limit, a matching decimal string in the API dashboard section preserves the exact value up to the uint64 maximum. The export stores these large totals as decimal strings.

**Export snapshot** downloads the normalized status, including all nine named `chat` counters, the effective settings when available, and the original receipt time. The export flags paused and stale snapshots as historical. The parser selects the fields permitted in the download and drops chat text, greeting text, recipient details and identities. The local adapter keeps the API socket and token server-side. [WebAdmin](WEBADMIN.md)

## Validation and reproduction

Local verification for **alpha-0.4.12** on 2026-11-11: all **90/90 CTest suites** passed in Debug, including real ncdc ADC/ADCS, disposable MariaDB and Apache HTTPS. WebAdmin typecheck/production build, 4 Node tests, 6 Chromium tests and real C++ API → adapter → React integration passed. Desktop/mobile screenshots were inspected; the chat navigation/export test passed again after the sidebar scrolling adjustment. Metadata, UTF-8, local documentation links, shipped INI and whitespace checks passed. These are local results; Release/ASan/UBSan were not rerun for this UI increment, and remote CI, other browsers/OS combinations and production load are unverified.

The browser suite covers exact values for every counter, locale formatting and maximum safe integer wrapping, Overview links, direct `#chat`, active navigation, reload, mobile menu closure, US/PL copy, refresh, restart-to-zero, unavailable/invalid/missing API data, recovery and export allowlisting. Existing parser/adapter tests retain per-field numeric validation and secret isolation.

Real integration starts C++, logs in two ADC clients, sends BMSG/DMSG/EMSG, then causes missing-target and text-limit rejections. It verifies nonzero backend totals through Unix API → Vite adapter → React, all nine desktop/mobile values and absence of private markers and credentials from API/HTML/logs. The server's existing CTest ncdc ADC/ADCS suites still verify real client compatibility; this UI increment does not add a protocol feature.

```sh
cd webadmin
npm run build
npm test
PLAYWRIGHT_CHROMIUM_EXECUTABLE=/usr/bin/chromium npm run test:e2e
PLAYWRIGHT_CHROMIUM_EXECUTABLE=/usr/bin/chromium npm run test:integration -- ../build-debug/dc24h
```

Omit `PLAYWRIGHT_CHROMIUM_EXECUTABLE` when using Playwright-installed Chromium. See [TESTING.md](TESTING.md) and [CHANGELOG.md](../../CHANGELOG.md) for measured results. Remote CI, other browsers, the full supported OS matrix and production load require separate evidence.
