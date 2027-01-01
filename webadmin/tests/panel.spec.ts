import { TRANSFER_COUNTERS } from "../src/lib/transfer-status";
import { MODERATION_RULES } from "../src/lib/moderation";
import { ROLE_KEYS } from "../src/lib/roles";
import { dashboardSnapshot, searchSnapshot, transferConfiguration } from "./fixtures";
import { configuration } from "./configuration-fixture";
import { rolePolicy } from "./roles-fixture";
import { expect, test } from "@playwright/test";
import { readFile } from "node:fs/promises";
import { execFileSync } from "node:child_process";
const transferSnapshot = { statistics: Object.fromEntries(TRANSFER_COUNTERS.map((key, i) => [key, i + 1])) };
const data = {
  api_version: "v1",
  server: {
    product_id: "dc24h",
    name: "dc24h.eu",
    version: "0.9.20-rc.2+build.96",
    core_running: true,
    uptime_seconds: 3661,
  },
  network: {
    active_connections: 7,
    accepted_connections: 48,
    adc_frames: 144,
    adcs_handshakes: 3,
    security_rejected: 2,
    security_closed: 1,
    rejected_connections: 5,
    closed_connections: 41,
    received_bytes: 4096,
    sent_bytes: 8192,
    peak_connections: 9,
  },
  users: { online: 4, peak_online: 6, successful_logins: 23 },
  chat: { received: 12, public_dispatches: 5, private_dispatches: 3, rejected: 2, flood_limited: 1, errors: 1, queued: 21, unavailable: 0, refused: 0 },
  database: { enabled: false },
};
test("unconfigured panel stays honest, readable and bilingual with working navigation", async ({
  page,
}) => {
  await page.goto("/");
  await expect(page).toHaveTitle("dc24h.eu · WebAdmin");
  await expect(page.getByText("dc24h.eu", { exact: true }).first()).toBeVisible();
  const documentationLinks = page.locator("a.documentation, .connection-banner a, footer a");
  await expect(documentationLinks).toHaveCount(3);
  const revision = execFileSync("git", ["rev-parse", "HEAD"], { encoding: "utf8" }).trim();
  const english = `https://github.com/adrianf87/dc24h.eu/blob/${revision}/doc/us/WEBADMIN.md`;
  for (const link of await documentationLinks.all()) await expect(link).toHaveAttribute("href", english);
  await expect(
    page.getByRole("heading", { name: "Configure the local API." }),
  ).toBeVisible();
  await expect(
    page.getByText("No observations yet", { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Export snapshot" }),
  ).toBeDisabled();
  await expect(page.getByRole("link", {name:"Configuration",exact:true})).toHaveAttribute("href", "#configuration");
  const nav = page.getByRole("navigation", { name: "WebAdmin navigation" });
  await expect(nav.getByRole("region", { name: "Settings" }).getByRole("link", { name: "Configuration" })).toBeVisible();
  await expect(nav.getByRole("region", { name: "Moderation" }).getByRole("link", { name: "Bans", exact: true })).toBeVisible();
  await page.getByRole("switch").click();
  await expect(page.getByRole("switch")).not.toBeChecked();
  await page.getByRole("combobox").selectOption("pl");
  for (const link of await documentationLinks.all()) {
    await expect(link).toHaveAttribute("href", english.replace("/doc/us/", "/doc/pl/"));
  }
  await expect(
    page.getByRole("heading", { name: "Przegląd huba" }),
  ).toBeVisible();
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("lang", "pl");
  await page.getByRole("link", { name: "Baza danych", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Stan bazy danych" }),
  ).toBeVisible();
  await page.getByRole("combobox").selectOption("us");
  await page.getByRole("link", { name: "Security", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Security overview" }),
  ).toBeVisible();
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBe(true);
});

test("the Windows monitoring panel offers the views backed by the status bridge", async ({ page }) => {
  await page.route(/\/$/, async route => {
    const response = await route.fetch();
    const html = await response.text();
    await route.fulfill({ response, body: html.replace('data-webadmin-mode="local-admin"', 'data-webadmin-mode="windows-read-only"') });
  });
  const { dashboard, kick, mute } = dashboardSnapshot;
  const policy = rolePolicy();
  const operations = policy.operations.map(operation => ({ ...operation,
    implemented: ["hub.use", "users.kick", "users.mute"].some(key => key === operation.key),
  }));
  await page.route("**/admin-api/v1/status", route => route.fulfill({ json: {
    ...data, dashboard, search: searchSnapshot, transfers: { ...transferSnapshot, configuration: transferConfiguration }, kick, mute,
    user_capacity: {
      sessions: { maximum: 12, reserved: 6, available: 6 },
      global: { maximum: 8, reserved: 5, available: 3 },
      roles: Object.fromEntries(ROLE_KEYS.map(role => [role, { maximum: 8, reserved: role === "guest" ? 5 : 0, available: 3 }])),
      transports: { adc: 4, adcs: 2 },
      negotiation: {
        pending_logins: { maximum: 5, reserved: 1, available: 4 },
        tls_handshakes: { maximum: 4, reserved: 1, available: 3 },
      },
      admission: { paused: "resources", descriptor_pauses: "0", resource_pauses: "3" },
    },
    configuration: { ...configuration, database: { ...configuration.database, transport: "tcp" },
      roles: { ...policy, operations }, moderation: MODERATION_RULES },
  } }));
  await page.route("**/admin-api/v1/health", route => route.fulfill({ json: { status: "ok" } }));
  await page.route("**/admin-api/v1/users", route => route.fulfill({ json: {
    schema: 1, truncated: false, users: [{
      session: "3", sid: "ABCD", nickname: "WindowsGuest", transport: "adcs", role: "guest",
      public_muted: false, private_muted: true,
    }],
  } }));
  await page.goto("/#users");
  await expect(page.getByText("API connected", { exact: true })).toBeVisible();
  await expect(page.getByTestId("hub-user-row")).toContainText("WindowsGuest");
  await expect(page.getByRole("link", { name: "Open bans", exact: true })).toHaveCount(0);
  const nav = page.getByRole("navigation", { name: "WebAdmin navigation" });
  await expect(nav.getByRole("link")).toHaveCount(14);
  await expect(nav.getByRole("link", { name: "Users", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(nav.getByRole("link", { name: "Accounts", exact: true })).toHaveCount(0);
  await nav.getByRole("link", { name: "Search", exact: true }).click();
  await expect(page.getByTestId("search-query-statistics").locator(".metric-value").first()).toHaveText("1");
  await nav.getByRole("link", { name: "Connections", exact: true }).click();
  await expect(page.getByTestId("transfer-ctm").locator(".metric-value").first()).toHaveText("1");
  await expect(page.getByRole("heading", { name: "Effective transfer configuration" })).toBeVisible();
  await nav.getByRole("link", { name: "Kick", exact: true }).click();
  await expect(page.getByTestId("kick-statistics").locator("dd")).toHaveCount(5);
  await nav.getByRole("link", { name: "Mute", exact: true }).click();
  await expect(page.getByTestId("mute-statistics").locator("dd").nth(1)).toHaveText("7");
  await nav.getByRole("link", { name: "Dashboard", exact: true }).click();
  await expect(page.getByTestId("dashboard-users").locator(".metric-value").first()).toHaveText("4");
  await expect(page.getByTestId("dashboard-users").getByRole("article").filter({ hasText: "Reserved user slots" }))
    .toContainText("5 / 8");
  await expect(page.getByTestId("dashboard-users").getByRole("article").filter({ hasText: "Reserved session slots" }))
    .toContainText(/6 \/ 12.*ADC 4.*ADCS 2/);
  await expect(page.getByTestId("dashboard-users").getByRole("article").filter({ hasText: "Pending logins" }))
    .toContainText("1 / 5");
  await expect(page.getByTestId("dashboard-users").getByRole("article").filter({ hasText: "TLS handshakes in progress" }))
    .toContainText("1 / 4");
  await expect(page.getByText("System resource exhaustion paused new connections.", { exact: true })).toBeVisible();
  await expect(page.getByTestId("dashboard-network").getByRole("article").filter({
    hasText: "Pauses due to other system resources",
  })).toContainText("3");
  await expect(page.getByText("File descriptor limit", { exact: true })).toHaveCount(0);
  await nav.getByRole("link", { name: "Configuration", exact: true }).click();
  await expect(page.getByTestId("startup-configuration")).toContainText("TCP connection");
  await expect(page.getByRole("heading", { name: "Maintenance configuration editor" })).toHaveCount(0);
  await nav.getByRole("link", { name: "Roles", exact: true }).click();
  await expect(page.getByTestId("role-policy").locator('[data-permission="accounts.manage"]')).toContainText("Reserved policy");
  await nav.getByRole("link", { name: "Moderation", exact: true }).click();
  await expect(page.getByTestId("moderation-rules").locator("tbody tr")).toHaveCount(3);
  await expect(page.getByRole("link", { name: "Documentation" }).first()).toHaveAttribute("href", /\/doc\/us\/WINDOWS\.md$/);
  await nav.getByRole("link", { name: "API status", exact: true }).click();
  await expect(page.getByText("API is responding", { exact: true })).toBeVisible();
  await page.getByRole("combobox").selectOption("pl");
  await expect(page.locator("a.documentation")).toHaveAttribute("href", /\/doc\/pl\/WINDOWS\.md$/);
});

test("the API status page refreshes the health probe without treating invalid data as live", async ({ page }) => {
  let health = "ok";
  await page.route("**/admin-api/v1/health", route => route.fulfill({ json: { status: health } }));
  await page.route("**/admin-api/v1/status", route => route.fulfill({ json: data }));
  await page.goto("/#api");
  await expect(page.getByRole("link", { name: "API status", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(page.getByText("API is responding", { exact: true })).toBeVisible();
  await expect(page.getByText("v1", { exact: true })).toBeVisible();
  health = "unknown";
  await page.getByRole("button", { name: "Check API health" }).click();
  await expect(page.getByText("API health is unavailable", { exact: true })).toBeVisible();
});
test("renders real API-shaped values, exports a safe snapshot and clears unavailable data", async ({
  page,
}) => {
  let online = true;
  await page.route("**/admin-api/v1/status", (route) =>
    route.fulfill(
      online
        ? { json: data }
        : { status: 502, json: { error: "api_unavailable" } },
    ),
  );
  await page.goto("/");
  await expect(page.getByText("API connected", { exact: true })).toBeVisible();
  await expect(page.locator(".metric-value").first()).toHaveText("7");
  await expect(page.locator(".metric-value").nth(1)).toHaveText("144");
  await expect(page.getByText("1h 1m", { exact: true })).toBeVisible();
  await expect(page.getByTestId("user-statistics").locator(".metric-value")).toHaveText(["4", "6", "23", "41"]);
  await expect(page.getByTestId("chat-statistics").locator(".metric-value")).toHaveText(["5", "3", "2", "1"]);
  await page.getByRole("combobox").selectOption("pl");
  await expect(page.getByText("Użytkownicy online", { exact: true })).toBeVisible();
  await expect(page.getByTestId("chat-statistics").getByText("Czat prywatny", { exact: true })).toBeVisible();
  await page.getByRole("combobox").selectOption("us");
  await page.getByRole("switch").click();
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export snapshot" }).click();
  expect((await download).suggestedFilename()).toBe("dc24h-snapshot.json");
  await page.getByRole("link", { name: "Database", exact: true }).click();
  await expect(page.getByText("Disabled", { exact: true })).toBeVisible();
  await page.getByRole("link", { name: "Connections", exact: true }).click();
  await expect(page.locator(".metric-value").nth(1)).toHaveText("48");
  await expect(page.getByTestId("connection-statistics").locator(".metric-value")).toHaveText(["9", "5", "4,096", "8,192"]);
  online = false;
  await page.getByRole("button", { name: "Refresh now" }).click();
  await expect(
    page.getByText("Connection lost", { exact: true }),
  ).toBeVisible();
  await expect(page.locator(".metric-value").first()).toHaveText("—");
  await expect(page.getByTestId("connection-statistics").locator(".metric-value")).toHaveText(["—", "—", "—", "—"]);
  await expect(
    page.getByRole("button", { name: "Export snapshot" }),
  ).toBeDisabled();
});
test("MariaDB panel reports reachability with the startup setting enabled", async ({ page }) => {
  let reachable: boolean | undefined;
  let checked_unix_ms: number | undefined;
  await page.route("**/admin-api/v1/status", route => route.fulfill({ json: {
    ...data, database: { enabled: true, reachable, checked_unix_ms },
  } }));
  await page.goto("/#database");
  const card = page.locator(".database-card");
  await expect(card.getByText("Enabled", { exact: true })).toBeVisible();
  await expect(card.getByRole("status")).toHaveText("The hub has reported no MariaDB reachability result.");
  reachable = false;
  await page.getByRole("button", { name: "Refresh now", exact: true }).click();
  await expect(card.getByRole("status")).toHaveText("The hub could not reach MariaDB on its last check.");
  await expect(card.getByText("Enabled", { exact: true })).toBeVisible();
  await expect(card.locator("time")).toHaveCount(0);
  reachable = true;
  checked_unix_ms = Date.parse("2026-12-29T19:00:00.000Z");
  await page.getByRole("button", { name: "Refresh now", exact: true }).click();
  await expect(card.getByText("Last MariaDB check", { exact: false })).toBeVisible();
  await page.getByRole("combobox").selectOption("pl");
  await expect(card.getByRole("status")).toHaveText("Hub połączył się z MariaDB przy ostatnim sprawdzeniu.");
  await expect(card.getByText("Ostatnie sprawdzenie MariaDB", { exact: false })).toBeVisible();
  await expect(card.locator("time")).toHaveAttribute("datetime", "2026-12-29T19:00:00.000Z");
});

test("MariaDB can be reachable while scheduled bans or account refresh fails", async ({ page }) => {
  const checked = Date.parse("2026-12-29T19:00:00.000Z");
  const previous = Date.parse("2026-12-29T18:59:30.000Z");
  let schedulerObserved = false;
  let blockedSince: number | undefined;
  await page.route("**/admin-api/v1/status", route => route.fulfill({ json: {
    ...data, database: {
      enabled: true, reachable: true, checked_unix_ms: checked, ban_scheduler_blocked_since_unix_ms: blockedSince,
      ban_scheduler_blocked_for_ms: blockedSince === undefined ? undefined : 31_000,
      account_refresh: { healthy: schedulerObserved, checked_unix_ms: checked },
      ...(schedulerObserved ? { ban_scheduler: {
        healthy: false, checked_unix_ms: checked, last_success_unix_ms: previous,
      } } : {}),
    },
  } }));
  await page.goto("/#database");
  const card = page.locator(".database-card");
  const accounts = card.getByRole("region", { name: "Account refresh" });
  const scheduler = card.getByRole("region", { name: "Scheduled bans" });
  await expect(card.getByRole("status")).toHaveText("The hub reached MariaDB on its last check.");
  await expect(accounts.getByText("Failed", { exact: true })).toBeVisible();
  await expect(accounts.getByText("No success reported")).toBeVisible();
  await expect(scheduler).toHaveCount(0);

  blockedSince = previous;
  await page.getByRole("button", { name: "Refresh now", exact: true }).click();
  await expect(scheduler.getByText("Waiting for the moderation lock")).toBeVisible();
  await expect(scheduler.getByText("31s", { exact: true })).toBeVisible();
  await expect(scheduler.locator("time")).toHaveAttribute("datetime", new Date(previous).toISOString());
  await expect(scheduler.getByText("No success reported")).toBeVisible();

  blockedSince = undefined;
  schedulerObserved = true;
  await page.getByRole("button", { name: "Refresh now", exact: true }).click();
  await expect(accounts.getByText("Succeeded", { exact: true })).toBeVisible();
  await expect(accounts.locator("time").last()).toHaveAttribute("datetime", new Date(checked).toISOString());
  await expect(scheduler.getByText("Failed", { exact: true })).toBeVisible();
  await expect(scheduler.locator("time").last()).toHaveAttribute("datetime", new Date(previous).toISOString());

  await page.getByRole("combobox").selectOption("pl");
  await expect(card.getByRole("region", { name: "Zaplanowane bany" }).getByText("Niepowodzenie")).toBeVisible();
  await expect(card.getByRole("region", { name: "Odświeżanie kont" }).getByText("Ostatnie powodzenie")).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test("rejects malformed snapshots and supports mobile navigation without overflow", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.route("**/admin-api/v1/status", (route) =>
    route.fulfill({
      json: { ...data, network: { ...data.network, active_connections: -1 } },
    }),
  );
  await page.goto("/");
  await expect(
    page.getByRole("heading", { name: "The API returned an invalid status response." }),
  ).toBeVisible();
  const menu = page.getByRole("button", { name: "Open navigation" });
  await menu.click();
  await expect(page.getByRole("button", { name: "Close navigation" })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(menu).toBeFocused();
  await expect(menu).toHaveAttribute("aria-expanded", "false");
  await menu.click();
  await page.getByRole("link", { name: "Database", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Database status" }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Open navigation" }),
  ).toHaveAttribute("aria-expanded", "false");
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBe(true);
});


test("chat page shows every counter, exports allowlisted data and supports mobile Polish navigation", async ({ page }, testInfo) => {
  const chat = { received: 12345, public_dispatches: 5000, private_dispatches: 6000,
    rejected: 1000, flood_limited: 300, errors: 45, queued: 9007199254740991,
    unavailable: 2, refused: 7 };
  await page.route("**/admin-api/v1/status", route => route.fulfill({ json: {
    ...data, chat: { ...chat, text: "WebChatSecret", recipient: "WebChatSecret" },
  } }));
  await page.goto("/");
  await page.getByRole("link", { name: "View all chat statistics", exact: true }).click();
  await expect(page).toHaveURL(/#chat$/);
  await expect(page.getByRole("link", { name: "Chat", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(page.getByRole("heading", { name: "Chat statistics", exact: true })).toBeVisible();
  await expect(page.getByTestId("chat-message-statistics").locator(".metric-value"))
    .toHaveText(["12,345", "5,000", "6,000", "1,000", "300", "45"]);
  await expect(page.getByTestId("chat-queue-statistics").locator(".metric-value"))
    .toHaveText(["9,007,199,254,740,991", "2", "7"]);
  await expect(page.getByText(/A queued copy does not confirm delivery/)).toBeVisible();
  await expect(page.getByText("WebChatSecret")).toHaveCount(0);
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export snapshot", exact: true }).click();
  const saved = await download;
  const exported = JSON.parse(await readFile((await saved.path())!, "utf8"));
  expect(exported.chat).toEqual(chat);
  expect(JSON.stringify(exported)).not.toContain("WebChatSecret");
  await page.screenshot({ path: testInfo.outputPath("chat-desktop.png"), fullPage: true });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("combobox").selectOption("pl");
  await expect(page.getByRole("heading", { name: "Statystyki czatu", exact: true })).toBeVisible();
  await expect(page.getByTestId("chat-message-statistics").locator(".metric-value").first())
    .toHaveText(new Intl.NumberFormat("pl-PL").format(chat.received));
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.reload();
  await expect(page.getByRole("heading", { name: "Statystyki czatu", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Otwórz nawigację", exact: true }).click();
  await page.getByRole("link", { name: "Przegląd", exact: true }).click();
  await page.getByRole("button", { name: "Otwórz nawigację", exact: true }).click();
  await page.getByRole("link", { name: "Czat", exact: true }).click();
  await expect(page.getByRole("button", { name: "Otwórz nawigację", exact: true })).toHaveAttribute("aria-expanded", "false");
  await expect(page.locator(".sidebar")).toBeHidden();
  await page.screenshot({ path: testInfo.outputPath("chat-mobile-pl.png"), fullPage: true });
});

test("chat counters refresh, reset on server restart and clear on unavailable or malformed API", async ({ page }) => {
  let current: unknown = data;
  let status = 200;
  await page.route("**/admin-api/v1/status", route => route.fulfill({ status, json: current }));
  await page.goto("/#chat");
  const values = page.getByTestId("chat-details").locator(".metric-value");
  await expect(values).toHaveText(["12", "5", "3", "2", "1", "1", "21", "0", "0"]);
  await page.getByRole("switch").click();
  await expect(page.getByRole("switch")).not.toBeChecked();
  const zero = Object.fromEntries(Object.keys(data.chat).map(key => [key, 0]));
  current = { ...data, server: { ...data.server, uptime_seconds: 1 }, chat: zero };
  await page.getByRole("button", { name: "Refresh now", exact: true }).click();
  await expect(values).toHaveText(Array(9).fill("0"));
  for (const [nextStatus, nextValue] of [
    [502, { error: "api_unavailable" }],
    [200, { ...data, chat: { ...data.chat, received: -1 } }],
    [200, { ...data, chat: undefined }],
  ] as const) {
    status = nextStatus; current = nextValue;
    await page.getByRole("button", { name: "Refresh now", exact: true }).click();
    await expect(page.getByText(nextStatus === 200 ? "Invalid API response" : "Connection lost", { exact: true })).toBeVisible();
    await expect(values).toHaveText(Array(9).fill("—"));
    await expect(page.getByRole("button", { name: "Export snapshot", exact: true })).toBeDisabled();
  }
  current = data; status = 200;
  await page.getByRole("button", { name: "Refresh now", exact: true }).click();
  await expect(values).toHaveText(["12", "5", "3", "2", "1", "1", "21", "0", "0"]);
  await expect(page.getByRole("button", { name: "Export snapshot", exact: true })).toBeEnabled();
});

test("unconfigured chat page displays unavailable counters and retains navigation", async ({ page }) => {
  await page.route("**/admin-api/v1/status", route => route.fulfill({ status: 503, json: { error: "api_unconfigured" } }));
  await page.goto("/#chat");
  await expect(page.getByText("API not configured", { exact: true })).toBeVisible();
  await expect(page.getByTestId("chat-details").locator(".metric-value")).toHaveText(Array(9).fill("—"));
  await expect(page.getByRole("button", { name: "Export snapshot", exact: true })).toBeDisabled();
  await page.getByRole("link", { name: "Overview", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Hub overview", exact: true })).toBeVisible();
});

test("search statistics and effective configuration are bilingual and safe to export", async ({ page }, testInfo) => {
  const exactQueued = "18446744073709551615";
  await page.route("**/admin-api/v1/status", route => route.fulfill({ json: { ...data,
    search: { ...searchSnapshot, token: "SearchPrivate",
      statistics: { ...searchSnapshot.statistics, query_queued: Number(exactQueued) },
      statistics_exact: { query_queued: exactQueued },
      configuration: { ...searchSnapshot.configuration, password: "SearchPrivate" } } } }));
  await page.goto("/#search");
  await expect(page.getByRole("heading", { name: "Search monitoring", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Search", exact: true })).toHaveAttribute("aria-current", "page");
  const queryValues = page.getByTestId("search-query-statistics").locator(".metric-value");
  const queries = Array.from({ length: 10 }, (_, i) => String(i + 1));
  queries[6] = new Intl.NumberFormat("en-US").format(BigInt(exactQueued));
  await expect(queryValues).toHaveText(queries);
  await expect(page.getByTestId("search-result-statistics").locator(".metric-value")).toHaveText(Array.from({ length: 9 }, (_, i) => String(i + 11)));
  await expect(page.locator('[data-setting="max_active_per_user"]')).toHaveText("8");
  await expect(page.getByText(/Direct client UDP is outside/)).toBeVisible();
  await expect(page.getByTestId("search-configuration").locator("input,button,select")).toHaveCount(0);
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export snapshot", exact: true }).click();
  const exported = JSON.parse(await readFile((await (await download).path())!, "utf8"));
  expect(exported.search).toEqual({ ...searchSnapshot, statistics: { ...searchSnapshot.statistics, query_queued: exactQueued } });
  expect(JSON.stringify(exported)).not.toContain("SearchPrivate");
  await page.screenshot({ path: testInfo.outputPath("search-desktop.png"), fullPage: true });
  await page.setViewportSize({ width: 320, height: 844 });
  await page.getByRole("combobox").selectOption("pl");
  await expect(page.getByRole("heading", { name: "Monitoring wyszukiwań", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Efektywna konfiguracja", exact: true })).toBeVisible();
  await expect(queryValues.nth(6)).toHaveText(new Intl.NumberFormat("pl-PL").format(BigInt(exactQueued)));
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.screenshot({ path: testInfo.outputPath("search-mobile-pl.png"), fullPage: true });
});
test("search refresh handles restart, old APIs and invalid data honestly", async ({ page }) => {
  let current: unknown = { ...data, search: searchSnapshot };
  await page.route("**/admin-api/v1/status", route => route.fulfill({ json: current }));
  await page.goto("/#search");
  const values = page.getByTestId("search-details").locator(".metric-value");
  await expect(values).toHaveCount(20); await expect(values.first()).toHaveText("1");
  await page.getByRole("switch").click();
  const zero = Object.fromEntries(Object.keys(searchSnapshot.statistics).map(key => [key, 0]));
  current = { ...data, server: { ...data.server, uptime_seconds: 1 }, search: { statistics: zero, configuration: { ...searchSnapshot.configuration, query_rate: 3 } } };
  await page.getByRole("button", { name: "Refresh now", exact: true }).click();
  await expect(values).toHaveText(Array(20).fill("0")); await expect(page.locator('[data-setting="query_rate"]')).toHaveText("3");
  current = data;
  await page.getByRole("button", { name: "Refresh now", exact: true }).click();
  await expect(values).toHaveText(Array(20).fill("—")); await expect(page.getByText(/Search information is unavailable/)).toBeVisible();
  current = { ...data, search: { ...searchSnapshot, statistics: { ...searchSnapshot.statistics, queries_received: -1 } } };
  await page.getByRole("button", { name: "Refresh now", exact: true }).click();
  await expect(page.getByText("Invalid API response", { exact: true })).toBeVisible();
  await expect(values).toHaveText(Array(20).fill("—")); await expect(page.locator('[data-setting="query_rate"]')).toHaveText("—");
});

test("search monitoring samples real poll deltas, pauses, clears locally and keeps export cumulative", async ({ page }, testInfo) => {
  await page.clock.install({ time: new Date("2026-11-13T12:00:00Z") });
  await page.clock.pauseAt(new Date("2026-11-13T12:00:01Z"));
  let current = { ...data, search: structuredClone(searchSnapshot) };
  let requests = 0;
  await page.route("**/admin-api/v1/status", route => { requests++; return route.fulfill({ json: current }); });
  await page.goto("/#search");
  await expect(page.getByText("API connected", { exact: true })).toBeVisible();
  const rates = page.getByTestId("search-rates").locator(".metric-value");
  await expect(rates).toHaveText(["—", "—", "—", "—"]);
  await expect(page.getByText("Waiting for two observations", { exact: true })).toHaveCount(2);
  current.search.statistics.queries_received += 10;
  current.search.statistics.results_received += 20;
  current.search.statistics.queries_rejected += 5;
  current.search.statistics.query_queued += 5;
  current.search.statistics.result_queued += 10;
  await page.clock.runFor(5000);
  await expect(rates).toHaveText(["2", "4", "1", "3"]);
  await expect(page.getByTestId("search-monitoring").locator("polyline")).toHaveCount(2);
  await page.getByText("Recent intervals", { exact: true }).click();
  await expect(page.getByTestId("search-monitoring").locator("tbody tr")).toHaveCount(1);
  await expect(page.getByTestId("search-monitoring").locator("tbody td")).toHaveText(["5", "2", "4", "1", "3"]);
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export snapshot", exact: true }).click();
  const exported = JSON.parse(await readFile((await (await download).path())!, "utf8"));
  expect(exported.search).toEqual(current.search);
  expect(exported).not.toHaveProperty("searchSamples");
  await page.getByRole("switch").click();
  await expect(page.getByText(/Automatic polling paused/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Refresh now", exact: true })).toBeEnabled();
  const count = requests;
  await page.clock.runFor(10000);
  expect(requests).toBe(count);
  await expect(rates).toHaveText(["2", "4", "1", "3"]);
  const clearSearch = page.getByRole("button", { name: "Clear local observations", exact: true });
  await clearSearch.click();
  await expect(clearSearch).toBeDisabled();
  await expect(rates).toHaveText(["—", "—", "—", "—"]);
  await expect(page.getByTestId("search-query-statistics").locator(".metric-value").first()).toHaveText("11");
  await page.getByRole("button", { name: "Refresh now", exact: true }).click();
  // The first manual refresh must have committed its baseline before
  // advancing the fake clock; otherwise the second refresh can race it.
  await expect(clearSearch).toBeEnabled();
  await expect(rates).toHaveText(["—", "—", "—", "—"]);
  await page.clock.runFor(5000);
  await page.getByRole("button", { name: "Refresh now", exact: true }).click();
  await expect(rates).toHaveText(["0", "0", "0", "0"]);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("combobox").selectOption("pl");
  await expect(page.getByRole("heading", { name: "Monitoring wyszukiwań", exact: true })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await expect(page.getByText(/Automatyczne odpytywanie wstrzymane/)).toBeVisible();
  await page.screenshot({ path: testInfo.outputPath("monitoring-mobile-pl.png"), fullPage: true, animations: "disabled" });
});

test("search monitor drops stale baselines after errors, missing search, resets and long gaps", async ({ page }) => {
  await page.clock.install({ time: new Date("2026-11-13T12:00:00Z") });
  await page.clock.pauseAt(new Date("2026-11-13T12:00:01Z"));
  let current: unknown = { ...data, search: structuredClone(searchSnapshot) }, status = 200;
  await page.route("**/admin-api/v1/status", route => route.fulfill({ status, json: current }));
  await page.goto("/#search");
  await expect(page.getByText("API connected", { exact: true })).toBeVisible();
  const rates = page.getByTestId("search-rates").locator(".metric-value");
  await page.clock.runFor(5000);
  await expect(rates).toHaveText(["0", "0", "0", "0"]);
  await page.getByRole("switch").click();
  for (const next of [
    { ...data, server: { ...data.server, uptime_seconds: 1 }, search: searchSnapshot },
    { ...data, search: { ...searchSnapshot, statistics: { ...searchSnapshot.statistics, query_canceled: 0 } } },
    data,
    { ...data, search: { ...searchSnapshot, statistics: { ...searchSnapshot.statistics, results_received: -1 } } },
  ]) {
    current = next;
    await page.clock.runFor(5000);
    await page.getByRole("button", { name: "Refresh now", exact: true }).click();
    await expect(rates).toHaveText(["—", "—", "—", "—"]);
  }
  status = 502;
  await page.getByRole("button", { name: "Refresh now", exact: true }).click();
  await expect(page.getByText("Connection lost", { exact: true })).toBeVisible();
  status = 200; current = { ...data, search: searchSnapshot };
  await page.getByRole("button", { name: "Refresh now", exact: true }).click();
  await expect(rates).toHaveText(["—", "—", "—", "—"]);
  await page.clock.runFor(5000);
  await page.getByRole("button", { name: "Refresh now", exact: true }).click();
  await expect(rates).toHaveText(["0", "0", "0", "0"]);
  await page.clock.runFor(16000);
  await page.getByRole("button", { name: "Refresh now", exact: true }).click();
  await expect(rates).toHaveText(["—", "—", "—", "—"]);
});

test("search monitor reads reactor time even when wall-clock samples coincide", async ({ page }) => {
  await page.clock.install({ time: new Date("2026-11-13T12:00:00Z") });
  await page.clock.pauseAt(new Date("2026-11-13T12:00:01Z"));
  const current = { ...data, search: structuredClone(searchSnapshot),
    observation: { schema: 1, observed_unix_ms: 1_794_571_200_000, uptime_ms: 3_654_000, source_age_ms: 0 } };
  await page.route("**/admin-api/v1/status", route => route.fulfill({ json: current }));
  await page.goto("/#search");
  await expect(page.getByText("API connected", { exact: true })).toBeVisible();
  const monitor = page.getByTestId("search-monitoring");
  const rates = monitor.getByTestId("search-rates").locator(".metric-value");
  const refresh = page.getByRole("button", { name: "Refresh now", exact: true });
  const poll = async () => {
    const response = page.waitForResponse("**/admin-api/v1/status");
    await page.clock.runFor(5000);
    await (await response).finished();
    await expect(refresh).toBeEnabled();
  };
  current.observation.uptime_ms += 3000;
  current.search.statistics.results_received += 15;
  await poll();
  await expect(rates).toHaveText(["0", "5", "0", "0"]);
  for (let n = 0; n < 3; n++) await poll();
  await expect(monitor.getByText("Historical observations", { exact: true })).toBeVisible();
  await expect(rates).toHaveText(["0", "5", "0", "0"]);
  current.observation.uptime_ms = 100;
  current.search.statistics.results_received += 1;
  await poll();
  await expect(monitor.getByText("Automatic polling enabled", { exact: true })).toBeVisible();
  await expect(rates).toHaveText(["—", "—", "—", "—"]);

  current.observation.uptime_ms = 3100;
  current.search.statistics.results_received += 6;
  await poll();
  await expect(rates).toHaveText(["0", "2", "0", "0"]);
  const manual = async () => {
    const response = page.waitForResponse("**/admin-api/v1/status");
    await refresh.click();
    await (await response).finished();
    await expect(refresh).toBeEnabled();
  };
  current.observation.uptime_ms = 3500;
  await manual();
  await expect(rates).toHaveText(["0", "2", "0", "0"]);
  current.observation.uptime_ms = 3300;
  await manual();
  await expect(rates).toHaveText(["—", "—", "—", "—"]);
});

test("a new hub instance clears monitoring history even with increasing uptime and counters", async ({ page }) => {
  await page.clock.install({ time: new Date("2026-11-13T12:00:00Z") });
  await page.clock.pauseAt(new Date("2026-11-13T12:00:01Z"));
  const current = {
    ...data,
    server: { ...data.server, instance_id: "a".repeat(32) },
    observation: { schema: 1, observed_unix_ms: 1_794_571_200_000, uptime_ms: 3_654_000, source_age_ms: 0 },
    search: structuredClone(searchSnapshot),
    transfers: structuredClone(transferSnapshot),
  };
  await page.route("**/admin-api/v1/status", route => route.fulfill({ json: current }));
  await page.goto("/#connections");
  await expect(page.getByText("API connected", { exact: true })).toBeVisible();
  const connections = page.getByTestId("connection-plot").locator(":scope > svg > circle");
  const transferRates = page.getByTestId("transfer-rates").locator(".metric-value");
  const searchRates = page.getByTestId("search-rates").locator(".metric-value");
  const refresh = page.getByRole("button", { name: "Refresh now", exact: true });
  const poll = async (age = 0) => {
    current.server.uptime_seconds += 5;
    current.observation.uptime_ms += 5_000;
    current.observation.source_age_ms = age;
    current.search.statistics.queries_received += 10;
    current.transfers.statistics.ctm_received += 15;
    const response = page.waitForResponse("**/admin-api/v1/status");
    await page.clock.runFor(5_000);
    await (await response).finished();
    await expect(refresh).toBeEnabled();
  };
  const emptyRates = ["—", "—", "—", "—"];
  await expect(connections).toHaveCount(1);
  await poll();
  await expect(connections).toHaveCount(2);
  await expect(transferRates).toHaveText(["3", "0", "0", "0"]);
  const nav = page.getByRole("navigation", { name: "WebAdmin navigation" });
  await nav.getByRole("link", { name: "Search", exact: true }).click();
  await expect(searchRates).toHaveText(["2", "0", "0", "0"]);

  current.server.instance_id = "b".repeat(32);
  await poll(15_000);
  await expect(searchRates).toHaveText(emptyRates);
  await nav.getByRole("link", { name: "Connections", exact: true }).click();
  await expect(connections).toHaveCount(0);
  await expect(transferRates).toHaveText(emptyRates);
  await poll();
  await expect(connections).toHaveCount(1);
  await expect(transferRates).toHaveText(emptyRates);
  await poll();
  await expect(connections).toHaveCount(2);
  await expect(transferRates).toHaveText(["3", "0", "0", "0"]);
  await nav.getByRole("link", { name: "Search", exact: true }).click();
  await expect(searchRates).toHaveText(["2", "0", "0", "0"]);

  current.server.instance_id = "c".repeat(32);
  await poll();
  await expect(searchRates).toHaveText(emptyRates);
  await nav.getByRole("link", { name: "Connections", exact: true }).click();
  await expect(connections).toHaveCount(1);
  await expect(transferRates).toHaveText(emptyRates);
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export snapshot", exact: true }).click();
  const exported = JSON.parse(await readFile((await (await download).path())!, "utf8"));
  expect(exported.server).not.toHaveProperty("instance_id");
});

test("connection page shows transfer counters, safe export and Polish mobile fallback", async ({ page }) => {
  const statistics = Object.fromEntries(TRANSFER_COUNTERS.map((key, i) => [key, i + 1]));
  let payload: unknown = { ...data, transfers: { statistics: { ...statistics, token: "TransferPrivate" } } };
  await page.route("**/admin-api/v1/status", route => route.fulfill({ json: payload }));
  await page.goto("/#connections");
  const details = page.getByTestId("transfer-details");
  await expect(details.getByRole("heading", { name: "Transfer coordination", exact: true })).toBeVisible();
  await expect(details.locator(".metric-value")).toHaveText(Array.from({ length: 22 }, (_, i) => String(i + 1)));
  const downloadPromise = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export snapshot" }).click();
  const download = await downloadPromise;
  const exported = JSON.parse(await readFile((await download.path())!, "utf8"));
  expect(exported.transfers).toEqual({ statistics });
  expect(JSON.stringify(exported)).not.toContain("TransferPrivate");
  payload = data;
  await page.getByRole("button", { name: "Refresh now" }).click();
  await expect(details.getByRole("status")).toHaveText("Transfer statistics are unavailable from this hub.");
  await expect(details.locator(".metric-value")).toHaveText(Array(22).fill("—"));
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("combobox").selectOption("pl");
  await expect(details.getByRole("heading", { name: "Koordynacja transferów", exact: true })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test("transfer monitoring samples poll deltas, pauses, clears locally and keeps export cumulative", async ({ page }, testInfo) => {
  await page.clock.install({ time: new Date("2026-11-13T12:00:00Z") });
  await page.clock.pauseAt(new Date("2026-11-13T12:00:01Z"));
  let current = { ...data, transfers: structuredClone(transferSnapshot) };
  let requests = 0;
  await page.route("**/admin-api/v1/status", route => { requests++; return route.fulfill({ json: current }); });
  await page.goto("/#connections");
  await expect(page.getByText("API connected", { exact: true })).toBeVisible();
  const rates = page.getByTestId("transfer-rates").locator(".metric-value");
  await expect(rates).toHaveText(["—", "—", "—", "—"]);
  await expect(page.getByText("Waiting for two observations", { exact: true })).toHaveCount(2);
  current.transfers.statistics.ctm_received += 10;
  current.transfers.statistics.rcm_received += 20;
  current.transfers.statistics.ctm_rejected += 5;
  current.transfers.statistics.ctm_queued += 5;
  current.transfers.statistics.rcm_queued += 10;
  await page.clock.runFor(5000);
  await expect(rates).toHaveText(["2", "4", "1", "3"]);
  await expect(page.getByTestId("transfer-monitoring").locator("polyline")).toHaveCount(2);
  await page.getByText("Recent intervals", { exact: true }).click();
  await expect(page.getByTestId("transfer-monitoring").locator("tbody tr")).toHaveCount(1);
  await expect(page.getByTestId("transfer-monitoring").locator("tbody td")).toHaveText(["5", "2", "4", "1", "3"]);
  await page.getByRole("link", { name: "Search", exact: true }).click();
  await page.getByRole("link", { name: "Connections", exact: true }).click();
  await expect(rates).toHaveText(["2", "4", "1", "3"]);
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export snapshot", exact: true }).click();
  const exported = JSON.parse(await readFile((await (await download).path())!, "utf8"));
  expect(exported.transfers).toEqual(current.transfers);
  expect(exported).not.toHaveProperty("transferSamples");
  await page.getByRole("switch").click();
  await expect(page.getByText(/Automatic polling paused/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Refresh now", exact: true })).toBeEnabled();
  const count = requests;
  await page.clock.runFor(10000);
  expect(requests).toBe(count);
  await expect(rates).toHaveText(["2", "4", "1", "3"]);
  const clearTransfers = page.getByRole("button", { name: "Clear local observations", exact: true });
  await clearTransfers.click();
  await expect(clearTransfers).toBeDisabled();
  await expect(rates).toHaveText(["—", "—", "—", "—"]);
  await expect(page.getByTestId("transfer-ctm").locator(".metric-value").first()).toHaveText("11");
  await page.getByRole("button", { name: "Refresh now", exact: true }).click();
  await expect(clearTransfers).toBeEnabled();
  await expect(rates).toHaveText(["—", "—", "—", "—"]);
  await page.clock.runFor(5000);
  await page.getByRole("button", { name: "Refresh now", exact: true }).click();
  await expect(rates).toHaveText(["0", "0", "0", "0"]);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("combobox").selectOption("pl");
  await expect(page.getByRole("heading", { name: "Ostatnia aktywność koordynacji", exact: true })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await expect(page.getByText(/Automatyczne odpytywanie wstrzymane/)).toBeVisible();
  await page.screenshot({ path: testInfo.outputPath("transfer-monitoring-mobile-pl.png"), fullPage: true, animations: "disabled" });
});

test("transfer monitor drops stale baselines after errors, missing transfers, resets and long gaps", async ({ page }) => {
  await page.clock.install({ time: new Date("2026-11-13T12:00:00Z") });
  await page.clock.pauseAt(new Date("2026-11-13T12:00:01Z"));
  let current: unknown = { ...data, transfers: structuredClone(transferSnapshot) }, status = 200;
  await page.route("**/admin-api/v1/status", route => route.fulfill({ status, json: current }));
  await page.goto("/#connections");
  await expect(page.getByText("API connected", { exact: true })).toBeVisible();
  const rates = page.getByTestId("transfer-rates").locator(".metric-value");
  await page.clock.runFor(5000);
  await expect(rates).toHaveText(["0", "0", "0", "0"]);
  await page.getByRole("switch").click();
  for (const next of [
    { ...data, server: { ...data.server, uptime_seconds: 1 }, transfers: transferSnapshot },
    { ...data, transfers: { ...transferSnapshot, statistics: { ...transferSnapshot.statistics, ctm_canceled: 0 } } },
    data,
    { ...data, transfers: { ...transferSnapshot, statistics: { ...transferSnapshot.statistics, rcm_received: -1 } } },
  ]) {
    current = next;
    await page.clock.runFor(5000);
    await page.getByRole("button", { name: "Refresh now", exact: true }).click();
    await expect(rates).toHaveText(["—", "—", "—", "—"]);
  }
  status = 502;
  await page.getByRole("button", { name: "Refresh now", exact: true }).click();
  await expect(page.getByText("Connection lost", { exact: true })).toBeVisible();
  status = 200; current = { ...data, transfers: transferSnapshot };
  await page.getByRole("button", { name: "Refresh now", exact: true }).click();
  await expect(rates).toHaveText(["—", "—", "—", "—"]);
  await page.clock.runFor(5000);
  await page.getByRole("button", { name: "Refresh now", exact: true }).click();
  await expect(rates).toHaveText(["0", "0", "0", "0"]);
  await page.clock.runFor(16000);
  await page.getByRole("button", { name: "Refresh now", exact: true }).click();
  await expect(rates).toHaveText(["—", "—", "—", "—"]);
});

test("transfer monitor measures reactor intervals and labels frozen observations", async ({ page }) => {
  const time = new Date("2026-12-12T12:00:00Z");
  await page.clock.install({ time });
  await page.clock.pauseAt(new Date(time.getTime() + 1000));
  const transfers = structuredClone(transferSnapshot);
  const observation = { schema: 1, observed_unix_ms: time.getTime(), uptime_ms: 3_654_000, source_age_ms: 0 };
  let includeTransfers = true;
  await page.route("**/admin-api/v1/status", route => route.fulfill({
    json: { ...data, observation, ...(includeTransfers ? { transfers } : {}) },
  }));
  await page.goto("/#connections");
  await expect(page.getByText("API connected", { exact: true })).toBeVisible();
  const monitor = page.getByTestId("transfer-monitoring");
  const rates = monitor.getByTestId("transfer-rates").locator(".metric-value");
  const refresh = page.getByRole("button", { name: "Refresh now", exact: true });
  const poll = async () => {
    const response = page.waitForResponse("**/admin-api/v1/status");
    await page.clock.runFor(5000);
    await (await response).finished();
    await expect(refresh).toBeEnabled();
  };

  observation.uptime_ms += 3000;
  transfers.statistics.ctm_received += 6;
  await poll();
  await expect(rates).toHaveText(["2", "0", "0", "0"]);
  for (let n = 0; n < 3; n++) await poll();
  await expect(monitor.getByText("Historical observations", { exact: true })).toBeVisible();
  await expect(rates).toHaveText(["2", "0", "0", "0"]);

  includeTransfers = false;
  await poll();
  await expect(rates).toHaveText(["—", "—", "—", "—"]);
  includeTransfers = true;
  observation.uptime_ms = 100;
  await poll();
  await expect(monitor.getByText("Automatic polling enabled", { exact: true })).toBeVisible();
  await expect(rates).toHaveText(["—", "—", "—", "—"]);
  observation.uptime_ms += 3000;
  transfers.statistics.ctm_received += 9;
  await poll();
  await expect(rates).toHaveText(["3", "0", "0", "0"]);
});

test("transfer startup configuration is bilingual, read-only, safe to export and backward compatible", async ({ page }, testInfo) => {
  const { transferConfiguration } = await import("./fixtures");
  const configuration = { ...transferConfiguration, guest_receive: false,
    allowed_protocols: ["ADCS/1.0", "x".repeat(32), "<img/onerror=alert(1)>"] };
  let payload: unknown = { ...data, transfers: { ...transferSnapshot, configuration: { ...configuration, secret: "ConfigurationPrivate" } } };
  await page.route("**/admin-api/v1/status", route => route.fulfill({ json: payload }));
  await page.goto("/#connections");
  await expect(page.getByText("API connected", { exact: true })).toBeVisible();
  await page.getByRole("switch").click();
  const settings = page.getByTestId("transfer-configuration");
  await expect(settings.getByRole("heading", { name: "Effective transfer configuration" })).toBeVisible();
  await expect(settings.locator("[data-transfer-setting]")).toHaveCount(13);
  await expect(settings.locator('[data-transfer-setting="request_byte_burst"]')).toHaveText("262,144");
  await expect(settings.locator('[data-transfer-setting="guest_receive"]')).toHaveText("Disabled");
  await expect(settings.locator('[data-transfer-setting="allowed_protocols"]')).toHaveText(configuration.allowed_protocols.join(", "));
  await expect(settings.locator("img, input, select, textarea")).toHaveCount(0);
  const downloading = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export snapshot" }).click();
  const exported = JSON.parse(await readFile((await (await downloading).path())!, "utf8"));
  expect(exported.transfers.configuration).toEqual(configuration);
  expect(JSON.stringify(exported)).not.toContain("ConfigurationPrivate");
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("combobox").selectOption("pl");
  await expect(settings.getByRole("heading", { name: "Efektywna konfiguracja transferów" })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await settings.scrollIntoViewIfNeeded();
  await page.screenshot({ path: testInfo.outputPath("transfer-configuration-mobile-pl.png"), animations: "disabled" });
  for (const [protocols, label] of [[[], "Brak (CTM/RCM odrzucane)"], ["any", "Dowolny poprawny protokół (także rozszerzenia)"]] as const) {
    payload = { ...data, transfers: { ...transferSnapshot, configuration: { ...configuration, allowed_protocols: protocols } } };
    await page.getByRole("button", { name: "Odśwież teraz" }).click();
    await expect(settings.locator('[data-transfer-setting="allowed_protocols"]')).toHaveText(label);
  }
  payload = { ...data, transfers: transferSnapshot };
  await page.getByRole("button", { name: "Odśwież teraz" }).click();
  await expect(settings.getByRole("status")).toHaveText("Konfiguracja transferów jest niedostępna na tym hubie.");
  await expect(settings.locator("[data-transfer-setting]")).toHaveText(Array(13).fill("—"));
  await expect(page.getByTestId("transfer-ctm").locator(".metric-value").first()).toHaveText("1");
  payload = { ...data, transfers: { ...transferSnapshot, configuration: { ...configuration, request_rate: 0 } } };
  await page.getByRole("button", { name: "Odśwież teraz" }).click();
  await expect(page.getByTestId("transfer-ctm").locator(".metric-value").first()).toHaveText("—");
});

test("paused and stale snapshots stay historical across locale changes and a hub outage", async ({ page }) => {
  const time = new Date("2026-12-12T12:00:00.000Z");
  await page.clock.install({ time: new Date(time.getTime() - 1000) });
  await page.clock.pauseAt(time);
  let queries = 0;
  let available = true;
  await page.route("**/admin-api/v1/status", route => {
    queries++;
    return available
      ? route.fulfill({ json: { ...data, token: "PrivateFixture", network: { ...data.network, private: "PrivateFixture" } } })
      : route.fulfill({ status: 502, json: { error: "api_unavailable" } });
  });
  await page.goto("/");
  const badge = page.locator(".connection-status .badge");
  await expect(badge).toHaveText("API connected");
  const browserTime = await page.evaluate(() => new Date().toISOString());
  const exportSnapshot = async (label: string) => {
    const download = page.waitForEvent("download");
    await page.getByRole("button", { name: label }).click();
    const file = await download;
    expect(file.suggestedFilename()).toBe("dc24h-snapshot.json");
    return JSON.parse(await readFile((await file.path())!, "utf8"));
  };
  expect(await exportSnapshot("Export snapshot")).toEqual({ observed_at: browserTime, ...data });

  await page.getByRole("switch").click();
  available = false;
  await expect(badge).toHaveText("Refresh paused");
  await expect(page.locator(".last-checked")).toContainText("Last received");
  await page.getByRole("combobox").selectOption("pl");
  await expect(badge).toHaveText("Odświeżanie wstrzymane");
  await expect(page.locator(".last-checked")).toContainText("Ostatni odczyt");
  await page.clock.fastForward(20_000);
  await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
  await expect(badge).toHaveText("Nieaktualne dane");
  expect(queries).toBe(1);
  expect(await exportSnapshot("Eksportuj stan")).toEqual({ observed_at: browserTime, historical: true, ...data });
  await page.getByRole("combobox").selectOption("us");
  await expect(badge).toHaveText("Snapshot is stale");
  await page.getByRole("button", { name: "Refresh now" }).click();
  await expect(badge).toHaveText("Connection lost");
  await expect(page.getByRole("button", { name: "Export snapshot" })).toBeDisabled();
});

test("successful polls cannot keep a frozen hub sample fresh", async ({ page }) => {
  const time = new Date("2026-12-12T12:00:00Z");
  await page.clock.install({ time: new Date(time.getTime() - 1000) });
  await page.clock.pauseAt(time);
  let observed = 12_000;
  let queries = 0;
  await page.route("**/admin-api/v1/status", route => {
    queries++;
    return route.fulfill({ json: {
      ...data,
      observation: { schema: 1, observed_unix_ms: observed, source_age_ms: 12_000 },
    } });
  });
  await page.goto("/#connections");
  const badge = page.locator(".connection-status .badge");
  const points = page.getByTestId("connection-plot").locator("circle");
  await expect(badge).toHaveText("API connected");
  await expect(points).toHaveCount(1);
  await page.clock.runFor(3_000);
  await expect(badge).toHaveText("Snapshot is stale");
  await page.clock.runFor(2_000);
  await expect.poll(() => queries).toBe(2);
  await expect(page.getByRole("button", { name: "Refresh now" })).toBeEnabled();
  await expect(badge).toHaveText("Snapshot is stale");
  await expect(points).toHaveCount(1);

  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export snapshot" }).click();
  const file = await download;
  expect(JSON.parse(await readFile((await file.path())!, "utf8"))).toMatchObject({
    historical: true, observation: { observed_unix_ms: observed },
  });
  observed++;
  await page.getByRole("button", { name: "Refresh now" }).click();
  await expect(badge).toHaveText("API connected");
  await expect(points).toHaveCount(2);

  // The wall clock can advance while a suspended browser's timers are paused.
  await page.clock.setSystemTime(time.getTime() + 25_000);
  await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
  await expect(badge).toHaveText("Snapshot is stale");
  await page.clock.setSystemTime(time.getTime() + 5_000);
  await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
  await expect(badge).toHaveText("Snapshot is stale");
  const refresh = page.getByRole("button", { name: "Refresh now" });
  await refresh.click();
  await expect.poll(() => queries).toBe(4);
  await expect(refresh).toBeEnabled();
  await expect(badge).toHaveText("Snapshot is stale");
  await expect(points).toHaveCount(2);
});

test("snapshot age continues accumulating after a wall-clock correction", async ({ page }) => {
  const time = new Date("2026-12-12T12:00:00Z");
  await page.clock.install({ time: new Date(time.getTime() - 1000) });
  await page.clock.pauseAt(time);
  await page.route("**/admin-api/v1/status", route => route.fulfill({ json: {
    ...data, observation: { schema: 1, observed_unix_ms: time.getTime(), source_age_ms: 0 },
  } }));
  await page.goto("/");
  const badge = page.locator(".connection-status .badge");
  await expect(badge).toHaveText("API connected");
  await page.getByRole("switch").click();
  await expect(badge).toHaveText("Refresh paused");

  await page.clock.setSystemTime(time.getTime() + 10_000);
  await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
  await expect(badge).toHaveText("Refresh paused");
  await page.clock.setSystemTime(time.getTime());
  await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
  await page.clock.runFor(5_000);
  await expect(badge).toHaveText("Snapshot is stale");
});

test("polling waits five seconds, preserves a pending read across toggles and recovers after timeout", async ({ page }) => {
  await page.clock.install({ time: new Date("2026-12-12T12:00:00Z") });
  await page.clock.pauseAt(new Date("2026-12-12T12:00:01Z"));
  let queries = 0;
  let finishSecond = () => {};
  let finishTimedOut = () => {};
  await page.route("**/admin-api/v1/status", async route => {
    const number = ++queries;
    if (number === 2) await new Promise<void>(resolve => { finishSecond = resolve; });
    if (number === 3) await new Promise<void>(resolve => { finishTimedOut = resolve; });
    await route.fulfill({ json: {
      ...data,
      network: { ...data.network, active_connections: number },
    } }).catch(error => {
      if (number !== 3) throw error;
    });
  });
  await page.goto("/");
  const badge = page.locator(".connection-status .badge");
  await expect(badge).toHaveText("API connected");
  await page.clock.runFor(4_999);
  expect(queries).toBe(1);
  await page.clock.runFor(1);
  await expect.poll(() => queries).toBe(2);
  const autoRefresh = page.getByRole("switch");
  await autoRefresh.click();
  await autoRefresh.click();
  await autoRefresh.click();
  await page.clock.runFor(100);
  expect(queries).toBe(2);
  finishSecond();
  await expect(badge).toHaveText("Refresh paused");
  await expect(page.locator(".metric-value").first()).toHaveText("2");
  await expect(page.getByRole("button", { name: "Refresh now" })).toBeEnabled();

  await autoRefresh.click();
  await page.clock.runFor(4_500);
  await page.getByRole("button", { name: "Refresh now" }).click();
  await expect.poll(() => queries).toBe(3);
  await page.clock.runFor(500); // Poll fires while the manual read is active.
  expect(queries).toBe(3);
  await page.clock.runFor(3_500);
  await expect(badge).toHaveText("API timed out");
  await page.getByRole("button", { name: "Refresh now" }).click();
  await expect(page.locator(".metric-value").first()).toHaveText("4");
  finishTimedOut();
  await expect(badge).toHaveText("API connected");
  await expect(page.locator(".metric-value").first()).toHaveText("4");
});

test("diagnoses only validated adapter errors and checks JSON media type and API version", async ({ page }) => {
  const cases = [
    { status: 503, body: '{"error":"api_unconfigured"}', us: "API not configured", pl: "Brak konfiguracji API" },
    { status: 503, body: '{"error":"private path /local/token"}', us: "Connection lost", pl: "Utracono połączenie" },
    { status: 403, body: "<html>Forbidden</html>", type: "text/html", us: "Connection lost", pl: "Utracono połączenie" },
    { status: 429, body: '{"error":"api_busy"}', us: "API busy", pl: "API przeciążone" },
    { status: 502, body: '{"error":"api_unauthorized","detail":"PrivateFixture"}', us: "API credentials rejected", pl: "Odrzucono token API" },
    { status: 504, body: '{"error":"api_timeout"}', us: "API timed out", pl: "Przekroczono czas odpowiedzi API" },
    { status: 200, body: "{broken", us: "Invalid API response", pl: "Nieprawidłowa odpowiedź API" },
    { status: 200, body: JSON.stringify(data), type: "application/jsonp", us: "Invalid API response", pl: "Nieprawidłowa odpowiedź API" },
    { status: 200, body: JSON.stringify({ ...data, api_version: "v2" }), us: "Incompatible status API", pl: "Niezgodne API stanu" },
    { status: 200, body: JSON.stringify(data), type: 'Application/JSON; charset="UTF-8"', us: "Refresh paused", pl: "Odświeżanie wstrzymane" },
  ];
  let reply = cases[0];
  await page.route("**/admin-api/v1/status", route => route.fulfill({
    status: reply.status, body: reply.body, contentType: reply.type ?? "application/json",
  }));
  await page.goto("/");
  await page.getByRole("switch").click();
  for (const item of cases) {
    reply = item;
    await page.getByRole("combobox").selectOption("us");
    await page.getByRole("button", { name: "Refresh now" }).click();
    const badge = page.locator(".connection-status .badge");
    await expect(badge).toHaveText(item.us);
    await page.getByRole("combobox").selectOption("pl");
    await expect(badge).toHaveText(item.pl);
    await expect(page.locator("main")).not.toContainText(/PrivateFixture|\/local\/token/);
  }
});

test("connection history preserves real time gaps, localizes counts and resets after restart", async ({ page }) => {
  await page.clock.install({ time: new Date("2026-12-12T12:00:00Z") });
  await page.clock.pauseAt(new Date("2026-12-12T12:00:01Z"));
  let uptime = 90_061;
  let running = false;
  let active = 0;
  await page.route("**/admin-api/v1/status", route => route.fulfill({ json: {
    ...data, server: { ...data.server, uptime_seconds: running ? uptime : 0, core_running: running },
    network: { ...data.network, active_connections: active, peak_connections: running ? 40 : 0 },
  } }));
  await page.goto("/");
  await expect(page.locator(".connection-status .badge")).toHaveText("API connected");
  const plot = page.getByTestId("connection-plot");
  await expect(plot.getByText("No observations yet", { exact: true })).toBeVisible();
  running = true;
  active = 1;
  await page.getByRole("button", { name: "Refresh now" }).click();
  await expect(plot.locator(":scope > svg > circle")).toHaveCount(1);
  await page.getByRole("switch").click();
  await page.getByRole("combobox").selectOption("pl");
  const card = page.locator(".activity-card");
  await expect(card).toContainText("1 odczyt");
  await expect(page.locator(".details-card")).toContainText(/1 dzień\s+1 godz\./u);
  const read = async (delay: number) => {
    await page.clock.runFor(delay);
    await page.getByRole("button", { name: "Odśwież teraz" }).click();
    await expect(page.getByRole("button", { name: "Odśwież teraz" })).toBeEnabled();
  };
  active++;
  await read(1_000);
  await expect(card).toContainText("2 odczyty");
  active++;
  await read(60_000);
  const xs = await plot.locator("circle").evaluateAll(points => points.map(point => Number(point.getAttribute("cx"))));
  expect((xs[2] - xs[1]) / (xs[1] - xs[0])).toBeCloseTo(60);
  await expect(plot.locator("polyline")).toHaveCount(2);
  await expect(card).toContainText("Luki oznaczają przerwy w odczytach.");
  await expect(card.locator("dl dd")).toHaveText(["3", "1", "3"]);
  for (const [count, plural] of [[5, "odczytów"], [12, "odczytów"], [22, "odczyty"], [31, "odczytów"]] as const) {
    while (active < count) {
      active++;
      await read(1_000);
    }
    await expect(card).toContainText(Math.min(count, 30) + " " + plural);
  }
  await expect(plot.locator("circle")).toHaveCount(30);
  uptime = 1;
  active = 0;
  await read(1_000);
  await expect(plot.locator("circle")).toHaveCount(1);
  await expect(card.locator("dl dd")).toHaveText(["0", "0", "0"]);
});

for (const width of [320, 390, 760]) {
  test("mobile drawer traps and restores keyboard focus at " + width + "px", async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.goto("/");
    const opener = page.getByRole("button", { name: "Open navigation" });
    await expect(opener).toBeVisible();
    await page.keyboard.press("Tab");
    await expect(page.locator(".skip-link")).toBeFocused();
    await page.keyboard.press("Tab");
    await expect(opener).toBeFocused();
    await page.keyboard.press("Enter");
    const drawer = page.getByRole("dialog", { name: "WebAdmin navigation" });
    const closer = drawer.getByRole("button", { name: "Close navigation" });
    await expect(closer).toBeFocused();
    await expect(page.locator(".main-shell")).toHaveAttribute("inert", "");
    await page.keyboard.press("Shift+Tab");
    await expect(drawer.locator(".brand")).toBeFocused();
    await page.keyboard.press("Shift+Tab");
    await expect(drawer.locator("a.documentation")).toBeFocused();
    await page.keyboard.press("Tab");
    await expect(drawer.locator(".brand")).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(opener).toBeFocused();
    await expect(opener).toHaveAttribute("aria-expanded", "false");

    await page.keyboard.press("Enter");
    await expect(closer).toBeFocused();
    await page.keyboard.press("Tab");
    await page.keyboard.press("Tab");
    await expect(drawer.getByRole("link", { name: "Dashboard", exact: true })).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(page.getByRole("heading", { name: "Hub dashboard" })).toBeFocused();
    await expect(drawer).toHaveCount(0);

    await opener.focus();
    await page.keyboard.press("Enter");
    await expect(closer).toBeFocused();
    // A delayed hash notification for the already-rendered page must leave the reopened drawer active.
    await page.evaluate(() => window.dispatchEvent(new HashChangeEvent("hashchange")));
    await page.keyboard.press("Tab");
    await expect(drawer.getByRole("link", { name: "Overview", exact: true })).toBeFocused();
    await page.setViewportSize({ width: 900, height: 900 });
    await expect(drawer).toHaveCount(0);
    await expect(page.getByRole("link", { name: "Dashboard", exact: true })).toBeFocused();
  });
}

test("Polish monitoring reflows at 320px with enlarged text", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 900 });
  await page.route("**/admin-api/v1/status", route => route.fulfill({ json: {
    ...data, server: { ...data.server, uptime_seconds: 90061 },
  } }));
  await page.goto("/");
  await page.getByRole("combobox").selectOption("pl");
  await page.evaluate(() => { document.documentElement.style.fontSize = "200%"; });
  await expect(page.locator(".details-card")).toContainText(/1 dzień\s+1 godz\./u);
  const sizes = await page.evaluate(() => {
    const element = document.querySelector(".last-checked")!;
    const appearance = getComputedStyle(element);
    const backgroundOf = (node: Element): string => {
      const color = getComputedStyle(node).backgroundColor;
      return color === "rgba(0, 0, 0, 0)" && node.parentElement ? backgroundOf(node.parentElement) : color;
    };
    const background = backgroundOf(element);
    const luminance = (color: string) => {
      const channels = (color.match(/\d+/g) ?? []).slice(0, 3).map(value => Number(value) / 255)
        .map(value => value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4);
      return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
    };
    const lighter = Math.max(luminance(appearance.color), luminance(background));
    const darker = Math.min(luminance(appearance.color), luminance(background));
    return {
      viewport: innerWidth,
      rendered: document.documentElement.scrollWidth,
      receipt: Number.parseFloat(appearance.fontSize),
      footer: Number.parseFloat(getComputedStyle(document.querySelector("footer")!).fontSize),
      contrast: (lighter + 0.05) / (darker + 0.05),
    };
  });
  expect(sizes.rendered).toBeLessThanOrEqual(sizes.viewport);
  expect(sizes.receipt).toBeGreaterThanOrEqual(20);
  expect(sizes.footer).toBeGreaterThanOrEqual(20);
  expect(sizes.contrast).toBeGreaterThanOrEqual(4.5);
});

test("unmount aborts the active status read and removes its polling timer", async ({ page }) => {
  await page.clock.install();
  await page.addInitScript(() => {
    const probes = { calls: 0, aborted: 0 };
    Object.assign(window, { probes });
    const nativeFetch = window.fetch;
    window.fetch = (input, init) => {
      if (!String(input).endsWith("/admin-api/v1/status")) return nativeFetch(input, init);
      probes.calls++;
      return new Promise((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          probes.aborted++;
          reject(new DOMException("Aborted", "AbortError"));
        }, { once: true });
      });
    };
  });
  const probes = () => page.evaluate(() => (window as Window & {
    probes?: { calls: number; aborted: number };
  }).probes);
  await page.goto("/tests/hub-lifecycle.html");
  await expect.poll(probes).toEqual({ calls: 1, aborted: 0 });
  await page.getByRole("button", { name: "Unmount" }).click();
  await expect.poll(probes).toEqual({ calls: 1, aborted: 1 });
  await page.clock.fastForward(10_000);
  expect(await probes()).toEqual({ calls: 1, aborted: 1 });
  await page.getByRole("button", { name: "Mount" }).click();
  await expect.poll(probes).toEqual({ calls: 2, aborted: 1 });
});
