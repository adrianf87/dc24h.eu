import { MODERATION_RULES } from "../src/lib/moderation";
import { ROLE_KEYS } from "../src/lib/roles";
import { dashboardSnapshot, searchSnapshot, transferConfiguration } from "./fixtures";
import { configuration } from "./configuration-fixture";
import { rolePolicy } from "./roles-fixture";
import { expect, test } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { data, transferSnapshot } from "./panel-data.ts";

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
