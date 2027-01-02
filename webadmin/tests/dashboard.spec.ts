import { expect, test } from "@playwright/test";
import { readFile } from "node:fs/promises";
import { MAX_STATUS_RESPONSE_BYTES } from "../src/lib/status.ts";
import { chatConfiguration, snapshot as base, dashboardSnapshot as full } from "./fixtures.ts";

const { dashboard } = full;

test("dashboard stays unavailable until the summary is published", async ({ page }) => {
  await page.goto("/#dashboard");
  await expect(page.getByRole("heading", { name: "Hub dashboard", exact: true })).toBeVisible();
  await expect(page.getByText("API not configured", { exact: true })).toBeVisible();
  await expect(page.getByTestId("hub-dashboard")).toContainText("waiting for a valid status snapshot");
  await expect(page.getByRole("button", { name: "Export snapshot" })).toBeDisabled();
  await page.route("**/admin-api/v1/status", (route) => route.fulfill({ json: base }));
  await page.getByRole("button", { name: "Refresh now" }).click();
  await expect(page.getByText("API connected", { exact: true })).toBeVisible();
  await expect(page.getByTestId("hub-dashboard")).toContainText("does not publish the dashboard summary");
  await page.getByRole("link", { name: "Overview", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Hub overview", exact: true })).toBeVisible();
  await expect(page.getByTestId("user-statistics").locator(".metric-value")).toHaveText(["4", "6", "23", "41"]);
});

test("dashboard renders the fixed summary, keeps secrets out of export and supports Polish mobile navigation", async ({ page }) => {
  await page.route("**/admin-api/v1/status", (route) => route.fulfill({
    json: { ...full, dashboard: { ...dashboard, password: "DashboardSecret" }, nickname: "DashboardSecret" },
  }));
  await page.goto("/#dashboard");
  await expect(page.getByRole("link", { name: "Dashboard", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(page.getByTestId("dashboard-hub").locator(".metric-value")).toHaveText(["Running", "Disabled", "1h 1m"]);
  await expect(page.getByTestId("dashboard-users").locator(".metric-value")).toHaveText(["4", "6", "23"]);
  await expect(page.getByTestId("dashboard-network").locator(".metric-value").nth(9)).toHaveText("4,096");
  await expect(page.getByTestId("dashboard-search").locator(".metric-value")).toHaveText(["1", "2", "3", "11", "1"]);
  const kicked = await page.evaluate(() => new Intl.NumberFormat("en-US").format(18446744073709551615n));
  await expect(page.getByTestId("dashboard-moderation").locator(".metric-value").first()).toHaveText(kicked);
  await expect(page.getByText("DashboardSecret")).toHaveCount(0);
  await expect(page.getByText("Current stored windows, not a cumulative event count")).toBeVisible();
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export snapshot", exact: true }).click();
  const exported = JSON.parse(await readFile((await (await download).path())!, "utf8"));
  expect(exported.dashboard.kicks_succeeded).toBe("18446744073709551615");
  expect(JSON.stringify(exported)).not.toContain("DashboardSecret");
  await page.getByRole("link", { name: "Open details · Users", exact: true }).click();
  await expect(page).toHaveURL(/#users$/);
  await expect(page.getByRole("heading", { name: "Online users", exact: true })).toBeVisible();
  await page.getByRole("link", { name: "Dashboard", exact: true }).click();
  await page.getByRole("link", { name: "Open details · Chat", exact: true }).click();
  await expect(page).toHaveURL(/#chat$/);
  await expect(page.getByRole("heading", { name: "Chat statistics", exact: true })).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("combobox").selectOption("pl");
  await page.getByRole("button", { name: "Otwórz nawigację", exact: true }).click();
  await page.getByRole("link", { name: "Panel", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Panel główny", exact: true })).toBeVisible();
  const online = await page.evaluate(() => new Intl.NumberFormat("pl-PL").format(4));
  await expect(page.getByTestId("dashboard-users").locator(".metric-value").first()).toHaveText(online);
  await expect(page.getByRole("button", { name: "Otwórz nawigację", exact: true })).toHaveAttribute("aria-expanded", "false");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test("a malformed dashboard clears the snapshot", async ({ page }) => {
  await page.route("**/admin-api/v1/status", (route) => route.fulfill({
    json: { ...full, dashboard: { ...dashboard, bytes_received: 4096 } },
  }));
  await page.goto("/#dashboard");
  await expect(page.getByText("Invalid API response", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Export snapshot" })).toBeDisabled();
  await expect(page.getByTestId("hub-dashboard")).toContainText("waiting for a valid status snapshot");
});

test("Connections displays and exports exact application byte totals in both locales", async ({ page }) => {
  const received = "9007199254740993";
  const sent = "18446744073709551615";
  const json = JSON.stringify({
    ...full,
    network: { ...base.network, received_bytes: received, sent_bytes: sent },
    dashboard: { ...dashboard, bytes_received: received, bytes_sent: sent },
  });
  let body = json + " ".repeat(MAX_STATUS_RESPONSE_BYTES - Buffer.byteLength(json));
  await page.route("**/admin-api/v1/status", (route) => route.fulfill({
    contentType: "application/json", body,
  }));
  await page.goto("/#connections");
  const counters = page.getByTestId("connection-statistics").locator(".metric-value");
  await expect(counters).toHaveText(["9", "5", "9,007,199,254,740,993", "18,446,744,073,709,551,615"]);
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export snapshot", exact: true }).click();
  const exported = JSON.parse(await readFile((await (await download).path())!, "utf8"));
  expect(exported.network.received_bytes).toBe(received);
  expect(exported.network.sent_bytes).toBe(sent);

  await page.getByRole("combobox").selectOption("pl");
  await expect(page.getByText("Odebrane bajty", { exact: true })).toBeVisible();
  await expect(counters.nth(2)).toHaveText(new Intl.NumberFormat("pl-PL").format(BigInt(received)));
  await expect(counters.nth(3)).toHaveText(new Intl.NumberFormat("pl-PL").format(BigInt(sent)));

  body += " ";
  await page.getByRole("button", { name: "Odśwież teraz" }).click();
  await expect(page.getByText("Nieprawidłowa odpowiedź API", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Eksportuj stan" })).toBeDisabled();
});

test("Chat displays and exports a saturated queue counter in both locales", async ({ page }) => {
  const queued = "18446744073709551615";
  await page.route("**/admin-api/v1/status", route => route.fulfill({ json: {
    ...full,
    chat: { ...base.chat, queued: Number(queued) },
    chat_configuration: chatConfiguration,
    dashboard: { ...dashboard, chat_queued: queued },
  } }));
  await page.goto("/#chat");
  const value = page.getByTestId("chat-queue-statistics").locator(".metric-value").first();
  await expect(value).toHaveText("18,446,744,073,709,551,615");
  const configuration = page.getByTestId("chat-configuration");
  await expect(configuration.getByRole("heading", { name: "Effective chat settings" })).toBeVisible();
  await expect(configuration.getByText("4,096", { exact: true })).toBeVisible();
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export snapshot", exact: true }).click();
  const exported = JSON.parse(await readFile((await (await download).path())!, "utf8"));
  expect(exported.chat.queued).toBe(queued);
  expect(exported.chat_configuration).toEqual(chatConfiguration);

  await page.getByRole("combobox").selectOption("pl");
  await expect(value).toHaveText(new Intl.NumberFormat("pl-PL").format(BigInt(queued)));
  await expect(configuration.getByRole("heading", { name: "Obowiązujące ustawienia czatu" })).toBeVisible();
  await page.setViewportSize({ width: 320, height: 780 });
  await expect(configuration.getByText("Pojemność limitu bajtów po dekodowaniu")).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
  await page.goto("/#dashboard");
  const dashboardChat = page.getByTestId("dashboard-chat");
  await expect(dashboardChat.getByText("Kopie w kolejce", { exact: true })).toBeVisible();
  await expect(dashboardChat.getByText(new Intl.NumberFormat("pl-PL").format(BigInt(queued)))).toBeVisible();
});

test("the local panel shows the active ADCS pin and guest slow mode", async ({ page }) => {
  const adcs_keyprint = "SHA256/" + "A".repeat(51) + "Q";
  const pinned_adcs_url = "adcs://[2001:db8::1]:1512/?kp=" + adcs_keyprint;
  await page.route("**/admin-api/v1/status", route => route.fulfill({ json: {
    ...full,
    server: { ...full.server, adcs_keyprint, pinned_adcs_url },
    chat: { ...base.chat, slow_mode_observed: "12", slow_mode_limited: "3" },
    chat_configuration: { ...chatConfiguration, guest_slow_mode: { mode: "observe", interval_seconds: 30 } },
  } }));
  await page.setViewportSize({ width: 320, height: 780 });
  await page.goto("/#connections");
  await expect(page.getByText(adcs_keyprint, { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Connect with keyprint" })).toHaveAttribute("href", pinned_adcs_url);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);

  await page.getByRole("button", { name: "Open navigation", exact: true }).click();
  await page.getByRole("link", { name: "Chat", exact: true }).click();
  await expect(page.getByText("Observe only (30 s)", { exact: true })).toBeVisible();
  await expect(page.getByText("Observed slow mode matches", { exact: true })).toBeVisible();
  await expect(page.getByText("Slow mode refusals", { exact: true })).toBeVisible();
  await page.getByRole("combobox").selectOption("pl");
  await expect(page.getByText("Tylko obserwacja (30 s)", { exact: true })).toBeVisible();
});

const monitoring = {
  available: true,
  cpu_user_ms: "1024", cpu_system_ms: "256", cpu_window_ms: "1000", cpu_delta_ms: "40", rss_bytes: "1048576",
  sessions_accepted: "1", sessions_negotiating: "0", sessions_identified: "2", sessions_ready: "4",
  sessions_closing: "0", sessions_closed: "0", sessions_created: "9", sessions_completed: "3",
  login_samples: "5", login_last_ms: "40", login_max_ms: "250",
  reactor_samples: "8", reactor_last_ms: "1", reactor_max_ms: "12",
};

test("dashboard shows the process sample without treating it as a host history", async ({ page }) => {
  await page.route("**/admin-api/v1/status", (route) => route.fulfill({
    json: { ...full, monitoring: { ...monitoring, cmdline: "ProcessSecret" } },
  }));
  await page.goto("/#dashboard");
  const values = page.getByTestId("dashboard-process").locator(".metric-value");
  await expect(values.nth(0)).toHaveText("1,024");
  await expect(values.nth(4)).toHaveText("1.0 MiB");
  await expect(values.nth(12)).toHaveText("40 ms");
  await expect(values.nth(13)).toHaveText("250 ms");
  await expect(page.getByText("ProcessSecret")).toHaveCount(0);
  await expect(page.getByText("One sample of this process. Not a host total and not a stored history.").first()).toBeVisible();
});
