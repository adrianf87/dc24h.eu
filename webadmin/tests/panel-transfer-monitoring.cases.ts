import { TRANSFER_COUNTERS } from "../src/lib/transfer-status";
import { expect, test } from "@playwright/test";
import { readFile } from "node:fs/promises";
import { data, transferSnapshot } from "./panel-data.ts";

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
