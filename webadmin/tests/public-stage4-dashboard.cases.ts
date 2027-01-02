import { expect, test } from "@playwright/test";
import { readFile } from "node:fs/promises";
import { chatConfiguration, dashboardSnapshot, snapshot } from "./fixtures.ts";

test("Stage IV dashboard polls status without polling probes or keeping failed samples", async ({ page }) => {
  const calls: string[] = [];
  let valid = true;
  let accepted = 48;
  await page.clock.install({ time: new Date("2026-12-12T12:00:00Z") });
  await page.clock.pauseAt(new Date("2026-12-12T12:00:01Z"));
  await page.route("**/stage4/v1/**", route => {
    const request = route.request();
    const path = new URL(request.url()).pathname.slice("/stage4/v1/".length);
    if (path === "session")
      return route.fulfill({ json: { schema: 1, authenticated: true, role: "administrator", csrf: "a".repeat(64) } });
    if (path === "identity-summary")
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    expect(request.method()).toBe("GET");
    calls.push(request.headers()["x-dc24h-background-refresh"] === "1" ? path + " background" : path);
    const envelope = (data: unknown) => route.fulfill({ json: { schema: 1, data } });
    if (path === "hub/health") return envelope({ status: "ok" });
    if (path === "hub/ready") return envelope({ status: "ready" });
    expect(path).toBe("hub/status");
    return envelope({
      ...dashboardSnapshot,
      network: { ...snapshot.network, accepted_connections: accepted },
      dashboard: { ...dashboardSnapshot.dashboard, connections_accepted: valid ? String(accepted) : "invalid" },
    });
  });
  await page.goto("/public-stage4/index.html#hub");
  const network = page.getByTestId("dashboard-network");
  await expect(network.getByText("48", { exact: true })).toBeVisible();
  await expect(page.getByText("Gotowy", { exact: true })).toBeVisible();
  expect(calls.sort()).toEqual(["hub/health", "hub/ready", "hub/status"]);
  calls.length = 0;

  accepted = 49;
  await page.clock.runFor(5_000);
  await expect(network.getByText("49", { exact: true })).toBeVisible();
  expect(calls).toEqual(["hub/status background"]);

  valid = false;
  await page.clock.runFor(5_000);
  await expect(page.getByText("Nieprawidłowa odpowiedź API", { exact: true })).toBeVisible();
  await expect(network).toHaveCount(0);
  await page.getByRole("checkbox", { name: /Auto-odświeżanie/ }).uncheck();
  calls.length = 0;
  await page.clock.runFor(5_000);
  expect(calls).toEqual([]);
});

test("Stage IV Chat refreshes and exports validated counters, then clears them on failure", async ({ page }) => {
  const csrf = "a".repeat(64);
  const polls: (string | undefined)[] = [];
  let status = 200;
  const chat = { received: 12, public_dispatches: 5, private_dispatches: 3, rejected: 2,
    flood_limited: 1, errors: 1, queued: 12345, unavailable: 2, refused: 7 };
  let current: unknown = {
    ...snapshot,
    chat: { ...chat, text: "PrivateChatFixture" },
    chat_configuration: { ...chatConfiguration, motd: "PrivateChatFixture" },
    token: "PrivateChatFixture",
  };
  await page.clock.install({ time: new Date("2026-12-12T12:00:00Z") });
  await page.clock.pauseAt(new Date("2026-12-12T12:00:01Z"));
  await page.route("**/stage4/v1/**", route => {
    const request = route.request();
    const path = new URL(request.url()).pathname.slice("/stage4/v1/".length);
    if (path === "session")
      return route.fulfill({ json: { schema: 1, authenticated: true, role: "administrator", csrf } });
    if (path === "hub/status") {
      polls.push(request.headers()["x-dc24h-background-refresh"]);
      return route.fulfill({ status, json: status === 200 ? { schema: 1, data: current } : { error: "unavailable" } });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.goto("/public-stage4/index.html#chat");
  await expect(page.getByRole("heading", { name: "Statystyki czatu", level: 1 })).toBeVisible();
  await expect(page.getByRole("link", { name: "Czat", exact: true })).toHaveAttribute("aria-current", "page");
  const values = page.getByTestId("chat-details").locator(".metric-value");
  await expect(values).toHaveText(["12", "5", "3", "2", "1", "1", new Intl.NumberFormat("pl-PL").format(12345), "2", "7"]);
  const settings = page.getByTestId("chat-configuration");
  await expect(settings.getByRole("heading", { name: "Obowiązujące ustawienia czatu" })).toBeVisible();
  await expect(settings.getByText(new Intl.NumberFormat("pl-PL").format(4096), { exact: true })).toBeVisible();
  const exportButton = page.getByRole("button", { name: "Eksportuj stan" });
  const download = page.waitForEvent("download");
  await exportButton.click();
  const exported = JSON.parse(await readFile((await (await download).path())!, "utf8"));
  expect(exported.chat).toEqual(chat);
  expect(exported.chat_configuration).toEqual(chatConfiguration);
  expect(JSON.stringify(exported)).not.toContain("PrivateChatFixture");

  const zero = Object.fromEntries(Object.keys(chat).map(key => [key, 0]));
  current = { ...snapshot, server: { ...snapshot.server, uptime_seconds: 1 }, chat: zero };
  await page.clock.runFor(5_000);
  await expect(values).toHaveText(Array(9).fill("0"));
  await expect(settings.getByText("Ustawienia czatu są niedostępne.")).toBeVisible();
  expect(polls).toEqual([undefined, "1"]);
  await expect(exportButton).toBeEnabled();

  status = 503;
  await page.clock.runFor(5_000);
  await expect(page.getByText("Utracono połączenie", { exact: true })).toBeVisible();
  await expect(values).toHaveText(Array(9).fill("—"));
  await expect(settings).toHaveCount(0);
  await expect(exportButton).toBeDisabled();
  await page.getByRole("checkbox", { name: /Auto-odświeżanie/ }).uncheck();
  status = 200;
  current = { ...snapshot, chat: { ...chat, queued: undefined } };
  const refresh = page.getByRole("button", { name: "Odśwież teraz" });
  await refresh.click();
  await expect(page.getByText("Nieprawidłowa odpowiedź API", { exact: true })).toBeVisible();
  await expect(values).toHaveText(Array(9).fill("—"));
  await expect(exportButton).toBeDisabled();

  current = snapshot;
  await page.clock.runFor(5_000);
  expect(polls).toEqual([undefined, "1", "1", undefined]);
  await refresh.click();
  await expect(values.first()).toHaveText(String(snapshot.chat.received));
  await expect(exportButton).toBeEnabled();
  await page.setViewportSize({ width: 375, height: 812 });
  await expect(page.getByLabel("Widok", { exact: true })).toHaveValue("chat");
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(375);
});

test("Registered role never gets read-only admin API UI", async ({ page }) => {
  const paths: string[] = [];
  await page.route("**/stage4/v1/**", async route => {
    const path = new URL(route.request().url()).pathname;
    paths.push(path);
    await route.fulfill({ status: path.endsWith("/session") ? 200 : 403,
      contentType: "application/json", body: JSON.stringify(path.endsWith("/session") ?
        { schema: 1, authenticated: true, role: "registered", csrf: "b".repeat(64) } :
        { error: "forbidden" }) });
  });
  await page.goto("/public-stage4/index.html");
  await expect(page.getByRole("heading", { name: "Moje konto", exact: true })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Administracja" })).toHaveCount(0);
  expect(paths).not.toContain("/stage4/v1/identity-summary");
});
