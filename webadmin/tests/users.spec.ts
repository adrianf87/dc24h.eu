import { expect, test } from "@playwright/test";
import { snapshot } from "./fixtures.ts";
import { configuration } from "./configuration-fixture.ts";
import { rolePolicy } from "./roles-fixture.ts";

const directory = {
  schema: 1,
  truncated: false,
  users: [{
    session: "7",
    sid: "ABCD",
    nickname: "QuotedNick",
    transport: "adc",
    role: "guest",
    public_muted: false,
    private_muted: true,
    password: "UserSecret",
  }],
};

test("users stay unavailable when the directory is absent", async ({ page }) => {
  await page.route("**/admin-api/v1/status", (route) => route.fulfill({ json: snapshot }));
  await page.route("**/admin-api/v1/users", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.goto("/#users");
  await expect(page.getByRole("heading", { name: "Online users", exact: true })).toBeVisible();
  await expect(page.getByTestId("hub-users")).toContainText("not available");
  await expect(page.getByText("QuotedNick")).toHaveCount(0);
});

test("users show public fields, moderation decisions and Polish navigation", async ({ page }) => {
  const writes: string[] = [];
  page.on("request", request => {
    if (new URL(request.url()).pathname.includes("/admin-api/") && request.method() !== "GET") writes.push(request.url());
  });
  await page.route("**/admin-api/v1/status", (route) => route.fulfill({
    json: { ...snapshot, configuration: { ...configuration, roles: rolePolicy() } },
  }));
  await page.route("**/admin-api/v1/users", (route) => route.fulfill({ json: directory }));
  await page.goto("/#users");
  await expect(page.getByRole("link", { name: "Users", exact: true })).toHaveAttribute("aria-current", "page");
  const row = page.getByTestId("hub-user-row");
  await expect(row).toContainText("QuotedNick");
  await expect(row).toContainText("ABCD");
  await expect(row).toContainText("Guest");
  await expect(row).toContainText("+kick QuotedNick");
  await expect(row).toContainText("+mute QuotedNick");
  await expect(row).toContainText("+unmute QuotedNick");
  await expect(row.locator("[data-operation='kick']")).toContainText("Allowed");
  await expect(row.locator("[data-operation='mute']")).toContainText("Allowed");
  await expect(page.getByText("UserSecret")).toHaveCount(0);
  await page.getByLabel("Decision role").selectOption("guest");
  await expect(row.locator("[data-operation='kick']")).toContainText("Missing permission");
  await page.getByLabel("Decision role").selectOption("moderator");
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByLabel("Interface language").selectOption("pl");
  await page.getByRole("button", { name: "Otwórz nawigację", exact: true }).click();
  await page.getByRole("link", { name: "Użytkownicy", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Użytkownicy online", exact: true })).toBeVisible();
  expect(writes).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test("a malformed user directory stays unavailable", async ({ page }) => {
  await page.route("**/admin-api/v1/status", (route) => route.fulfill({ json: snapshot }));
  await page.route("**/admin-api/v1/users", (route) => route.fulfill({
    json: { schema: 1, truncated: false, users: [{ ...directory.users[0], nickname: "bad\nname" }] },
  }));
  await page.goto("/#users");
  await expect(page.getByTestId("hub-users")).toContainText("not available");
  await expect(page.getByText("bad\nname", { exact: true })).toHaveCount(0);
});

test("manual refresh reloads the full directory when status counters have not changed", async ({ page }) => {
  const symbols = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const users = Array.from({ length: 64 }, (_, index) => {
    const suffix = symbols[Math.floor(index / symbols.length)] + symbols[index % symbols.length];
    return { ...directory.users[0], session: (18446744073709551615n - BigInt(index)).toString(),
      sid: `AB${suffix}`, nickname: suffix + "\\".repeat(62) };
  });
  let latest = directory;
  await page.route("**/admin-api/v1/status", route => route.fulfill({ json: snapshot }));
  await page.route("**/admin-api/v1/users", route => route.fulfill({ json: latest }));
  await page.goto("/#users");
  const rows = page.getByTestId("hub-user-row");
  await expect(rows).toHaveCount(1);
  await page.getByRole("switch", { name: "Toggle automatic refresh" }).click();
  latest = { ...directory, users };
  await page.getByRole("button", { name: "Refresh now" }).click();
  await expect(rows).toHaveCount(64);
  await expect(rows.last()).toContainText(users[63].nickname);
});

test("the directory hides old commands while reloading and expires when paused", async ({ page }) => {
  await page.clock.install();
  await page.route("**/admin-api/v1/status", route => route.fulfill({
    json: { ...snapshot, configuration: { ...configuration, roles: rolePolicy() } },
  }));
  const usersUrl = "**/admin-api/v1/users";
  await page.route(usersUrl, route => route.fulfill({ json: directory }));
  await page.goto("/#users");
  const panel = page.getByTestId("hub-users");
  await expect(panel).toContainText("+kick QuotedNick");
  await page.getByRole("switch", { name: "Toggle automatic refresh" }).click();

  const nextRequest = page.waitForEvent("request", request => request.url().endsWith("/admin-api/v1/users"));
  const reload = page.route(usersUrl, async route => {
    await expect(panel).toContainText("Loading ready sessions");
    await expect(panel.getByTestId("hub-user-row")).toHaveCount(0);
    await route.fulfill({ json: { ...directory, users: [{ ...directory.users[0], nickname: "CurrentNick" }] } });
  }, { times: 1 });
  await reload;
  const refresh = page.getByRole("button", { name: "Refresh now" });
  await refresh.click();
  await nextRequest;
  await expect(panel).toContainText("+kick CurrentNick");

  await page.clock.fastForward(15_001);
  await expect(panel).toContainText("The user directory has expired");
  await expect(panel.getByTestId("hub-user-row")).toHaveCount(0);
  await refresh.click();
  await expect(panel).toContainText("+kick QuotedNick");

  // A suspended page can resume before or after the expiry deadline.
  const resumedEarly = await page.evaluate(() => Date.now() + 10_000);
  await page.clock.setSystemTime(resumedEarly);
  await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
  await expect(panel).toContainText("+kick QuotedNick");
  await page.clock.setSystemTime(resumedEarly - 10_000);
  await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
  await page.clock.runFor(5_001);
  await expect(panel).toContainText("The user directory has expired");
  await refresh.click();
  await expect(panel).toContainText("+kick QuotedNick");

  const resumedAt = await page.evaluate(() => Date.now() + 15_001);
  await page.clock.setSystemTime(resumedAt);
  await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true })));
  await expect(panel).toContainText("The user directory has expired");
  await expect(panel.getByTestId("hub-user-row")).toHaveCount(0);
});

test("ready sessions can be filtered by nick, SID, role and transport through refresh", async ({ page }) => {
  const guest = { ...directory.users[0], nickname: "Café", sid: "ABCD" };
  const VIP = { ...guest, nickname: "CafeGuest", sid: "EFGH", session: "8", transport: "adcs", role: "vip" };
  let users = [guest, VIP];
  await page.route("**/admin-api/v1/status", route => route.fulfill({ json: snapshot }));
  await page.route("**/admin-api/v1/users", route =>
    route.fulfill({ json: { ...directory, truncated: true, users } }));
  await page.goto("/#users");

  const panel = page.getByTestId("hub-users");
  const rows = panel.getByTestId("hub-user-row");
  const filters = panel.getByRole("group", { name: "Session filters" });
  const query = filters.getByRole("searchbox", { name: "Filter by nickname or SID" });
  const reset = filters.getByRole("button", { name: "Clear filters" });

  await expect(rows).toHaveCount(2);
  await page.getByRole("switch", { name: "Toggle automatic refresh" }).click();
  await expect(reset).toBeDisabled();
  await query.fill("  CAFE\u0301  ");
  await expect(rows).toHaveCount(1);
  await expect(rows).toContainText("Café");
  await query.fill("efgh");
  await expect(rows).toHaveCount(1);
  await expect(rows).toContainText("CafeGuest");
  await filters.getByLabel("Transport").selectOption("adcs");
  await filters.getByLabel("Role").selectOption("guest");
  await expect(rows).toHaveCount(0);
  await expect(panel.getByRole("status")).toContainText("No sessions in this directory match these filters.");
  await expect(panel).toContainText("Some sessions are omitted");

  users = [guest, { ...VIP, nickname: "CurrentGuest", role: "guest" }];
  await page.getByRole("button", { name: "Refresh now" }).click();
  await expect(query).toHaveValue("efgh");
  await expect(rows).toHaveCount(1);
  await expect(rows).toContainText("CurrentGuest");
  await reset.click();
  await expect(rows).toHaveCount(2);
  await expect(panel.getByRole("status")).toContainText("Sessions shown 2 / 2");
});
