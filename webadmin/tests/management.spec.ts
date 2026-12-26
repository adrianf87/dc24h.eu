import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { ACCESS_ROUTES } from "../src/lib/access";
import { PERMISSION_KEYS } from "../src/lib/roles";
import { administration } from "./admin-fixture";
import { snapshot } from "./fixtures.ts";

const grant = "ab".repeat(32);
const catalog = {
  schema: 2,
  maintenance: true,
  restart_required: true,
  areas: [
    { key: "accounts", permission: "accounts.manage", allowed: false, implemented: true, proof: "MgmtSecret" },
    { key: "roles", permission: "roles.manage", allowed: false, implemented: true },
    { key: "bans", permission: "users.ban+blocks.manage", allowed: true, implemented: true },
    { key: "configuration", permission: "configuration.manage", allowed: false, implemented: true },
    { key: "hub", permission: "hub.manage", allowed: false, implemented: true },
  ],
};

async function openWithGrant(page: Page) {
  await page.route("**/admin-api/v1/admin", route => route.fulfill({ json: administration }));
  await page.route("**/admin-api/v1/admin/access", route => route.fulfill({
    json: {
      maintenance: true, restart_required: true, expires_in: 600, grant, session: "cd".repeat(16), csrf: "ef".repeat(32),
      actor: { id: "1", role: "operator", status: "active" },
      permissions: PERMISSION_KEYS.map(key => ({ key, granted: false, implemented: true })),
      routes: ACCESS_ROUTES.map(([method, path, permission]) => ({ method, path, permission, allowed: false })),
    },
  }));
  await page.goto("/#adminCore");
  await page.getByLabel("Active account ID").fill("1");
  await page.getByLabel("Account password").fill("Proof for the test account");
  await page.getByRole("button", { name: "Prove access", exact: true }).click();
  await expect(page.getByTestId("admin-access-result")).toContainText("Access proved");
  await page.getByRole("link", { name: "Management", exact: true }).click();
}

test.beforeEach(async ({ page }) => {
  await page.route("**/admin-api/v1/status", route => route.fulfill({ json: snapshot }));
});

test("management does not request the catalog before proof", async ({ page }) => {
  let reads = 0;
  await page.route("**/admin-api/v1/management", route => {
    reads++;
    return route.fulfill({ json: catalog });
  });
  await page.goto("/#management");
  await expect(page.getByRole("heading", { name: "Account, role and ban management", exact: true })).toBeVisible();
  await expect(page.getByTestId("management")).toContainText("not available");
  await expect(page.getByTestId("management-accounts")).toHaveCount(0);
  expect(reads).toBe(0);
});

test("management exposes the granted flows and the read-only role catalog in both languages", async ({ page }) => {
  await page.route("**/admin-api/v1/management", route => {
    expect(route.request().method()).toBe("GET");
    expect(route.request().headers()["x-dc24h-admin-grant"]).toBe(grant);
    return route.fulfill({ json: catalog });
  });
  await openWithGrant(page);

  const management = page.getByTestId("management");
  const accounts = management.getByTestId("management-accounts");
  await expect(accounts).toContainText("Not allowed for this grant");
  await expect(accounts.getByRole("link")).toHaveCount(0);
  const roles = management.getByTestId("management-roles");
  await expect(roles).toContainText("Not allowed for this grant");
  await expect(roles.getByRole("link", { name: "Open the role catalog" })).toHaveAttribute("href", "#roles");
  await expect(roles.getByRole("link", { name: "Open accounts" })).toHaveCount(0);
  const bans = management.getByTestId("management-bans");
  await expect(bans).toContainText("Allowed for this grant");
  await expect(bans.getByRole("link", { name: "Open bans" })).toHaveAttribute("href", "#bans");
  await expect(management.locator("article")).toHaveCount(3);
  await expect(management.locator("form, input, button")).toHaveCount(0);
  await expect(page.getByText("MgmtSecret")).toHaveCount(0);

  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByLabel("Interface language").selectOption("pl");
  await page.getByRole("button", { name: "Otwórz nawigację", exact: true }).click();
  await page.getByRole("link", { name: "Zarządzanie", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Zarządzanie kontami, rolami i banami", exact: true })).toBeVisible();
  await expect(bans.getByRole("link", { name: "Otwórz bany" })).toHaveAttribute("href", "#bans");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test("a malformed catalog stays unavailable", async ({ page }) => {
  await page.route("**/admin-api/v1/management", route => route.fulfill({
    json: { ...catalog, areas: catalog.areas.slice(0, 1) },
  }));
  await openWithGrant(page);
  await expect(page.getByTestId("management")).toContainText("not available");
  await expect(page.getByTestId("management-accounts")).toHaveCount(0);
});

test("the loading state ends when the catalog request times out", async ({ page }) => {
  await page.clock.install();
  await page.route("**/admin-api/v1/management", () => {});
  await openWithGrant(page);
  await expect(page.getByTestId("management")).toContainText("Loading the maintenance catalog");
  await page.clock.fastForward(5_001);
  await expect(page.getByTestId("management")).toContainText("not available");
});

test("management clears the permissions after grant expiry", async ({ page }) => {
  await page.clock.install();
  await page.route("**/admin-api/v1/management", route => route.fulfill({ json: catalog }));
  await openWithGrant(page);
  await expect(page.getByTestId("management-bans")).toBeVisible();
  await page.clock.fastForward(600_001);
  await expect(page.getByTestId("management")).toContainText("not available");
  await expect(page.getByTestId("management-bans")).toHaveCount(0);
});
