import {test, expect} from "@playwright/test";
import {ACCESS_ROUTES} from "../src/lib/access";
import {PERMISSION_KEYS} from "../src/lib/roles";
import {administration} from "./admin-fixture";

const grant = "ab".repeat(32);
const session = "cd".repeat(16);
const csrf = "ef".repeat(32);
function accessBody() {
  return {
    maintenance: true, restart_required: true, expires_in: 600,
    actor: {id: "1", role: "administrator", status: "active"}, grant, session, csrf,
    permissions: PERMISSION_KEYS.map(key => ({key, granted: key !== "hub.manage", implemented: true})),
    routes: ACCESS_ROUTES.map(([method, path, permission]) => ({method, path, permission, allowed: true})),
    token: "hidden-token",
  };
}

test("proved access stays out of web storage and has no pending permissions", async ({page}) => {
  const seen: string[] = [];
  await page.route("**/admin-api/v1/**", async route => {
    const url = route.request().url();
    if (url.includes("/admin-api/v1/admin/access")) {
      await route.fulfill({contentType: "application/json", body: JSON.stringify(accessBody())});
      return;
    }
    if (url.includes("/admin-api/v1/admin")) {
      seen.push(route.request().headers()["x-dc24h-admin-grant"] ?? "");
      seen.push(route.request().headers()["x-dc24h-session"] ?? "");
      seen.push(route.request().headers()["x-dc24h-csrf"] ?? "");
      await route.fulfill({contentType: "application/json", body: JSON.stringify(administration)});
      return;
    }
    await route.fallback();
  });
  await page.goto("/#adminCore");
  await page.getByLabel("Active account ID").fill("1");
  await page.getByLabel("Account password").fill("Secret access proof!");
  await page.getByRole("button", {name: "Prove access", exact: true}).click();
  await expect(page.getByTestId("admin-access-result")).toContainText("Access proved for 10 minutes");
  await expect(page.getByLabel("Account password")).toHaveValue("");
  await expect(page.getByTestId("admin-access-pending")).toHaveCount(0);
  await expect(page.getByTestId("admin-core")).not.toContainText(grant);
  await expect(page.getByTestId("admin-core")).not.toContainText(csrf);
  await expect(page.getByTestId("admin-core")).not.toContainText(session);
  expect(seen.at(-3)).toBe(grant);
  expect(seen.at(-2)).toBe(session);
  expect(seen.at(-1)).toBe(csrf);
  const stored = await page.evaluate(() => JSON.stringify({...localStorage, ...sessionStorage}));
  expect(stored).not.toContain(grant);
  expect(stored).not.toContain(csrf);
  expect(stored).not.toContain(session);
  expect(await page.evaluate(() => document.body.innerText)).not.toContain("Secret access proof");
  await expect(page.getByTestId("admin-core").locator("tbody tr")).toHaveCount(10);
  await page.getByRole("button", {name: "Forget access", exact: true}).click();
  await expect(page.getByTestId("admin-core").locator("tbody tr")).toHaveCount(0);
  await expect(page.getByTestId("admin-core").getByRole("status")).toContainText("unavailable");
  await page.setViewportSize({width: 390, height: 844});
  await page.getByLabel("Interface language").selectOption("pl");
  await expect(page.getByRole("heading", {name: "Centralna administracja", level: 1})).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test("a proof response for a different account clears the previous catalog and access", async ({page}) => {
  let actorId = "1";
  const seen: string[] = [];
  await page.route("**/admin-api/v1/admin/access", route => {
    const body = accessBody();
    return route.fulfill({json: {...body, actor: {...body.actor, id: actorId}}});
  });
  await page.route("**/admin-api/v1/admin", route => {
    const presented = route.request().headers()["x-dc24h-admin-grant"] ?? "";
    seen.push(presented);
    return presented ? route.fulfill({json: administration}) : route.fulfill({status: 401});
  });
  await page.goto("/#adminCore");
  await page.getByLabel("Active account ID").fill("1");
  await page.getByLabel("Account password").fill("Secret access proof!");
  const prove = page.getByRole("button", {name: "Prove access", exact: true});
  await prove.click();
  const panel = page.getByTestId("admin-core");
  await expect(panel.locator("tbody tr")).toHaveCount(10);

  actorId = "2";
  await page.getByLabel("Account password").fill("Secret access proof!");
  await prove.click();
  await expect(panel.locator("tbody tr")).toHaveCount(0);
  await expect(panel.getByTestId("admin-access-result")).not.toContainText("Access proved");
  await panel.getByRole("button", {name: "Refresh accounts"}).click();
  await expect.poll(() => seen.at(-1)).toBe("");
  await expect(page.getByLabel("Account password")).toHaveValue("");
});

test("refreshing an account that became a peer removes the prior maintenance action", async ({page}) => {
  const account = {id: "2", name: "RisingStaff", role: "operator", status: "active", revision: "1",
    created_at: 1, updated_at: 1, last_login_at: null};
  await page.route("**/admin-api/v1/admin/access", route => route.fulfill({json: accessBody()}));
  await page.route("**/admin-api/v1/admin", route => route.fulfill({json: administration}));
  await page.route("**/admin-api/v1/accounts?after=0", route =>
    route.fulfill({json: {maintenance: true, accounts: [account], next_after: null}}));
  await page.route("**/admin-api/v1/accounts/2", route =>
    route.fulfill({json: {maintenance: true, account: {...account, role: "administrator", revision: "2"}}}));

  await page.goto("/#adminCore");
  await page.getByLabel("Active account ID").fill("1");
  await page.getByLabel("Account password").fill("Synthetic access proof!");
  await page.getByRole("button", {name: "Prove access", exact: true}).click();
  await expect(page.getByTestId("admin-access-result")).toContainText("Access proved");
  await page.getByRole("link", {name: "Accounts", exact: true}).first().click();

  await page.getByRole("button", {name: account.name}).click();
  const operation = page.getByLabel("Operation", {exact: true});
  await expect(operation).toHaveValue("disable");
  await page.getByLabel("Administrator account password").fill("Synthetic action proof!");
  await page.getByRole("checkbox").check();
  await page.getByRole("button", {name: "Refresh account details"}).click();
  await expect(page.getByRole("cell", {name: "Administrator", exact: true})).toBeVisible();
  await expect(operation).toHaveValue("create");
  await expect(page.getByLabel("Account name", {exact: true})).toBeVisible();
  await expect(page.getByLabel("Administrator account password")).toHaveValue("");
  await expect(page.getByRole("checkbox")).not.toBeChecked();
});
