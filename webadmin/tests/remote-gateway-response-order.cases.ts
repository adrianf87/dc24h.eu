import { test, expect, type Route } from "@playwright/test";
import { sessionCsrf, snapshot } from "./remote-gateway-data.ts";

test("a failed login challenge clears the entered password", async ({ page }) => {
  await page.route("**/remote/v1/session", async (route) => route.fulfill({
    status: 401, contentType: "application/json", body: '{"error":"unauthorized"}',
  }));
  await page.route("**/remote/v1/challenge", async (route) => route.fulfill({
    status: 503, contentType: "application/json", body: '{"error":"unavailable"}',
  }));
  await page.goto("/remote.html");
  await page.getByLabel("Administrator account ID").fill("7");
  await page.getByLabel("Account password").fill("sensitive-proof");
  await page.getByLabel("Authenticator code (6 digits)").fill("123456");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByText(/The gateway or hub API is unavailable/)).toBeVisible();
  await expect(page.getByLabel("Account password")).toHaveValue("");
  await expect(page.getByLabel("Authenticator code (6 digits)")).toHaveValue("");
});

test("an old summary cannot overwrite metrics after logout and a new login", async ({ page }) => {
  let oldRequest!: Route;
  let signalStarted!: () => void;
  const firstStarted = new Promise<void>((resolve) => { signalStarted = resolve; });
  let reads = 0;
  await page.route("**/remote/v1/session", async (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ schema: 1, authenticated: true, mfa: true, mode: "read-only", csrf: sessionCsrf, expires_in: 120 }),
  }));
  await page.route("**/remote/v1/logout", async (route) => route.fulfill({
    status: 200, contentType: "application/json", body: '{"schema":1,"authenticated":false}',
  }));
  await page.route("**/remote/v1/challenge", async (route) => route.fulfill({
    status: 200, contentType: "application/json", body: JSON.stringify({ schema: 1, csrf: "e".repeat(64) }),
  }));
  await page.route("**/remote/v1/login", async (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ schema: 1, authenticated: true, mfa: true, mode: "read-only", csrf: "f".repeat(64), expires_in: 600 }),
  }));
  await page.route("**/remote/v1/summary", async (route) => {
    reads++;
    if (reads === 1) {
      oldRequest = route;
      signalStarted();
      return;
    }
    await route.fulfill({ status: 200, contentType: "application/json",
      body: JSON.stringify({ ...snapshot, network: { active_connections: 99, accepted_connections: 100 } }) });
  });
  await page.goto("/remote.html");
  await firstStarted;
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByText("Sign in to read approved hub metrics.")).toBeVisible();
  await page.getByLabel("Administrator account ID").fill("7");
  await page.getByLabel("Account password").fill("new-proof");
  await page.getByLabel("Authenticator code (6 digits)").fill("123456");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByText("99", { exact: true })).toBeVisible();

  const staleResponse = page.waitForResponse((response) =>
    response.url().includes("/remote/v1/summary") && response.status() === 200);
  await oldRequest.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(snapshot) });
  await staleResponse;
  await page.evaluate(() => new Promise<void>((resolve) =>
    requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  await expect(page.getByText("99", { exact: true })).toBeVisible();
  await expect(page.getByText("5", { exact: true })).toHaveCount(0);
});

test("an older read in the same session cannot replace fresher metrics", async ({ page }) => {
  let oldRequest!: Route;
  let signalStarted!: () => void;
  const firstStarted = new Promise<void>((resolve) => { signalStarted = resolve; });
  let reads = 0;
  await page.route("**/remote/v1/session", async (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ schema: 1, authenticated: true, mfa: true, mode: "read-only", csrf: sessionCsrf, expires_in: 120 }),
  }));
  await page.route("**/remote/v1/summary", async (route) => {
    reads++;
    if (reads === 1) { oldRequest = route; signalStarted(); return; }
    await route.fulfill({ status: 200, contentType: "application/json",
      body: JSON.stringify({ ...snapshot, network: { active_connections: 99, accepted_connections: 100 } }) });
  });

  await page.goto("/remote.html");
  await firstStarted;
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(page.getByText("99", { exact: true })).toBeVisible();

  const staleResponse = page.waitForResponse((response) =>
    response.url().includes("/remote/v1/summary") && response.status() === 200);
  await oldRequest.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(snapshot) });
  await staleResponse;
  await page.evaluate(() => new Promise<void>((resolve) =>
    requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  await expect(page.getByText("99", { exact: true })).toBeVisible();
  await expect(page.getByText("5", { exact: true })).toHaveCount(0);
});

test("malformed HTTP 200 metrics fail closed without rendering unsafe nested data", async ({ page }) => {
  await page.route("**/remote/v1/session", async (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ schema: 1, authenticated: true, mfa: true, mode: "read-only", csrf: sessionCsrf, expires_in: 120 }),
  }));
  await page.route("**/remote/v1/summary", async (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ ...snapshot, server: { ...snapshot.server, version: { nested: "private" } } }),
  }));
  await page.goto("/remote.html");
  await expect(page.getByText(/The gateway or hub API is unavailable/)).toBeVisible();
  await expect(page.getByText("Active connections")).toHaveCount(0);
});
