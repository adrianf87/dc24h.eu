import { test, expect, type Route } from "@playwright/test";
import { sessionCsrf, snapshot } from "./remote-gateway-data.ts";

test("a delayed device revocation response cannot sign out a newer session", async ({ page }) => {
  let oldRevoke!: Route;
  let signalStarted!: () => void;
  const revokeStarted = new Promise<void>(resolve => { signalStarted = resolve; });
  await page.route("**/remote/v1/session", route => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ schema: 1, authenticated: true, mfa: true,
      mode: "read-only", csrf: sessionCsrf, expires_in: 600 }),
  }));
  await page.route("**/remote/v1/summary", route => route.fulfill({
    status: 200, contentType: "application/json", body: JSON.stringify(snapshot),
  }));
  await page.route("**/remote/v1/passkey/devices", route => route.fulfill({
    status: 200, contentType: "application/json", body: JSON.stringify({ schema: 1, devices: [{
      id: "p".repeat(32), name: "Old device", device_type: "multiDevice", backed_up: true,
      created_at: 1000, last_used_at: null,
    }] }),
  }));
  await page.route("**/remote/v1/passkey/device/revoke", route => {
    oldRevoke = route;
    signalStarted();
    // The server has processed the old revoke, but its HTTP reply is delayed.
  });
  await page.route("**/remote/v1/logout", route => route.fulfill({
    status: 200, contentType: "application/json", body: '{"schema":1,"authenticated":false}',
  }));
  await page.route("**/remote/v1/challenge", route => route.fulfill({
    status: 200, contentType: "application/json", body: JSON.stringify({ schema: 1, csrf: "e".repeat(64) }),
  }));
  await page.route("**/remote/v1/login", route => route.fulfill({
    status: 200, contentType: "application/json", body: JSON.stringify({ schema: 1,
      authenticated: true, mfa: true, mode: "read-only", csrf: "f".repeat(64), expires_in: 600 }),
  }));

  await page.goto("/remote.html");
  await page.getByRole("button", { name: "Refresh devices" }).click();
  await expect(page.getByText("Old device")).toBeVisible();
  await page.getByRole("button", { name: "Revoke" }).click();
  // Stage III requires an explicit second confirmation before the mutation
  // request starts. Its delayed response must still not revoke a new login.
  await page.getByRole("button", { name: "Confirm revocation" }).click();
  await revokeStarted;
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByText("Sign in to read approved hub metrics.")).toBeVisible();
  await page.getByLabel("Administrator account ID").fill("8");
  await page.getByLabel("Account password").fill("new-proof");
  await page.getByLabel("Authenticator code (6 digits)").fill("123456");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByText("Active connections")).toBeVisible();

  const oldResponse = page.waitForResponse(response =>
    response.url().endsWith("/remote/v1/passkey/device/revoke") && response.status() === 200);
  await oldRevoke.fulfill({ status: 200, contentType: "application/json", body: '{"schema":1,"revoked":true}' });
  await oldResponse;
  await page.evaluate(() => new Promise<void>(resolve =>
    requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  await expect(page.getByRole("button", { name: "Sign out" })).toBeVisible();
  await expect(page.getByText("Active connections")).toBeVisible();
  await expect(page.getByText("The key was revoked and sessions were ended.")).toHaveCount(0);
});

test("an older device inventory cannot replace a newer refresh", async ({ page }) => {
  let delayed!: Route;
  let signalStarted!: () => void;
  const started = new Promise<void>(resolve => { signalStarted = resolve; });
  let reads = 0;
  await page.route("**/remote/v1/session", route => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ schema: 1, authenticated: true, mfa: true,
      mode: "read-only", csrf: sessionCsrf, expires_in: 600 }),
  }));
  await page.route("**/remote/v1/summary", route => route.fulfill({
    status: 200, contentType: "application/json", body: JSON.stringify(snapshot),
  }));
  const inventory = (name: string) => JSON.stringify({ schema: 1, devices: [{
    id: "p".repeat(32), name, device_type: "multiDevice", backed_up: true,
    created_at: 1000, last_used_at: null,
  }] });
  await page.route("**/remote/v1/passkey/devices", async route => {
    if (++reads === 1) { delayed = route; signalStarted(); return; }
    await route.fulfill({ status: 200, contentType: "application/json", body: inventory("New name") });
  });
  await page.goto("/remote.html");
  await page.getByRole("button", { name: "Refresh devices" }).click();
  await started;
  await page.getByRole("button", { name: "Refresh devices" }).click();
  await expect(page.getByText("New name")).toBeVisible();
  const oldResponse = page.waitForResponse(response =>
    response.url().endsWith("/remote/v1/passkey/devices") && response.status() === 200 &&
    response.request().method() === "GET");
  await delayed.fulfill({ status: 200, contentType: "application/json", body: inventory("Stale name") });
  await oldResponse;
  await page.evaluate(() => new Promise<void>(resolve =>
    requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  await expect(page.getByText("New name")).toBeVisible();
  await expect(page.getByText("Stale name")).toHaveCount(0);
});

test("remote view fails closed on unavailable API and does not render stale metrics", async ({ page }) => {
  await page.route("**/remote/v1/session", async (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ schema: 1, authenticated: true, mfa: true, mode: "read-only", csrf: sessionCsrf, expires_in: 120 }),
  }));
  await page.route("**/remote/v1/summary", async (route) => route.fulfill({
    status: 503, contentType: "application/json", body: '{"error":"unavailable"}',
  }));
  await page.goto("/remote.html");
  await expect(page.getByText(/The gateway or hub API is unavailable/)).toBeVisible();
  await expect(page.getByText("Active connections")).toHaveCount(0);
});

test("stale incident counters expire within 46 seconds when summary refresh hangs", async ({ page }) => {
  await page.clock.install({ time: new Date("2026-11-24T12:00:00Z") });
  await page.route("**/remote/v1/session", route => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ schema: 1, authenticated: true, mfa: true, mode: "read-only",
      csrf: sessionCsrf, expires_in: 600 }),
  }));
  let reads = 0;
  await page.route("**/remote/v1/summary", route => {
    if (++reads > 1) return; // Simulate an in-flight read that never completes.
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(snapshot) });
  });
  await page.goto("/remote.html");
  await expect(page.getByRole("region", { name: "Private incident overview" })).toBeVisible();
  await expect(page.getByText("Active connections")).toBeVisible();
  await page.clock.runFor(46_000);
  await expect(page.getByRole("region", { name: "Private incident overview" })).toHaveCount(0);
  await expect(page.getByText("Active connections")).toHaveCount(0);
  await expect(page.getByText("Read expired; old counters are hidden until a verified refresh.")).toBeVisible();
  expect(reads).toBeGreaterThan(1);
});

test("source-age budget expires early even with a fresh browser receipt", async ({ page }) => {
  await page.clock.install({ time: new Date("2026-11-24T12:00:00Z") });
  await page.route("**/remote/v1/session", route => route.fulfill({ status: 200,
    contentType: "application/json", body: JSON.stringify({ schema: 1, authenticated: true,
      mfa: true, mode: "read-only", csrf: sessionCsrf, expires_in: 600 }) }));
  let reads = 0;
  await page.route("**/remote/v1/summary", route => {
    if (++reads > 1) return;
    return route.fulfill({ status: 200, contentType: "application/json",
      body: JSON.stringify({ ...snapshot, observation: { schema: 1, source_age_ms: 10_000 },
        incidents: { schema: 1, state: "unknown", events: [], alerts: [],
          retained: { state: "available", events: [{ kind: "hub_stopped", age_seconds: 3 }] } } }) });
  });
  await page.goto("/remote.html");
  await expect(page.getByText("Incident history is unavailable or not yet verified; this does not mean the service is healthy.")).toBeVisible();
  await expect(page.getByRole("region", { name: "Retained local incident history (not live)" })).toBeVisible();
  await expect(page.getByText("Active connections")).toBeVisible();
  await page.clock.runFor(36_000);
  await expect(page.getByText("Active connections")).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Retained local incident history (not live)" })).toHaveCount(0);
  await expect(page.getByText("Read expired; old counters are hidden until a verified refresh.")).toBeVisible();
  await page.getByRole("button", { name: "Polski" }).click();
  await expect(page.getByText("Odczyt nieaktualny; poprzednie liczniki ukryto do czasu weryfikacji.")).toBeVisible();
  await expect(page.getByRole("region", { name: "Zachowana lokalna historia incydentów (nie na żywo)" })).toHaveCount(0);
  expect(reads).toBeGreaterThan(1);
});

test("delayed summary delivery consumes the source-age budget", async ({ page }) => {
  await page.clock.install({ time: new Date("2026-11-24T12:00:00Z") });
  await page.route("**/remote/v1/session", route => route.fulfill({ status: 200,
    contentType: "application/json", body: JSON.stringify({ schema: 1, authenticated: true,
      mfa: true, mode: "read-only", csrf: sessionCsrf, expires_in: 600 }) }));
  let firstRead: Route | undefined;
  await page.route("**/remote/v1/summary", route => { firstRead ??= route; });
  await page.goto("/remote.html");
  await expect.poll(() => !!firstRead).toBe(true);
  await page.clock.runFor(6_000);
  await firstRead!.fulfill({ status: 200, contentType: "application/json",
    body: JSON.stringify({ ...snapshot, observation: { schema: 1, source_age_ms: 10_000 } }) });
  const metrics = page.getByText("Active connections");
  await expect(metrics).toBeVisible();
  await page.clock.runFor(28_000);
  await expect(metrics).toBeVisible();
  await page.clock.runFor(2_000);
  await expect(metrics).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Private incident overview" })).toHaveCount(0);
  await expect(page.getByText("Read expired; old counters are hidden until a verified refresh.")).toBeVisible();
});

test("remote view clears previously displayed metrics after session expiration", async ({ page }) => {
  let expired = false;
  await page.route("**/remote/v1/session", async (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ schema: 1, authenticated: true, mfa: true, mode: "read-only", csrf: sessionCsrf, expires_in: 120 }),
  }));
  await page.route("**/remote/v1/summary", async (route) => route.fulfill({
    status: expired ? 401 : 200, contentType: "application/json",
    body: expired ? '{"error":"unauthorized"}' : JSON.stringify(snapshot),
  }));
  await page.goto("/remote.html");
  await expect(page.getByText("Active connections")).toBeVisible();
  expired = true;
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(page.getByText("Your session expired or was revoked. Sign in again.")).toBeVisible();
  await expect(page.getByText("Active connections")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Sign out" })).toHaveCount(0);
});

test("a delayed denial from the previous session cannot expire a new login", async ({ page }) => {
  let firstRequest!: Route;
  let signalStarted!: () => void;
  const firstStarted = new Promise<void>((resolve) => { signalStarted = resolve; });
  let summaries = 0;
  await page.route("**/remote/v1/session", async (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ schema: 1, authenticated: true, mfa: true, mode: "read-only", csrf: sessionCsrf, expires_in: 120 }),
  }));
  await page.route("**/remote/v1/challenge", async (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ schema: 1, csrf: "e".repeat(64) }),
  }));
  await page.route("**/remote/v1/login", async (route) => route.fulfill({
    status: 200, contentType: "application/json",
    body: JSON.stringify({ schema: 1, authenticated: true, mfa: true, mode: "read-only", csrf: "f".repeat(64), expires_in: 600 }),
  }));
  await page.route("**/remote/v1/summary", async (route) => {
    summaries++;
    if (summaries === 1) {
      firstRequest = route;
      signalStarted();
      return; // Leave the old session request in flight.
    }
    await route.fulfill(summaries === 2
      ? { status: 401, contentType: "application/json", body: '{"error":"unauthorized"}' }
      : { status: 200, contentType: "application/json", body: JSON.stringify(snapshot) });
  });

  await page.goto("/remote.html");
  await firstStarted;
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(page.getByText("Your session expired or was revoked. Sign in again.")).toBeVisible();
  await page.getByLabel("Administrator account ID").fill("7");
  await page.getByLabel("Account password").fill("correct");
  await page.getByLabel("Authenticator code (6 digits)").fill("123456");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByText("Active connections")).toBeVisible();

  const oldResponse = page.waitForResponse((response) =>
    response.url().includes("/remote/v1/summary") && response.status() === 401);
  await firstRequest.fulfill({ status: 401, contentType: "application/json", body: '{"error":"unauthorized"}' });
  await oldResponse;
  await page.evaluate(() => new Promise<void>((resolve) =>
    requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  await expect(page.getByRole("button", { name: "Sign out" })).toBeVisible();
  await expect(page.getByText("Active connections")).toBeVisible();
});
