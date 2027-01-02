import { test, expect, type Route } from "@playwright/test";
import { sessionCsrf, snapshot } from "./remote-gateway-data.ts";

test("local passkey inventory rotates the browser session across tabs and clears it on revocation", async ({ page, context }) => {
  let revoked = false;
  let name = "My phone";
  let holdSummary = false;
  let staleSummary!: Route;
  let signalStale!: () => void;
  const staleStarted = new Promise<void>(resolve => { signalStale = resolve; });
  await context.route("**/remote/v1/session", route => route.fulfill({
    status: revoked ? 401 : 200, contentType: "application/json",
    body: revoked ? '{"error":"unauthorized"}' : JSON.stringify({
      schema: 1, authenticated: true, mfa: true, mode: "read-only", csrf: sessionCsrf, expires_in: 600,
    }),
  }));
  await page.route("**/remote/v1/summary", route => {
    if (holdSummary) { holdSummary = false; staleSummary = route; signalStale(); return; }
    return route.fulfill({
      status: 200, contentType: "application/json", body: JSON.stringify(snapshot),
    });
  });
  await context.route("**/remote/v1/summary", route => route.fulfill({
    status: 200, contentType: "application/json", body: JSON.stringify(snapshot),
  }));
  await page.route("**/remote/v1/passkey/devices", route => route.fulfill({
    status: 200, contentType: "application/json", body: JSON.stringify({ schema: 1, devices: [{
      id: "p".repeat(32), name, device_type: "multiDevice", backed_up: true,
      created_at: 1000, last_used_at: null,
    }] }),
  }));
  await page.route("**/remote/v1/passkey/device/rename", async route => {
    expect(route.request().headers()["x-dc24h-remote-csrf"]).toBe(sessionCsrf);
    const body = route.request().postDataJSON() as { id: string; name: string };
    expect(body.id).toBe("p".repeat(32));
    name = body.name;
    await route.fulfill({ status: 200, contentType: "application/json",
      body: JSON.stringify({ schema: 1, renamed: true, csrf: "a".repeat(64) }) });
  });
  await page.route("**/remote/v1/passkey/device/revoke", async route => {
    // Device rename rotates the administrator session and its CSRF token.
    expect(route.request().headers()["x-dc24h-remote-csrf"]).toBe("a".repeat(64));
    revoked = true;
    await route.fulfill({ status: 200, contentType: "application/json", body: '{"schema":1,"revoked":true}' });
  });
  await page.goto("/remote.html");
  await expect(page.getByText("Passkeys / trusted devices")).toBeVisible();
  await expect(page.getByText("Active connections")).toBeVisible();
  const sibling = await context.newPage();
  await sibling.goto("/remote.html");
  await expect(sibling.getByText("Active connections")).toBeVisible();
  await page.getByRole("button", { name: "Refresh devices" }).click();
  await expect(page.getByText("My phone")).toBeVisible();
  holdSummary = true;
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await staleStarted;
  await page.getByLabel("Device name").fill("Work laptop");
  await page.getByRole("button", { name: "Rename" }).click();
  await expect(page.getByText("Work laptop")).toBeVisible();
  await expect(sibling.getByText("Your session expired or was revoked. Sign in again.")).toBeVisible();
  await expect(sibling.getByText("Active connections")).toHaveCount(0);
  // The delayed read still belongs to the old session cookie, revoked by
  // the rename. Its 403 must not invalidate the successful rotated session.
  const oldResponse = page.waitForResponse(response =>
    response.url().endsWith("/remote/v1/summary") && response.status() === 403);
  await staleSummary.fulfill({ status: 403, contentType: "application/json", body: '{"error":"forbidden"}' });
  await oldResponse;
  await page.evaluate(() => new Promise<void>(resolve =>
    requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  await expect(page.getByRole("button", { name: "Sign out" })).toBeVisible();
  await expect(page.getByText("Active connections")).toBeVisible();
  await page.getByRole("button", { name: "Revoke" }).click();
  await expect(page.getByText(/Revoke this passkey\?/)).toBeVisible();
  expect(revoked).toBe(false);
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByText(/Revoke this passkey\?/)).toHaveCount(0);
  await page.getByRole("button", { name: "Revoke" }).click();
  await page.getByRole("button", { name: "Confirm revocation" }).click();
  await expect(page.getByText("Sign in to read approved hub metrics.")).toBeVisible();
  await expect(page.getByText("The key was revoked and sessions were ended.")).toBeVisible();
});

test("device inventory outages on refresh and after rotation clear stale device actions", async ({ page }) => {
  let outage = false;
  let csrf = sessionCsrf;
  await page.route("**/remote/v1/session", route => route.fulfill({
    status: 200, contentType: "application/json", body: JSON.stringify({ schema: 1,
      authenticated: true, mfa: true, mode: "read-only", csrf, expires_in: 90 }),
  }));
  await page.route("**/remote/v1/summary", route => route.fulfill({
    status: 200, contentType: "application/json", body: JSON.stringify(snapshot),
  }));
  await page.route("**/remote/v1/passkey/devices", route => route.fulfill({
    status: outage ? 503 : 200, contentType: "application/json",
    body: outage ? '{"error":"unavailable"}' : JSON.stringify({schema: 1, devices: [{
      id: "p".repeat(32), name: "Current key", device_type: "singleDevice", backed_up: false,
      created_at: 1000, last_used_at: null,
    }]}),
  }));
  await page.route("**/remote/v1/passkey/device/rename", route => {
    csrf = "a".repeat(64);
    outage = true;
    return route.fulfill({ status: 200, contentType: "application/json",
      body: JSON.stringify({ schema: 1, renamed: true, csrf }) });
  });
  await page.goto("/remote.html");
  await expect(page.getByText(/Session time remaining \(approximate\):/)).toBeVisible();
  await page.getByRole("button", { name: "Refresh devices" }).click();
  await expect(page.getByText("Current key")).toBeVisible();
  await expect(page.getByText(/Last used: Not used yet/)).toBeVisible();
  outage = true;
  await page.getByRole("button", { name: "Refresh devices" }).click();
  await expect(page.getByText("Current key")).toHaveCount(0);
  await expect(page.getByText(/Device list is unavailable/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Revoke" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Sign out" })).toBeVisible();

  outage = false;
  await page.getByRole("button", { name: "Refresh devices" }).click();
  await expect(page.getByText("Current key")).toBeVisible();
  await page.getByLabel("Device name").fill("Renamed key");
  await page.getByRole("button", { name: "Rename" }).click();
  await expect(page.getByText(/Device list is unavailable/)).toBeVisible();
  await expect(page.getByText("Passkey operation completed.")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Revoke" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Sign out" })).toBeVisible();
});


for (const { status, body, contentType, message } of [
  { status: 401, body: "", contentType: "text/plain", message: "Your session expired or was revoked. Sign in again." },
  { status: 403, body: "<p>Forbidden</p>", contentType: "text/html", message: "This account is not authorized for remote read-only access." },
]) {
  test(`remote device authorization failure ${status} without JSON clears cached metrics and controls`, async ({ page }) => {
    let rejected = false;
    await page.route("**/remote/v1/session", route => route.fulfill({ json: {
      schema: 1, authenticated: true, mfa: true, mode: "read-only", csrf: sessionCsrf, expires_in: 600,
    } }));
    await page.route("**/remote/v1/summary", route => route.fulfill({ json: snapshot }));
    await page.route("**/remote/v1/passkey/devices", route => rejected
      ? route.fulfill({ status, body, contentType })
      : route.fulfill({ json: { schema: 1, devices: [{
        id: "p".repeat(32), name: "Current key", device_type: "singleDevice", backed_up: false,
        created_at: 1000, last_used_at: null,
      }] } }));
    await page.goto("/remote.html");
    await expect(page.getByText("Active connections")).toBeVisible();
    await page.getByRole("button", { name: "Refresh devices" }).click();
    await expect(page.getByText("Current key")).toBeVisible();

    rejected = true;
    await page.getByRole("button", { name: "Refresh devices" }).click();
    await expect(page.getByText(message)).toBeVisible();
    await expect(page.getByText("Active connections")).toHaveCount(0);
    await expect(page.getByText("Current key")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Add passkey" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Sign out" })).toHaveCount(0);
  });
}

test("session countdown starts at the server lifetime even after delayed inspection", async ({ page }) => {
  await page.route("**/remote/v1/session", async route => {
    // The old wall-clock deadline was calculated later than the initial clock
    // state. ceil() then displayed 11 minutes for a 10-minute session.
    await new Promise(resolve => setTimeout(resolve, 100));
    await route.fulfill({ status: 200, contentType: "application/json",
      body: JSON.stringify({ schema: 1, authenticated: true, mfa: true,
        mode: "read-only", csrf: sessionCsrf, expires_in: 600 }) });
  });
  await page.route("**/remote/v1/summary", route => route.fulfill({
    status: 200, contentType: "application/json", body: JSON.stringify(snapshot),
  }));
  await page.goto("/remote.html");
  await expect(page.getByText("Session time remaining (approximate): 10 min")).toBeVisible();
});

test("verified remote reads renew the countdown and expired observations disappear on time", async ({ page }) => {
  await page.clock.install({ time: new Date("2026-11-24T12:00:00Z") });
  const header = "X-DC24H-Remote-Expires-In-Ms";
  await page.route("**/remote/v1/session", route => route.fulfill({
    json: { schema: 1, authenticated: true, mfa: true, mode: "read-only", csrf: sessionCsrf, expires_in: 120 },
    headers: { [header]: "120000" },
  }));
  let remaining = 120_000;
  let holdSummary = false;
  let delayed: Route | undefined;
  await page.route("**/remote/v1/summary", route => {
    if (holdSummary) { delayed = route; return; }
    return route.fulfill({ json: snapshot, headers: { [header]: String(remaining) } });
  });
  const countdown = (minutes: number) => page.getByText("Session time remaining (approximate): " + minutes + " min");
  const refresh = page.getByRole("button", { name: "Refresh", exact: true });
  const metrics = page.getByText("Active connections");

  await page.goto("/remote.html");
  await expect(metrics).toBeVisible();
  await page.clock.fastForward(65_000);
  await refresh.click();
  await expect(countdown(2)).toBeVisible();

  holdSummary = true;
  await refresh.click();
  await expect.poll(() => !!delayed).toBe(true);
  await page.clock.runFor(3000);
  await delayed!.fulfill({ json: snapshot, headers: { [header]: "5000" } });
  await expect(countdown(1)).toBeVisible();
  await expect(metrics).toBeVisible();
  await page.clock.runFor(2300);
  await expect(metrics).toHaveCount(0);
  await expect(page.getByText("Session lifetime is being revalidated.")).toBeVisible();

  holdSummary = false;
  remaining = 119_000;
  await refresh.click();
  await expect(countdown(2)).toBeVisible();
  await expect(metrics).toBeVisible();
});

test("refused passkey enrollment leaves no device, secret or pending privileged action in the browser", async ({ page }) => {
  let finishCalls = 0;
  await page.route("**/remote/v1/session", route => route.fulfill({
    status: 200, contentType: "application/json", body: JSON.stringify({
      schema: 1, authenticated: true, mfa: true, mode: "read-only", csrf: sessionCsrf, expires_in: 600,
    }),
  }));
  await page.route("**/remote/v1/summary", route => route.fulfill({
    status: 200, contentType: "application/json", body: JSON.stringify(snapshot),
  }));
  await page.route("**/remote/v1/passkey/devices", route => route.fulfill({
    status: 200, contentType: "application/json", body: '{"schema":1,"devices":[]}',
  }));
  await page.route("**/remote/v1/passkey/enroll/options", async route => {
    expect(route.request().headers()["x-dc24h-remote-csrf"]).toBe(sessionCsrf);
    expect(route.request().postDataJSON()).toEqual({});
    await route.fulfill({ status: 403, contentType: "application/json", body: '{"error":"enrollment_refused"}' });
  });
  await page.route("**/remote/v1/passkey/enroll/finish", async route => {
    finishCalls++;
    await route.fulfill({ status: 403, contentType: "application/json", body: '{"error":"forbidden"}' });
  });
  await page.goto("/remote.html");
  await expect(page.getByText("Active connections")).toBeVisible();
  await page.getByRole("button", { name: "Refresh devices" }).click();
  await expect(page.getByText("No passkeys enrolled yet.")).toBeVisible();
  await page.getByRole("button", { name: "Add passkey" }).click();
  await expect(page.getByText("Passkey operation was refused. Sign in again if recent verification is required.")).toBeVisible();
  await expect(page.getByText("No passkeys enrolled yet.")).toBeVisible();
  await expect(page.getByText("Active connections")).toBeVisible();
  await expect(page.getByRole("button", { name: "Revoke" })).toHaveCount(0);
  expect(finishCalls).toBe(0);
  await expect(page.locator("main")).not.toContainText("session=" + sessionCsrf);
});
