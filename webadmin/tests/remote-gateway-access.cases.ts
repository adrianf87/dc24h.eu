import { test, expect } from "@playwright/test";
import { WEBADMIN_VERSION } from "../src/lib/status.ts";
import { sessionCsrf, snapshot } from "./remote-gateway-data.ts";

test("a successful logout in one tab clears a sibling's private metrics and actions", async ({ page, context }) => {
  await context.route("**/remote/v1/session", route => route.fulfill({
    status: 200, contentType: "application/json", body: JSON.stringify({
      schema: 1, authenticated: true, mfa: true, mode: "read-only", csrf: sessionCsrf, expires_in: 600,
    }),
  }));
  await context.route("**/remote/v1/summary", route => route.fulfill({
    status: 200, contentType: "application/json", body: JSON.stringify(snapshot),
  }));
  await context.route("**/remote/v1/logout", route => route.fulfill({
    status: 200, contentType: "application/json", body: '{"schema":1,"authenticated":false}',
  }));
  const sibling = await context.newPage();
  try {
    await Promise.all([page.goto("/remote.html"), sibling.goto("/remote.html")]);
    await expect(page.getByText("Active connections")).toBeVisible();
    await expect(sibling.getByText("Active connections")).toBeVisible();
    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page.getByText("Sign in to read approved hub metrics.")).toBeVisible();
    await expect(sibling.getByText("Your session expired or was revoked. Sign in again.")).toBeVisible();
    await expect(sibling.getByText("Active connections")).toHaveCount(0);
    await expect(sibling.getByRole("button", { name: "Sign out" })).toHaveCount(0);
  } finally { await sibling.close(); }
});

test("a late initial session response cannot revive a session revoked by a sibling tab", async ({ page }) => {
  await page.addInitScript(() => {
    const fetch = window.fetch.bind(window);
    let started = 0;
    let completed = 0;
    window.fetch = async (...args) => {
      const sessionProbe = args[0] === "/remote/v1/session";
      if (sessionProbe) document.documentElement.dataset.sessionProbesStarted = String(++started);
      const response = await fetch(...args);
      if (sessionProbe) {
        const json = response.json.bind(response);
        response.json = async () => {
          const value: unknown = await json();
          requestAnimationFrame(() => requestAnimationFrame(() => {
            document.documentElement.dataset.sessionProbesCompleted = String(++completed);
          }));
          return value;
        };
      }
      return response;
    };
  });
  let release!: () => void;
  const pending = new Promise<void>((resolve) => { release = resolve; });
  await page.route("**/remote/v1/session", async route => {
    await pending;
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      schema: 1, authenticated: true, mfa: true, mode: "read-only", csrf: sessionCsrf, expires_in: 600,
    }) });
  });
  await page.route("**/remote/v1/summary", route => route.fulfill({ status: 200,
    contentType: "application/json", body: JSON.stringify(snapshot) }));
  await page.goto("/remote.html");
  const html = page.locator("html");
  await expect(html).toHaveAttribute("data-session-probes-started", /[1-9]/);
  const started = (await html.getAttribute("data-session-probes-started"))!;
  await page.evaluate(() => {
    const sibling = new BroadcastChannel("dc24h-remote-session");
    sibling.postMessage("session-revoked");
    sibling.close();
  });
  const expired = page.getByText("Your session expired or was revoked. Sign in again.");
  await expect(expired).toBeVisible();
  release();
  await expect(html).toHaveAttribute("data-session-probes-completed", started);
  await expect(expired).toBeVisible();
  await expect(page.getByRole("button", { name: "Sign out" })).toHaveCount(0);
});

test("a new password plus TOTP login invalidates the prior sibling view in EN and PL", async ({ page, context }) => {
  const sibling = await context.newPage();
  try {
    await sibling.route("**/remote/v1/session", route => route.fulfill({ status: 200,
      contentType: "application/json", body: JSON.stringify({ schema: 1, authenticated: true,
        mfa: true, mode: "read-only", csrf: sessionCsrf, expires_in: 600 }) }));
    await sibling.route("**/remote/v1/summary", route => route.fulfill({ status: 200,
      contentType: "application/json", body: JSON.stringify(snapshot) }));
    await page.route("**/remote/v1/session", route => route.fulfill({ status: 401,
      contentType: "application/json", body: '{"error":"unauthorized"}' }));
    await page.route("**/remote/v1/challenge", route => route.fulfill({ status: 200,
      contentType: "application/json", body: JSON.stringify({ schema: 1, csrf: "e".repeat(64) }) }));
    await page.route("**/remote/v1/login", route => route.fulfill({ status: 200,
      contentType: "application/json", body: JSON.stringify({ schema: 1, authenticated: true,
        mfa: true, mode: "read-only", csrf: "f".repeat(64), expires_in: 600 }) }));
    await page.route("**/remote/v1/summary", route => route.fulfill({ status: 200,
      contentType: "application/json", body: JSON.stringify(snapshot) }));
    await Promise.all([page.goto("/remote.html"), sibling.goto("/remote.html")]);
    await expect(sibling.getByText("Active connections")).toBeVisible();
    await page.getByLabel("Administrator account ID").fill("8");
    await page.getByLabel("Account password").fill("synthetic-proof");
    await page.getByLabel("Authenticator code (6 digits)").fill("123456");
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(page.getByText("Active connections")).toBeVisible();
    await expect(sibling.getByText("Your session expired or was revoked. Sign in again.")).toBeVisible();
    await expect(sibling.getByText("Active connections")).toHaveCount(0);
    await expect(sibling.getByLabel("Administrator account ID")).toBeFocused();
    await sibling.getByRole("button", { name: "Polski" }).click();
    await expect(sibling.getByText("Sesja wygasła albo została unieważniona. Zaloguj się ponownie.")).toBeVisible();
    await expect(sibling.getByText("Aktywne połączenia")).toHaveCount(0);
    await expect(sibling.locator("main")).not.toContainText("synthetic-proof");
  } finally { await sibling.close(); }
});

test("refused lost-device passkey flow keeps a keyboard-accessible EN/PL password plus TOTP fallback", async ({ page }) => {
  let totpLoginAttempted = false;
  await page.route("**/remote/v1/session", route => route.fulfill({ status: 401,
    contentType: "application/json", body: '{"error":"unauthorized"}' }));
  await page.route("**/remote/v1/challenge", route => route.fulfill({ status: 200,
    contentType: "application/json", body: JSON.stringify({ schema: 1, csrf: "e".repeat(64) }) }));
  await page.route("**/remote/v1/passkey/login/options", route => {
    const form = route.request().postDataJSON() as { actor_id: string; password: string };
    expect(form).toEqual({ actor_id: "7", password: "synthetic-device-proof" });
    return route.fulfill({ status: 403, contentType: "application/json", body: '{"error":"login_refused"}' });
  });
  await page.route("**/remote/v1/login", route => {
    const form = route.request().postDataJSON() as { actor_id: string; password: string; otp: string };
    expect(form).toEqual({ actor_id: "7", password: "synthetic-fallback-proof", otp: "123456" });
    totpLoginAttempted = true;
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      schema: 1, authenticated: true, mfa: true, mode: "read-only", csrf: sessionCsrf, expires_in: 600,
    }) });
  });
  await page.route("**/remote/v1/summary", route => route.fulfill({ status: 200,
    contentType: "application/json", body: JSON.stringify(snapshot) }));
  await page.goto("/remote.html");
  await page.getByLabel("Administrator account ID").fill("7");
  await page.getByLabel("Account password").fill("synthetic-device-proof");
  await page.getByRole("button", { name: "Sign in with passkey" }).click();
  await expect(page.getByText("This account is not authorized for remote read-only access.")).toBeVisible();
  await expect(page.getByLabel("Administrator account ID")).toBeFocused();
  await expect(page.getByLabel("Account password")).toHaveValue("");
  await expect(page.getByLabel("Authenticator code (6 digits)")).toBeVisible();
  await page.getByRole("button", { name: "Polski" }).click();
  await expect(page.getByLabel("Kod uwierzytelniający (6 cyfr)")).toBeVisible();
  await page.getByLabel("Hasło konta").fill("synthetic-fallback-proof");
  await page.getByLabel("Kod uwierzytelniający (6 cyfr)").fill("123456");
  await page.getByRole("button", { name: "Zaloguj", exact: true }).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByText("Aktywne połączenia")).toBeVisible();
  expect(totpLoginAttempted).toBe(true);
  await expect(page.locator("main")).not.toContainText("synthetic-device-proof");
  await expect(page.locator("main")).not.toContainText("synthetic-fallback-proof");
});

test("private bilingual incident timeline remains keyboard-readable on mobile without privileged writes", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 812 });
  const writes: string[] = [];
  page.on("request", request => { if (request.method() !== "GET") writes.push(request.url()); });
  await page.route("**/remote/v1/session", route => route.fulfill({ status: 200,
    contentType: "application/json", body: JSON.stringify({ schema: 1, authenticated: true,
      mfa: true, mode: "read-only", csrf: sessionCsrf, expires_in: 600 }) }));
  await page.route("**/remote/v1/summary", route => route.fulfill({ status: 200,
    contentType: "application/json", body: JSON.stringify({ ...snapshot,
      observation: { schema: 1, source_age_ms: 500 }, incidents: {
        schema: 1, state: "observed", events: [
          { kind: "hub_stopped", age_seconds: 3 },
          { kind: "transport_refusals", age_seconds: 1 },
        ], alerts: [{ kind: "transport_refusals", age_seconds: 1 }],
      },
    }) }));
  await page.goto("/remote.html");
  const incidentRegion = page.getByRole("region", { name: "Private incident overview" });
  await expect(page.locator(".remote-panel")).not.toHaveAttribute("aria-live", "polite");
  await expect(page.locator("main.remote-shell")).toHaveAttribute("lang", "en");
  await expect(incidentRegion.getByRole("heading", { name: "Recent aggregate service events" })).toBeVisible();
  await expect(incidentRegion.getByText("Transport security refusal threshold reached")).toBeVisible();
  await expect(incidentRegion.getByText("Aggregate security signals: 1")).toBeVisible();
  await expect(incidentRegion.getByText(/\b\d+ s\b/).first()).toBeVisible();
  await page.getByRole("button", { name: "Polski" }).click();
  await expect(page.locator("main.remote-shell")).toHaveAttribute("lang", "pl");
  const plRegion = page.getByRole("region", { name: "Prywatny przegląd incydentów" });
  await expect(plRegion.getByRole("heading", { name: "Ostatnie zbiorcze zdarzenia usługi" })).toBeVisible();
  await page.getByRole("button", { name: "Potwierdź lokalnie" }).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByText("Potwierdzono tylko na tym ekranie; nie wysłano żadnej akcji do serwera.")).toBeVisible();
  expect(writes).toEqual([]);
  for (const title of ["Start", "Stop", "Restart", "Grant"]) {
    await expect(page.getByRole("button", { name: title, exact: true })).toHaveCount(0);
  }
});

test("retained incidents after restart are labeled historical in EN/PL and allow only local acknowledgment", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 812 });
  const writes: string[] = [];
  page.on("request", req => { if (req.method() !== "GET") writes.push(req.url()); });
  await page.route("**/remote/v1/session", route => route.fulfill({ status: 200,
    contentType: "application/json", body: JSON.stringify({ schema: 1, authenticated: true,
      mfa: true, mode: "read-only", csrf: sessionCsrf, expires_in: 600 }) }));
  await page.route("**/remote/v1/summary", route => route.fulfill({ status: 200,
    contentType: "application/json", body: JSON.stringify({ ...snapshot,
      observation: { schema: 1, source_age_ms: 100 },
      incidents: { schema: 1, state: "unknown", events: [], alerts: [],
        retained: { state: "available", events: [{ kind: "hub_stopped", age_seconds: 3 }] } },
    }) }));
  await page.goto("/remote.html");
  await expect(page.getByText("Incident history is unavailable or not yet verified; this does not mean the service is healthy.")).toBeVisible();
  const history = page.getByRole("region", { name: "Retained local incident history (not live)" });
  await expect(history.getByText(/Hub stopped/)).toBeVisible();
  await page.getByRole("button", { name: "Polski" }).click();
  const polish = page.getByRole("region", { name: "Zachowana lokalna historia incydentów (nie na żywo)" });
  await expect(polish.getByText(/Hub zatrzymany/)).toBeVisible();
  await page.getByRole("button", { name: "Potwierdź lokalnie" }).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("status").filter({ hasText: "Potwierdzono tylko na tym ekranie" })).toBeVisible();
  expect(writes).toEqual([]);
});

test("remote read-only screen needs a session, supports EN/PL and never offers hub-control mutations", async ({ page }) => {
  let loggedIn = false;
  await page.route("**/remote/v1/session", async (route) => {
    await route.fulfill({ status: loggedIn ? 200 : 401, contentType: "application/json",
      body: loggedIn ? JSON.stringify({ schema: 1, authenticated: true, mfa: true, mode: "read-only", csrf: sessionCsrf, expires_in: 120 }) :
        '{"error":"unauthorized"}' });
  });
  await page.route("**/remote/v1/challenge", async (route) => {
    await route.fulfill({ status: 200, contentType: "application/json",
      body: JSON.stringify({ schema: 1, csrf: "e".repeat(64) }) });
  });
  await page.route("**/remote/v1/login", async (route) => {
    const body = route.request().postDataJSON() as {actor_id:string;password:string;otp:string};
    expect(body.actor_id).toBe("7");
    expect(body.password).toBe("example-proof");
    expect(body.otp).toBe("123456");
    expect(route.request().headers()["x-dc24h-remote-csrf"]).toBe("e".repeat(64));
    loggedIn = true;
    await route.fulfill({ status: 200, contentType: "application/json",
      body: JSON.stringify({ schema: 1, authenticated: true, mfa: true, mode: "read-only", csrf: sessionCsrf, expires_in: 600 }) });
  });
  await page.route("**/remote/v1/summary", async (route) => {
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(snapshot) });
  });
  await page.route("**/remote/v1/logout", async (route) => {
    expect(route.request().headers()["x-dc24h-remote-csrf"]).toBe(sessionCsrf);
    loggedIn = false;
    await route.fulfill({ status: 200, contentType: "application/json", body: '{"schema":1,"authenticated":false}' });
  });
  await page.goto("/remote.html");
  await expect(page.getByText("Sign in to read approved hub metrics.")).toBeVisible();
  await page.getByRole("button", { name: "Polski" }).click();
  await expect(page.getByText("Zaloguj się, aby odczytać zatwierdzone dane huba.")).toBeVisible();
  await page.getByLabel("ID konta administratora").fill("7");
  await page.getByLabel("Hasło konta").fill("example-proof");
  await page.getByLabel("Kod uwierzytelniający (6 cyfr)").fill("123456");
  await page.getByRole("button", { name: "Zaloguj", exact: true }).click();
  await expect(page.getByText(WEBADMIN_VERSION, { exact: true })).toBeVisible();
  await expect(page.getByText(/Pozostały czas sesji \(orientacyjny\):/)).toBeVisible();
  await expect(page.getByText("Aktywne połączenia")).toBeVisible();
  await expect(page.getByText("Użytkownicy online")).toBeVisible();
  await expect(page.getByRole("region", { name: "Prywatny przegląd incydentów" })).toBeVisible();
  await expect(page.getByText("Niedostępne w zatwierdzonym widoku tylko do odczytu")).toBeVisible();
  const acknowledgedRequests: string[] = [];
  page.on("request", request => {
    if (request.method() !== "GET") acknowledgedRequests.push(request.url());
  });
  await page.getByRole("button", { name: "Potwierdź lokalnie" }).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("status").filter({ hasText: "Potwierdzono tylko na tym ekranie" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Potwierdź lokalnie" })).toBeDisabled();
  await expect(page.getByRole("button", { name: "Potwierdź lokalnie" })).toHaveAttribute("aria-pressed", "true");
  await page.getByRole("button", { name: "Odśwież", exact: true }).click();
  await expect(page.getByRole("button", { name: "Potwierdź lokalnie" })).toBeEnabled();
  await expect(page.getByRole("button", { name: "Potwierdź lokalnie" })).toHaveAttribute("aria-pressed", "false");
  await page.getByRole("button", { name: "English" }).click();
  await expect(page.getByText("Incident history is unavailable or not yet verified; this does not mean the service is healthy.")).toBeVisible();
  await page.getByRole("button", { name: "Polski" }).click();
  expect(acknowledgedRequests).toEqual([]);
  for (const title of ["Start", "Stop", "Restart", "Edit", "Restore", "Grant"]) {
    await expect(page.getByRole("button", { name: title, exact: true })).toHaveCount(0);
  }
  await page.getByRole("button", { name: "Wyloguj" }).click();
  await expect(page.getByText("Zaloguj się, aby odczytać zatwierdzone dane huba.")).toBeVisible();
  await expect(page.getByRole("region", { name: "Prywatny przegląd incydentów" })).toHaveCount(0);
});
