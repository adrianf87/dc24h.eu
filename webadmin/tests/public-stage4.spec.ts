import { expect, test } from "@playwright/test";
import { readFile } from "node:fs/promises";
import { chatConfiguration, dashboardSnapshot, snapshot, transferConfiguration } from "./fixtures.ts";
import { TRANSFER_COUNTERS } from "../src/lib/transfer-status.ts";
import { MAXMINDDB_EDITIONS } from "../src/lib/maxminddb.ts";
import type { HublistEntry } from "../src/lib/hublist.ts";
import { tlsStatus } from "./tls-renewal-fixture.ts";

test("Stage IV requires accepting the linked hub terms before requesting a registration code", async ({ page }) => {
  const csrf = "a".repeat(64);
  const sent: unknown[] = [];
  await page.route("**/stage4/v1/**", async route => {
    const request = route.request();
    const endpoint = new URL(request.url()).pathname.slice("/stage4/v1/".length);
    if (endpoint === "session") return route.fulfill({ status: 401, json: { error: "unauthorized" } });
    if (endpoint === "challenge") return route.fulfill({ json: { schema: 1, csrf } });
    expect(endpoint).toBe("register/send");
    expect(request.headers()["x-dc24h-stage4-csrf"]).toBe(csrf);
    sent.push(request.postDataJSON());
    return route.fulfill({ json: { schema: 1, csrf, expires_in: 300 } });
  });

  await page.goto("/public-stage4/index.html");
  await expect(page.locator('head meta[name="description"]')).toHaveAttribute("content", /\S/);
  await expect(page.locator('head meta[name="robots"]')).toHaveAttribute("content", "index, follow");
  await expect(page.locator('head link[rel="canonical"]')).toHaveAttribute("href", "./");
  await expect(page.locator("#login-form")).toHaveAttribute("method", "post");
  await expect(page.locator("#code-form")).toHaveAttribute("method", "post");
  await expect(page.locator("#login-form input[name], #code-form input[name]")).toHaveCount(0);
  await expect(page.locator("h1")).toHaveCount(1);
  await expect(page.getByRole("heading", { name: "dc24h.eu WebAdmin", level: 1 })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Zaloguj się", level: 2 })).toBeVisible();
  await page.getByRole("button", { name: "Załóż konto" }).click();
  const form = page.getByRole("region", { name: "Załóż konto" });
  await expect(form.getByRole("heading", { name: "Załóż konto", level: 2 })).toBeVisible();
  const terms = form.getByRole("checkbox", { name: "Akceptuję regulamin huba dc24h.eu." });
  await expect(terms).not.toBeChecked();
  const policy = page.waitForEvent("popup");
  await form.getByRole("link", { name: "Regulamin huba", exact: true }).click();
  const documents = await policy;
  await expect(documents).toHaveURL(/\/zasady\.html#regulamin$/);
  await expect(documents.locator('head meta[name="description"]')).toHaveAttribute("content", /\S/);
  await expect(documents.locator('head meta[name="robots"]')).toHaveAttribute("content", "index, follow");
  await expect(documents.locator('head link[rel="canonical"]')).toHaveAttribute("href", "./zasady.html");
  await expect(documents.locator("h1")).toHaveCount(1);
  for (const name of ["Regulamin huba", "Informacja o przetwarzaniu danych (RODO)",
    "Zgłoszenia naruszeń, reklamacje i odwołania", "Licencja GNU GPL v3"]) {
    await expect(documents.getByRole("heading", { name, exact: true })).toBeVisible();
  }
  await documents.close();

  const password = "A new fixture password 73!";
  await form.getByLabel("Nazwa użytkownika").fill("SignupFixture");
  await form.getByLabel("Adres e-mail").fill("signup@example.test");
  await form.getByLabel("Hasło").fill(password);
  const submit = form.getByRole("button", { name: "Wyślij kod rejestracyjny" });
  await submit.click();
  await expect(terms).toBeFocused();
  expect(sent).toEqual([]);
  await terms.check();
  await submit.click();
  await expect(page.getByRole("heading", { name: "Sprawdź pocztę" })).toBeVisible();
  expect(sent).toEqual([{ username: "SignupFixture", email: "signup@example.test", password, termsVersion: "1" }]);
});

test("Stage IV WebAdmin installs the three GeoLite2 archives from the MaxMindDB menu", async ({ page }) => {
  const csrf = "a".repeat(64);
  let role = "owner";
  let installed = false;
  const editions = MAXMINDDB_EDITIONS.map((edition, index) => ({
    edition, build_epoch: index === 0 ? 1796428800 : 1796342400, size: 8192,
  }));
  const archives = MAXMINDDB_EDITIONS.map(edition => Buffer.from("archive for " + edition));
  await page.route("**/stage4/v1/**", async route => {
    const request = route.request();
    const path = new URL(request.url()).pathname.slice("/stage4/v1/".length);
    if (path === "session") return route.fulfill({ json: { schema: 1, authenticated: true, role, csrf } });
    if (path !== "maxminddb") return route.fulfill({ status: 404, json: { error: "not_found" } });
    if (request.method() === "POST") {
      expect(request.headers()["content-type"]).toBe("application/octet-stream");
      expect(request.headers()["x-dc24h-stage4-csrf"]).toBe(csrf);
      const body = request.postDataBuffer()!;
      expect(archives.map((_, index) => body.readUInt32BE(index * 4))).toEqual(archives.map(archive => archive.length));
      expect(body.subarray(12)).toEqual(Buffer.concat(archives));
      installed = true;
    }
    return route.fulfill({ json: { schema: 1, data: { databases: installed ? editions : [] } } });
  });
  await page.goto("/public-stage4/index.html");
  await page.getByRole("navigation", { name: "Administracja" }).getByRole("link", { name: "MaxMindDB" }).click();
  await expect(page.getByText("Hub nie ma zainstalowanych baz GeoLite2.")).toBeVisible();
  await Promise.all(MAXMINDDB_EDITIONS.map((edition, index) => page.getByLabel(edition, { exact: true })
    .setInputFiles({ name: edition + (index === 0 ? "_20261205" : "_20261204") + ".tar.gz",
      mimeType: "application/gzip", buffer: archives[index]! })));
  const manual = page.getByRole("region", { name: "Ręczna instalacja baz" });
  await manual.getByRole("button", { name: "Zainstaluj bazy", exact: true }).click();
  await expect(manual.getByRole("status")).toHaveText("Zainstalowano komplet baz GeoLite2.");
  await expect(page.getByRole("row")).toHaveCount(4);
  role = "administrator";
  await page.reload();
  await expect(page.getByRole("row")).toHaveCount(4);
  await expect(page.getByRole("button", { name: "Zainstaluj bazy", exact: true })).toHaveCount(0);
});

test("the MaxMindDB panel saves a write-only license and follows the automatic update result", async ({ page }) => {
  const csrf = "a".repeat(64);
  const licenseKey = "Fixture_Only_mmk";
  const actions: unknown[] = [];
  const pollHeaders: (string | undefined)[] = [];
  let releaseCheck!: () => void;
  const checkResponse = new Promise<void>(resolve => { releaseCheck = resolve; });
  let state = "disabled";
  await page.clock.install({ time: new Date("2026-12-04T12:00:00Z") });
  await page.clock.pauseAt(new Date("2026-12-04T12:00:01Z"));
  await page.addInitScript(() => {
    const fetch = window.fetch.bind(window);
    let polls = 0;
    let pendingSignal: AbortSignal | null = null;
    window.fetch = (input, init) => {
      const background = new Headers(init?.headers).has("X-DC24H-Background-Refresh");
      if (input === "/stage4/v1/maxminddb" && background && ++polls === 3 && init?.signal) {
        const signal = init.signal;
        pendingSignal = signal;
        document.documentElement.dataset.maxMindPollPending = "true";
        return new Promise((_, reject) => {
          signal.addEventListener("abort", () => reject(signal.reason), { once: true });
        });
      }
      if (input === "/stage4/v1/maxminddb/automatic" && init?.body === '{"action":"disable"}')
        document.documentElement.dataset.maxMindPollCancelled = String(pendingSignal?.aborted);
      return fetch(input, init);
    };
  });
  await page.route("**/stage4/v1/**", async route => {
    const request = route.request();
    const path = new URL(request.url()).pathname.slice("/stage4/v1/".length);
    if (path === "session")
      return route.fulfill({ json: { schema: 1, authenticated: true, role: "owner", csrf } });
    if (path === "maxminddb/automatic") {
      expect(request.method()).toBe("POST");
      expect(request.headers()["x-dc24h-stage4-csrf"]).toBe(csrf);
      const input = request.postDataJSON();
      actions.push(input);
      if (input.action === "check") await checkResponse;
      state = input.action === "disable" ? "disabled" : "queued";
    } else if (path === "maxminddb") {
      pollHeaders.push(request.headers()["x-dc24h-background-refresh"]);
      if (state === "queued") state = "running";
      else if (state === "running") state = "enabled";
    } else return route.fulfill({ status: 404, json: { error: "not_found" } });
    const automatic = { state, last_checked_at: state === "enabled" ? 1796342400 : null,
      next_check_at: state === "disabled" ? null : 1796364000, result: state === "enabled" ? "updated" : null };
    return route.fulfill({ json: { schema: 1, data: { databases: [], automatic } } });
  });
  await page.goto("/public-stage4/index.html#maxminddb");
  const updates = page.getByRole("region", { name: "Automatyczne aktualizacje" });
  const install = page.getByRole("button", { name: "Zainstaluj bazy", exact: true });
  const refresh = page.getByRole("button", { name: "Odśwież", exact: true });
  await expect(updates.getByText("Wyłączone", { exact: true })).toBeVisible();
  await updates.getByLabel("Identyfikator konta MaxMind").fill("42");
  const secret = updates.getByLabel("Klucz licencyjny MaxMind");
  await expect(secret).toHaveAttribute("type", "password");
  await secret.fill(licenseKey);
  await updates.getByRole("button", { name: "Zapisz i aktualizuj" }).click();
  await expect(updates.getByText("Oczekuje na sprawdzenie")).toBeVisible();
  await expect(secret).toHaveValue("");
  await page.clock.runFor(4_100);
  await expect(updates.getByText("Sprawdzanie i aktualizacja", { exact: true })).toBeVisible();
  await expect(install).toBeDisabled();
  await page.clock.runFor(4_100);
  await expect(updates.getByText("Zaktualizowano bazy.")).toBeVisible();
  await expect(install).toBeEnabled();
  expect(pollHeaders).toEqual([undefined, "1", "1"]);
  await updates.getByRole("button", { name: "Aktualizuj teraz" }).click();
  try {
    await expect(refresh).toBeDisabled();
    await expect(install).toBeDisabled();
  } finally { releaseCheck(); }
  await expect(updates.getByText("Oczekuje na sprawdzenie")).toBeVisible();
  await expect(updates.getByText("Zlecono sprawdzenie aktualizacji.")).toBeVisible();
  await page.clock.runFor(4_100);
  const root = page.locator("html");
  await expect(root).toHaveAttribute("data-max-mind-poll-pending", "true");
  await updates.getByRole("button", { name: "Wyłącz i usuń klucz" }).click();
  await expect(root).toHaveAttribute("data-max-mind-poll-cancelled", "true");
  await expect(updates.getByText("Wyłączone", { exact: true })).toBeVisible();
  await expect(install).toBeEnabled();
  expect(actions).toEqual([{ action: "save", account_id: "42", license_key: licenseKey },
    { action: "check" }, { action: "disable" }]);
});

test("Windows Stage IV shows hub and GeoLite2 reads without host mutation controls", async ({ page }) => {
  const csrf = "a".repeat(64);
  const capabilities = { hubMonitor: true, hubControl: false, tlsControl: false, geoip: "read" };
  const requests: string[] = [];
  await page.route("**/stage4/v1/**", async route => {
    const request = route.request();
    const path = new URL(request.url()).pathname.slice("/stage4/v1/".length);
    requests.push(`${request.method()} ${path}`);
    if (path === "session") return route.fulfill({ json: { schema: 1, authenticated: true, role: "owner", csrf, capabilities } });
    if (path === "maxminddb") return route.fulfill({ json: { schema: 1, data: { databases: [] } } });
    if (path === "hub/users") return route.fulfill({ json: { schema: 1, data: { truncated: false,
      moderation_instance: "ab".repeat(16), users: [{ nickname: "Guest", role: "guest", transport: "adc", session: "cd".repeat(16) }],
    } } });
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.goto("/public-stage4/index.html#certificates");
  const nav = page.getByRole("navigation", { name: "Administracja" });
  await expect(nav.getByRole("link", { name: "MaxMindDB" })).toBeVisible();
  for (const selector of ["#profile", "#hublist", "#certificates", "#renewal"]) {
    await expect(nav.locator(`a[href="${selector}"]`)).toHaveCount(0);
  }
  await nav.getByRole("link", { name: "MaxMindDB" }).click();
  await expect(page.getByText("Hub nie ma zainstalowanych baz GeoLite2.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Zainstaluj bazy", exact: true })).toHaveCount(0);
  await nav.locator('a[href="#users"]').click();
  await expect(page.getByText("Guest", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Wyrzuć", exact: true })).toHaveCount(0);
  expect(requests.some(method => method.startsWith("POST"))).toBe(false);
});

test("Stage IV recovers a forgotten password by login and opens the emailed link", async ({ page }) => {
  const csrf = "a".repeat(64), token = "b".repeat(64);
  const password = "New WebAdmin fixture password 52!";
  const confirmed: unknown[] = [];
  await page.route("**/stage4/v1/**", async route => {
    const request = route.request();
    const path = new URL(request.url()).pathname.slice("/stage4/v1/".length);
    if (path === "session") return route.fulfill({ status: 401, json: { error: "unauthorized" } });
    if (path === "challenge") return route.fulfill({ json: { schema: 1, csrf } });
    expect(request.headers()["x-dc24h-stage4-csrf"]).toBe(csrf);
    if (path === "password/reset/send") {
      expect(request.postDataJSON()).toEqual({ username: "FixtureLogin" });
      return route.fulfill({ status: 202, json: { schema: 1, accepted: true } });
    }
    expect(path).toBe("password/reset/confirm");
    confirmed.push(request.postDataJSON());
    return route.fulfill({ json: { schema: 1, changed: true } });
  });
  await page.goto("/public-stage4/index.html");
  await page.getByRole("button", { name: "Nie pamiętasz hasła?" }).click();
  await page.getByRole("textbox", { name: "Login", exact: true }).fill("FixtureLogin");
  await page.getByRole("button", { name: "Wyślij link do resetowania hasła" }).click();
  await expect(page.getByText("Jeśli konto ma zweryfikowany adres e-mail, otrzymasz link do ustawienia nowego hasła.")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Zaloguj się" })).toBeVisible();

  await page.goto("/public-stage4/index.html#password-reset=" + token);
  await expect(page.getByRole("heading", { name: "Ustaw nowe hasło" })).toBeVisible();
  await expect(page).toHaveURL(/\/public-stage4\/index\.html$/);
  const reset = page.getByRole("region", { name: "Ustaw nowe hasło" });
  await reset.getByLabel("Nowe hasło (co najmniej 15 znaków)", { exact: true }).fill(password);
  const repeated = reset.getByLabel("Powtórz nowe hasło");
  await repeated.fill("Different fixture password 52!");
  const save = page.getByRole("button", { name: "Zapisz nowe hasło" });
  await save.click();
  await expect(page.getByText("Wpisane hasła się różnią.")).toBeVisible();
  expect(confirmed).toEqual([]);
  await repeated.fill(password);
  await save.click();
  await expect(page.getByText("Hasło zostało zmienione. Zaloguj się nowym hasłem.")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Zaloguj się" })).toBeVisible();
  expect(confirmed).toEqual([{ token, password }]);
});

test("OTP-authenticated Owner sees actual read-only C++ account statistics in React", async ({ page }) => {
  let authenticated = true;
  const paths: string[] = [];
  await page.route("**/stage4/v1/**", async route => {
    const path = new URL(route.request().url()).pathname;
    paths.push(path);
    let status = 200;
    let payload: unknown = {};
    if (path.endsWith("/session")) {
      status = authenticated ? 200 : 401;
      payload = authenticated ? { schema: 1, authenticated: true, role: "owner", csrf: "a".repeat(64) } :
        { error: "unauthorized" };
    } else if (path.endsWith("/identity-summary")) {
      payload = { schema: 1, data: { schema: 1, source: "stage4-account-service",
        accounts: { total: 8, active: 7, owners: 1, administrators: 2, registered: 5 },
        verified_emails: 7 } };
    } else if (path.endsWith("/admin")) {
      expect(route.request().method()).toBe("POST");
      expect(route.request().headers()["x-dc24h-stage4-csrf"]).toBe("a".repeat(64));
      const input = route.request().postDataJSON();
      expect(input).toEqual({ operation: "accounts.list", after: "0" });
      payload = { schema: 1, data: { accounts: [{ id: "1", name: "BrowserFixture", role: "registered",
        status: "active", revision: "1", created_at: 1, updated_at: 1, last_login_at: null }],
        maintenance: true, next_after: null } };
    } else if (path.endsWith("/logout")) {
      authenticated = false;
      payload = { schema: 1, authenticated: false };
    } else {
      status = 404;
      payload = { error: "not_found" };
    }
    await route.fulfill({ status, contentType: "application/json", body: JSON.stringify(payload) });
  });
  await page.goto("/public-stage4/index.html");
  await expect(page.locator("#dashboard")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Konta użytkowników" })).toBeVisible();
  await expect(page.getByText("Łącznie kont", { exact: true })).toBeVisible();
  await expect(page.locator(".api-stats")).toContainText("8");
  await expect(page.getByRole("heading", { name: "Struktura ról" })).toBeVisible();
  await expect(page.getByRole("img", { name: /87,5.*kont ze zweryfikowanym/ })).toBeVisible();
  expect(paths).toContain("/stage4/v1/identity-summary");
  expect(paths).not.toContain("/stage4/v1/telemetry");
  const nav = page.getByRole("navigation", { name: "Administracja" });
  const accounts = nav.getByRole("region", { name: "Konta i dostęp" }).getByRole("link", { name: "Konta", exact: true });
  await accounts.click();
  await expect(accounts).toHaveAttribute("aria-current", "page");
  await page.locator(".api-panel button").filter({ hasText: /Pierwsza strona/ }).click();
  await expect(page.getByRole("button", { name: "BrowserFixture" })).toBeVisible();
  expect(paths).toContain("/stage4/v1/admin");
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByLabel("Widok", { exact: true }).selectOption("overview");
  await expect(page.getByRole("heading", { name: "Przegląd", exact: true })).toBeVisible();
  await expect(page.locator("#workspace-view optgroup")).toHaveCount(4);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await page.getByRole("button", { name: "Wyloguj" }).click();
  await expect(page.locator("#login")).toBeVisible();
  await expect(page.locator(".api-stats")).toHaveCount(0);
});

test("the account summary loads on demand, permits retry after timeout and recognizes session expiry", async ({ page }) => {
  await page.clock.install();
  let summaryReads = 0;
  let releaseDelayed!: () => void;
  const delayed = new Promise<void>(resolve => { releaseDelayed = resolve; });
  await page.route("**/stage4/v1/**", async route => {
    const endpoint = new URL(route.request().url()).pathname.split("/").at(-1);
    if (endpoint === "session") return route.fulfill({ json: {
      schema: 1, authenticated: true, role: "owner", csrf: "a".repeat(64),
    } });
    if (endpoint !== "identity-summary") return route.fulfill({ status: 404, json: { error: "not_found" } });
    ++summaryReads;
    if (summaryReads === 1) {
      await delayed;
      await route.abort().catch(() => {});
      return;
    }
    if (summaryReads === 3) return route.fulfill({ status: 401, json: { error: "unauthorized" } });
    return route.fulfill({ json: { schema: 1, data: { schema: 1, source: "stage4-account-service",
      accounts: { total: 2, active: 1, owners: 1, administrators: 0, registered: 1 }, verified_emails: 1,
    } } });
  });

  try {
    await page.goto("/public-stage4/index.html#accounts");
    await expect(page.getByRole("heading", { name: "Zarządzanie kontami", level: 1 })).toBeVisible();
    expect(summaryReads).toBe(0);
    await page.getByRole("navigation", { name: "Administracja" }).getByRole("link", { name: "Przegląd" }).click();
    const overview = page.getByRole("region", { name: "Konta użytkowników" });
    const refresh = overview.getByRole("button", { name: "Odśwież" });
    await expect(refresh).toBeDisabled();
    await expect.poll(() => summaryReads).toBe(1);
    await page.clock.fastForward(10_001);
    await expect(overview.getByRole("alert")).toHaveText("Odmowa dostępu lub usługa niedostępna.");
    await expect(refresh).toBeEnabled();
    releaseDelayed();

    await refresh.click();
    await expect(overview.getByText("Łącznie kont")).toBeVisible();
    await refresh.click();
    await expect(page.getByRole("heading", { name: "Zaloguj się" })).toBeVisible();
    await expect(overview).toHaveCount(0);
    expect(summaryReads).toBe(3);
  } finally {
    releaseDelayed();
  }
});

test("Stage IV ban history counts down from the server clock and reloads the filter after revoking", async ({ page }) => {
  const operations: Record<string, string>[] = [];
  const ban = { id: "7", kind: "ip", subject: "192.0.2.7", reason: "Fixture policy",
    created_at: 90, expires_at: 103, created_by: "1", revoked_at: null, revoked_by: null, revision: "3" };
  let revoked = false;
  await page.addInitScript(() => { Date.now = () => 253402300000000; });
  await page.route("**/stage4/v1/**", async route => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith("/session")) return route.fulfill({ json: {
      schema: 1, authenticated: true, role: "owner", csrf: "a".repeat(64),
    } });
    if (!path.endsWith("/admin")) return route.fulfill({ status: 404, json: { error: "not_found" } });
    const operation = route.request().postDataJSON() as Record<string, string>;
    operations.push(operation);
    const metadata = { maintenance: true, restart_required: true,
      observed_at: operation.state === "temporary" ? 100 : 104 };
    if (operation.operation === "bans.revoke") {
      revoked = true;
      return route.fulfill({ json: { schema: 1, data: { ...metadata,
        ban: { ...ban, revoked_at: 104, revoked_by: "1", revision: "4" } } } });
    }
    if (operation.operation === "bans.status") {
      return route.fulfill({ json: { schema: 1, data: {
        ban: revoked ? { ...ban, revoked_at: 104, revoked_by: "1", revision: "4" } : ban,
        state: revoked ? "revoked" : "expired",
        sql_revision: revoked ? "4" : "3", hub_revision: revoked ? "4" : "3",
        observation: revoked ? "2" : "1", instance: "b".repeat(32), observed_at: 104,
        applied_at: revoked ? 104 : 100, previously_applied_at: revoked ? 100 : null,
        applied: true, active_in_hub: false, degraded: false,
      } } });
    }
    return route.fulfill({ json: { schema: 1, data: { ...metadata,
      bans: revoked ? [] : [ban], next_after: null } } });
  });
  await page.goto("/public-stage4/index.html#bans");
  const filter = page.getByLabel("Filtr stanu blokady");
  const history = page.getByRole("region", { name: "Lista blokad" });
  await filter.selectOption("temporary");
  await expect(history.getByRole("cell", { name: "Czasowa", exact: true })).toBeVisible();
  await expect(history.getByRole("cell", { name: /^[1-3] s$/ })).toBeVisible();
  await expect(history.getByRole("cell", { name: "Wygasła", exact: true })).toBeVisible({ timeout: 6000 });
  await filter.selectOption("expired");
  await history.getByRole("button", { name: "7", exact: true }).click();
  await expect(page.getByText(/Bieżąca decyzja zastosowana/)).toBeVisible();
  const action = page.getByRole("region", { name: "Cofnij wybraną blokadę" });
  await action.getByRole("checkbox", { name: "Potwierdzam tę zmianę." }).check();
  const revoke = action.getByRole("button", { name: "Cofnij wybraną blokadę" });
  await revoke.click();
  await expect(history.getByText("Brak pasujących blokad.")).toBeVisible();
  await expect(revoke).toHaveCount(0);
  await expect(page.getByText(/Zaobserwowano wcześniejszą aktywację/)).toBeVisible();
  expect(operations).toEqual([
    { operation: "bans.list", after: "0", state: "temporary" },
    { operation: "bans.list", after: "0", state: "expired" },
    { operation: "bans.status", id: "7" },
    { operation: "bans.revoke", id: "7", revision: "3", operation_id: expect.stringMatching(/^[0-9a-f-]{36}$/) },
    { operation: "bans.list", after: "0", state: "expired" },
    { operation: "bans.status", id: "7" },
  ]);
});

test("Stage IV retries an unconfirmed ban plan with the original operation ID", async ({ page }) => {
  const submissions: unknown[] = [];
  await page.route("**/stage4/v1/**", async route => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path.endsWith("/session")) return route.fulfill({ json: {
      schema: 1, authenticated: true, role: "owner", csrf: "a".repeat(64), transport: "http",
    } });
    if (!path.endsWith("/admin") || request.postDataJSON().operation !== "bans.plan.submit") {
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    submissions.push(request.postDataJSON());
    if (submissions.length === 1) {
      return route.fulfill({ status: 503, json: { error: "outcome_unknown" } });
    }
    return route.fulfill({ json: { schema: 1, data: {
      id: "17", actor: "1", revision: "1", kind: "account", subject: "24", reason: "Test planu",
      state: "pending", issued_at: 100, proposal_until: 200, starts_at: null, ends_at: null,
      duration_seconds: null, reviewer: null, ban_id: null, requires_approval: true,
    } } });
  });

  await page.goto("/public-stage4/index.html#bans");
  const plans = page.locator(".operation-card").filter({ has: page.getByRole("heading", { name: "Plany i akceptacje banów" }) });
  await plans.getByText("Przygotuj decyzję", { exact: true }).click();
  await plans.getByLabel("ID konta, CID lub adres IP").fill("24");
  await plans.getByLabel("Powód").fill("Test planu");
  await plans.getByRole("checkbox", { name: "Potwierdzam tę zmianę." }).check();
  const submit = plans.getByRole("button", { name: "Przekaż do akceptacji" });
  await submit.click();
  await expect(plans.getByRole("status")).toHaveText(/Nie można potwierdzić wyniku/);
  await submit.click();
  await expect(plans.getByText(/#17 · 24 · Test planu/)).toBeVisible();
  expect(submissions).toHaveLength(2);
  expect(submissions[1]).toEqual(submissions[0]);
});

test("Stage IV requires fresh confirmation for a changed IP ban preview over HTTP", async ({ page, baseURL }) => {
  await page.setViewportSize({ width: 320, height: 800 });
  const origin = "http://stage4.example.test";
  const instance = "b".repeat(32);
  const subject = "2001:db8:fedc:dead:beef:ab12:cd34:ef56";
  const watchToken = "c".repeat(32);
  const watch = { token: watchToken, attempts: 1, ready: 1, refused: 0, start_revision: "0", latest_revision: "0",
    started_at: 100, ends_at: 700, partial: false, finished: false };
  const ban = { id: "8", kind: "ip", subject, reason: "Test preview", created_at: 101, expires_at: 1001,
    created_by: "1", revoked_at: null, revoked_by: null, revision: "1" };
  let previews = 0;
  let writes = 0;
  await page.route(origin + "/**", async route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    if (!path.startsWith("/stage4/v1/")) {
      return route.fulfill({ response: await route.fetch({ url: new URL(path + url.search, baseURL).href }) });
    }
    if (path.endsWith("/session")) return route.fulfill({ json: {
      schema: 1, authenticated: true, role: "owner", csrf: "a".repeat(64), transport: "http",
    } });
    if (!path.endsWith("/admin")) return route.fulfill({ status: 404, json: { error: "not_found" } });
    const envelope = (data: unknown) => route.fulfill({ json: { schema: 1, data } });
    const operation = request.postDataJSON();
    switch (operation.operation) {
    case "bans.preview":
      ++previews;
      return envelope({ kind: "ip", subject, family: 6, prefix: 128, ready: Math.min(previews, 2),
        logging_in: 0, staff: 0, sampled: 8, truncated: false, observed_at: previews === 1 ? 100 : 101,
        instance, expires_at: 1001 });
    case "bans.observe":
      expect(operation.subject).toBe(subject);
      return envelope(watch);
    case "bans.observe.status":
      expect(operation.token).toBe(watchToken);
      return envelope({ ...watch, attempts: 2 });
    case "bans.create":
      expect(operation.subject).toBe(subject);
      expect(operation.operation_id).toMatch(/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/);
      ++writes;
      return envelope({ ban, observed_at: 101, maintenance: true, restart_required: false });
    case "bans.list":
      return envelope({ bans: [ban], next_after: null, observed_at: 101 });
    case "bans.status":
      return envelope({ ban, state: "temporary", sql_revision: "1", hub_revision: "1", observation: "1",
        instance, observed_at: 101, applied_at: 101, previously_applied_at: null, applied: true,
        active_in_hub: true, degraded: false });
    default:
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
  });
  await page.goto(origin + "/public-stage4/index.html#bans");
  expect(await page.evaluate(() => window.isSecureContext)).toBe(false);
  const action = page.getByRole("region", { name: "Dodaj blokadę" });
  await action.getByLabel("Typ blokady").selectOption("ip");
  await action.getByLabel("ID konta, CID lub adres IP").fill("2001:0db8:fedc:dead:beef:ab12:cd34:ef56");
  await action.getByLabel("Powód").fill("Test preview");
  await action.getByRole("button", { name: "Sprawdź wpływ" }).click();
  await expect(action.getByText(/^1 gotowe/)).toBeVisible();
  await action.getByRole("button", { name: "Obserwuj dopasowania przez 10 minut" }).click();
  const observation = action.getByText("Obserwacja · " + subject, { exact: false });
  await expect(observation).toBeVisible();
  const confirm = action.getByRole("checkbox", { name: "Potwierdzam tę zmianę." });
  const save = action.getByRole("button", { name: "Dodaj blokadę" });
  await confirm.check();
  await save.click();
  await expect(page.getByText(/Podgląd się zmienił/)).toBeVisible();
  await expect(action.getByText(/^2 gotowe/)).toBeVisible();
  await expect(confirm).not.toBeChecked();
  expect(writes).toBe(0);
  await confirm.check();
  await save.click();
  await expect(page.getByRole("region", { name: "Lista blokad" }).getByText("Zapisano zmianę.")).toBeVisible();
  expect(writes).toBe(1);
  await page.getByRole("button", { name: "Dodaj blokadę", exact: true }).click();
  await action.getByLabel("Typ blokady").selectOption("ip");
  await action.getByLabel("ID konta, CID lub adres IP").fill("198.51.100.95");
  await action.getByRole("button", { name: "Odczytaj obserwację" }).click();
  await expect(action.getByText(/^2 prób połączenia/)).toBeVisible();
  await expect(observation).toBeVisible();
  await page.evaluate(() => { document.documentElement.style.fontSize = "24px"; });
  await expect.poll(() => observation.evaluate(element =>
    element.getBoundingClientRect().right <= window.innerWidth + 1 && element.scrollWidth <= element.clientWidth)).toBe(true);
});

test("Stage IV opens live probes, retries the same kick and shows transfer policy directly over HTTP", async ({ page, baseURL }) => {
  const origin = "http://stage4.example.test";
  const csrf = "a".repeat(64);
  const calls: string[] = [];
  const kicks: { operation_id: string }[] = [];
  const instance = "b".repeat(32);
  await page.route(origin + "/**", async route => {
    const request = route.request();
    const url = new URL(request.url());
    if (!url.pathname.startsWith("/stage4/v1/")) {
      return route.fulfill({ response: await route.fetch({ url: new URL(url.pathname + url.search, baseURL).href }) });
    }
    const path = url.pathname.slice("/stage4/v1/".length);
    calls.push(path);
    const envelope = (data: unknown) => route.fulfill({ json: { schema: 1, data } });
    if (path === "session")
      return route.fulfill({ json: { schema: 1, authenticated: true, role: "administrator", csrf, transport: "http" } });
    if (path === "hub/health") return envelope({ status: "ok" });
    if (path === "hub/ready") return envelope({ status: "ready" });
    if (path === "hub/status") return envelope({ ...snapshot, transfers: {
      statistics: Object.fromEntries(TRANSFER_COUNTERS.map(key => [key, 0])), configuration: transferConfiguration,
    } });
    if (path === "hub/users") return envelope({ moderation_instance: instance, truncated: false, users: [
      { session: "1", nickname: "GuestFixture", role: "guest", transport: "adcs", public_muted: false, private_muted: false },
      { session: "2", nickname: "AdminFixture", role: "administrator", transport: "adcs", public_muted: false, private_muted: false },
    ] });
    if (path === "admin") {
      expect(request.headers()["x-dc24h-stage4-csrf"]).toBe(csrf);
      const input = request.postDataJSON();
      if (input.operation === "kicks.operation") {
        expect(input.operation_id).toBe(kicks[0].operation_id);
        return route.fulfill({ status: 404, json: { error: "operation_refused" } });
      }
      expect(input).toEqual({
        operation: "kick.live", target_session: "1", instance, reason: "Synthetic test", confirm: "KICK",
        operation_id: expect.stringMatching(/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/),
        category: "other", rule_reference: "", staff_note: "",
      });
      kicks.push(input);
      if (kicks.length === 1) return route.fulfill({ status: 429, json: { error: "rate_limited" } });
      if (kicks.length === 2) return route.fulfill({ status: 503, json: { error: "outcome_unknown" } });
      return envelope({ kicked: true });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.goto(origin + "/public-stage4/index.html#hub");
  expect(await page.evaluate(() => window.isSecureContext)).toBe(false);
  await expect(page.getByText("Gotowy", { exact: true })).toBeVisible();
  await expect(page.getByText("Działa", { exact: true })).toBeVisible();
  expect(calls).not.toContain("hub/users");

  const nav = page.getByRole("navigation", { name: "Administracja" });
  await nav.getByRole("link", { name: "Użytkownicy online", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Użytkownicy online", level: 1 })).toBeVisible();
  const kick = page.getByRole("button", { name: "Wyrzuć", exact: true });
  await expect(kick).toHaveCount(1);
  await kick.click();
  await page.getByLabel("Powód").fill("Synthetic test");
  await page.getByLabel("Potwierdzam tę zmianę.").check();
  await page.getByRole("button", { name: "Rozłącz użytkownika" }).click();
  const retryKick = page.getByRole("button", { name: "Ponów to samo zlecenie kicka" });
  await expect(page.getByText("Osiągnięto limit żądań. Poczekaj minutę.")).toBeVisible();
  await retryKick.click();
  await expect(page.getByText(/Nie można potwierdzić wyniku/)).toBeVisible();
  await retryKick.click();
  await expect(page.getByText("Rozpoczęto zamykanie sesji.")).toBeVisible();
  await expect(retryKick).toHaveCount(0);
  expect(kicks).toEqual([kicks[0], kicks[0], kicks[0]]);
  await expect(page.getByText("GuestFixture")).toHaveCount(0);
  await expect(page.getByText("AdminFixture")).toBeVisible();

  await nav.getByRole("link", { name: "Transfery", exact: true }).click();
  const settings = page.getByTestId("transfer-configuration");
  await expect(settings.locator("[data-transfer-setting=request_rate]")).toHaveText("32");
  await page.reload();
  await expect(settings.locator("[data-transfer-setting=request_rate]")).toHaveText("32");
  await page.setViewportSize({ width: 375, height: 812 });
  await page.getByLabel("Widok", { exact: true }).selectOption("hub");
  await expect(page.getByRole("heading", { name: "Hub na żywo", level: 1 })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(375);
  await page.goBack();
  await expect(page.getByRole("heading", { name: "Transfery", level: 1 })).toBeVisible();
});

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

// Synthetic browser API: never send test codes or credentials to the VPS.
test("public WebAdmin waits for a mailed code after C++ password proof", async ({ page }) => {
  let authenticated = false;
  const paths: string[] = [];
  await page.route("**/stage4/v1/**", async route => {
    const path = new URL(route.request().url()).pathname;
    paths.push(path);
    const data = route.request().postDataJSON?.() as Record<string, unknown> | undefined;
    let code = 200, response: unknown;
    switch (path) {
      case "/stage4/v1/session":
        code = authenticated ? 200 : 401;
        response = authenticated ? { authenticated: true, role: "owner", csrf: "c".repeat(64) } :
          { error: "unauthorized" }; break;
      case "/stage4/v1/challenge": response = { schema: 1, csrf: "a".repeat(64) }; break;
      case "/stage4/v1/login/send":
        expect(data).toEqual({ username: "Owner", password: "synthetic-password" });
        expect(route.request().headers()["x-dc24h-stage4-csrf"]).toBe("a".repeat(64));
        response = { schema: 1, sent: true, csrf: "b".repeat(64), expires_in: 300 }; break;
      case "/stage4/v1/login/verify":
        expect(data).toEqual({ code: "12345678" });
        expect(route.request().headers()["x-dc24h-stage4-csrf"]).toBe("b".repeat(64));
        authenticated = true;
        response = { schema: 1, authenticated: true, role: "owner", csrf: "c".repeat(64) }; break;
      case "/stage4/v1/summary": response = { schema: 1, summary: { account_service: "available" } }; break;
      case "/stage4/v1/logout": authenticated = false; response = { schema: 1, authenticated: false }; break;
      default: code = 404; response = { error: "not_found" };
    }
    await route.fulfill({ status: code, contentType: "application/json", body: JSON.stringify(response) });
  });
  await page.goto("/public-stage4/index.html");
  await expect(page.locator("#dashboard")).toBeHidden();
  await page.locator("#actor").fill("Owner");
  await page.locator("#password").fill("synthetic-password");
  await page.getByRole("button", { name: "Wyślij kod e-mail" }).click();
  await expect(page.locator("#verification")).toBeVisible();
  await expect(page.locator("#dashboard")).toBeHidden();
  await expect(page.locator("#password")).toHaveValue("");
  await page.locator("#email-code").fill("12345678");
  await page.getByRole("button", { name: "Potwierdź kod" }).click();
  await expect(page.locator("#dashboard")).toBeVisible();
  await expect(page.locator("#role")).toHaveText("Właściciel");
  await expect(page.locator("#email-code")).toHaveValue("");
  await page.getByRole("button", { name: /Moje konto/ }).click();
  await expect(page.getByRole("dialog", { name: "Moje konto i sesje" })).toBeVisible();
  await page.getByRole("button", { name: "Odśwież stan usługi kont" }).click();
  await expect(page.locator("#result")).toHaveText("Usługa kont działa.");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog", { name: "Moje konto i sesje" })).toBeHidden();
  await page.getByRole("button", { name: "Wyloguj" }).click();
  await expect(page.locator("#login")).toBeVisible();
  expect(paths).toContain("/stage4/v1/login/send");
  expect(paths).toContain("/stage4/v1/login/verify");
});

test("public WebAdmin reports database unavailability without asking to check the account", async ({ page }) => {
  await page.route("**/stage4/v1/**", async route => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith("/session"))
      return route.fulfill({ status: 401, contentType: "application/json", body: JSON.stringify({ error: "unauthorized" }) });
    if (path.endsWith("/challenge"))
      return route.fulfill({ status: 200, contentType: "application/json",
        body: JSON.stringify({ schema: 1, csrf: "a".repeat(64) }) });
    return route.fulfill({ status: 503, contentType: "application/json", body: JSON.stringify({ error: "unavailable" }) });
  });
  await page.goto("/public-stage4/index.html");
  await page.locator("#actor").fill("Owner");
  await page.locator("#password").fill("synthetic-password");
  await page.getByRole("button", { name: "Wyślij kod e-mail" }).click();
  await expect(page.locator("#message")).toHaveText("Usługa jest chwilowo niedostępna. Spróbuj ponownie później.");
  await expect(page.locator("#message")).not.toHaveText("Operacja odrzucona.");
  await expect(page.locator("#message")).not.toContainText("Sprawdź stan konta");
});

test("wrong password never sends a verification email or exposes the dashboard", async ({ page }) => {
  await page.route("**/stage4/v1/**", async route => {
    const path = new URL(route.request().url()).pathname;
    await route.fulfill({ status: path.endsWith("/challenge") ? 200 : 403,
      contentType: "application/json",
      body: JSON.stringify(path.endsWith("/challenge") ? { csrf: "a".repeat(64) } : { error: "login_refused" }) });
  });
  await page.goto("/public-stage4/index.html");
  await page.locator("#actor").fill("Owner");
  await page.locator("#password").fill("incorrect-password");
  await page.getByRole("button", { name: "Wyślij kod e-mail" }).click();
  await expect(page.locator("#dashboard")).toBeHidden();
  await expect(page.locator("#verification")).toBeHidden();
  await expect(page.locator("#password")).toHaveValue("");
  expect(await page.locator("body").innerText()).not.toContain("incorrect-password");
});

test("a browser on HTTP sends no credentials without an HTTP challenge", async ({ page, baseURL }) => {
  const origin = "http://stage4.example.test";
  const requests: string[] = [];
  await page.route(`${origin}/**`, async route => {
    const url = new URL(route.request().url());
    if (url.pathname.startsWith("/stage4/v1/")) {
      if (route.request().method() === "POST") requests.push(url.pathname);
      if (url.pathname.endsWith("/challenge")) return route.fulfill({ json: { schema: 1, csrf: "a".repeat(64) } });
      return route.fulfill({ status: 401, json: { error: "unauthorized" } });
    }
    const response = await route.fetch({ url: new URL(url.pathname + url.search, baseURL).href });
    await route.fulfill({ response });
  });
  await page.goto(`${origin}/public-stage4/index.html`);
  expect(await page.evaluate(() => window.isSecureContext)).toBe(false);
  await page.locator("#actor").fill("Owner");
  await page.locator("#password").fill("synthetic-password");
  await page.getByRole("button", { name: "Wyślij kod e-mail" }).click();
  await expect(page.locator("#message")).toHaveText("Wymagane HTTPS.");
  await expect(page.locator("#password")).toHaveValue("");
  await expect(page.locator("#verification")).toBeHidden();
  await page.getByRole("button", { name: "Załóż konto" }).click();
  await page.locator("#new-username").fill("SyntheticUser");
  await page.locator("#email").fill("fixture@example.test");
  await page.locator("#new-password").fill("synthetic registration phrase");
  await page.getByRole("checkbox", { name: "Akceptuję regulamin huba dc24h.eu." }).check();
  await page.getByRole("button", { name: "Wyślij kod rejestracyjny" }).click();
  await expect(page.locator("#message")).toHaveText("Wymagane HTTPS.");
  await expect(page.locator("#new-password")).toHaveValue("");
  await expect(page.locator("#verification")).toBeHidden();
  expect(requests).toEqual([]);
});

test("a browser can sign in to a WebAdmin explicitly configured for HTTP", async ({ page, baseURL }) => {
  const origin = "http://stage4.example.test";
  const csrf = "a".repeat(64);
  await page.route(`${origin}/**`, async route => {
    const url = new URL(route.request().url());
    if (url.pathname === "/stage4/v1/session") return route.fulfill({ status: 401, json: { error: "unauthorized" } });
    if (url.pathname === "/stage4/v1/challenge") return route.fulfill({ json: { schema: 1, csrf, transport: "http" } });
    if (url.pathname === "/stage4/v1/login/send") {
      expect(route.request().headers()["x-dc24h-stage4-csrf"]).toBe(csrf);
      expect(route.request().postDataJSON()).toEqual({ username: "Owner", password: "Synthetic passphrase 42!" });
      return route.fulfill({ status: 202, json: { schema: 1, csrf: "b".repeat(64) } });
    }
    const response = await route.fetch({ url: new URL(url.pathname + url.search, baseURL).href });
    await route.fulfill({ response });
  });
  await page.goto(`${origin}/public-stage4/index.html`);
  expect(await page.evaluate(() => window.isSecureContext)).toBe(false);
  await page.locator("#actor").fill("Owner");
  await page.locator("#password").fill("Synthetic passphrase 42!");
  await page.getByRole("button", { name: "Wyślij kod e-mail" }).click();
  await expect(page.locator("#verification")).toBeVisible();
  await expect(page.locator("#password")).toHaveValue("");
});

test("registration requires mailbox proof and a separate fresh login", async ({ page }) => {
  let verified = false;
  let loggedIn = false;
  await page.route("**/stage4/v1/**", async route => {
    const endpoint = new URL(route.request().url()).pathname.split("/stage4/v1/")[1];
    const body = route.request().postDataJSON?.() as Record<string, unknown> | undefined;
    let status = 200;
    let payload: object;
    switch (endpoint) {
      case "session":
        status = 401;
        payload = { error: "unauthorized" };
        break;
      case "challenge": payload = { csrf: "a".repeat(64) }; break;
      case "register/send":
        expect(body).toEqual({ username: "SyntheticUser", email: "fixture@example.test",
          password: "synthetic registration phrase", termsVersion: "1" });
        payload = { csrf: "b".repeat(64) };
        break;
      case "register/verify":
        expect(body).toEqual({ code: "87654321" });
        expect(route.request().headers()["x-dc24h-stage4-csrf"]).toBe("b".repeat(64));
        verified = true;
        payload = { registered: true };
        break;
      case "login/send":
        expect(verified).toBe(true);
        expect(body?.username).toBe("SyntheticUser");
        payload = { csrf: "c".repeat(64) };
        break;
      case "login/verify":
        expect(body).toEqual({ code: "12345678" });
        expect(route.request().headers()["x-dc24h-stage4-csrf"]).toBe("c".repeat(64));
        loggedIn = true;
        payload = { authenticated: true, role: "registered", csrf: "d".repeat(64) };
        break;
      default:
        status = 404;
        payload = { error: "not_found" };
    }
    await route.fulfill({ status, contentType: "application/json", body: JSON.stringify(payload) });
  });
  await page.goto("/public-stage4/index.html");
  await page.getByRole("button", { name: "Załóż konto" }).click();
  await page.locator("#new-username").fill("SyntheticUser");
  await page.locator("#email").fill("fixture@example.test");
  await page.locator("#new-password").fill("synthetic registration phrase");
  await page.getByRole("checkbox", { name: "Akceptuję regulamin huba dc24h.eu." }).check();
  await page.getByRole("button", { name: "Wyślij kod rejestracyjny" }).click();
  await expect(page.locator("#dashboard")).toBeHidden();
  await page.locator("#email-code").fill("87654321");
  await page.getByRole("button", { name: "Potwierdź kod" }).click();
  await expect(page.locator("#login")).toBeVisible();
  expect(loggedIn).toBe(false);
  await page.locator("#actor").fill("SyntheticUser");
  await page.locator("#password").fill("synthetic registration phrase");
  await page.getByRole("button", { name: "Wyślij kod e-mail" }).click();
  await page.locator("#email-code").fill("12345678");
  await page.getByRole("button", { name: "Potwierdź kod" }).click();
  await expect(page.locator("#role")).toHaveText("Zarejestrowany");
  await expect(page.locator("#refresh")).toBeHidden();
});

test("WebAdmin renames the live hub with the active session and CSRF token", async ({ page }) => {
  const csrf = "a".repeat(64);
  let name = "Polska";
  await page.route("**/stage4/v1/**", async route => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path.endsWith("/session"))
      return route.fulfill({ json: { schema: 1, authenticated: true, role: "owner", csrf } });
    if (path.endsWith("/hub/status"))
      return route.fulfill({ json: { schema: 1, data: { ...snapshot,
        server: { ...snapshot.server, hub_name: name, hub_name_editable: true } } } });
    if (path.endsWith("/admin")) {
      expect(request.method()).toBe("POST");
      expect(request.headers()["x-dc24h-stage4-csrf"]).toBe(csrf);
      expect(request.postDataJSON()).toEqual({ operation: "hub.name.set", name: "Europe" });
      name = "Europe";
      return route.fulfill({ json: { schema: 1, data: { name, editable: true } } });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.goto("/public-stage4/index.html");
  await page.getByRole("link", { name: "Profil huba", exact: true }).click();
  const input = page.getByLabel("Nowa nazwa huba");
  await expect(input).toHaveValue("Polska");
  await input.fill("Europe");
  await expect(page.getByLabel("Twoje aktualne hasło")).toHaveCount(0);
  await page.getByRole("button", { name: "Zapisz nazwę huba" }).click();
  await expect(input).toHaveValue("Europe");
});

test("the TLS panel displays the timer result and only Owners can change it", async ({ page }) => {
  let role = "owner";
  let confirmed = false;
  let requested = 0;
  await page.route("**/stage4/v1/**", async route => {
    const request = route.request();
    const endpoint = new URL(request.url()).pathname;
    let status = 200;
    let payload: unknown;
    if (endpoint.endsWith("/session")) {
      payload = { schema: 1, authenticated: true, role, csrf: "a".repeat(64) };
    } else if (endpoint.endsWith("/tls/renewal") || endpoint.endsWith("/tls/renewal/check")) {
      if (endpoint.endsWith("/tls/renewal") && request.method() === "POST") {
        expect(request.headers()["x-dc24h-stage4-csrf"]).toBe("a".repeat(64));
        expect(request.postDataJSON()).toEqual({ enabled: true });
        requested++;
      }
      payload = { schema: 1, data: { ...tlsStatus,
        schedule: confirmed ? "active" : "disabled", enabled: confirmed,
        next_check: confirmed ? 1795500100 : null, request_error: requested === 1 ? "http01_unavailable" : null } };
    } else {
      status = 404;
      payload = { error: "not_found" };
    }
    await route.fulfill({ status, json: payload });
  });
  await page.goto("/public-stage4/index.html");
  await page.getByRole("link", { name: "Odnawianie TLS", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Certyfikaty TLS" })).toBeVisible();
  await expect(page.getByText("tls.test", { exact: true })).toBeVisible();
  const setting = page.getByLabel("Automatyczne odnawianie certyfikatu");
  await expect(setting).toHaveValue("off");
  await setting.selectOption("on");
  await page.getByRole("button", { name: "Zastosuj ustawienie odnawiania" }).click();
  await expect(page.getByText("Zatwierdzony adres HTTP-01 lub port 80 jest niedostępny.")).toBeVisible();
  await expect(setting).toHaveValue("off");
  confirmed = true;
  await setting.selectOption("on");
  await page.getByRole("button", { name: "Zastosuj ustawienie odnawiania" }).click();
  await expect(setting).toHaveValue("on");
  await expect(page.getByText("Zatwierdzony adres HTTP-01 lub port 80 jest niedostępny.")).toHaveCount(0);
  role = "administrator";
  await page.reload();
  await expect(page.getByText("tls.test", { exact: true })).toBeVisible();
  await expect(setting).toHaveCount(0);
});

test("WebAdmin saves the hub profile, bot profile and login message setting", async ({ page }) => {
  const csrf = "a".repeat(64);
  const botNickname = "Ż".repeat(128);
  const language = { code: "us", available: ["us", "pl"], editable: true };
  const server = { ...snapshot.server, hub_name: "Polska", hub_description: "Direct Connect",
    hub_topic: "", hub_name_editable: true, hub_profile_editable: true,
    bot_nickname: "dc24h.eu", bot_description: "Hub command bot", hub_send_user_info: 0 };
  await page.route("**/stage4/v1/**", async route => {
    const request = route.request();
    const endpoint = new URL(request.url()).pathname;
    if (endpoint.endsWith("/session"))
      return route.fulfill({ json: { schema: 1, authenticated: true, role: "owner", csrf } });
    if (endpoint.endsWith("/hub/status"))
      return route.fulfill({ json: { schema: 1, data: { ...snapshot, server } } });
    if (endpoint.endsWith("/admin") && request.postDataJSON().operation.startsWith("hub.language.")) {
      expect(request.headers()["x-dc24h-stage4-csrf"]).toBe(csrf);
      const input = request.postDataJSON();
      if (input.operation === "hub.language.set") {
        expect(input).toEqual({ operation: "hub.language.set", code: "pl" });
        language.code = input.code;
      } else {
        expect(input).toEqual({ operation: "hub.language.get" });
      }
      return route.fulfill({ json: { schema: 1, data: language } });
    }
    if (endpoint.endsWith("/admin") && request.postDataJSON().operation === "hub.profile.set") {
      expect(request.headers()["x-dc24h-stage4-csrf"]).toBe(csrf);
      expect(request.postDataJSON()).toEqual({ operation: "hub.profile.set", name: "Polska",
        description: "Polska Północ", topic: "Środowe rozmowy", bot_nickname: botNickname,
        bot_description: "Odpowiedzi huba", send_user_info: "1" });
      server.hub_send_user_info = 1;
      return route.fulfill({ json: { schema: 1, data: { name: "Polska", description: "Polska Północ",
        topic: "Środowe rozmowy", bot_nickname: botNickname, bot_description: "Odpowiedzi huba",
        send_user_info: 1, editable: true } } });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.goto("/public-stage4/index.html");
  await page.getByRole("link", { name: "Profil huba", exact: true }).click();
  const description = page.getByLabel("Edytuj opis huba");
  const save = page.getByRole("button", { name: "Zapisz profil huba" });
  await description.fill("\u0301Opis");
  await save.click();
  await expect(description).toHaveJSProperty("validationMessage",
    "Wpisz jeden wiersz tekstu w formie NFC zgodnej z ADC, do 256 bajtów UTF-8.");
  await description.fill("Polska Północ");
  await page.getByLabel("Edytuj temat huba").fill("Środowe rozmowy");
  await expect(page.getByLabel("Nick bota")).toHaveValue("dc24h.eu");
  await page.getByLabel("Nick bota").fill(botNickname);
  await page.getByLabel("Opis bota").fill("Odpowiedzi huba");
  const sendUserInfo = page.getByRole("checkbox", { name: "Wysyłaj użytkownikowi dane po zalogowaniu" });
  await expect(sendUserInfo).not.toBeChecked();
  await sendUserInfo.check();
  await save.click();
  await expect(page.getByText("Zapisano zmianę.", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Edytuj temat huba")).toHaveValue("Środowe rozmowy");
  await expect(page.getByLabel("Nick bota")).toHaveValue(botNickname);
  await expect(sendUserInfo).toBeChecked();
  const languageSelect = page.getByLabel("Język komunikatów");
  await expect(languageSelect).toHaveValue("us");
  await languageSelect.selectOption("pl");
  await page.getByRole("button", { name: "Zapisz język huba" }).click();
  await expect(page.getByRole("button", { name: "Zapisz język huba" })).toBeDisabled();
  await page.reload();
  await expect(languageSelect).toHaveValue("pl");
});

test("WebAdmin saves global and per-role share limits", async ({ page }) => {
  const csrf = "a".repeat(64);
  const scopes = ["global", "guest", "registered", "vip", "moderator", "operator", "administrator", "owner"];
  const limits = Object.fromEntries(scopes.map(scope => [scope, { min_share: "0", max_share: "0" }]));
  const writes: string[] = [];
  const server = { ...snapshot.server, hub_name: "Polska", hub_description: "Direct Connect", hub_topic: "",
    hub_name_editable: true, hub_profile_editable: true, share_limits: limits };
  await page.route("**/stage4/v1/**", async route => {
    const request = route.request();
    const endpoint = new URL(request.url()).pathname;
    if (endpoint.endsWith("/session"))
      return route.fulfill({ json: { schema: 1, authenticated: true, role: "owner", csrf } });
    if (endpoint.endsWith("/hub/status"))
      return route.fulfill({ json: { schema: 1, data: { ...snapshot, server } } });
    if (endpoint.endsWith("/admin") && request.postDataJSON().operation === "hub.share.set") {
      const { scope } = request.postDataJSON();
      const expected = scope === "global" ? { min_share: "1024", max_share: "8192" } :
        { min_share: "2048", max_share: "6144" };
      expect(request.headers()["x-dc24h-stage4-csrf"]).toBe(csrf);
      expect(request.postDataJSON()).toEqual({ operation: "hub.share.set", scope, ...expected });
      limits[scope] = expected;
      writes.push(scope);
      return route.fulfill({ json: { schema: 1, data: { limits, editable: true } } });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.goto("/public-stage4/index.html");
  await page.getByRole("link", { name: "Profil huba", exact: true }).click();
  const panel = page.getByRole("region", { name: "Limity udziału" });
  const scope = panel.getByLabel("Zakres");
  const minimum = panel.getByLabel("Minimalny udział (bajty)");
  const maximum = panel.getByLabel("Maksymalny udział (bajty)");
  for (const [rank, min, max] of [["global", "1024", "8192"], ["administrator", "2048", "6144"]]) {
    await scope.selectOption(rank!);
    await minimum.fill(min!);
    await maximum.fill(max!);
    await panel.getByRole("button", { name: "Zapisz limity udziału" }).click();
    await expect(panel.getByRole("status")).toHaveText("Zapisano zmianę.");
  }
  await scope.selectOption("global");
  await expect(minimum).toHaveValue("1024");
  await expect(maximum).toHaveValue("8192");
  expect(writes).toEqual(["global", "administrator"]);
});

test("WebAdmin shows denials, tracks applied limits, and restores the configured role limit", async ({ page }) => {
  const csrf = "a".repeat(64);
  const limits = { global: 100, guest: 10, registered: 0, vip: 0, moderator: 0, operator: 0, administrator: 0, owner: 0 };
  const overrides = { global: 150 };
  const configuration = { defaults: limits, global_cli_ceiling: true };
  const server = { ...snapshot.server, hub_name: "Polska", hub_description: "Direct Connect", hub_topic: "",
    hub_name_editable: true, hub_profile_editable: true, user_limits: limits, user_limit_overrides: overrides,
    user_limit_configuration: configuration };
  const capacity = {
    sessions: { maximum: 80, reserved: 2, available: 78 },
    global: { maximum: 80, reserved: 2, available: 78 },
    transports: { adc: 1, adcs: 1 },
    negotiation: {
      pending_logins: { maximum: 16, reserved: 1, available: 15 },
      tls_handshakes: { maximum: 1, reserved: 1, available: 0 },
    },
    admission: { paused: null as null | "descriptors", descriptor_limit: "4096", descriptor_pauses: "3", resource_pauses: "1" },
  };
  const roleKeys = Object.keys(limits).filter(scope => scope !== "global");
  const zero = { total: "0", last_minute: "0" };
  const denials = { connections: zero, sessions: zero, global: { total: "9", last_minute: "2" }, role_changes: zero,
    pending_logins: { total: "12", last_minute: "4" }, tls_handshakes: { total: "7", last_minute: "1" },
    roles: Object.fromEntries(roleKeys.map(key => [key, key === "guest" ? { total: "5", last_minute: "3" } : zero])) };
  let savedGuest = 10;
  let appliedGuest = 10;
  let revision = "0";
  let appliedRevision = "0";
  const writes: string[] = [];
  await page.route("**/stage4/v1/**", async route => {
    const request = route.request();
    const endpoint = new URL(request.url()).pathname;
    if (endpoint.endsWith("/session"))
      return route.fulfill({ json: { schema: 1, authenticated: true, role: "owner", csrf } });
    if (endpoint.endsWith("/hub/status")) {
      const current = { ...server, user_limits: { ...limits, guest: savedGuest }, user_limit_revision: revision,
        user_limit_overrides: savedGuest === 10 ? overrides : { ...overrides, guest: savedGuest } };
      const roles = Object.fromEntries(roleKeys.map(key => [key, key === "guest" ?
        { maximum: Math.min(appliedGuest, capacity.global.maximum), reserved: 2,
          available: Math.min(appliedGuest - 2, capacity.global.available) } :
        { maximum: capacity.global.maximum, reserved: 0, available: capacity.global.available }]));
      return route.fulfill({ json: { schema: 1, data: { ...snapshot, server: current,
        user_capacity: { ...capacity, roles, denials, applied_revision: appliedRevision } } } });
    }
    if (endpoint.endsWith("/admin") && request.postDataJSON().operation === "hub.users.set") {
      expect(request.headers()["x-dc24h-stage4-csrf"]).toBe(csrf);
      const max_users = writes.length === 0 ? "20" : "default";
      expect(request.postDataJSON()).toEqual({ operation: "hub.users.set", scope: "guest", max_users,
        expected_override: writes.length === 0 ? "default" : "20" });
      writes.push(max_users);
      revision = String(writes.length);
      savedGuest = max_users === "default" ? 10 : 20;
      return route.fulfill({ json: { schema: 1, data: { limits: { ...limits, guest: savedGuest }, revision, configuration,
        overrides: savedGuest === 10 ? overrides : { ...overrides, guest: savedGuest }, editable: true } } });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.goto("/public-stage4/index.html");
  await page.getByRole("link", { name: "Profil huba", exact: true }).click();
  const panel = page.getByRole("region", { name: "Limity liczby użytkowników" });
  const scope = panel.getByLabel("Zakres");
  const maximum = panel.getByLabel("Maksymalna liczba użytkowników");
  const reset = panel.getByRole("button", { name: "Przywróć limit z konfiguracji" });
  const pending = panel.getByText("Zapisany limit czeka na zastosowanie.");
  await expect(maximum).toHaveValue("150");
  await expect(panel.locator("dl").getByText("80", { exact: true })).toBeVisible();
  await expect(panel.getByText("2 / 9", { exact: true })).toBeVisible();
  await expect(panel.getByText("ADC 1 · ADCS 1", { exact: true })).toBeVisible();
  await expect(panel.getByText("1 / 16", { exact: true })).toBeVisible();
  await expect(panel.getByText("1 / 1", { exact: true })).toBeVisible();
  await expect(panel.getByText("4 / 12", { exact: true })).toBeVisible();
  await expect(panel.getByText("1 / 7", { exact: true })).toBeVisible();
  await expect(panel.getByText("Limit negocjacji TLS blokuje nowe połączenia ADCS.")).toBeVisible();
  await expect(panel.getByText(/Opcja uruchomienia ogranicza to ustawienie do 100/)).toBeVisible();
  await maximum.fill("200");
  await expect(panel.getByText(/Efektywny limit po zapisie 80.*Pułap wynika z limitu sesji/)).toBeVisible();
  await scope.selectOption("guest");
  await expect(maximum).toHaveValue("10");
  await expect(panel.locator("dl").getByText("10", { exact: true })).toBeVisible();
  await expect(panel.getByText("3 / 5", { exact: true })).toBeVisible();
  await expect(reset).toHaveCount(0);
  await maximum.fill("1");
  await expect(panel.getByText(/Efektywny limit po zapisie 1.*Wolne miejsca przy tej zajętości 0/)).toBeVisible();
  await expect(panel.getByText(/Zajęte miejsca zwolnią się po zakończeniu sesji/)).toBeVisible();
  await maximum.fill("20");
  await panel.getByRole("button", { name: "Zapisz limity użytkowników" }).click();
  await expect(panel.getByRole("status")).toHaveText("Zapisano zmianę.");
  await expect(pending).toBeVisible();
  await expect(panel.locator("dl").getByText("10", { exact: true })).toBeVisible();
  appliedGuest = savedGuest;
  appliedRevision = revision;
  await expect(pending).toHaveCount(0);
  await expect(panel.locator("dl").getByText("20", { exact: true })).toBeVisible();
  await scope.selectOption("global");
  await expect(maximum).toHaveValue("150");
  await scope.selectOption("guest");
  await expect(maximum).toHaveValue("20");
  await expect(panel.getByText(/Efektywny limit po przywróceniu konfiguracji 10/)).toBeVisible();
  await reset.click();
  await expect(maximum).toHaveValue("10");
  await expect(reset).toHaveCount(0);
  await expect(pending).toBeVisible();
  appliedGuest = savedGuest;
  appliedRevision = revision;
  await expect(pending).toHaveCount(0);
  expect(writes).toEqual(["20", "default"]);

  const refresh = page.getByRole("button", { name: "Odśwież", exact: true });
  capacity.sessions = { maximum: 2, reserved: 2, available: 0 };
  await refresh.click();
  await expect(panel.getByText("Pełna pula sesji blokuje nowe połączenia, w tym połączenia Pinger.")).toBeVisible();
  capacity.sessions = { maximum: 80, reserved: 2, available: 78 };
  capacity.negotiation.pending_logins = { maximum: 2, reserved: 2, available: 0 };
  await refresh.click();
  await expect(panel.getByText("Limit oczekujących logowań blokuje nowe połączenia ADC i ADCS.")).toBeVisible();
  capacity.negotiation.pending_logins = { maximum: 16, reserved: 0, available: 16 };
  capacity.negotiation.tls_handshakes = { maximum: 1, reserved: 0, available: 1 };
  capacity.global = { maximum: 2, reserved: 2, available: 0 };
  await refresh.click();
  await expect(panel.getByText("Wspólna pula użytkowników jest pełna.")).toBeVisible();
  capacity.global = { maximum: 80, reserved: 2, available: 78 };
  appliedGuest = 2;
  await refresh.click();
  await scope.selectOption("guest");
  await expect(panel.getByText("Pula wybranej rangi jest pełna.")).toBeVisible();
  capacity.admission.paused = "descriptors";
  await refresh.click();
  await expect(panel.getByText("Brak wolnych deskryptorów plików wstrzymał przyjmowanie połączeń.")).toBeVisible();
  await expect(panel.locator("dt", { hasText: "Przerwy z powodu deskryptorów" }).locator("+ dd")).toHaveText("3");
  capacity.admission.paused = null;
  capacity.admission.descriptor_limit = "80";
  await refresh.click();
  await expect(panel.getByText("Skonfigurowana pula sesji wymaga wyższego limitu deskryptorów.")).toBeVisible();
});

test("certificate settings save the selected Certbot directory for WebAdmin only", async ({ page }) => {
  const csrf = "a".repeat(64);
  const custom = (target: string, domain: string) => ({
    mode: "custom", domain, directory: `/var/lib/dc24h.eu/polska/ssl/${target}/current`,
    staged_directory: `/var/lib/dc24h.eu/polska/ssl/${target}/staged`,
  });
  const initial = { hub: custom("hub", "hub.example.test"), webadmin: custom("webadmin", "panel.example.test") };
  const directory = "/etc/letsencrypt/live/panel.example.test-0001";
  await page.route("**/stage4/v1/**", async route => {
    const request = route.request();
    const endpoint = new URL(request.url()).pathname;
    if (endpoint.endsWith("/session"))
      return route.fulfill({ json: { schema: 1, authenticated: true, role: "owner", csrf } });
    if (endpoint.endsWith("/admin")) {
      const input = request.postDataJSON();
      if (input.operation === "certificates.status")
        return route.fulfill({ json: { schema: 1, data: initial } });
      if (input.operation === "certificates.set") {
        expect(request.headers()["x-dc24h-stage4-csrf"]).toBe(csrf);
        expect(input).toEqual({ operation: "certificates.set", target: "webadmin", mode: "letsencrypt",
          directory });
        return route.fulfill({ json: { schema: 1, data: { ...initial,
          webadmin: { ...initial.webadmin, mode: "letsencrypt", directory } } } });
      }
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.goto("/public-stage4/index.html");
  await page.getByRole("link", { name: "Źródła certyfikatów", exact: true }).click();
  const hub = page.locator("section").filter({ has: page.getByRole("heading", { name: "Hub ADCS", exact: true }) }).last();
  const panel = page.locator("section").filter({ has: page.getByRole("heading", { name: "WebAdmin HTTPS", exact: true }) }).last();
  await panel.getByLabel("Źródło certyfikatu").selectOption("letsencrypt");
  const input = panel.getByLabel("Katalog Let’s Encrypt");
  await expect(input).toHaveValue("/etc/letsencrypt/live/panel.example.test");
  await input.fill(directory);
  await panel.getByRole("button", { name: "Zapisz wybór certyfikatu" }).click();
  await expect(panel.getByText(directory, { exact: true })).toBeVisible();
  await expect(hub.getByText(initial.hub.directory, { exact: true })).toBeVisible();
});

test("Owner configures hublist registration and selects the published data", async ({ page }) => {
  const csrf = "a".repeat(64);
  const targets = ["https://list.example.org:8443/register", "adcs://registry.example.org:1512"];
  const initial = { editable: true, enabled: false, ping_enabled: true, register_on_startup: true,
    registration_interval: 21600, address: "adcs://hub.example.org:1512", website: "", network: "", owner: "",
    targets: [], published: ["software", "users", "total_share", "minimum_share"], registration: null };
  await page.route("**/stage4/v1/**", async route => {
    const request = route.request();
    const endpoint = new URL(request.url()).pathname;
    if (endpoint.endsWith("/session"))
      return route.fulfill({ json: { schema: 1, authenticated: true, role: "owner", csrf } });
    if (endpoint.endsWith("/admin")) {
      const input = request.postDataJSON();
      if (input.operation === "hublist.status") return route.fulfill({ json: { schema: 1, data: initial } });
      if (input.operation === "hublist.set") {
        expect(request.headers()["x-dc24h-stage4-csrf"]).toBe(csrf);
        expect(input).toEqual({ operation: "hublist.set", enabled: "on", ping_enabled: "on",
          register_on_startup: "on", registration_interval: "1800", address: initial.address,
          website: "", network: "", owner: "", targets: targets.join(" "),
          published: "software users minimum_share maximum_slots" });
        return route.fulfill({ json: { schema: 1, data: { ...initial, enabled: true, targets,
          registration_interval: 1800, published: ["software", "users", "minimum_share", "maximum_slots"], registration: {
            attempted_at: 1795500100, attempts: [{ target: targets[0], outcome: "accepted" }],
          } } } });
      }
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.goto("/public-stage4/index.html");
  await page.getByRole("link", { name: "Katalogi hubów", exact: true }).click();
  const settings = page.locator("section").filter({ has: page.getByRole("heading", { name: "Katalogi hubów" }) }).last();
  await settings.getByLabel("Włącz obsługę katalogów").check();
  await settings.getByLabel("Interwał rejestracji w sekundach").fill("1800");
  await settings.getByLabel("Adresy rejestracji").fill(targets.join("\n"));
  await settings.getByLabel("Łączny rozmiar udziałów").uncheck();
  await settings.getByText("Zarezerwowane pola API", { exact: true }).click();
  await expect(settings.getByLabel("Minimalny rozmiar udziału")).toBeChecked();
  await settings.getByLabel("Maksymalna liczba slotów").check();
  await settings.getByRole("button", { name: "Zapisz ustawienia katalogów" }).click();
  await expect(settings.getByText("Przyjęte", { exact: true })).toBeVisible();
  await expect(settings.getByText(targets[1], { exact: true })).toBeVisible();
});

test("Owners can resize hublist entries and manage positions above five separately from publication settings", async ({ page }) => {
  const csrf = "a".repeat(64);
  let role = "owner";
  const address = "registry.example.test";
  const target = `adc://${address}:2501`;
  const expected: { action: string; field: string; value: string; result: HublistEntry | null }[] = [
    { action: "add", field: "entry", value: "", result: { address: "", port: null, target: null } },
    { action: "add", field: "address", value: address, result: { address, port: null, target: null } },
    { action: "add", field: "port", value: "2501", result: { address, port: 2501, target } },
    { action: "del", field: "address", value: address, result: { address: "", port: 2501, target: null } },
    { action: "del", field: "port", value: "2501", result: { address: "", port: null, target: null } },
    { action: "del", field: "entry", value: "", result: null },
  ];
  let entry: HublistEntry | null = null;
  let maxEntries = 5;
  const editedSlot = 12;
  const response = () => ({ schema: 1, data: { editable: true, enabled: false, ping_enabled: true, register_on_startup: true,
    registration_interval: 21600, address: "", website: "", network: "", owner: "", published: [], registration: null,
    max_entries: maxEntries,
    entries: Array.from({ length: maxEntries }, (_, index) => index === editedSlot - 1 ? entry : null),
    targets: entry?.target ? [entry.target] : [],
  } });
  let mutations = 0;
  let settingsSaved = false;
  await page.route("**/stage4/v1/**", async route => {
    const request = route.request();
    const endpoint = new URL(request.url()).pathname;
    if (endpoint.endsWith("/session"))
      return route.fulfill({ json: { schema: 1, authenticated: true, role, csrf } });
    if (endpoint.endsWith("/admin")) {
      const input = request.postDataJSON();
      if (input.operation === "hublist.status") return route.fulfill({ json: response() });
      expect(request.headers()["x-dc24h-stage4-csrf"]).toBe(csrf);
      if (input.operation === "hublist.limit.set") {
        const proposed = Number(input.max_entries);
        if (proposed < editedSlot && entry)
          return route.fulfill({ status: 409, json: { error: "hublist_limit_in_use" } });
        maxEntries = proposed;
        return route.fulfill({ json: response() });
      }
      if (input.operation === "hublist.settings.set") {
        expect(input).not.toHaveProperty("targets");
        expect(input.network).toBe("Public fixture network");
        settingsSaved = true;
        return route.fulfill({ json: response() });
      }
      const { action, field, value, result } = expected[mutations++];
      expect(input).toEqual({ operation: "hublist.entry", action, slot: String(editedSlot), field, value });
      entry = result;
      return route.fulfill({ json: response() });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.setViewportSize({ width: 375, height: 812 });
  await page.goto("/public-stage4/index.html#hublist");
  const registrations = page.getByRole("region", { name: "Pozycje rejestracji" });
  await expect(registrations.getByRole("row")).toHaveCount(6);
  const limit = page.getByRole("form", { name: "Limit pozycji" });
  const saveLimit = async (value: string) => {
    await limit.getByLabel("Maksymalna liczba pozycji").fill(value);
    await limit.getByRole("button", { name: "Zapisz limit pozycji" }).click();
  };
  await saveLimit(String(editedSlot));
  await expect(registrations.getByRole("row")).toHaveCount(editedSlot + 1);
  const slot = registrations.getByRole("row").last();
  const number = registrations.getByLabel("Numer pozycji");
  await number.selectOption(String(editedSlot));
  const submit = async (label: string) => {
    await registrations.getByRole("button", { name: label, exact: true }).click();
  };
  await submit("Dodaj pozycję");
  await expect(slot).toContainText("Do uzupełnienia");
  await registrations.getByLabel("Adres katalogu").fill(address);
  await submit("Ustaw adres");
  await expect(slot).toContainText(address);
  const action = registrations.getByLabel("Operacja na pozycji");
  await action.selectOption("port");
  await registrations.getByLabel("Port katalogu").fill("2501");
  await submit("Ustaw port");
  await expect(slot).toContainText("Skonfigurowana");
  await saveLimit("7");
  await expect(page.getByText("Najpierw usuń pozycje o numerach powyżej nowego limitu.")).toBeVisible();
  await expect(registrations.getByRole("row")).toHaveCount(editedSlot + 1);

  const settings = page.locator("form").filter({ has: page.getByRole("button", { name: "Zapisz ustawienia katalogów" }) });
  await settings.getByRole("textbox", { name: "Sieć", exact: true }).fill("Public fixture network");
  await settings.getByRole("button", { name: "Zapisz ustawienia katalogów" }).click();
  await expect.poll(() => settingsSaved).toBe(true);
  await expect(slot).toContainText(address);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(375);

  await action.selectOption("clearAddress");
  await submit("Usuń adres");
  await expect(slot).not.toContainText(address);
  await action.selectOption("clearPort");
  await submit("Usuń port");
  await expect(slot).not.toContainText("2501");
  await action.selectOption("remove");
  await submit("Usuń pozycję");
  await expect(slot).toContainText("Wolna");
  expect(mutations).toBe(expected.length);
  await saveLimit("7");
  await expect(registrations.getByRole("row")).toHaveCount(8);
  await expect(number).toHaveValue("7");

  role = "administrator";
  await page.reload();
  await expect(registrations.getByRole("row")).toHaveCount(8);
  await expect(limit).toHaveCount(0);
  await expect(registrations.getByLabel("Operacja na pozycji")).toHaveCount(0);
});

test("WebAdmin renews on real activity and hides the panel after thirty idle minutes", async ({ page }) => {
  await page.clock.install();
  let renewals = 0;
  await page.route("**/stage4/v1/session", async route => {
    renewals++;
    await route.fulfill({ status: 200, contentType: "application/json",
      body: JSON.stringify({ schema: 1, authenticated: true, role: "registered",
        csrf: "a".repeat(64), expires_in: 1800 }) });
  });
  await page.goto("/public-stage4/index.html");
  await expect(page.locator("#dashboard")).toBeVisible();
  await page.clock.fastForward(29 * 60_000);
  await expect(page.locator("#dashboard")).toBeVisible();
  expect(renewals).toBe(1);
  await page.keyboard.press("Shift");
  await expect.poll(() => renewals).toBe(2);
  await page.clock.fastForward(29 * 60_000);
  await expect(page.locator("#dashboard")).toBeVisible();
  expect(renewals).toBe(2);
  await page.clock.fastForward(61_000);
  await expect(page.locator("#login")).toBeVisible();
  await expect(page.locator("#dashboard")).toBeHidden();
});

test("the session settings form saves the timeout and applies it to the idle timer", async ({ page }) => {
  await page.clock.install();
  const csrf = "a".repeat(64);
  let seconds = 1800;
  await page.route("**/stage4/v1/**", async route => {
    const request = route.request();
    const endpoint = new URL(request.url()).pathname;
    if (endpoint.endsWith("/session"))
      return route.fulfill({ json: { schema: 1, authenticated: true, role: "administrator", csrf, expires_in: seconds } });
    if (endpoint.endsWith("/admin")) {
      expect(request.headers()["x-dc24h-stage4-csrf"]).toBe(csrf);
      const input = request.postDataJSON();
      if (input.operation === "session.idle.set") {
        expect(input).toEqual({ operation: "session.idle.set", seconds: "43200" });
        seconds = Number(input.seconds);
      } else {
        expect(input).toEqual({ operation: "session.idle.get" });
      }
      return route.fulfill({ json: { schema: 1, data: { seconds } } });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.goto("/public-stage4/index.html");
  await page.locator("#show-settings").click();
  const timeout = page.getByLabel(/Czas bezczynności do wylogowania/);
  await expect(timeout).toHaveValue("1800");
  await timeout.fill("43201");
  expect(await timeout.evaluate((input: HTMLInputElement) => input.validity.rangeOverflow)).toBe(true);
  await timeout.fill("43200");
  await page.getByRole("button", { name: "Zapisz czas bezczynności" }).click();
  await expect(page.getByText("Zapisano czas bezczynności.")).toBeVisible();
  await page.clock.fastForward(43_140_000);
  await expect(page.locator("#dashboard")).toBeVisible();
  await page.clock.fastForward(61_000);
  await expect(page.locator("#login")).toBeVisible();
});

const passwordRule = "Użyj hasła o długości co najmniej 15 znaków, najwyżej 1024 bajtów i bez znaków sterujących.";
const eightEmoji = "😀".repeat(8);

test("Stage IV explains a password that passes the browser length but fails the hub policy", async ({ page }) => {
  const posts: string[] = [];
  const adminOps: string[] = [];
  let owner = false;
  await page.route("**/stage4/v1/**", async route => {
    const path = new URL(route.request().url()).pathname;
    if (route.request().method() === "POST") posts.push(path);
    if (path.endsWith("/admin")) {
      const input = route.request().postDataJSON() as { operation?: string };
      if (input.operation) adminOps.push(input.operation);
    }
    if (path.endsWith("/session")) {
      return owner
        ? route.fulfill({ json: { schema: 1, authenticated: true, role: "owner", csrf: "a".repeat(64) } })
        : route.fulfill({ status: 401, json: { error: "unauthorized" } });
    }
    if (path.endsWith("/identity-summary")) {
      return route.fulfill({ json: { schema: 1, data: { schema: 1, source: "stage4-account-service",
        accounts: { total: 1, active: 1, owners: 1, administrators: 0, registered: 0 }, verified_emails: 1 } } });
    }
    if (path.endsWith("/admin")) {
      const input = route.request().postDataJSON() as { operation?: string };
      if (input.operation === "accounts.list") {
        return route.fulfill({ json: { schema: 1, data: { accounts: [{ id: "2", name: "MemberFixture",
          role: "registered", status: "active", revision: "1", created_at: 1, updated_at: 1, last_login_at: null }],
          maintenance: true, next_after: null } } });
      }
      if (input.operation === "accounts.detail") {
        return route.fulfill({ json: { schema: 1, data: { maintenance: true, account: { id: "2", name: "MemberFixture",
          role: "registered", status: "active", revision: "1", created_at: 1, updated_at: 1, last_login_at: null } } } });
      }
    }
    if (path.endsWith("/challenge")) return route.fulfill({ json: { schema: 1, csrf: "a".repeat(64) } });
    return route.fulfill({ status: 500, json: { error: "unexpected" } });
  });

  await page.goto("/public-stage4/index.html");
  await page.getByRole("button", { name: "Załóż konto" }).click();
  const registration = page.getByRole("region", { name: "Załóż konto" });
  await registration.getByLabel("Nazwa użytkownika").fill("SignupFixture");
  await registration.getByLabel("Adres e-mail").fill("signup@example.test");
  await registration.getByLabel("Hasło (co najmniej 15 znaków)", { exact: true }).fill(eightEmoji);
  await registration.getByRole("checkbox", { name: "Akceptuję regulamin huba dc24h.eu." }).check();
  await registration.getByRole("button", { name: "Wyślij kod rejestracyjny" }).click();
  await expect(page.locator("#message")).toHaveText(passwordRule);
  expect(posts).not.toContain("/stage4/v1/register/send");

  await page.goto("/public-stage4/index.html#password-reset=" + "b".repeat(64));
  const reset = page.getByRole("region", { name: "Ustaw nowe hasło" });
  await reset.getByLabel("Nowe hasło (co najmniej 15 znaków)", { exact: true }).fill(eightEmoji);
  await reset.getByLabel("Powtórz nowe hasło").fill(eightEmoji);
  await page.getByRole("button", { name: "Zapisz nowe hasło" }).click();
  await expect(page.locator("#message")).toHaveText(passwordRule);
  expect(posts).not.toContain("/stage4/v1/password/reset/confirm");

  owner = true;
  await page.goto("/public-stage4/index.html");
  await page.locator("#show-settings").click();
  await page.locator("#replacement-password").fill(eightEmoji);
  await page.getByRole("button", { name: "Zmień hasło" }).click();
  await expect(page.locator("#settings-message")).toHaveText(passwordRule);
  expect(posts).not.toContain("/stage4/v1/password/change");
  await page.getByRole("button", { name: "Zamknij ustawienia konta" }).click();

  await page.getByRole("link", { name: "Konta", exact: true }).click();
  await page.locator(".api-panel button").filter({ hasText: /Pierwsza strona/ }).click();
  const actions = page.getByRole("region", { name: "Działania na koncie" });
  await actions.getByLabel("Nazwa").fill("ProbeUser");
  await actions.getByLabel("Nowe hasło konta").fill(eightEmoji);
  await actions.getByRole("checkbox", { name: "Potwierdzam tę zmianę." }).check();
  await actions.getByRole("button", { name: "Zapisz" }).click();
  await expect(actions.getByRole("status")).toHaveText(passwordRule);

  const confirm = actions.getByRole("checkbox", { name: "Potwierdzam tę zmianę." });
  await expect(confirm).toBeChecked();
  await page.getByRole("button", { name: "MemberFixture" }).click();
  await expect(actions.locator(".selection-note")).toContainText("MemberFixture");
  await expect(confirm).not.toBeChecked();
  const hubSnapshot = "Działający hub stosuje zapisane zmiany konta przy następnym odświeżeniu.";
  await actions.getByLabel("Operacja").selectOption("disable");
  await expect(actions.getByText(hubSnapshot)).toBeVisible();
  await confirm.check();
  await actions.getByLabel("Operacja").selectOption("role");
  await expect(confirm).not.toBeChecked();
  await expect(actions.getByText(hubSnapshot)).toBeVisible();
  await actions.getByLabel("Operacja").selectOption("reset");
  await expect(actions.getByText(hubSnapshot)).toBeVisible();
  await actions.getByLabel("Nowe hasło konta").fill(eightEmoji);
  await actions.getByRole("checkbox", { name: "Potwierdzam tę zmianę." }).check();
  await actions.getByRole("button", { name: "Zapisz" }).click();
  await expect(actions.getByRole("status")).toHaveText(passwordRule);
  expect(adminOps.filter(operation => operation.startsWith("accounts."))).toEqual(["accounts.list", "accounts.detail"]);
});

test("Stage IV staff directory drops a demoted account from the staff view", async ({ page }) => {
  const staff = { id: "40", name: "StaffOperator", role: "operator", status: "disabled", revision: "2",
    created_at: 1, updated_at: 1, last_login_at: null };
  const owner = { ...staff, id: "41", name: "HubOwner", role: "owner", status: "active" };
  const adminOps: string[] = [];
  await page.route("**/stage4/v1/**", async route => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith("/session")) {
      return route.fulfill({ json: { schema: 1, authenticated: true, role: "owner", csrf: "a".repeat(64) } });
    }
    if (path.endsWith("/identity-summary")) {
      return route.fulfill({ json: { schema: 1, data: { schema: 1, source: "stage4-account-service",
        accounts: { total: 2, active: 1, owners: 1, administrators: 0, registered: 0 }, verified_emails: 1 } } });
    }
    if (path.endsWith("/admin")) {
      const input = route.request().postDataJSON() as { operation?: string; after?: string; id?: string; role?: string };
      if (input.operation) adminOps.push(input.operation);
      if (input.operation === "accounts.list") {
        return route.fulfill({ json: { schema: 1, data: { accounts: [staff], maintenance: true, staff_only: false, next_after: null } } });
      }
      if (input.operation === "accounts.staff") {
        expect(input.after).toBe("0");
        return route.fulfill({ json: { schema: 1, data: { accounts: [staff, owner], maintenance: true, staff_only: true, next_after: null } } });
      }
      if (input.operation === "accounts.detail") {
        return route.fulfill({ json: { schema: 1, data: { maintenance: true, account: input.id === owner.id ? owner : staff } } });
      }
      if (input.operation === "accounts.role") {
        expect(input.role).toBe("registered");
        return route.fulfill({ json: { schema: 1, data: { maintenance: true,
          account: { ...staff, role: "registered", revision: "3" } } } });
      }
    }
    return route.fulfill({ status: 500, json: { error: "unexpected" } });
  });

  await page.goto("/public-stage4/index.html");
  await page.getByRole("link", { name: "Konta", exact: true }).click();
  await page.getByRole("checkbox", { name: "Tylko personel" }).check();
  await expect(page.getByRole("button", { name: "StaffOperator" })).toBeVisible();
  await expect(page.getByRole("option", { name: "Utwórz wyłączone konto" })).toHaveCount(0);
  await page.getByRole("button", { name: "StaffOperator" }).click();
  const actions = page.getByRole("region", { name: "Działania na koncie" });
  await expect(actions.locator(".selection-note")).toContainText("StaffOperator");
  await actions.getByLabel("Operacja").selectOption("role");
  await actions.getByLabel("Nowa rola (niższa od roli wykonawcy)").selectOption("registered");
  await actions.getByRole("checkbox", { name: "Potwierdzam tę zmianę." }).check();
  await actions.getByRole("button", { name: "Zapisz" }).click();
  await expect(actions.locator(".selection-note")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "StaffOperator" })).toHaveCount(0);
  await expect(page.getByRole("option", { name: "Utwórz wyłączone konto" })).toHaveCount(0);
  await page.getByRole("button", { name: "HubOwner" }).click();
  await expect(actions.locator(".selection-note")).toContainText("HubOwner");
  await expect(actions.getByRole("button", { name: "Zapisz" })).toBeDisabled();
  expect(adminOps.filter(operation => operation.startsWith("accounts."))).toEqual(
    ["accounts.staff", "accounts.detail", "accounts.role", "accounts.detail"]);
});

test("Stage IV filters sessions and releases an old batch after the hub rejects its instance", async ({ page }) => {
  await page.clock.install();
  const firstInstance = "a".repeat(32);
  let instance = firstInstance;
  const oldUser = {
    session: "1", nickname: "Zażółć", role: "guest", transport: "adc", public_muted: false, private_muted: true,
  };
  const otherUser = {
    ...oldUser, session: "2", nickname: "Transfer", role: "registered", transport: "adcs",
  };
  let users = [oldUser, otherUser];
  const reads: (string | undefined)[] = [];
  const writes: unknown[] = [];
  await page.route("**/stage4/v1/**", route => {
    const request = route.request();
    const path = new URL(request.url()).pathname.slice("/stage4/v1/".length);
    if (path === "session") return route.fulfill({
      json: { schema: 1, authenticated: true, role: "owner", csrf: "a".repeat(64) },
    });
    if (path === "hub/users") {
      reads.push(request.headers()["x-dc24h-background-refresh"]);
      return route.fulfill({ json: { schema: 1, data: { truncated: false, moderation_instance: instance, users } } });
    }
    if (path === "admin" && request.method() === "POST") {
      const input = request.postDataJSON();
      expect(input.operation).toBe("kicks.batch");
      writes.push(input);
      if (input.instance !== instance) return route.fulfill({ status: 409, json: { error: "stale_session" } });
      if (writes.length === 1) return route.fulfill({ status: 429, json: { error: "rate_limited" } });
      if (writes.length === 2) return route.fulfill({ status: 503, json: { error: "outcome_unknown" } });
      const results = writes.length === 3 ? [
        { session: "1", id: "14", result: "closing", audit_saved: true },
        { session: "2", id: null, result: "unconfirmed", audit_saved: false },
      ] : [{ session: "1", id: "15", result: "closing", audit_saved: true }];
      return route.fulfill({ json: { schema: 1, data: { results } } });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/public-stage4/index.html#users");
  const filters = page.getByRole("group", { name: "Filtry sesji" });
  const query = filters.getByRole("searchbox", { name: "Filtruj według nicku" });
  const first = page.getByRole("checkbox", { name: "Zaznacz Zażółć" });
  const second = page.getByRole("checkbox", { name: "Zaznacz Transfer" });
  await expect(first).toBeVisible();
  const confirm = page.getByLabel("Potwierdzam tę zmianę.");
  const kick = page.getByRole("button", { name: "Wyrzuć", exact: true });
  await kick.first().click();
  await confirm.check();
  await kick.last().click();
  await expect(confirm).not.toBeChecked();
  await page.getByRole("button", { name: "Anuluj", exact: true }).click();

  await query.fill("ZAŻ");
  await expect(second).toHaveCount(0);
  await first.check();
  await query.clear();
  await filters.getByLabel("Transport").selectOption("adcs");
  await expect(first).toHaveCount(0);
  await second.check();

  await page.getByRole("button", { name: "Przygotuj wybrane kicki (2/5)" }).click();
  const submit = page.getByRole("button", { name: "Rozłącz wybrane sesje" });
  await expect(submit).toBeVisible();
  await expect(page.getByText("Zażółć · 1 · Gość")).toBeVisible();
  await page.getByLabel("Powód").fill("Test moderatorski");
  await confirm.check();

  await page.clock.runFor(5_001);
  await expect.poll(() => reads).toEqual([undefined, "1"]);
  await expect(submit).toBeVisible();
  await expect(confirm).toBeChecked();

  const resume = page.getByRole("button", { name: "Wznów to samo zlecenie grupowe" });
  await submit.click();
  await expect(page.getByText("Osiągnięto limit żądań. Poczekaj minutę.")).toBeVisible();
  await expect(resume).toBeEnabled();
  await resume.click();
  await expect(page.getByText(/Nie można potwierdzić wyniku/)).toBeVisible();
  await expect(resume).toBeEnabled();
  await resume.click();
  await expect(page.getByText("Niepotwierdzony", { exact: true })).toBeVisible();
  await expect(resume).toBeEnabled();
  expect(writes).toEqual([writes[0], writes[0], writes[0]]);
  expect(writes[0]).toMatchObject({ instance: firstInstance, targets: "1,2" });

  instance = "b".repeat(32);
  users = [{ ...oldUser, nickname: "ReusedSession", transport: "adcs" }, otherUser];
  await page.clock.runFor(5_001);
  await expect(page.getByText("Wybór sesji został wyczyszczony.")).toBeVisible();
  await expect(submit).toHaveCount(0);
  await expect(second).not.toBeChecked();
  const replacement = page.getByRole("checkbox", { name: "Zaznacz ReusedSession" });
  await expect(replacement).not.toBeChecked();
  await expect(replacement).toBeDisabled();
  await expect(filters.getByLabel("Transport")).toHaveValue("adcs");
  await resume.click();
  await expect(page.getByText("Wybrana sesja zmieniła się lub zakończyła.")).toBeVisible();
  await expect(resume).toHaveCount(0);
  await expect(replacement).toBeEnabled();
  expect(writes[3]).toEqual(writes[0]);
  await replacement.check();
  await page.getByRole("button", { name: "Przygotuj wybrane kicki (1/5)" }).click();
  await expect(confirm).not.toBeChecked();

  await page.getByRole("button", { name: "Odśwież", exact: true }).click();
  await expect(submit).toHaveCount(0);
  await expect(replacement).not.toBeChecked();
  expect(reads).toEqual([undefined, "1", "1", undefined]);

  await replacement.check();
  await page.getByRole("button", { name: "Przygotuj wybrane kicki (1/5)" }).click();
  await expect(confirm).not.toBeChecked();
  await confirm.check();
  await submit.click();
  await expect(page.getByText("Rozpoczęto zamykanie · #15")).toBeVisible();
  await expect(replacement).toHaveCount(0);
  await expect(second).toBeVisible();
  expect(writes).toHaveLength(5);
  expect(writes[4]).toMatchObject({ instance, targets: "1", confirm: "KICK" });
  expect(writes[4]).not.toMatchObject({ operation_id: (writes[0] as { operation_id: string }).operation_id });
});

test("Stage IV releases a refused delayed kick and reconciles the replacement by its original ID", async ({ page }) => {
  const firstInstance = "a".repeat(32);
  const currentInstance = "b".repeat(32);
  let instance = firstInstance;
  let completed = false;
  const kicks: { operation_id: string; instance: string; target_session: string }[] = [];
  await page.route("**/stage4/v1/**", route => {
    const request = route.request();
    const path = new URL(request.url()).pathname.slice("/stage4/v1/".length);
    const envelope = (data: unknown) => route.fulfill({ json: { schema: 1, data } });
    if (path === "session") return route.fulfill({
      json: { schema: 1, authenticated: true, role: "owner", csrf: "a".repeat(64) },
    });
    if (path === "hub/users") return envelope({ truncated: false, moderation_instance: instance, users: [{
      session: instance === firstInstance ? "1" : "2", nickname: instance === firstInstance ? "Before" : "Current",
      role: "guest", transport: "adcs", public_muted: false, private_muted: false,
    }] });
    if (path !== "admin") return route.fulfill({ status: 404, json: { error: "not_found" } });
    const input = request.postDataJSON();
    if (input.operation === "kicks.operation") {
      expect(input.operation_id).toBe(kicks[1].operation_id);
      return envelope({
        id: "14", actor_id: "1", target_session: "2", instance: currentInstance, category: "other",
        reason: "Test moderacji", source: "webadmin", operation_kind: "delayed",
        occurred_at: 1700000000, resolved_at: completed ? 1700000020 : null,
        outcome: completed ? "succeeded" : "started", result: completed ? "closing" : "",
      });
    }
    expect(input.operation).toBe("kicks.delay");
    kicks.push(input);
    if (input.instance !== instance) return route.fulfill({ status: 409, json: { error: "stale_session" } });
    if (kicks.length === 2) return route.fulfill({ status: 503, json: { error: "outcome_unknown" } });
    return envelope({ id: "14", due_at: 1700000020 });
  });

  await page.goto("/public-stage4/index.html#users");
  const kick = page.getByRole("button", { name: "Wyrzuć", exact: true });
  const schedule = page.getByRole("button", { name: "Zaplanuj rozłączenie" });
  const retry = page.getByRole("button", { name: "Ponów to samo zlecenie kicka" });
  const checkLast = page.getByRole("button", { name: "Sprawdź ostatnie zlecenie" });
  const confirm = page.getByLabel("Potwierdzam tę zmianę.");
  await kick.click();
  await page.getByLabel("Działanie").selectOption("delay");
  await page.getByLabel("Powód").fill("Test moderacji");
  await confirm.check();
  instance = currentInstance;
  await schedule.click();
  await expect(page.getByText("Wybrana sesja zmieniła się lub zakończyła.")).toBeVisible();
  await expect(schedule).toHaveCount(0);
  await expect(checkLast).toHaveCount(0);
  await expect(retry).toHaveCount(0);

  await page.getByRole("button", { name: "Odśwież", exact: true }).click();
  const currentUser = page.getByRole("checkbox", { name: "Zaznacz Current" });
  await expect(currentUser).toBeVisible();
  await kick.click();
  await page.getByLabel("Działanie").selectOption("delay");
  await expect(confirm).not.toBeChecked();
  await confirm.check();
  await schedule.click();
  await expect(page.getByText(/Zaplanowano. Wykonanie niepotwierdzone./)).toBeVisible();
  await retry.click();
  await expect(page.getByText(/Zaplanowany kick #14/)).toBeVisible();
  await expect(retry).toHaveCount(0);
  expect(kicks).toHaveLength(3);
  expect(kicks[1]).toMatchObject({ instance: currentInstance, target_session: "2" });
  expect(kicks[1].operation_id).not.toBe(kicks[0].operation_id);
  expect(kicks[2]).toEqual(kicks[1]);

  await page.getByRole("button", { name: "Anuluj", exact: true }).click();
  await expect(page.getByRole("button", { name: "Wróć do listy sesji" })).toBeVisible();
  completed = true;
  await checkLast.click();
  await expect(page.getByText("#14 · Rozpoczęto zamykanie")).toBeVisible();
  await expect(checkLast).toHaveCount(0);
  await expect(currentUser).toHaveCount(0);
});


test("Stage IV releases definite kick conflicts when audit is unavailable", async ({ page }) => {
  const instance = "a".repeat(32);
  const operations: string[] = [];
  await page.route("**/stage4/v1/**", route => {
    const request = route.request();
    const path = new URL(request.url()).pathname.slice("/stage4/v1/".length);
    if (path === "session") return route.fulfill({
      json: { schema: 1, authenticated: true, role: "owner", csrf: "a".repeat(64) },
    });
    if (path === "hub/users") return route.fulfill({ json: { schema: 1, data: {
      truncated: false, moderation_instance: instance, users: ["Closing", "Present"].map((nickname, index) => ({
        session: String(index + 1), nickname, role: "guest", transport: "adcs",
        public_muted: false, private_muted: false,
      })),
    } } });
    if (path === "admin") {
      const input = request.postDataJSON();
      operations.push(input.operation);
      if (input.operation === "kick.live") return route.fulfill({
        status: 409, json: { error: input.target_session === "1" ? "already_closing" : "operation_refused" },
      });
    }
    return route.fulfill({ status: 503, json: { error: "unavailable" } });
  });

  await page.goto("/public-stage4/index.html#users");
  const submit = page.getByRole("button", { name: "Rozłącz użytkownika" });
  const confirm = page.getByLabel("Potwierdzam tę zmianę.");
  const retry = page.getByRole("button", { name: "Ponów to samo zlecenie kicka" });
  const closing = page.getByRole("checkbox", { name: "Zaznacz Closing" });
  const present = page.getByRole("checkbox", { name: "Zaznacz Present" });
  await page.getByRole("listitem").filter({ has: closing }).getByRole("button", { name: "Wyrzuć" }).click();
  await page.getByLabel("Powód").fill("Test moderacji");
  await confirm.check();
  await submit.click();
  await expect(page.getByText("Wybrana sesja jest już zamykana.")).toBeVisible();
  await expect(closing).toHaveCount(0);
  await expect(retry).toHaveCount(0);

  await page.getByRole("listitem").filter({ has: present }).getByRole("button", { name: "Wyrzuć" }).click();
  await confirm.check();
  await submit.click();
  await expect(page.getByText("Rekord się zmienił. Wczytaj go przed ponowną zmianą.")).toBeVisible();
  await expect(submit).toBeEnabled();
  await expect(retry).toHaveCount(0);
  expect(operations).toEqual(["kick.live", "kick.live"]);
});

test("Stage IV displays reconnect status for the current technical kick and measures the sent reason", async ({ page }) => {
  const instance = "a".repeat(32);
  const decomposed = "e\u0301".repeat(128);
  const reconnectReads: string[] = [];
  await page.route("**/stage4/v1/**", route => {
    const request = route.request();
    const path = new URL(request.url()).pathname.slice("/stage4/v1/".length);
    const envelope = (data: unknown) => route.fulfill({ json: { schema: 1, data } });
    if (path === "session") return route.fulfill({
      json: { schema: 1, authenticated: true, role: "owner", csrf: "a".repeat(64) },
    });
    if (path === "hub/users") return envelope({
      truncated: false, moderation_instance: instance, users: ["One", "Two"].map((nickname, index) => ({
        session: String(index + 1), nickname, role: "guest", transport: "adcs",
        public_muted: false, private_muted: false,
      })),
    });
    if (path === "admin") {
      const input = request.postDataJSON();
      if (input.operation === "kicks.technical") {
        expect(input.reason).toBe(decomposed.normalize("NFC"));
        return envelope({ kicked: true, audit_id: input.target_session === "1" ? "14" : "15", audit_saved: true });
      }
      if (input.operation === "kicks.reconnect") {
        reconnectReads.push(input.id);
        return envelope({ id: input.id, state: input.id === "14" ? "returned" : "waiting" });
      }
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/public-stage4/index.html#users");
  const submit = page.getByRole("button", { name: "Rozłącz użytkownika" });
  const confirm = page.getByLabel("Potwierdzam tę zmianę.");
  const returned = page.getByText("Konto zalogowało się ponownie");
  async function technicalKick(nickname: string) {
    await page.getByRole("listitem").filter({ has: page.getByRole("checkbox", { name: "Zaznacz " + nickname }) })
      .getByRole("button", { name: "Wyrzuć" }).click();
    await page.getByLabel("Działanie").selectOption("technical");
    await page.getByLabel("Powód").fill(decomposed);
    await expect(page.getByText("256/256 bajtów")).toBeVisible();
    await confirm.check();
    await submit.click();
  }

  await technicalKick("One");
  await page.getByRole("button", { name: "Sprawdź powrót #14" }).click();
  await expect(returned).toBeVisible();
  await technicalKick("Two");
  const checkSecond = page.getByRole("button", { name: "Sprawdź powrót #15" });
  await expect(checkSecond).toBeVisible();
  await expect(returned).toHaveCount(0);
  await checkSecond.click();
  await expect(page.getByText("Oczekuje na powrót")).toBeVisible();
  expect(reconnectReads).toEqual(["14", "15"]);
});


test("Stage IV clears a ban confirmation for another record and discards pages from the previous filter", async ({ page }) => {
  const bans = Array.from({ length: 16 }, (_, index) => ({
    id: String(index + 1), kind: "account", subject: String(index + 10), reason: "Fixture policy",
    created_at: 90, expires_at: null, created_by: "1", revoked_at: null, revoked_by: null, revision: "1",
  }));
  const reads: { after: string; state: string }[] = [];
  let available = false;
  await page.route("**/stage4/v1/**", route => {
    const path = new URL(route.request().url()).pathname;
    const envelope = (data: unknown) => route.fulfill({ json: { schema: 1, data } });
    if (path.endsWith("/session")) return route.fulfill({ json: {
      schema: 1, authenticated: true, role: "owner", csrf: "a".repeat(64),
    } });
    if (path.endsWith("/admin")) {
      const input = route.request().postDataJSON();
      if (input.operation === "bans.list") {
        reads.push({ after: input.after, state: input.state });
        const metadata = { maintenance: true, restart_required: false, observed_at: 100 };
        if (input.state === "all") return envelope({ ...metadata, bans, next_after: "16" });
        if (available) return envelope({ ...metadata, bans: [], next_after: null });
        return route.fulfill({ status: 503, json: { error: "unavailable" } });
      }
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/public-stage4/index.html#bans");
  const history = page.getByRole("region", { name: "Lista blokad" });
  const next = history.getByRole("button", { name: "Następna strona" });
  const firstBan = history.getByRole("button", { name: "1", exact: true });
  const secondBan = history.getByRole("button", { name: "2", exact: true });
  await history.getByRole("button", { name: "Pierwsza strona" }).click();
  await expect(next).toBeEnabled();
  await firstBan.click();
  const action = page.getByRole("region", { name: "Cofnij wybraną blokadę" });
  const confirm = action.getByRole("checkbox", { name: "Potwierdzam tę zmianę." });
  await confirm.check();
  await secondBan.click();
  await expect(action.getByText("#2 · 11 · Stała", { exact: true })).toBeVisible();
  await expect(confirm).not.toBeChecked();

  await history.getByLabel("Filtr stanu blokady").selectOption("revoked");
  await expect(history.getByText("API niedostępne.", { exact: true })).toBeVisible();
  await expect(firstBan).toHaveCount(0);
  await expect(next).toBeDisabled();
  available = true;
  await history.getByRole("button", { name: "Odśwież blokady" }).click();
  await expect(history.getByText("Brak pasujących blokad.")).toBeVisible();
  expect(reads).toEqual([
    { after: "0", state: "all" }, { after: "0", state: "revoked" }, { after: "0", state: "revoked" },
  ]);
});

test("Stage IV preserves the ban operation ID after an unreadable acknowledgement", async ({ page }) => {
  const reason = "e\u0301".repeat(128);
  const ban = { id: "5", kind: "account", subject: "8", reason: reason.normalize("NFC"),
    created_at: 100, expires_at: 1000, created_by: "1", revoked_at: null, revoked_by: null, revision: "1" };
  let operationId: string | undefined;
  let savedVisible = false;
  const lookups: string[] = [];
  await page.route("**/stage4/v1/**", route => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith("/session")) return route.fulfill({ json: {
      schema: 1, authenticated: true, role: "owner", csrf: "a".repeat(64),
    } });
    if (path.endsWith("/admin")) {
      const input = route.request().postDataJSON();
      if (input.operation === "bans.create") {
        expect(operationId).toBeUndefined();
        expect(input.reason).toBe(ban.reason);
        operationId = input.operation_id;
        return route.fulfill({ status: 200, contentType: "text/plain", body: "Unreadable acknowledgement" });
      }
      if (input.operation === "bans.operation") {
        lookups.push(input.operation_id);
        if (savedVisible) return route.fulfill({ json: {
          schema: 1, data: { ban, maintenance: true, restart_required: false, observed_at: 101 },
        } });
        return route.fulfill({ status: 503, json: { error: "unavailable" } });
      }
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/public-stage4/index.html#bans");
  const action = page.getByRole("region", { name: "Dodaj blokadę" });
  await action.getByLabel("ID konta, CID lub adres IP").fill(ban.subject);
  await action.getByLabel("Powód").fill(ban.reason);
  await action.getByRole("checkbox", { name: "Potwierdzam tę zmianę." }).check();
  const save = action.getByRole("button", { name: "Dodaj blokadę" });
  await save.click();
  const check = action.getByRole("button", { name: "Sprawdź ostatnie zlecenie" });
  await expect(check).toBeEnabled();
  await expect(save).toBeDisabled();
  savedVisible = true;
  await check.click();
  await expect(page.getByText(/Zapisano w SQL/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Sprawdź ostatnie zlecenie" })).toHaveCount(0);
  expect(operationId).toMatch(/^[0-9a-f-]{36}$/);
  expect(lookups).toEqual([operationId, operationId]);

  await page.getByRole("button", { name: "Dodaj blokadę", exact: true }).click();
  await action.getByLabel("Powód").fill(reason);
  await expect(action.getByText("256/256 bajtów")).toBeVisible();
  await expect(save).toBeEnabled();
});

test("Stage IV retains an ambiguous delayed kick for audit after a hub restart", async ({ page }) => {
  const firstInstance = "a".repeat(32);
  let instance = firstInstance;
  const kicks: { operation_id: string; instance: string; target_session: string }[] = [];
  const lookups: string[] = [];
  await page.route("**/stage4/v1/**", route => {
    const request = route.request();
    const path = new URL(request.url()).pathname.slice("/stage4/v1/".length);
    const envelope = (data: unknown) => route.fulfill({ json: { schema: 1, data } });
    if (path === "session") return route.fulfill({
      json: { schema: 1, authenticated: true, role: "owner", csrf: "a".repeat(64) },
    });
    if (path === "hub/users") return envelope({ truncated: false, moderation_instance: instance, users: [{
      session: "1", nickname: instance === firstInstance ? "Before" : "Replacement", role: "guest",
      transport: "adcs", public_muted: false, private_muted: false,
    }] });
    if (path !== "admin") return route.fulfill({ status: 404, json: { error: "not_found" } });
    const input = request.postDataJSON();
    if (input.operation === "kicks.operation") {
      lookups.push(input.operation_id);
      if (lookups.length < 3) return route.fulfill({ status: 503, json: { error: "unavailable" } });
      return envelope({
        id: "14", actor_id: "1", target_session: "1", instance: firstInstance, category: "other",
        reason: "Test moderacji", source: "webadmin", operation_kind: "delayed",
        occurred_at: 1700000000, resolved_at: 1700000020, outcome: "failed", result: "unavailable",
      });
    }
    expect(input.operation).toBe("kicks.delay");
    kicks.push(input);
    if (input.instance !== instance) return route.fulfill({ status: 409, json: { error: "stale_session" } });
    return route.fulfill({ status: 503, json: { error: "outcome_unknown" } });
  });

  await page.goto("/public-stage4/index.html#users");
  await page.getByRole("button", { name: "Wyrzuć", exact: true }).click();
  await page.getByLabel("Działanie").selectOption("delay");
  await page.getByLabel("Powód").fill("Test moderacji");
  await page.getByLabel("Potwierdzam tę zmianę.").check();
  await page.getByRole("button", { name: "Zaplanuj rozłączenie" }).click();
  const retry = page.getByRole("button", { name: "Ponów to samo zlecenie kicka" });
  await expect(retry).toBeEnabled();

  instance = "b".repeat(32);
  await page.getByRole("button", { name: "Odśwież", exact: true }).click();
  const replacement = page.getByRole("checkbox", { name: "Zaznacz Replacement" });
  await expect(replacement).toBeVisible();
  await retry.click();
  await expect(page.getByText("Wybrana sesja zmieniła się lub zakończyła.")).toBeVisible();
  await expect(retry).toHaveCount(0);

  const checkLast = page.getByRole("button", { name: "Sprawdź ostatnie zlecenie" });
  await expect(checkLast).toBeEnabled();
  await checkLast.click();
  await expect(page.getByText("#14 · Nie udało się rozpocząć rozłączania")).toBeVisible();
  await expect(checkLast).toHaveCount(0);
  await expect(replacement).toBeVisible();
  expect(kicks).toHaveLength(2);
  expect(kicks[1]).toEqual(kicks[0]);
  expect(lookups).toEqual(Array(3).fill(kicks[0].operation_id));
});
