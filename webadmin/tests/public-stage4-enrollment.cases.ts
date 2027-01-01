import { expect, test } from "@playwright/test";
import { MAXMINDDB_EDITIONS } from "../src/lib/maxminddb.ts";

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
