import { expect, test } from "@playwright/test";
import { snapshot, transferConfiguration } from "./fixtures.ts";
import { TRANSFER_COUNTERS } from "../src/lib/transfer-status.ts";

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
