import { expect, test } from "@playwright/test";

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
