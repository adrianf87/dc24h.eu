import { expect, test } from "@playwright/test";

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
