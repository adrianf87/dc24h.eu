import { expect, test } from "@playwright/test";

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
