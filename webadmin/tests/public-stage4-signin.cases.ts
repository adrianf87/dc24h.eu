import { expect, test } from "@playwright/test";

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
