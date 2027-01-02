import { expect, test } from "@playwright/test";
import { snapshot } from "./fixtures.ts";
import { tlsStatus } from "./tls-renewal-fixture.ts";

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
  await expect(page.getByRole("region", { name: "Powitania według rangi" })).toHaveCount(0);
});

test("WebAdmin saves welcomes independently and protects an updated role from stale edits", async ({ page }) => {
  const csrf = "a".repeat(64);
  const server = { ...snapshot.server, hub_name: "Polska", hub_description: "Direct Connect", hub_topic: "",
    hub_name_editable: true, hub_profile_editable: true, hub_role_welcome_editable: true };
  const messages = new Map([["operator", "Witaj operatorze!"], ["administrator", "Witaj administratorze!"]]);
  await page.route("**/stage4/v1/**", async route => {
    const request = route.request();
    const endpoint = new URL(request.url()).pathname;
    if (endpoint.endsWith("/session"))
      return route.fulfill({ json: { schema: 1, authenticated: true, role: "administrator", csrf } });
    if (endpoint.endsWith("/hub/status"))
      return route.fulfill({ json: { schema: 1, data: { ...snapshot, server } } });
    if (endpoint.endsWith("/admin")) {
      expect(request.headers()["x-dc24h-stage4-csrf"]).toBe(csrf);
      const { operation, role, message, expected } = request.postDataJSON();
      if (operation === "hub.language.get")
        return route.fulfill({ json: { schema: 1, data: { code: "pl", available: ["us", "pl"], editable: true } } });
      if (operation === "hub.welcome.set") {
        if (expected !== (messages.get(role) ?? ""))
          return route.fulfill({ status: 409, json: { error: "operation_refused" } });
        if (message) messages.set(role, message);
        else messages.delete(role);
      } else {
        expect(request.postDataJSON()).toEqual({ operation: "hub.welcome.get", role });
      }
      return route.fulfill({ json: { schema: 1, data: { role, message: messages.get(role) ?? null, editable: true } } });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.goto("/public-stage4/index.html");
  await page.getByRole("link", { name: "Profil huba", exact: true }).click();
  const panel = page.getByRole("region", { name: "Powitania według rangi" });
  const rank = panel.getByLabel("Ranga powitania");
  const field = panel.getByLabel("Treść powitania");
  const save = panel.getByRole("button", { name: "Zapisz powitanie" });
  await expect(rank.locator("option")).toHaveCount(7);
  await expect(field).toHaveValue("");
  await rank.selectOption("operator");
  await expect(field).toHaveValue("Witaj operatorze!");
  await field.fill("Ż".repeat(513));
  await expect(save).toBeDisabled();
  await field.fill("Nowe powitanie OP");
  await save.click();
  await expect(panel.getByRole("status")).toHaveText("Zapisano zmianę.");
  await rank.selectOption("administrator");
  await expect(field).toHaveValue("Witaj administratorze!");
  messages.set("administrator", "Nowsze powitanie administratora");
  await field.fill("Edycja starszej wartości");
  await save.click();
  await expect(panel.getByRole("status")).toContainText("Rekord się zmienił.");
  await panel.getByRole("button", { name: "Odśwież powitanie" }).click();
  await expect(field).toHaveValue("Nowsze powitanie administratora");
  await field.clear();
  await save.click();
  await expect(panel.getByRole("status")).toHaveText("Zapisano zmianę.");
  await rank.selectOption("operator");
  await expect(field).toHaveValue("Nowe powitanie OP");
  expect(messages.has("administrator")).toBe(false);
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

test("message actions support bilingual editing, stale writes and deletion", async ({ page }) => {
  const csrf = "a".repeat(64);
  const settings = { revision: "1".repeat(64), editable: true, unavailable: [],
    rules: [] as { command: string; definition: string; description: string; sender: string; minimum: string;
      maximum: string; flags: number; interval_seconds: number; schedule_window?: string }[] };
  const writes: string[] = [];
  let refuseEdit = true;
  await page.route("**/stage4/v1/**", async route => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path.endsWith("/session"))
      return route.fulfill({ json: { schema: 1, authenticated: true, role: "owner", csrf } });
    if (path.endsWith("/admin")) {
      expect(request.headers()["x-dc24h-stage4-csrf"]).toBe(csrf);
      const { operation, expected, ...rule } = request.postDataJSON();
      if (operation === "hub.messages.check") {
        expect(rule).toEqual({ command: "+example" });
        return route.fulfill({ json: { schema: 1, data: { command: "+example", truncated: false,
          warnings: ["PL", "XX"].map(country => ({ code: "timer_variable", field: "text", variable: "NICK", country })) } } });
      }
      if (operation === "hub.messages.check_draft" || operation === "hub.messages.preview_draft") {
        expect(expected).toBeUndefined();
        expect(rule).toMatchObject({ command: "+rules", definition: "rules_%[CC].txt", flags: "1632", interval_seconds: "60",
          schedule_window: "22:00-03:00@MO,TU,WE,TH,FR" });
        if (operation === "hub.messages.preview_draft") {
          return route.fulfill({ json: { schema: 1, data: { command: "+rules", message: "Niezapisany regulamin.", file_variant: "XX" } } });
        }
        return route.fulfill({ json: { schema: 1, data: { command: "+rules", truncated: false, warnings: [],
          source: { kind: "country_files", available: true, countries: ["PL", "XX"] } } } });
      }
      if (operation === "hub.messages.status") {
        expect(expected).toBe(settings.revision);
        expect(rule).toEqual({ command: "+rules" });
        return route.fulfill({ json: { schema: 1, data: { command: "+rules", paused: false, source: "available",
          executions: "2", queued_deliveries: "3", next_run_seconds: 24, cooldown_seconds: 0,
          last_run: { trigger: "timer", seconds_ago: 36, eligible: 3, queued: 2, completed: true, failures: { missing_source: 1 } },
          audience: { eligible: 3, muted: 0 } } } });
      }
      if (operation === "hub.messages.preview") {
        expect(expected).toBe(settings.revision);
        expect(rule).toEqual({ command: "+rules", topic: "Próba", country: "PL" });
        return route.fulfill({ json: { schema: 1, data: { command: "+rules", message: "Witaj, temat to Próba.", file_variant: "PL" } } });
      }
      if (operation !== "hub.messages.list") {
        writes.push(operation);
        expect(expected).toBe(settings.revision);
      }
      if (operation === "hub.messages.add") {
        expect(rule).toMatchObject({ command: "+rules", definition: "Witaj %[NICK]\nRegulamin", flags: "54",
          minimum: "guest", maximum: "vip", interval_seconds: "0" });
        settings.rules = [{ ...rule, flags: Number(rule.flags), interval_seconds: Number(rule.interval_seconds) }];
        settings.revision = "2".repeat(64);
      }
      if (operation === "hub.messages.set") {
        if (refuseEdit) return route.fulfill({ status: 409, json: { error: "operation_refused" } });
        expect(rule).toMatchObject({ command: "+rules", definition: "rules_%[CC].txt", flags: "1632", interval_seconds: "60",
          schedule_window: "22:00-03:00@MO,TU,WE,TH,FR" });
        settings.rules = [{ ...rule, flags: Number(rule.flags), interval_seconds: Number(rule.interval_seconds) }];
        settings.revision = "3".repeat(64);
      }
      if (operation === "hub.messages.pause" || operation === "hub.messages.resume") {
        expect(rule).toEqual({ command: "+rules" });
        const paused = operation === "hub.messages.pause";
        settings.rules[0].flags = paused ? 1760 : 1632;
        settings.revision = (paused ? "4" : "5").repeat(64);
      }
      if (operation === "hub.messages.reload_source") {
        expect(rule).toEqual({ command: "+rules" });
      }
      if (operation === "hub.messages.copy") {
        expect(rule).toEqual({ source: "+rules", command: "+example" });
        settings.rules.push({ ...settings.rules[0], command: "+example", flags: 1760 });
        settings.revision = "6".repeat(64);
      }
      if (operation === "hub.messages.delete") {
        expect(rule).toEqual({ command: "+rules" });
        settings.rules = settings.rules.filter(action => action.command !== rule.command);
      }
      return route.fulfill({ json: { schema: 1, data: settings } });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/public-stage4/index.html");
  await page.getByRole("link", { name: "Reguły wiadomości", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Manage messages" })).toBeVisible();
  await page.getByRole("combobox", { name: "Language", exact: true }).selectOption("pl");
  await expect(page.getByRole("heading", { name: "Zarządzaj wiadomościami" })).toBeVisible();
  await page.getByLabel("Komenda czatu").fill("+RULES");
  await page.getByLabel("Wczytaj treść z pliku").setInputFiles({
    name: "rules.txt", mimeType: "text/plain", buffer: Buffer.from("Witaj %[NICK]\r\nRegulamin"),
  });
  await expect(page.getByRole("textbox", { name: "Treść wiadomości", exact: true })).toHaveValue("Witaj %[NICK]\nRegulamin");
  await page.getByLabel("Najwyższa ranga").selectOption("vip");
  await page.getByLabel("Sposób dostarczenia").selectOption("private");
  await page.getByRole("checkbox", { name: "Wyślij po zalogowaniu" }).check();
  await page.getByRole("checkbox", { name: "Podstaw zmienne w wiadomości" }).check();
  const save = page.getByRole("button", { name: "Zapisz regułę wiadomości", exact: true });
  await save.click();
  await expect(page.getByText("Zapisano zmianę.", { exact: true })).toBeVisible();
  const activeRule = page.getByRole("combobox", { name: "Reguła wiadomości", exact: true });
  await expect(activeRule).toHaveValue("+rules");
  const [exported] = await Promise.all([
    page.waitForEvent("download"), page.getByRole("button", { name: "Pobierz zapisaną regułę" }).click(),
  ]);
  expect(exported.suggestedFilename()).toBe("dc24h-rules.json");
  await activeRule.selectOption("");
  await page.getByLabel("Wybierz szablon reguły").selectOption("rules");
  await page.getByRole("button", { name: "Użyj szablonu" }).click();
  await expect(page.getByLabel("Komenda czatu")).toHaveValue("+rules-2");
  await expect(page.getByRole("checkbox", { name: "Utwórz jako wstrzymaną" })).toBeChecked();
  const text = page.getByRole("textbox", { name: "Treść wiadomości", exact: true });
  await expect(text).toHaveValue(/%\[HUBNAME\].*%\[NICK\]/);
  const importJson = page.getByLabel("Wczytaj regułę z JSON");
  await importJson.setInputFiles({ name: "invalid.json", mimeType: "application/json", buffer: Buffer.from('{"command":"+broken"}') });
  await expect(page.getByRole("alert").filter({ hasText: "Wybierz plik JSON jednej reguły wiadomości" })).toBeVisible();
  await expect(text).toHaveValue(/%\[HUBNAME\].*%\[NICK\]/);
  await importJson.setInputFiles(await exported.path());
  await expect(text).toHaveValue("Witaj %[NICK]\nRegulamin");
  await expect(page.getByLabel("Komenda czatu")).toHaveValue("+rules-2");
  await expect(page.getByLabel("Najwyższa ranga")).toHaveValue("vip");
  await expect(page.getByRole("checkbox", { name: "Utwórz jako wstrzymaną" })).toBeChecked();
  await activeRule.selectOption("+rules");
  const timer = async () => {
    await page.getByLabel("Źródło wiadomości").selectOption("file");
    await page.getByLabel("Nazwa pliku na serwerze").fill("rules_%[CC].txt");
    await page.getByLabel("Sposób dostarczenia").selectOption("chat");
    await page.getByRole("checkbox", { name: "Wyślij po zalogowaniu" }).uncheck();
    await page.getByRole("checkbox", { name: "Wyślij do wszystkich w zakresie rang" }).check();
    await page.getByRole("checkbox", { name: "Wyślij po zmianie tematu huba" }).check();
    await page.getByRole("checkbox", { name: "Dobierz plik wiadomości do kraju odbiorcy" }).check();
    await page.getByLabel("Powtarzaj co (sekundy)").fill("60");
    await page.getByRole("checkbox", { name: "Ogranicz zaplanowaną wysyłkę do godzin UTC" }).check();
    await page.getByLabel("Początek (UTC)").fill("22:00");
    await page.getByLabel("Koniec (UTC)").fill("03:00");
    await page.getByRole("checkbox", { name: "sobota", exact: true }).uncheck();
    await page.getByRole("checkbox", { name: "niedziela", exact: true }).uncheck();
  };
  await timer();
  await page.getByRole("button", { name: "Sprawdź szkic", exact: true }).click();
  const check = page.getByRole("region", { name: "Sprawdzenie szablonu" });
  await expect(check.getByRole("heading", { name: "Sprawdzenie szkicu" })).toBeVisible();
  await expect(check.getByText("Dostępne warianty pliku PL, XX")).toBeVisible();
  await page.getByRole("button", { name: "Pokaż podgląd szkicu", exact: true }).click();
  const draftPreview = page.getByRole("region", { name: "Podgląd szkicu" });
  await expect(draftPreview.getByText("Niezapisany regulamin.")).toBeVisible();
  await expect(draftPreview.getByText("Wariant pliku XX")).toBeVisible();
  await page.getByLabel("Powtarzaj co (sekundy)").fill("0");
  await expect(check).toHaveCount(0);
  await expect(draftPreview).toHaveCount(0);
  await page.getByLabel("Powtarzaj co (sekundy)").fill("60");
  await expect(page.getByLabel("Początek (UTC)")).toHaveValue("22:00");
  await expect(page.getByRole("checkbox", { name: "sobota", exact: true })).not.toBeChecked();
  await save.click();
  await expect(page.getByText("Reguły wiadomości się zmieniły. Odśwież listę przed ponowną próbą.")).toBeVisible();
  await page.getByRole("button", { name: "Odśwież", exact: true }).click();
  await expect(page.getByLabel("Sposób dostarczenia")).toHaveValue("private");
  refuseEdit = false;
  await timer();
  await save.click();
  await expect(page.getByText("Zapisano zmianę.", { exact: true })).toBeVisible();
  await page.getByText("Stan i podgląd wiadomości", { exact: true }).click();
  await page.getByRole("button", { name: "Odczytaj stan huba" }).click();
  await expect(page.getByRole("definition").filter({ hasText: "24" })).toBeVisible();
  await expect(page.getByText("Brak pliku wiadomości", { exact: true })).toBeVisible();
  await page.getByLabel("Przykładowy temat").fill("Próba");
  await page.getByLabel("Przykładowy kod kraju").fill("pl");
  await page.getByRole("button", { name: "Pokaż zapisaną wiadomość" }).click();
  await expect(page.getByLabel("Podgląd wiadomości", { exact: true })).toHaveText("Witaj, temat to Próba.");
  await expect(page.getByText("Wariant pliku PL", { exact: true })).toBeVisible();
  await page.getByLabel("Notatka administratora").fill("Niezapisana notatka");
  await page.getByRole("button", { name: "Wczytaj ponownie pliki serwera", exact: true }).click();
  await expect(page.getByText("Ponownie wczytano pliki wiadomości.")).toBeVisible();
  await expect(page.getByLabel("Notatka administratora")).toHaveValue("Niezapisana notatka");
  await expect(page.getByLabel("Podgląd wiadomości", { exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Wstrzymaj regułę wiadomości", exact: true }).click();
  await expect(page.getByText("Ta reguła wiadomości jest wstrzymana.")).toBeVisible();
  await expect(page.getByLabel("Notatka administratora")).toHaveValue("Niezapisana notatka");
  await page.getByRole("button", { name: "Wznów regułę wiadomości", exact: true }).click();
  await expect(page.getByText("Ta reguła wiadomości jest wstrzymana.")).toHaveCount(0);
  await page.getByRole("button", { name: "Skopiuj zapisaną regułę", exact: true }).click();
  await page.getByLabel("Komenda wstrzymanej kopii").fill("+EXAMPLE");
  await page.getByRole("button", { name: "Zapisz wstrzymaną kopię", exact: true }).click();
  const action = page.getByRole("combobox", { name: "Reguła wiadomości", exact: true });
  await expect(action).toHaveValue("+example");
  await expect(page.getByText("Ta reguła wiadomości jest wstrzymana.")).toBeVisible();
  await expect(page.getByLabel("Notatka administratora")).toHaveValue("");
  await expect(page.getByLabel("Powtarzaj co (sekundy)")).toHaveValue("60");
  await expect(page.getByLabel("Początek (UTC)")).toHaveValue("22:00");
  await expect(page.getByLabel("Koniec (UTC)")).toHaveValue("03:00");
  await expect(page.getByRole("checkbox", { name: "piątek", exact: true })).toBeChecked();
  await expect(page.getByRole("checkbox", { name: "sobota", exact: true })).not.toBeChecked();
  await expect(page.getByRole("checkbox", { name: "Wyślij po zmianie tematu huba" })).toBeChecked();
  await expect(page.getByRole("checkbox", { name: "Dobierz plik wiadomości do kraju odbiorcy" })).toBeChecked();
  await page.getByRole("button", { name: "Sprawdź zapisany szablon", exact: true }).click();
  await expect(check.getByRole("listitem")).toHaveText(["PL", "XX"].map(country =>
    `Treść wiadomości (${country}) – Harmonogram pozostawi tę zmienną w zapisanej postaci. %[NICK]`));
  await action.selectOption("+rules");
  await expect(page.getByRole("region", { name: "Sprawdzenie szablonu" })).toHaveCount(0);
  await page.getByRole("button", { name: "Usuń regułę wiadomości" }).click();
  await page.getByRole("button", { name: "Potwierdź usunięcie" }).click();
  await expect(page.getByRole("combobox", { name: "Reguła wiadomości", exact: true })).toHaveValue("");
  expect(writes).toEqual(["hub.messages.add", "hub.messages.set", "hub.messages.set", "hub.messages.reload_source",
    "hub.messages.pause", "hub.messages.resume", "hub.messages.copy", "hub.messages.delete"]);
});
