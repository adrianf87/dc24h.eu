import { expect, test } from "@playwright/test";
import { snapshot } from "./fixtures.ts";
import type { HublistEntry } from "../src/lib/hublist.ts";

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
