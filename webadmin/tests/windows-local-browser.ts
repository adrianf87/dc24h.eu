import assert from "node:assert/strict";
import { createHash, X509Certificate } from "node:crypto";
import { request } from "node:https";
import { createInterface } from "node:readline";
import { setTimeout as pause } from "node:timers/promises";
import { chromium, expect } from "@playwright/test";
import type { Page } from "@playwright/test";
import { parseAccess } from "../src/lib/access.ts";
import { parseAudit } from "../src/lib/audit.ts";
import { parseHubServiceResult, parseHubServiceStatus } from "../src/lib/hub-service.ts";

const origin = "https://localhost:5173";
const api = "/admin-api/v1";
const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
let phase = "input";

function foreignOrigin(certificate: string): Promise<number | undefined> {
  return new Promise((resolve, reject) => {
    const body = "confirm=RESTART";
    const operation = request({ host: "127.0.0.1", servername: "localhost", port: 5173, ca: certificate,
      path: api + "/management/hub/restart", method: "POST", timeout: 5000,
      headers: { Host: "localhost:5173", Origin: "https://fixture.example.invalid", "X-DC24H-Admin": "1",
        "Content-Type": "application/x-www-form-urlencoded", "Content-Length": body.length },
    }, response => { response.resume(); resolve(response.statusCode); });
    operation.on("timeout", () => operation.destroy(Error("timeout")));
    operation.on("error", reject);
    operation.end(body);
  });
}

async function verifyRestartAudit(page: Page, actor: string, password: string, restartedAt: number) {
  phase = "audit-navigation";
  await page.getByRole("link", { name: "Open administrative history", exact: true }).click();
  const audit = page.getByTestId("audit");
  phase = "audit-proof";
  await audit.getByLabel("Account password").fill(password);
  let cursor = "0";
  let button = audit.getByRole("button", { name: "Show history", exact: true });
  while (true) {
    // The local authority applies the same POST budget to audit page reads.
    await pause(1100);
    phase = cursor === "0" ? "audit-first-page" : "audit-next-page";
    const listed = page.waitForResponse(response => response.url().endsWith(api + "/audit"));
    await button.click();
    const response = await listed;
    phase = "audit-http-" + response.status();
    assert.equal(response.status(), 200);
    phase = "audit-page-content";
    const history = parseAudit(await response.json(), cursor);
    const restarted = history.events.find(event => event.actor_id === actor && event.action === "hub.restart" &&
      event.outcome === "succeeded" && event.occurred_at >= restartedAt);
    if (restarted) {
      phase = "audit-render";
      const id = page.locator("td:first-child").filter({ hasText: new RegExp("^" + restarted.id + "$") });
      const row = audit.getByRole("row").filter({ has: id });
      await expect(row.getByRole("cell", { name: "hub.restart", exact: true })).toBeVisible();
      return;
    }
    phase = "audit-restart-event";
    assert.ok(history.next_after, "Missing successful restart in administrative history");
    cursor = history.next_after;
    button = audit.getByRole("button", { name: "Next page", exact: true });
  }
}

async function main() {
  const command = await input[Symbol.asyncIterator]().next();
  if (command.done || command.value.length > 16_384) throw Error();
  const { actor, password, certificate } = JSON.parse(command.value);
  if (typeof actor !== "string" || !/^[1-9][0-9]{0,18}$/.test(actor) || typeof password !== "string" ||
      typeof certificate !== "string") throw Error();
  const publicKey = new X509Certificate(certificate).publicKey.export({ type: "spki", format: "der" });
  const pin = createHash("sha256").update(publicKey).digest("base64");
  phase = "browser";
  const browser = await chromium.launch({ headless: true, args: [
    "--host-resolver-rules=MAP localhost 127.0.0.1", "--ignore-certificate-errors-spki-list=" + pin,
  ] });
  try {
    const context = await browser.newContext({ locale: "en-US" });
    const page = await context.newPage();
    phase = "same-origin";
    const html = await page.goto(origin + "/#adminCore");
    assert.equal(html?.status(), 200);
    assert.match(html?.headers()["content-security-policy"] ?? "", /frame-ancestors 'none'/);
    assert.equal(await page.locator("[data-webadmin-mode]").getAttribute("data-webadmin-mode"), "local-admin");
    assert.equal(await foreignOrigin(certificate), 403);
    assert.equal(await page.evaluate(async path => (await fetch(path)).status, api + "/management"), 401);
    phase = "login";
    const login = page.waitForResponse(response => response.url().endsWith(api + "/admin/access"));
    await page.getByLabel("Active account ID").fill(actor);
    await page.getByLabel("Account password").fill(password);
    await page.getByRole("button", { name: "Prove access", exact: true }).click();
    const loginResponse = await login;
    assert.equal(loginResponse.status(), 200);
    const access = parseAccess(await loginResponse.json());
    assert.equal(access.actor.role, "owner");
    await expect(page.getByTestId("admin-access-result")).toContainText("Access proved");
    phase = "management";
    await page.getByRole("link", { name: "Management", exact: true }).click();
    await page.getByTestId("management-accounts").waitFor();
    const csrfDenied = await page.evaluate(async ({ path, grant, session }) => {
      const response = await fetch(path, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded",
        "X-DC24H-Admin": "1", "X-DC24H-Admin-Grant": grant, "X-DC24H-Session": session },
        body: new URLSearchParams({ confirm: "RESTART" }) });
      return { status: response.status, data: await response.json() };
    }, { path: api + "/management/hub/restart", grant: access.grant, session: access.session });
    assert.deepEqual(csrfDenied, { status: 403, data: { error: "csrf_required" } });
    phase = "service-read";
    const observed = await page.evaluate(async ({ path, grant, session, csrf }) => {
      const start = Date.now();
      const response = await fetch(path, { headers: { "X-DC24H-Admin-Grant": grant, "X-DC24H-Session": session, "X-DC24H-Csrf": csrf } });
      return { status: response.status, data: await response.json(), milliseconds: Date.now() - start };
    }, { path: api + "/management/hub/status", grant: access.grant, session: access.session, csrf: access.csrf });
    phase = `service-read-${observed.status}-${observed.milliseconds}ms`;
    assert.equal(observed.status, 200);
    const state = parseHubServiceStatus(observed.data);
    assert.ok(state.available && state.unit === "dc24h" && state.active_state === "active");
    phase = `service-navigation-after-${observed.milliseconds}ms`;
    const status = page.waitForResponse(response => response.url().endsWith(api + "/management/hub/status"));
    await page.getByRole("link", { name: "Hub service", exact: true }).click();
    phase = `service-ui-response-after-${observed.milliseconds}ms`;
    assert.equal((await status).status(), 200);
    phase = "service-ui-state";
    await expect(page.getByTestId("hub-service-state")).toHaveText("active");
    // The local account authority admits one proof or write each second.
    await pause(1100);
    phase = `service-restart-dialog-after-${observed.milliseconds}ms`;
    const restarted = page.waitForResponse(response => response.url().endsWith(api + "/management/hub/restart"), { timeout: 40_000 });
    await page.getByTestId("hub-restart").click();
    assert.equal(await page.getByRole("button", { name: "Confirm operation", exact: true }).isEnabled(), false);
    await page.getByText("I understand the impact").click();
    const restartedAt = Math.floor(Date.now() / 1000);
    await page.getByRole("button", { name: "Confirm operation", exact: true }).click();
    phase = "service-restart-response";
    const restartResponse = await restarted;
    const outcome: unknown = await restartResponse.json();
    const code = outcome && typeof outcome === "object" && "error" in outcome && typeof outcome.error === "string" &&
      /^[a-z_]{1,48}$/.test(outcome.error) ? "-" + outcome.error.replaceAll("_", "-") : "";
    phase = `service-restart-http-${restartResponse.status()}${code}`;
    assert.equal(restartResponse.status(), 200);
    assert.deepEqual(parseHubServiceResult(outcome, "restart"),
      { operation: "restart", outcome: "succeeded", active_state: "active" });
    phase = "service-restart-verification";
    await expect(page.getByTestId("hub-service-notice")).toHaveText(/^Action succeeded/, { timeout: 16_000 });
    await verifyRestartAudit(page, actor, password, restartedAt);
    process.stdout.write("Windows Local WebAdmin TLS, proof, CSRF, SCM restart and audit passed\n");
  } finally { await browser.close(); }
}

main().catch(() => {
  process.stderr.write("Windows Local WebAdmin browser fixture failed during " + phase + "\n");
  process.exitCode = 1;
}).finally(() => { input.close(); process.stdin.pause(); });
