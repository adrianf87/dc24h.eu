// Disposable fixture client. Stdin is one JSON line with the synthetic
// actor, password, seed, public certificate and optional restart flag.
import assert from "node:assert/strict";
import { createHash, X509Certificate } from "node:crypto";
import { createInterface } from "node:readline";
import { chromium } from "@playwright/test";
import { totpCodeForTest } from "../server/remote-mfa.ts";

const origin = "https://localhost:8443";
const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
const commands = input[Symbol.asyncIterator]();
let phase = "input";

async function main() {
  const command = await commands.next();
  if (command.done || command.value.length > 16_384) throw Error();
  const { actor, password, seed, certificate, restart } = JSON.parse(command.value);
  if (typeof actor !== "string" || !/^[1-9][0-9]{0,18}$/.test(actor) || typeof password !== "string" ||
      typeof seed !== "string" || typeof certificate !== "string" || (restart !== undefined && typeof restart !== "boolean")) throw Error();
  const publicKey = new X509Certificate(certificate).publicKey.export({ type: "spki", format: "der" });
  const pin = createHash("sha256").update(publicKey).digest("base64");
  phase = "browser";
  const browser = await chromium.launch({ headless: true, args: [
    "--host-resolver-rules=MAP localhost 127.0.0.1", "--ignore-certificate-errors-spki-list=" + pin,
  ] });
  try {
    const context = await browser.newContext({ locale: "en-US" });
    const page = await context.newPage();
    const cdp = await context.newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    await cdp.send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", transport: "internal",
      hasResidentKey: true, hasUserVerification: true, isUserVerified: true } });
    phase = "loopback-surface";
    await page.goto(origin + "/remote.html");
    await page.getByRole("heading", { name: "Remote WebAdmin" }).waitFor();
    for (const path of ["/index.html", "/api/v1/status"])
      assert.equal(await page.evaluate(async path => (await fetch(path)).status, path), 404);
    phase = "totp-login";
    const login = page.waitForResponse(response => response.url().endsWith("/remote/v1/login"));
    await page.getByLabel("Administrator account ID").fill(actor);
    await page.getByLabel("Account password").fill(password);
    await page.getByLabel("Authenticator code (6 digits)").fill(totpCodeForTest(seed, Date.now()));
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    assert.equal((await login).status(), 200);
    await page.getByText("Active connections", { exact: true }).waitFor();
    phase = "passkey-enrollment";
    const enrollment = page.waitForResponse(response => response.url().endsWith("/remote/v1/passkey/enroll/finish"));
    await page.getByRole("button", { name: "Add passkey" }).click();
    assert.equal((await enrollment).status(), 200);
    await page.getByText("Passkey operation completed.").waitFor();
    if (restart === true) {
      phase = "restart";
      process.stdout.write("ready-for-restart\n");
      const restarted = await commands.next();
      if (restarted.done || restarted.value !== "go") throw Error();
      await page.reload();
    } else await page.getByRole("button", { name: "Sign out" }).click();
    phase = "passkey-login";
    await page.getByLabel("Administrator account ID").fill(actor);
    await page.getByLabel("Account password").fill(password);
    const asserted = page.waitForResponse(response => response.url().endsWith("/remote/v1/passkey/login/finish"));
    await page.getByRole("button", { name: "Sign in with passkey" }).click();
    assert.equal((await asserted).status(), 200);
    await page.getByText("Active connections", { exact: true }).waitFor();
    phase = "passkey-revocation";
    await page.getByRole("button", { name: "Refresh devices" }).click();
    await page.getByRole("button", { name: "Revoke", exact: true }).click();
    const revoked = page.waitForResponse(response => response.url().endsWith("/remote/v1/passkey/device/revoke"));
    await page.getByRole("button", { name: "Confirm revocation" }).click();
    assert.equal((await revoked).status(), 200);
    await page.getByLabel("Administrator account ID").waitFor();
    process.stdout.write("Windows Remote WebAdmin TOTP and WebAuthn passed\n");
  } finally { await browser.close(); }
}

main().catch(() => {
  process.stderr.write("Windows Remote WebAdmin browser fixture failed during " + phase + "\n");
  process.exitCode = 1;
}).finally(() => { input.close(); process.stdin.pause(); });
