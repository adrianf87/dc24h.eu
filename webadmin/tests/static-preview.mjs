import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { createHash, X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { promisify } from "node:util";
import { chromium, expect } from "@playwright/test";
import { preview } from "vite";

const [httpApacheUrl, httpsApacheUrl, certificate, updateCommand, ...updateArgs] = process.argv.slice(2);
assert.ok(updateCommand, "Pass the update command or --served-assets-only");
const checkInstalledUpgrade = updateCommand !== "--served-assets-only";
const revision = execFileSync("git", ["rev-parse", "HEAD"], { encoding: "utf8" }).trim();
const publicKey = new X509Certificate(readFileSync(certificate)).publicKey.export({ type: "spki", format: "der" });
const spkiPin = createHash("sha256").update(publicKey).digest("base64");
const browser = await chromium.launch({
  headless: true,
  args: ["--ignore-certificate-errors-spki-list=" + spkiPin],
  ...(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE
    ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE }
    : {}),
});

async function checkBrowserUpgrade() {
  const loaded = await browser.newPage({ baseURL: httpsApacheUrl });
  const loading = await browser.newPage({ baseURL: httpsApacheUrl });
  const oldAsset = /\/assets\/previous-[a-f0-9]+\.(?:css|js)$/;
  const release = Promise.withResolvers();
  const seen = new Set();
  const bothRequested = Promise.withResolvers();
  let navigation;
  try {
    await loaded.goto("/");
    await expect(loaded.locator(".connection-status")).toHaveText("Static preview");
    assert.equal(await loaded.evaluate(() => window.dc24hPreviousBuild), true);

    await loading.route(oldAsset, async route => {
      seen.add(route.request().url().split(".").pop());
      if (seen.size === 2) bothRequested.resolve();
      await release.promise;
      await route.continue();
    });
    navigation = loading.goto("/", { timeout: 45_000 });
    navigation.catch(() => {}); // Failure is reported below, including cleanup.
    const deadline = AbortSignal.timeout(15_000);
    await Promise.race([
      bothRequested.promise,
      new Promise((_, reject) => deadline.addEventListener("abort", () => reject(deadline.reason), { once: true })),
    ]);
    await promisify(execFile)(updateCommand, updateArgs, { timeout: 30_000 });
    release.resolve();
    await navigation;
    await expect(loading.locator(".connection-status")).toHaveText("Static preview");
    assert.equal(await loading.evaluate(() => window.dc24hPreviousBuild), true);
    assert.equal(await loading.evaluate(() => getComputedStyle(document.documentElement)
      .getPropertyValue("--dc24h-previous-build").trim()), "present");
    await loaded.getByRole("combobox").selectOption("pl");
    await expect(loaded.locator(".connection-status")).toHaveText("Podgląd statyczny");

    await loading.reload();
    await expect(loading.locator(".connection-status")).toHaveText("Static preview");
    assert.equal(await loading.evaluate(() => window.dc24hPreviousBuild), undefined);
  } finally {
    release.resolve();
    await loading.close();
    await loaded.close();
  }
}

async function checkPreview(baseURL, isApache) {
  const page = await browser.newPage({ baseURL, viewport: { width: 390, height: 844 } });
  try {
    const errors = [];
    const resources = new Set();
    const assets = new Map();
    page.on("pageerror", error => errors.push(error.message));
    page.on("console", message => { if (message.type() === "error") errors.push(message.text()); });
    page.on("requestfailed", request => errors.push(request.url() + " " + request.failure()?.errorText));
    page.on("response", response => {
      if (response.status() >= 400) errors.push(response.url() + " " + response.status());
      if (response.ok() && ["script", "stylesheet"].includes(response.request().resourceType())) {
        assets.set(new URL(response.url()).pathname, response.headers()["content-type"]);
      }
    });
    page.on("request", request => resources.add(request.url()));
    await page.clock.install();
    const response = await page.goto("/");
    assert.equal(response.status(), 200);
    if (isApache) {
      const headers = response.headers();
      assert.equal(headers["x-content-type-options"], "nosniff");
      assert.equal(headers["x-frame-options"], "DENY");
      assert.equal(headers["referrer-policy"], "no-referrer");
      assert.match(headers["content-security-policy"], /script-src 'self'/);
      assert.match(headers["content-security-policy"], /style-src 'self'/);
      assert.match(headers["content-security-policy"], /frame-ancestors 'none'/);
      assert.match(headers["cache-control"], /no-cache/);
      assert.equal((await page.request.get("/assets/")).status(), 403);
      assert.equal((await page.request.get("/index.html")).status(), 403);
      assert.equal((await page.request.get("/remote.html")).status(), 403);
      assert.equal((await page.request.get("/.dc24h-retained-assets.json")).status(), 403);
      assert.equal((await page.request.get("/.dc24h-vite.json")).status(), 403);
    }
    const https = new URL(baseURL).protocol === "https:";
    if (https) {
      const headers = response.headers();
      assert.match((await response.securityDetails())?.protocol ?? "", /^TLS 1\.[23]$/);
      assert.equal(headers["strict-transport-security"], "max-age=300");
      assert.match(headers["permissions-policy"], /camera=\(\)/);
      assert.match(headers["content-security-policy"], /form-action 'none'/);
      assert.equal((await page.request.get("/api/v1/health")).status(), 403);
    }
    const blocked = await page.request.get("/admin-api/v1/status");
    assert.equal(blocked.status(), 403);
    if (isApache) assert.equal(blocked.headers()["x-content-type-options"], "nosniff");
    await expect(page.locator(".connection-status")).toHaveText("Static preview");
    await expect(page.locator("a.documentation")).toHaveAttribute("href",
      `https://github.com/adrianf87/dc24h.eu/blob/${revision}/doc/us/WEBADMIN.md`);
    await expect(page.getByRole("heading", { name: "Hub overview" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Refresh now" })).toHaveCount(0);
    await expect(page.getByRole("switch")).toHaveCount(0);
    await page.getByRole("combobox").selectOption("pl");
    await expect(page.locator(".connection-status")).toHaveText("Podgląd statyczny");
    await expect(page.locator("a.documentation")).toHaveAttribute("href",
      `https://github.com/adrianf87/dc24h.eu/blob/${revision}/doc/pl/WEBADMIN.md`);
    await page.getByRole("button", { name: "Otwórz nawigację" }).click();
    await page.locator("nav a[href='#api']").click();
    await expect(page.locator("h1")).toBeFocused();
    await page.clock.fastForward(30_000);
    await page.goto("/#users");
    await expect(page.locator(".connection-status")).toHaveText("Podgląd statyczny");
    assert.ok([...assets].some(([path, mime]) => path.endsWith(".js") && mime?.includes("javascript")));
    assert.ok([...assets].some(([path, mime]) => path.endsWith(".css") && mime?.includes("text/css")));
    for (const url of resources) {
      const request = new URL(url);
      assert.equal(request.origin, baseURL);
      assert.doesNotMatch(request.pathname, /^\/(?:admin-api|api)(?:\/|$)/);
    }
    assert.deepEqual(errors, []);
  } finally {
    await page.close();
  }
}

async function startVitePreview() {
  for (let attempt = 0; ; attempt++) {
    try {
      return await preview({ preview: { host: "127.0.0.1", port: 0, strictPort: true } });
    } catch (error) {
      if (attempt === 3 || !/Port \d+ is already in use/.test(String(error))) throw error;
    }
  }
}

let vite;
try {
  if (checkInstalledUpgrade) await checkBrowserUpgrade();
  await checkPreview(httpApacheUrl, true);
  await checkPreview(httpsApacheUrl, true);
  vite = await startVitePreview();
  await checkPreview("http://127.0.0.1:" + vite.httpServer.address().port, false);
  if (checkInstalledUpgrade) console.log("Chromium verified live asset continuity");
  console.log("Chromium verified the Apache2 HTTP, HTTPS and Vite previews");
} finally {
  await vite?.close();
  await browser.close();
}
