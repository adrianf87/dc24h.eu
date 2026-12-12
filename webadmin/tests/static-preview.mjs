import assert from "node:assert/strict";
import { chromium, expect } from "@playwright/test";
import { preview } from "vite";

const apacheUrl = process.argv[2];
const browser = await chromium.launch({
  headless: true,
  ...(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE
    ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE }
    : {}),
});

async function checkPreview(baseURL, isApache) {
  const page = await browser.newPage({ baseURL, viewport: { width: 390, height: 844 } });
  try {
    const errors = [];
    const resources = new Set();
    page.on("pageerror", error => errors.push(error.message));
    page.on("console", message => { if (message.type() === "error") errors.push(message.text()); });
    page.on("requestfailed", request => errors.push(request.url() + " " + request.failure()?.errorText));
    page.on("response", response => { if (response.status() >= 400) errors.push(response.url() + " " + response.status()); });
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
    }
    const blocked = await page.request.get("/admin-api/v1/status");
    assert.equal(blocked.status(), 403);
    if (isApache) assert.equal(blocked.headers()["x-content-type-options"], "nosniff");
    await expect(page.locator(".connection-status")).toHaveText("Static preview");
    await expect(page.getByRole("heading", { name: "Hub overview" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Refresh now" })).toHaveCount(0);
    await expect(page.getByRole("switch")).toHaveCount(0);
    await page.getByRole("combobox").selectOption("pl");
    await expect(page.locator(".connection-status")).toHaveText("Podgląd statyczny");
    await page.getByRole("button", { name: "Otwórz nawigację" }).click();
    await page.locator("nav a[href='#api']").click();
    await expect(page.locator("h1")).toBeFocused();
    await page.clock.fastForward(30_000);
    await page.goto("/#users");
    await expect(page.locator(".connection-status")).toHaveText("Podgląd statyczny");
    assert.ok([...resources].some(url => new URL(url).pathname.endsWith(".js")));
    assert.ok([...resources].some(url => new URL(url).pathname.endsWith(".css")));
    for (const url of resources) {
      const request = new URL(url);
      assert.equal(request.origin, baseURL);
      assert.ok(!request.pathname.startsWith("/admin-api/"));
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
  await checkPreview(apacheUrl, true);
  vite = await startVitePreview();
  await checkPreview("http://127.0.0.1:" + vite.httpServer.address().port, false);
  console.log("Chromium verified installed Apache2 and Vite static previews");
} finally {
  await vite?.close();
  await browser.close();
}
