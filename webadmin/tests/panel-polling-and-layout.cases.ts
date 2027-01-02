import { expect, test } from "@playwright/test";
import { data } from "./panel-data.ts";

test("snapshot age continues accumulating after a wall-clock correction", async ({ page }) => {
  const time = new Date("2026-12-12T12:00:00Z");
  await page.clock.install({ time: new Date(time.getTime() - 1000) });
  await page.clock.pauseAt(time);
  await page.route("**/admin-api/v1/status", route => route.fulfill({ json: {
    ...data, observation: { schema: 1, observed_unix_ms: time.getTime(), source_age_ms: 0 },
  } }));
  await page.goto("/");
  const badge = page.locator(".connection-status .badge");
  await expect(badge).toHaveText("API connected");
  await page.getByRole("switch").click();
  await expect(badge).toHaveText("Refresh paused");

  await page.clock.setSystemTime(time.getTime() + 10_000);
  await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
  await expect(badge).toHaveText("Refresh paused");
  await page.clock.setSystemTime(time.getTime());
  await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
  await page.clock.runFor(5_000);
  await expect(badge).toHaveText("Snapshot is stale");
});

test("polling waits five seconds, preserves a pending read across toggles and recovers after timeout", async ({ page }) => {
  await page.clock.install({ time: new Date("2026-12-12T12:00:00Z") });
  await page.clock.pauseAt(new Date("2026-12-12T12:00:01Z"));
  let queries = 0;
  let finishSecond = () => {};
  let finishTimedOut = () => {};
  await page.route("**/admin-api/v1/status", async route => {
    const number = ++queries;
    if (number === 2) await new Promise<void>(resolve => { finishSecond = resolve; });
    if (number === 3) await new Promise<void>(resolve => { finishTimedOut = resolve; });
    await route.fulfill({ json: {
      ...data,
      network: { ...data.network, active_connections: number },
    } }).catch(error => {
      if (number !== 3) throw error;
    });
  });
  await page.goto("/");
  const badge = page.locator(".connection-status .badge");
  await expect(badge).toHaveText("API connected");
  await page.clock.runFor(4_999);
  expect(queries).toBe(1);
  await page.clock.runFor(1);
  await expect.poll(() => queries).toBe(2);
  const autoRefresh = page.getByRole("switch");
  await autoRefresh.click();
  await autoRefresh.click();
  await autoRefresh.click();
  await page.clock.runFor(100);
  expect(queries).toBe(2);
  finishSecond();
  await expect(badge).toHaveText("Refresh paused");
  await expect(page.locator(".metric-value").first()).toHaveText("2");
  await expect(page.getByRole("button", { name: "Refresh now" })).toBeEnabled();

  await autoRefresh.click();
  await page.clock.runFor(4_500);
  await page.getByRole("button", { name: "Refresh now" }).click();
  await expect.poll(() => queries).toBe(3);
  await page.clock.runFor(500); // Poll fires while the manual read is active.
  expect(queries).toBe(3);
  await page.clock.runFor(3_500);
  await expect(badge).toHaveText("API timed out");
  await page.getByRole("button", { name: "Refresh now" }).click();
  await expect(page.locator(".metric-value").first()).toHaveText("4");
  finishTimedOut();
  await expect(badge).toHaveText("API connected");
  await expect(page.locator(".metric-value").first()).toHaveText("4");
});

test("diagnoses only validated adapter errors and checks JSON media type and API version", async ({ page }) => {
  const cases = [
    { status: 503, body: '{"error":"api_unconfigured"}', us: "API not configured", pl: "Brak konfiguracji API" },
    { status: 503, body: '{"error":"private path /local/token"}', us: "Connection lost", pl: "Utracono połączenie" },
    { status: 403, body: "<html>Forbidden</html>", type: "text/html", us: "Connection lost", pl: "Utracono połączenie" },
    { status: 429, body: '{"error":"api_busy"}', us: "API busy", pl: "API przeciążone" },
    { status: 502, body: '{"error":"api_unauthorized","detail":"PrivateFixture"}', us: "API credentials rejected", pl: "Odrzucono token API" },
    { status: 504, body: '{"error":"api_timeout"}', us: "API timed out", pl: "Przekroczono czas odpowiedzi API" },
    { status: 200, body: "{broken", us: "Invalid API response", pl: "Nieprawidłowa odpowiedź API" },
    { status: 200, body: JSON.stringify(data), type: "application/jsonp", us: "Invalid API response", pl: "Nieprawidłowa odpowiedź API" },
    { status: 200, body: JSON.stringify({ ...data, api_version: "v2" }), us: "Incompatible status API", pl: "Niezgodne API stanu" },
    { status: 200, body: JSON.stringify(data), type: 'Application/JSON; charset="UTF-8"', us: "Refresh paused", pl: "Odświeżanie wstrzymane" },
  ];
  let reply = cases[0];
  await page.route("**/admin-api/v1/status", route => route.fulfill({
    status: reply.status, body: reply.body, contentType: reply.type ?? "application/json",
  }));
  await page.goto("/");
  await page.getByRole("switch").click();
  for (const item of cases) {
    reply = item;
    await page.getByRole("combobox").selectOption("us");
    await page.getByRole("button", { name: "Refresh now" }).click();
    const badge = page.locator(".connection-status .badge");
    await expect(badge).toHaveText(item.us);
    await page.getByRole("combobox").selectOption("pl");
    await expect(badge).toHaveText(item.pl);
    await expect(page.locator("main")).not.toContainText(/PrivateFixture|\/local\/token/);
  }
});

test("connection history preserves real time gaps, localizes counts and resets after restart", async ({ page }) => {
  await page.clock.install({ time: new Date("2026-12-12T12:00:00Z") });
  await page.clock.pauseAt(new Date("2026-12-12T12:00:01Z"));
  let uptime = 90_061;
  let running = false;
  let active = 0;
  await page.route("**/admin-api/v1/status", route => route.fulfill({ json: {
    ...data, server: { ...data.server, uptime_seconds: running ? uptime : 0, core_running: running },
    network: { ...data.network, active_connections: active, peak_connections: running ? 40 : 0 },
  } }));
  await page.goto("/");
  await expect(page.locator(".connection-status .badge")).toHaveText("API connected");
  const plot = page.getByTestId("connection-plot");
  await expect(plot.getByText("No observations yet", { exact: true })).toBeVisible();
  running = true;
  active = 1;
  await page.getByRole("button", { name: "Refresh now" }).click();
  await expect(plot.locator(":scope > svg > circle")).toHaveCount(1);
  await page.getByRole("switch").click();
  await page.getByRole("combobox").selectOption("pl");
  const card = page.locator(".activity-card");
  await expect(card).toContainText("1 odczyt");
  await expect(page.locator(".details-card")).toContainText(/1 dzień\s+1 godz\./u);
  const read = async (delay: number) => {
    await page.clock.runFor(delay);
    await page.getByRole("button", { name: "Odśwież teraz" }).click();
    await expect(page.getByRole("button", { name: "Odśwież teraz" })).toBeEnabled();
  };
  active++;
  await read(1_000);
  await expect(card).toContainText("2 odczyty");
  active++;
  await read(60_000);
  const xs = await plot.locator("circle").evaluateAll(points => points.map(point => Number(point.getAttribute("cx"))));
  expect((xs[2] - xs[1]) / (xs[1] - xs[0])).toBeCloseTo(60);
  await expect(plot.locator("polyline")).toHaveCount(2);
  await expect(card).toContainText("Luki oznaczają przerwy w odczytach.");
  await expect(card.locator("dl dd")).toHaveText(["3", "1", "3"]);
  for (const [count, plural] of [[5, "odczytów"], [12, "odczytów"], [22, "odczyty"], [31, "odczytów"]] as const) {
    while (active < count) {
      active++;
      await read(1_000);
    }
    await expect(card).toContainText(Math.min(count, 30) + " " + plural);
  }
  await expect(plot.locator("circle")).toHaveCount(30);
  uptime = 1;
  active = 0;
  await read(1_000);
  await expect(plot.locator("circle")).toHaveCount(1);
  await expect(card.locator("dl dd")).toHaveText(["0", "0", "0"]);
});

for (const width of [320, 390, 760]) {
  test("mobile drawer traps and restores keyboard focus at " + width + "px", async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.goto("/");
    const opener = page.getByRole("button", { name: "Open navigation" });
    await expect(opener).toBeVisible();
    await page.keyboard.press("Tab");
    await expect(page.locator(".skip-link")).toBeFocused();
    await page.keyboard.press("Tab");
    await expect(opener).toBeFocused();
    await page.keyboard.press("Enter");
    const drawer = page.getByRole("dialog", { name: "WebAdmin navigation" });
    const closer = drawer.getByRole("button", { name: "Close navigation" });
    await expect(closer).toBeFocused();
    await expect(page.locator(".main-shell")).toHaveAttribute("inert", "");
    await page.keyboard.press("Shift+Tab");
    await expect(drawer.locator(".brand")).toBeFocused();
    await page.keyboard.press("Shift+Tab");
    await expect(drawer.locator("a.documentation")).toBeFocused();
    await page.keyboard.press("Tab");
    await expect(drawer.locator(".brand")).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(opener).toBeFocused();
    await expect(opener).toHaveAttribute("aria-expanded", "false");

    await page.keyboard.press("Enter");
    await expect(closer).toBeFocused();
    await page.keyboard.press("Tab");
    await page.keyboard.press("Tab");
    await expect(drawer.getByRole("link", { name: "Dashboard", exact: true })).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(page.getByRole("heading", { name: "Hub dashboard" })).toBeFocused();
    await expect(drawer).toHaveCount(0);

    await opener.focus();
    await page.keyboard.press("Enter");
    await expect(closer).toBeFocused();
    // A delayed hash notification for the already-rendered page must leave the reopened drawer active.
    await page.evaluate(() => window.dispatchEvent(new HashChangeEvent("hashchange")));
    await page.keyboard.press("Tab");
    await expect(drawer.getByRole("link", { name: "Overview", exact: true })).toBeFocused();
    await page.setViewportSize({ width: 900, height: 900 });
    await expect(drawer).toHaveCount(0);
    await expect(page.getByRole("link", { name: "Dashboard", exact: true })).toBeFocused();
  });
}

test("Polish monitoring reflows at 320px with enlarged text", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 900 });
  await page.route("**/admin-api/v1/status", route => route.fulfill({ json: {
    ...data, server: { ...data.server, uptime_seconds: 90061 },
  } }));
  await page.goto("/");
  await page.getByRole("combobox").selectOption("pl");
  await page.evaluate(() => { document.documentElement.style.fontSize = "200%"; });
  await expect(page.locator(".details-card")).toContainText(/1 dzień\s+1 godz\./u);
  const sizes = await page.evaluate(() => {
    const element = document.querySelector(".last-checked")!;
    const appearance = getComputedStyle(element);
    const backgroundOf = (node: Element): string => {
      const color = getComputedStyle(node).backgroundColor;
      return color === "rgba(0, 0, 0, 0)" && node.parentElement ? backgroundOf(node.parentElement) : color;
    };
    const background = backgroundOf(element);
    const luminance = (color: string) => {
      const channels = (color.match(/\d+/g) ?? []).slice(0, 3).map(value => Number(value) / 255)
        .map(value => value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4);
      return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
    };
    const lighter = Math.max(luminance(appearance.color), luminance(background));
    const darker = Math.min(luminance(appearance.color), luminance(background));
    return {
      viewport: innerWidth,
      rendered: document.documentElement.scrollWidth,
      receipt: Number.parseFloat(appearance.fontSize),
      footer: Number.parseFloat(getComputedStyle(document.querySelector("footer")!).fontSize),
      contrast: (lighter + 0.05) / (darker + 0.05),
    };
  });
  expect(sizes.rendered).toBeLessThanOrEqual(sizes.viewport);
  expect(sizes.receipt).toBeGreaterThanOrEqual(20);
  expect(sizes.footer).toBeGreaterThanOrEqual(20);
  expect(sizes.contrast).toBeGreaterThanOrEqual(4.5);
});

test("unmount aborts the active status read and removes its polling timer", async ({ page }) => {
  await page.clock.install();
  await page.addInitScript(() => {
    const probes = { calls: 0, aborted: 0 };
    Object.assign(window, { probes });
    const nativeFetch = window.fetch;
    window.fetch = (input, init) => {
      if (!String(input).endsWith("/admin-api/v1/status")) return nativeFetch(input, init);
      probes.calls++;
      return new Promise((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          probes.aborted++;
          reject(new DOMException("Aborted", "AbortError"));
        }, { once: true });
      });
    };
  });
  const probes = () => page.evaluate(() => (window as Window & {
    probes?: { calls: number; aborted: number };
  }).probes);
  await page.goto("/tests/hub-lifecycle.html");
  await expect.poll(probes).toEqual({ calls: 1, aborted: 0 });
  await page.getByRole("button", { name: "Unmount" }).click();
  await expect.poll(probes).toEqual({ calls: 1, aborted: 1 });
  await page.clock.fastForward(10_000);
  expect(await probes()).toEqual({ calls: 1, aborted: 1 });
  await page.getByRole("button", { name: "Mount" }).click();
  await expect.poll(probes).toEqual({ calls: 2, aborted: 1 });
});
