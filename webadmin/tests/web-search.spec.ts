import { expect, test } from "@playwright/test";

test("WebAdmin sends only the submitted search terms to the selected engine", async ({ page, context }) => {
  const requests: { url: URL; referer?: string }[] = [];
  await context.route(/^https:\/\/www\.(google|bing)\.com\/search\?/, async route => {
    requests.push({ url: new URL(route.request().url()), referer: route.request().headers().referer });
    await route.fulfill({ contentType: "text/plain", body: "Search results" });
  });
  await page.goto("/#search");
  const search = page.getByRole("search", { name: "Web search" });
  const query = search.getByRole("searchbox", { name: "Search terms" });
  const submit = search.getByRole("button", { name: "Search in a new tab" });
  await expect(submit).toBeDisabled();
  await query.fill("   ");
  await expect(submit).toBeDisabled();

  const terms = "zażółć & q=extra?";
  await query.fill(` ${terms} `);
  expect(requests).toEqual([]);
  for (const [engine, host] of [["Google", "www.google.com"], ["Bing", "www.bing.com"]]) {
    await search.getByRole("combobox", { name: "Search engine" }).selectOption(engine);
    const newTab = context.waitForEvent("page");
    await query.press("Enter");
    const results = await newTab;
    await expect(results.locator("body")).toHaveText("Search results");
    const request = requests.at(-1)!;
    expect(request.url.hostname).toBe(host);
    expect([...request.url.searchParams]).toEqual([["q", terms]]);
    expect(request.referer).toBeUndefined();
    expect(await results.evaluate(() => window.opener)).toBeNull();
    await results.close();
  }
  expect(requests).toHaveLength(2);
  await expect(page).toHaveURL(/#search$/);
});

test("the Stage IV Search view includes the Polish web search form", async ({ page }) => {
  await page.route("**/stage4/v1/**", route => {
    if (new URL(route.request().url()).pathname === "/stage4/v1/session") {
      return route.fulfill({ json: { schema: 1, authenticated: true, role: "owner", csrf: "a".repeat(64) } });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.goto("/public-stage4/index.html#search");
  const search = page.getByRole("search", { name: "Wyszukiwanie w sieci" });
  await expect(search.getByRole("searchbox", { name: "Szukana fraza" })).toBeVisible();
  await expect(search.getByRole("combobox", { name: "Wyszukiwarka" }).locator("option")).toHaveText(["Google", "Bing"]);
});
