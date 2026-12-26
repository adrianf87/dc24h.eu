import { expect, test } from "@playwright/test";

test("the private WebAdmin Search view shows hub metrics without a web search form", async ({ page }) => {
  await page.goto("/#search");
  await expect(page.getByTestId("search-monitoring")).toBeVisible();
  await expect(page.getByTestId("search-details")).toBeVisible();
  await expect(page.getByRole("search")).toHaveCount(0);
  await expect(page.locator('head meta[name="robots"]')).toHaveAttribute("content", "noindex,nofollow");
});

test("the public Stage IV Search view keeps hub monitoring without a web search form", async ({ page }) => {
  await page.route("**/stage4/v1/**", route => {
    if (new URL(route.request().url()).pathname === "/stage4/v1/session") {
      return route.fulfill({ json: { schema: 1, authenticated: true, role: "owner", csrf: "a".repeat(64) } });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.goto("/public-stage4/index.html#search");
  await expect(page.getByRole("heading", { name: "Monitoring wyszukiwań", level: 1 })).toBeVisible();
  await expect(page.getByRole("search")).toHaveCount(0);
});
