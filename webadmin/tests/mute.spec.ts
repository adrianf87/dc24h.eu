import {test,expect} from "@playwright/test";
import {snapshot} from "./fixtures";
const mute={attempts:"9223372036854775807",applied:"3",cleared:"1",refused:"2",errors:"0",notice_failures:"0",public_blocked:"5",private_blocked:"8"};
test("mute instructions and counters are private, bilingual and clear stale data",async({page})=>{
 let mode="current";
 await page.route("**/admin-api/v1/status",route=>route.fulfill({contentType:"application/json",body:JSON.stringify({...snapshot,...(mode==="old"?{}:{mute:mode==="malformed"?{...mute,attempts:"01"}:{...mute,nickname:"PrivateMuteTarget",message:"PrivateMutedMessage"}})})}));
 await page.goto("/#mute");const panel=page.getByTestId("mute-statistics");
 await expect(page.getByRole("heading",{name:"Mute chat",level:1})).toBeVisible();
 await expect(panel.locator("dd").first()).toHaveText("9,223,372,036,854,775,807");
 await expect(panel.getByText("+mute <nickname> [public|private|all]",{exact:true})).toBeVisible();
 await expect(panel.getByText("+unmute <nickname> [public|private|all]",{exact:true})).toBeVisible();
 expect(await page.content()).not.toContain("PrivateMuteTarget");expect(await page.content()).not.toContain("PrivateMutedMessage");
 mode="old";await page.getByRole("button",{name:"Refresh now"}).click();await expect(panel.locator("dd")).toHaveCount(0);
 mode="current";await page.getByRole("button",{name:"Refresh now"}).click();await expect(panel.locator("dd")).toHaveCount(8);
 mode="malformed";await page.getByRole("button",{name:"Refresh now"}).click();await expect(panel.locator("dd")).toHaveCount(0);
 mode="current";await page.getByRole("button",{name:"Refresh now"}).click();await expect(panel.locator("dd")).toHaveCount(8);
 await page.setViewportSize({width:390,height:844});await page.getByLabel("Interface language").selectOption("pl");
 await expect(page.getByRole("heading",{name:"Wyciszanie czatu",level:1})).toBeVisible();
 await expect(panel.locator("dd").first()).toHaveText(new Intl.NumberFormat("pl-PL").format(BigInt(mute.attempts)));
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
});

test("Stage IV shows mute scopes and clears malformed monitoring data", async ({ page }) => {
  let counters: Record<string, string> | undefined = mute;
  await page.route("**/stage4/v1/**", async route => {
    const path = new URL(route.request().url()).pathname;
    const envelope = (data: unknown) => route.fulfill({ json: { schema: 1, data } });
    expect(route.request().method()).toBe("GET");
    if (path.endsWith("/session")) {
      return route.fulfill({ json: { schema: 1, authenticated: true, role: "administrator", csrf: "a".repeat(64) } });
    }
    if (path.endsWith("/hub/status")) return envelope({ ...snapshot, mute: counters });
    if (path.endsWith("/hub/users")) return envelope({
      truncated: false,
      users: [
        { nickname: "PublicOnly", role: "guest", transport: "adc", public_muted: true, private_muted: false },
        { nickname: "PrivateOnly", role: "guest", transport: "adcs", public_muted: false, private_muted: true },
      ],
    });
    return route.fulfill({ status: 404 });
  });
  await page.goto("/public-stage4/index.html#users");
  await expect(page.getByRole("listitem").filter({ hasText: "PublicOnly" })).toContainText("Czat publiczny");
  await expect(page.getByRole("listitem").filter({ hasText: "PublicOnly" })).not.toContainText("Czat prywatny");
  await expect(page.getByRole("listitem").filter({ hasText: "PrivateOnly" })).toContainText("Czat prywatny");
  await expect(page.getByRole("listitem").filter({ hasText: "PrivateOnly" })).not.toContainText("Czat publiczny");

  await page.goto("/public-stage4/index.html#moderation");
  const panel = page.getByTestId("mute-statistics");
  const refresh = page.locator(".hub-metrics").getByRole("button", { name: "Odśwież", exact: true });
  await expect(panel.locator("dd")).toHaveCount(8);
  counters = { ...mute, attempts: "01" };
  await refresh.click();
  await expect(page.getByText("API niedostępne.", { exact: true })).toBeVisible();
  await expect(panel.locator("dd")).toHaveCount(0);
  counters = undefined;
  await refresh.click();
  await expect(page.getByText("API niedostępne.", { exact: true })).toHaveCount(0);
  await expect(panel.locator("dd")).toHaveCount(0);
  await expect(panel.getByText("+mute <nickname> [public|private|all]", { exact: true })).toBeVisible();
});
