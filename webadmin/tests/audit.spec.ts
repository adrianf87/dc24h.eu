import {test,expect} from "@playwright/test";
const event={id:"4",occurred_at:10,action:"accounts.create",actor_id:"1",target_kind:"account",target_id:"2",outcome:"succeeded"};
test("audit history loads a proven page and clears the password in Polish mobile",async({page})=>{
 const bodies:string[]=[];
 await page.route("**/admin-api/v1/audit",async route=>{
  bodies.push(route.request().postData()??"");
  await route.fulfill({contentType:"application/json",body:JSON.stringify({maintenance:true,restart_required:true,events:[{...event,proof:"hidden-proof"}],next_after:null})});
 });
 await page.goto("/#audit");
 await expect(page.getByRole("heading",{name:"Administrative history",level:1})).toBeVisible();
 await page.getByLabel("Active account ID with audit.read").fill("1");
 await page.getByLabel("Account password").fill("Secret audit proof!");
 await page.getByRole("button",{name:"Show history",exact:true}).click();
 const panel=page.getByTestId("audit");
 await expect(panel.getByRole("status")).toContainText("History loaded");
 await expect(panel.getByRole("cell",{name:"accounts.create"})).toBeVisible();
 await expect(page.getByLabel("Account password")).toHaveValue("");
 expect(new URLSearchParams(bodies[0]).get("after")).toBe("0");
 await expect(panel).not.toContainText("hidden-proof");
 await page.setViewportSize({width:390,height:844});
 await page.getByLabel("Interface language").selectOption("pl");
 await expect(page.getByRole("heading",{name:"Historia działań administracyjnych",level:1})).toBeVisible();
 await expect(panel.getByRole("status")).toContainText("Historia wczytana");
 const eventTime=panel.locator("time");
 await expect(eventTime).toHaveAttribute("datetime","1970-01-01T00:00:10.000Z");
 await expect(eventTime).toHaveText(await page.evaluate(() => new Date(10_000).toLocaleString("pl-PL")));
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 expect(await page.evaluate(()=>JSON.stringify({...localStorage,...sessionStorage}))).not.toContain("Secret audit proof");
});
test("an unavailable audit service shows no fabricated history",async({page})=>{
 await page.route("**/admin-api/v1/audit",async route=>{
  await route.fulfill({status:503,contentType:"application/json",body:'{"error":"api_unavailable"}'});
 });
 await page.goto("/#audit");
 const panel=page.getByTestId("audit");
 await page.getByLabel("Active account ID with audit.read").fill("1");
 await page.getByLabel("Account password").fill("Secret audit proof!");
 await page.getByRole("button",{name:"Show history",exact:true}).click();
 await expect(panel.getByRole("status")).toHaveText("Audit history is unavailable.");
 await expect(panel.getByRole("cell",{name:"accounts.create"})).toHaveCount(0);
 await expect(page.getByLabel("Account password")).toHaveValue("");
});

test("audit history can reach a restart after a full first page", async ({ page }) => {
  const proof = "Disposable audit proof";
  const cursors: string[] = [];
  const first = Array.from({ length: 16 }, (_, index) => ({ ...event, id: String(index + 1) }));
  const restart = { ...event, id: "17", action: "hub.restart", target_kind: "service", target_id: "1" };
  await page.route("**/admin-api/v1/audit", async route => {
    const fields = new URLSearchParams(route.request().postData() ?? "");
    expect(fields.get("proof") === proof).toBe(true);
    const firstPage = fields.get("after") === "0";
    cursors.push(fields.get("after") ?? "");
    await route.fulfill({ json: { maintenance: true, restart_required: true,
      events: firstPage ? first : [restart], next_after: firstPage ? "16" : null } });
  });
  await page.goto("/#audit");
  const panel = page.getByTestId("audit");
  await panel.getByLabel("Active account ID with audit.read").fill("1");
  await panel.getByLabel("Account password").fill(proof);
  await panel.getByRole("button", { name: "Show history", exact: true }).click();
  const next = panel.getByRole("button", { name: "Next page", exact: true });
  await expect(next).toBeEnabled();
  await expect(panel.getByRole("cell", { name: "hub.restart", exact: true })).toHaveCount(0);
  await next.click();
  await expect(panel.getByRole("cell", { name: "hub.restart", exact: true })).toBeVisible();
  await expect(next).toBeDisabled();
  expect(cursors).toEqual(["0", "16"]);
});
