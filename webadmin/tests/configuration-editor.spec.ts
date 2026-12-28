import {test, expect} from "@playwright/test";
import type {Page} from "@playwright/test";
import {ACCESS_ROUTES} from "../src/lib/access";
import {PERMISSION_KEYS} from "../src/lib/roles";
import {administration} from "./admin-fixture";

const grant="ab".repeat(32),session="cd".repeat(16),csrf="ef".repeat(32);
const revision="a".repeat(64),after="b".repeat(64);
const saved={network_max_connections:"128",network_idle_timeout:"120",logging_level:"info",general_language:"us"};
const review={schema:2,maintenance:true,read_only:true,restart_required:true,active_scope:"maintenance_process",
  hub_active_available:false,can_disable_idle_timeout:false,revision,matches_active:true,saved,active:saved,token:"upstream-secret"};
const access={maintenance:true,restart_required:true,expires_in:600,actor:{id:"1",role:"administrator",status:"active"},
  grant,session,csrf,permissions:PERMISSION_KEYS.map(key=>({key,granted:key!=="hub.manage",implemented:true})),
  routes:ACCESS_ROUTES.map(([method,path,permission])=>({method,path,permission,allowed:true}))};

async function proveLocalAccess(page: Page) {
  await page.goto("/#adminCore");
  await page.getByLabel("Active account ID").fill("1");
  await page.getByLabel("Account password").fill("Secret operator password!");
  await page.getByRole("button",{name:"Prove access",exact:true}).click();
  await expect(page.getByTestId("admin-access-result")).toContainText("Access proved");
  await page.evaluate(()=>{location.hash="#configuration";});
  await page.getByRole("button",{name:"Load / refresh saved configuration"}).click();
}

test("maintenance editor validates, previews, confirms, writes and restores in English and Polish",async({page})=>{
  const calls:{path:string;body:string;grant:string;csrf:string}[]=[];
  let writeAttempts=0;
  await page.route("**/admin-api/v1/**",async route=>{
    const request=route.request(),url=new URL(request.url());
    if(url.pathname==="/admin-api/v1/admin/access")return route.fulfill({json:access});
    if(url.pathname==="/admin-api/v1/admin")return route.fulfill({json:administration});
    if(url.pathname.startsWith("/admin-api/v1/management/configuration")){
      calls.push({path:url.pathname,body:request.postData()??"",grant:request.headers()["x-dc24h-admin-grant"]??"",
        csrf:request.headers()["x-dc24h-csrf"]??""});
      if(request.method()==="GET")return route.fulfill({json:review});
      if(url.pathname.endsWith("/write") && ++writeAttempts===1)
        return route.fulfill({status:429,json:{error:"rate_limited"}});
      if(url.pathname.endsWith("/write")||url.pathname.endsWith("/restore"))return route.fulfill({json:{written:true,restart_required:true,revision:after,backup_available:true}});
      return route.fulfill({json:{valid:true,written:false,restart_required:true}});
    }
    return route.fallback();
  });
  await page.goto("/#configuration");
  await page.getByRole("button",{name:"Load / refresh saved configuration"}).click();
  await expect(page.getByTestId("configuration-editor-status")).toContainText("access is required");
  expect(calls).toHaveLength(0);
  await proveLocalAccess(page);
  await expect(page.getByRole("switch",{name:"Disconnect idle clients automatically"})).toBeDisabled();
  await expect(page.getByTestId("config-input-network_max_connections")).toHaveValue("128");
  await page.getByTestId("config-input-network_max_connections").fill("0");
  await page.getByRole("button",{name:"Validate and preview changes"}).click();
  await expect(page.getByTestId("configuration-editor-status")).toContainText("valid settings");
  expect(calls).toHaveLength(1);
  await page.getByTestId("config-input-network_max_connections").fill("256");
  await page.getByTestId("config-input-general_language").selectOption("pl");
  await page.getByRole("button",{name:"Validate and preview changes"}).click();
  await expect(page.getByTestId("configuration-preview")).toContainText("256");
  expect(calls.at(-1)?.body).toBe("revision="+revision+"&network_max_connections=256&general_language=pl");
  await expect(page.getByRole("button",{name:"Save configuration"})).toBeDisabled();
  await page.getByText("I have reviewed the changes").click();
  await page.getByRole("button",{name:"Save configuration"}).click();
  await expect(page.getByTestId("configuration-editor-status")).toContainText("rate-limited");
  await expect(page.getByTestId("configuration-preview")).toContainText("256");
  await expect(page.getByRole("button",{name:"Save configuration"})).toBeEnabled();
  expect(writeAttempts).toBe(1);
  await page.getByRole("button",{name:"Save configuration"}).click();
  await expect(page.getByTestId("configuration-editor-status")).toContainText("saved atomically");
  await expect(page.getByRole("alert")).toContainText("Restart required");
  expect(calls.at(-1)?.path).toBe("/admin-api/v1/management/configuration/write");
  await page.getByText("I understand that the saved configuration").click();
  await page.getByRole("button",{name:"Restore backup"}).click();
  await expect(page.getByTestId("configuration-editor-status")).toContainText("backup was restored");
  expect(calls.at(-1)?.path).toBe("/admin-api/v1/management/configuration/restore");
  expect(calls.at(-1)?.body).toBe("revision="+after);
  expect(calls.every(item=>item.grant===grant&&item.csrf===csrf)).toBe(true);
  expect((await page.evaluate(()=>document.body.innerText))).not.toContain("upstream-secret");
  expect((await page.evaluate(()=>JSON.stringify({...localStorage,...sessionStorage})))).not.toContain(grant);
  await page.getByLabel("Interface language").selectOption("pl");
  await expect(page.getByRole("heading",{name:"Edytor konfiguracji serwisowej"})).toBeVisible();
});

test("Off configuration re-enables idle disconnects with the 600-second default", async ({page}) => {
  const off = {...saved, network_idle_timeout:"0"};
  await page.route("**/admin-api/v1/**", async route => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/admin-api/v1/admin/access")
      return route.fulfill({json:{...access, actor:{...access.actor, role:"owner"}}});
    if (path === "/admin-api/v1/admin") return route.fulfill({json:administration});
    if (path === "/admin-api/v1/management/configuration" && route.request().method() === "GET")
      return route.fulfill({json:{...review, saved:off, active:off, can_disable_idle_timeout:true}});
    return route.fallback();
  });
  await proveLocalAccess(page);
  const toggle = page.getByRole("switch", {name:"Disconnect idle clients automatically"});
  const duration = page.getByLabel("Idle timeout (seconds)");
  await expect(toggle).not.toBeChecked();
  await toggle.press("Space");
  await expect(duration).toBeEnabled();
  await expect(duration).toHaveValue("600");
});

test("Owner confirms Off on save and when restoring an Off backup", async ({page}) => {
  const calls: URLSearchParams[] = [];
  const reenabled = "c".repeat(64);
  let confirmedRestoreAttempts = 0;
  await page.route("**/admin-api/v1/**", async route => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === "/admin-api/v1/admin/access") return route.fulfill({json:{...access, actor:{...access.actor, role:"owner"}}});
    if (path === "/admin-api/v1/admin") return route.fulfill({json:administration});
    if (!path.startsWith("/admin-api/v1/management/configuration")) return route.fallback();
    if (request.method() === "GET") return route.fulfill({json:{...review, can_disable_idle_timeout:true}});
    const body = new URLSearchParams(request.postData() ?? "");
    calls.push(body);
    if (path.endsWith("/restore") && !body.has("confirm_idle_off")) {
      return route.fulfill({status:400, json:{error:"confirmation_required"}});
    }
    if (path.endsWith("/restore") && ++confirmedRestoreAttempts === 1) {
      return route.fulfill({status:429, json:{error:"rate_limited"}});
    }
    if (path.endsWith("/write") || path.endsWith("/restore")) {
      const updatedRevision = body.get("network_idle_timeout") === "600" ? reenabled : after;
      return route.fulfill({json:{written:true, restart_required:true, revision:updatedRevision, backup_available:true}});
    }
    return route.fulfill({json:{valid:true, written:false, restart_required:true}});
  });

  await proveLocalAccess(page);
  const toggle = page.getByRole("switch", {name:"Disconnect idle clients automatically"});
  const duration = page.getByLabel("Idle timeout (seconds)");
  const validate = page.getByRole("button", {name:"Validate and preview changes"});
  const save = page.getByRole("button", {name:"Save configuration"});
  const risk = page.getByRole("checkbox", {name:/quiet clients can occupy/});
  await duration.fill("0");
  await validate.click();
  await expect(page.getByTestId("configuration-editor-status")).toContainText("valid settings");
  expect(calls).toHaveLength(0);
  await duration.fill("600");
  await toggle.press("Space");
  await expect(toggle).not.toBeChecked();
  await expect(duration).toBeDisabled();
  await validate.click();
  await expect(page.getByTestId("configuration-preview")).toContainText("Off");
  expect(calls.at(-1)?.get("network_idle_timeout")).toBe("0");
  expect(calls.at(-1)?.has("confirm_idle_off")).toBe(false);
  await page.getByText("I have reviewed the changes").click();
  await expect(save).toBeDisabled();
  await risk.check();
  await save.click();
  await expect(page.getByTestId("configuration-editor-status")).toContainText("saved atomically");
  expect(calls.at(-1)?.get("confirm_idle_off")).toBe("1");
  await toggle.press("Space");
  await expect(duration).toHaveValue("600");
  await validate.click();
  await expect(page.getByTestId("configuration-preview")).toContainText("600");
  await page.getByText("I have reviewed the changes").click();
  await save.click();
  await expect(page.getByTestId("configuration-editor-status")).toContainText("saved atomically");
  expect(calls.at(-1)?.toString()).toBe(`revision=${after}&network_idle_timeout=600`);

  const restore = page.getByRole("button", {name:"Restore backup"});
  await page.getByText("I understand that the saved configuration").click();
  await restore.click();
  await expect(risk).toBeVisible();
  await expect(restore).toBeDisabled();
  expect(calls.at(-1)?.toString()).toBe(`revision=${reenabled}`);
  await risk.check();
  await restore.click();
  await expect(page.getByTestId("configuration-editor-status")).toContainText("rate-limited");
  await expect(risk).toBeChecked();
  await expect(restore).toBeEnabled();
  await restore.click();
  await expect(page.getByTestId("configuration-editor-status")).toContainText("backup was restored");
  expect(calls.at(-1)?.toString()).toBe(`revision=${reenabled}&confirm_idle_off=1`);
});
