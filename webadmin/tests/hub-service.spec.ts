import {test, expect} from "@playwright/test";
import {ACCESS_ROUTES} from "../src/lib/access";
import {PERMISSION_KEYS} from "../src/lib/roles";
import {administration} from "./admin-fixture";
import {snapshot} from "./fixtures";

const grant="ab".repeat(32),session="cd".repeat(16),csrf="ef".repeat(32);
const access={maintenance:true,restart_required:true,expires_in:600,actor:{id:"1",role:"owner",status:"active"},
  grant,session,csrf,permissions:PERMISSION_KEYS.map(key=>({key,granted:true,implemented:true})),
  routes:ACCESS_ROUTES.map(([method,path,permission])=>({method,path,permission,allowed:true}))};
const areas=[
  {key:"accounts",permission:"accounts.manage",allowed:true,implemented:true},
  {key:"roles",permission:"roles.manage",allowed:true,implemented:true},
  {key:"bans",permission:"users.ban+blocks.manage",allowed:true,implemented:true},
  {key:"configuration",permission:"configuration.manage",allowed:true,implemented:true},
  {key:"hub",permission:"hub.manage",allowed:true,implemented:true},
];
const systemd=(active:boolean)=>({schema:1,available:true,unit:"dc24h.service",load_state:"loaded",
  active_state:active?"active":"inactive",sub_state:active?"running":"dead",result:"success"});

test("Owner sees status, confirms Stop, and observes verified state and audit link",async({page})=>{
  let active=true;
  const calls:{method:string;path:string;body:string;grant:string;csrf:string}[]=[];
  await page.route("**/admin-api/v1/**",route=>{
    const request=route.request(),path=new URL(request.url()).pathname;
    if(path==="/admin-api/v1/admin/access")return route.fulfill({json:access});
    if(path==="/admin-api/v1/admin")return route.fulfill({json:administration});
    if(path==="/admin-api/v1/status")return route.fulfill({json:snapshot});
    if(path==="/admin-api/v1/management")return route.fulfill({json:{schema:2,maintenance:true,restart_required:true,areas}});
    if(path.startsWith("/admin-api/v1/management/hub/")){
      calls.push({method:request.method(),path,body:request.postData()??"",grant:request.headers()["x-dc24h-admin-grant"]??"",
        csrf:request.headers()["x-dc24h-csrf"]??""});
      if(request.method()==="POST"){
        active=false;
        return route.fulfill({json:{operation:"stop",outcome:"succeeded",active_state:"inactive",secret:"omit"}});
      }
      return route.fulfill({json:systemd(active)});
    }
    return route.fallback();
  });
  await page.goto("/#adminCore");
  await page.getByLabel("Active account ID").fill("1");
  await page.getByLabel("Account password").fill("Valid proof");
  await page.getByRole("button",{name:"Prove access",exact:true}).click();
  await expect(page.getByTestId("admin-access-result")).toContainText("Access proved");
  await page.getByRole("link",{name:"Management",exact:true}).click();
  await expect(page.getByTestId("management-bans")).toBeVisible();
  await expect(page.getByTestId("management").locator("form, input, button")).toHaveCount(0);
  await expect(page.getByTestId("hub-service")).toHaveCount(0);
  expect(calls).toHaveLength(0);
  await page.getByRole("link",{name:"Hub service",exact:true}).click();
  await expect(page.getByTestId("hub-service-state")).toHaveText("active");
  await expect(page.getByTestId("hub-start")).toBeDisabled();
  await page.getByTestId("hub-stop").click();
  await expect(page.getByRole("button",{name:"Confirm operation"})).toBeDisabled();
  await page.getByText("I understand the impact").click();
  await page.getByRole("button",{name:"Confirm operation"}).click();
  await expect(page.getByTestId("hub-service-state")).toHaveText("inactive");
  await expect(page.getByTestId("hub-service-notice")).toContainText("succeeded");
  await expect(page.getByTestId("hub-start")).toBeEnabled();
  await expect(page.getByRole("link",{name:"Open administrative history"})).toHaveAttribute("href","#audit");
  const writes=calls.filter(item=>item.method==="POST");
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({path:"/admin-api/v1/management/hub/stop",body:"confirm=STOP",grant,csrf});
});

test("Owner can start a failed service and verifies the recovered state", async ({page}) => {
  let started = false;
  await page.route("**/admin-api/v1/**", route => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === "/admin-api/v1/admin/access") return route.fulfill({json:access});
    if (path === "/admin-api/v1/admin") return route.fulfill({json:administration});
    if (path === "/admin-api/v1/status") return route.fulfill({json:snapshot});
    if (path === "/admin-api/v1/management/hub/status") {
      return route.fulfill({json:started ? systemd(true) :
        {...systemd(false), active_state:"failed", sub_state:"failed", result:"exit-code"}});
    }
    if (path === "/admin-api/v1/management/hub/start") {
      expect(request.postData()).toBe("confirm=START");
      started = true;
      return route.fulfill({json:{operation:"start",outcome:"succeeded",active_state:"active"}});
    }
    return route.fallback();
  });
  await page.goto("/#adminCore");
  await page.getByLabel("Active account ID").fill("1");
  await page.getByLabel("Account password").fill("Valid proof");
  await page.getByRole("button",{name:"Prove access",exact:true}).click();
  await expect(page.getByTestId("admin-access-result")).toContainText("Access proved");
  await page.getByRole("link",{name:"Hub service",exact:true}).click();
  await expect(page.getByTestId("hub-service-state")).toHaveText("failed");
  await expect(page.getByTestId("hub-restart")).toBeDisabled();
  await page.getByTestId("hub-start").click();
  await page.getByText("I understand the impact").click();
  await page.getByRole("button",{name:"Confirm operation"}).click();
  await expect(page.getByTestId("hub-service-state")).toHaveText("active");
  await expect(page.getByTestId("hub-service-notice")).toContainText("succeeded");
});

test("a service write with an unrecognized gateway response is treated as unknown and never retried",async({page})=>{
  let calls=0;
  await page.route("**/admin-api/v1/**",route=>{
    const path=new URL(route.request().url()).pathname;
    if(path==="/admin-api/v1/admin/access")return route.fulfill({json:access});
    if(path==="/admin-api/v1/admin")return route.fulfill({json:administration});
    if(path==="/admin-api/v1/status")return route.fulfill({json:snapshot});
    if(path==="/admin-api/v1/management")return route.fulfill({json:{schema:2,maintenance:true,restart_required:true,areas}});
    if(path==="/admin-api/v1/management/hub/status")return route.fulfill({json:systemd(true)});
    if(path==="/admin-api/v1/management/hub/restart"){
      calls++;
      return route.fulfill({status:502,body:"Bad gateway"});
    }
    return route.fallback();
  });
  await page.goto("/#adminCore");
  await page.getByLabel("Active account ID").fill("1");
  await page.getByLabel("Account password").fill("Valid proof");
  await page.getByRole("button",{name:"Prove access",exact:true}).click();
  await expect(page.getByTestId("admin-access-result")).toContainText("Access proved");
  await page.evaluate(()=>{location.hash="#hubService";});
  await expect(page.getByTestId("hub-restart")).toBeEnabled();
  await page.getByTestId("hub-restart").click();
  await page.getByText("I understand the impact").click();
  await page.getByRole("button",{name:"Confirm operation"}).click();
  await expect(page.getByTestId("hub-service-notice")).toContainText("unknown");
  expect(calls).toBe(1);
  await expect(page.getByTestId("hub-restart")).toBeDisabled();
});

test("restart never displays pre-restart user count and refreshes hub telemetry",async({page})=>{
  await page.clock.install();
  let restarted=false, telemetryReads=0;
  let holdNextRead = false;
  let finishOldRead = () => {};
  const oldRead = new Promise<void>(resolve => { finishOldRead = resolve; });
  await page.route("**/admin-api/v1/**",async route=>{
    const request=route.request(),path=new URL(request.url()).pathname;
    if(path==="/admin-api/v1/admin/access")return route.fulfill({json:access});
    if(path==="/admin-api/v1/admin")return route.fulfill({json:administration});
    if(path==="/admin-api/v1/management")return route.fulfill({json:{schema:2,maintenance:true,restart_required:true,areas}});
    if(path==="/admin-api/v1/status"){
      telemetryReads++;
      if (holdNextRead) {
        holdNextRead = false;
        await oldRead;
        return route.fulfill({json:{...snapshot,users:{...snapshot.users,online:4}}}).catch(() => undefined);
      }
      if(restarted)await new Promise(resolve=>setTimeout(resolve,400));
      return route.fulfill({json:{...snapshot,users:{...snapshot.users,online:restarted?0:4}}});
    }
    if(path==="/admin-api/v1/management/hub/status")return route.fulfill({json:systemd(true)});
    if(path==="/admin-api/v1/management/hub/restart"){
      restarted=true;
      return route.fulfill({json:{operation:"restart",outcome:"succeeded",active_state:"active"}});
    }
    return route.fallback();
  });
  await page.goto("/#adminCore");
  await expect(page.getByRole("switch")).toHaveAttribute("aria-checked","true");
  await page.getByRole("switch").click(); // Disable the five-second automatic refresh.
  await page.evaluate(() => { location.hash = "#overview"; });
  const connectionSamples = page.getByTestId("connection-plot").locator("circle");
  await expect(connectionSamples).toHaveCount(1);
  await page.evaluate(() => { location.hash = "#adminCore"; });
  await page.getByLabel("Active account ID").fill("1");
  await page.getByLabel("Account password").fill("Valid proof");
  await page.getByRole("button",{name:"Prove access",exact:true}).click();
  await expect(page.getByTestId("admin-access-result")).toContainText("Access proved");
  await page.evaluate(()=>{location.hash="#hubService";});
  await expect(page.getByTestId("hub-service-online")).toHaveText("4");
  try {
    holdNextRead = true;
    await page.getByRole("button", {name: "Refresh now", exact: true}).click();
    await expect.poll(() => holdNextRead).toBe(false);
    await page.getByTestId("hub-restart").click();
    await page.getByText("I understand the impact").click();
    await page.getByRole("button",{name:"Confirm operation"}).click();
    await expect(page.getByTestId("hub-service-notice")).toContainText("succeeded");
    await expect(page.getByTestId("hub-service-online")).toHaveText("—");
    await expect.poll(() => telemetryReads).toBeGreaterThanOrEqual(3);
  } finally {
    finishOldRead();
  }
  await expect(page.getByTestId("hub-service-online")).toHaveText("0");
  await page.evaluate(() => { location.hash = "#overview"; });
  // Both mock processes report the same uptime, so the restart itself must reset the chart.
  await expect(connectionSamples).toHaveCount(1);
  await page.evaluate(() => { location.hash = "#hubService"; });
  await page.clock.fastForward(15001);
  await expect(page.getByTestId("hub-service-online")).toHaveText("—");
});

test("the hub service page requires an Owner grant",async({page})=>{
  await page.route("**/admin-api/v1/status",route=>route.fulfill({json:snapshot}));
  await page.route("**/admin-api/v1/admin",route=>route.fulfill({json:administration}));
  await page.route("**/admin-api/v1/admin/access",route=>route.fulfill({
    json:{...access,actor:{...access.actor,role:"administrator"},
      permissions:access.permissions.map(item=>item.key==="hub.manage"?{...item,granted:false}:item)},
  }));
  await page.goto("/#adminCore");
  await page.getByLabel("Active account ID").fill("1");
  await page.getByLabel("Account password").fill("Valid proof");
  await page.getByRole("button",{name:"Prove access",exact:true}).click();
  await expect(page.getByTestId("admin-access-result")).toContainText("Access proved");
  await page.getByRole("link",{name:"Hub service",exact:true}).click();
  await expect(page.getByText("Owner authorization is required.",{exact:false})).toBeVisible();
  await expect(page.getByTestId("hub-service")).toHaveCount(0);
});
