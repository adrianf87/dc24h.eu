import { request } from "node:http";
import type { IncomingMessage, ServerResponse } from "node:http";
import {parseAccess} from "../src/lib/access.ts";
import {parseAudit} from "../src/lib/audit.ts";
import {parseBanResult,parseBans} from "../src/lib/bans.ts";
import {parseAdmin} from "../src/lib/admin.ts";
import {parseManagement} from "../src/lib/management.ts";
import { parseAccount, parseAccounts, parseStaff } from "../src/lib/accounts.ts";
import {parseConfigurationReview,parseConfigurationValidation,parseConfigurationWrite} from "../src/lib/configuration-editor.ts";
import {parseHubServiceResult,parseHubServiceStatus} from "../src/lib/hub-service.ts";
import { InvalidPrivateApiResponse, readPrivateApiJson } from "./private-api-json.ts";

const upstreamErrors = new Set([
  "outcome_unknown", "stale", "rate_limited", "unauthorized", "admin_grant_required", "csrf_required",
  "management_refused", "owner_required", "confirmation_required", "service_refused", "service_unavailable",
  "invalid_registration", "invalid_input", "invalid_configuration", "not_implemented", "account_unavailable",
  "database_unavailable", "scm_unavailable",
]);

export type AccountNativeCall = (request: {
  path: string; method: "GET" | "POST"; body?: Buffer;
  access?: { grant: string; session: string; csrf: string };
  timeout: number; signal: AbortSignal;
}) => Promise<{ status: number; data: unknown }>;

export function accountMiddleware(config: {socket:string; token:string}|null, socketIsCurrent: () => boolean,
  options: { native?: AccountNativeCall; origin?: string } = {}) {
  let active = 0;
  return (req:IncomingMessage, res:ServerResponse) => {
    const reply = (status:number, data:unknown) => {
      if(res.destroyed || res.writableEnded) return;
      res.writeHead(status, {"Content-Type":"application/json", "Cache-Control":"no-store", "X-Content-Type-Options":"nosniff"});
      res.end(JSON.stringify(data));
    };
    const path=req.url ?? "";
    const configBase="/admin-api/v1/management/configuration";
    const configRoute=path===configBase || path===configBase+"/write" || path===configBase+"/restore";
    const hubBase="/admin-api/v1/management/hub/";
    const hubRead=path===hubBase+"status";
    const hubOperation=(["start","stop","restart"] as const).find(operation=>path===hubBase+operation);
    const hubWrite=hubOperation!==undefined;
    const proofRoute=path==="/admin-api/v1/admin/access";
    const read=req.method === "GET" && (hubRead || path==="/admin-api/v1/admin" || path==="/admin-api/v1/management" || path===configBase || /^\/admin-api\/v1\/bans(?:\?(?:after=(?:0|[1-9]\d{0,18})(?:&state=(?:all|active|permanent|temporary|expired|revoked))?|state=(?:all|active|permanent|temporary|expired|revoked)))?$/.test(path) || /^\/admin-api\/v1\/accounts(?:\?(?:after|staff_after)=(?:0|[1-9]\d{0,18})|\/[1-9]\d{0,18})?$/.test(path));
    const write=req.method === "POST" && (hubWrite || path === "/admin-api/v1/admin/access" || path === "/admin-api/v1/audit" || path === "/admin-api/v1/management/authorize" || configRoute || /^\/admin-api\/v1\/bans(?:\/[1-9]\d{0,18}\/revoke)?$/.test(path) || /^\/admin-api\/v1\/accounts(?:\/[1-9]\d{0,18}\/(?:activate|disable|reset|password|role))?$/.test(path));
    const presented=req.headers["x-dc24h-admin-grant"];
    const grant=typeof presented==="string" && /^[0-9a-fA-F]{64}$/.test(presented)?presented.toLowerCase():"";
    const presentedSession=req.headers["x-dc24h-session"];
    const presentedCsrf=req.headers["x-dc24h-csrf"];
    const session=typeof presentedSession==="string" && /^[0-9a-f]{32}$/.test(presentedSession)?presentedSession:"";
    const csrf=typeof presentedCsrf==="string" && /^[0-9a-fA-F]{64}$/.test(presentedCsrf)?presentedCsrf.toLowerCase():"";
    if(!read && !write){reply(404,{error:"not_found"});return;}
    if((presented!==undefined && !grant) || (presentedSession!==undefined && !session) ||
       (presentedCsrf!==undefined && !csrf)){reply(400,{error:"bad_request"});return;}
    if(req.headers["transfer-encoding"] || (read && req.headers["content-length"] && req.headers["content-length"] !== "0")) {reply(400,{error:"bad_request"});return;}
    if(write && (req.headers.origin !== (options.origin ?? `http://${req.headers.host}`) || req.headers["x-dc24h-admin"] !== "1" ||
        req.headers["content-type"] !== "application/x-www-form-urlencoded" || !/^[1-9]\d{0,3}$/.test(String(req.headers["content-length"])) || Number(req.headers["content-length"]) > 7000)) {
      reply(403,{error:"forbidden"});return;
    }
    if(!proofRoute && !grant){reply(401,{error:"admin_grant_required"});return;}
    if(!proofRoute && (!session || !csrf)){reply(403,{error:"csrf_required"});return;}
    if(!config && !options.native){reply(503,{error:"api_unconfigured"});return;}
    if(active >= 4){reply(429,{error:"api_busy"});return;}
    if(config && !socketIsCurrent()){reply(503,{error:"api_unavailable"});return;}
    active++;
    const mutation=write && (hubWrite || path.startsWith("/admin-api/v1/accounts") ||
      path.startsWith("/admin-api/v1/bans") || path===configBase+"/write" || path===configBase+"/restore");
    let done=false, submitted=false;
    const chunks:Buffer[]=[]; let size=0;
    const target = path.replace("/admin-api/", "/api/");
    const upstream=config ? request({socketPath:config.socket, path:target, method:req.method, agent:false,
      headers:{Host:"localhost",Authorization:`Bearer ${config.token}`, Connection:"close",
        ...(!proofRoute?{"X-DC24H-Admin-Grant":grant,"X-DC24H-Session":session,"X-DC24H-Csrf":csrf}:{}),
        ...(write?{"Content-Type":"application/x-www-form-urlencoded", "Content-Length":req.headers["content-length"]}: {})}}) : null;
    const cancellation = options.native ? new AbortController() : null;
    const finish = () => {
      if (done) return false;
      done = true;
      active--;
      clearTimeout(timer);
      for (const chunk of chunks) chunk.fill(0);
      chunks.length = 0;
      return true;
    };
    const fail = (error = "api_unavailable") => {
      if (finish()) reply(503, { error: mutation && submitted ? "outcome_unknown" : error });
      upstream?.destroy();
      cancellation?.abort();
    };
    const timeout = hubWrite ? 35_000 : 15_000;
    const timer = setTimeout(fail, timeout);
    res.once("close", () => { finish(); upstream?.destroy(); cancellation?.abort(); });
    const complete = (status: number, data: unknown) => {
      if (done) return;
      const fields = data && typeof data === "object" ? data as Record<string, unknown> : {};
      try {
        if (status !== 200) {
          const browserStatus = [400, 401, 403, 404, 409, 422, 429, 501, 503].includes(status) ? status : 503;
          const code = fields.error;
          const error = typeof code === "string" && upstreamErrors.has(code) ? code : "api_unavailable";
          finish();
          reply(browserStatus, { error });
          return;
        }
        const safe = hubRead ? parseHubServiceStatus(data) :
          hubWrite ? parseHubServiceResult(data, hubOperation) :
          path === configBase ? (read ? parseConfigurationReview(data) : parseConfigurationValidation(data)) :
          configRoute ? parseConfigurationWrite(data) :
          path === "/admin-api/v1/management" ? parseManagement(data) :
          proofRoute ? parseAccess(data) :
          path === "/admin-api/v1/audit" ? parseAudit(data) :
          path.startsWith("/admin-api/v1/bans") ? (read ? parseBans(data) : parseBanResult(data)) :
          path === "/admin-api/v1/admin" ? parseAdmin(data) :
          "accounts" in fields ? (path.includes("?staff_after=") ? parseStaff(data) : parseAccounts(data)) :
          fields.maintenance === true ? { account: parseAccount(fields.account), maintenance: true } : null;
        if (!safe) throw new InvalidPrivateApiResponse();
        finish();
        reply(200, safe);
      } catch { fail("invalid_api_response"); }
    };
    upstream?.on("error", () => fail());
    upstream?.on("response", async response => {
      if (done) { response.destroy(); return; }
      try { complete(response.statusCode ?? 503, await readPrivateApiJson(response, 16_384)); }
      catch (reason) { fail(reason instanceof InvalidPrivateApiResponse ? "invalid_api_response" : "api_unavailable"); }
    });
    const submit = (body?: Buffer) => {
      submitted = true;
      const native = options.native;
      if (native && cancellation) {
        Promise.resolve().then(() => native({ path: target, method: write ? "POST" : "GET", body,
          access: proofRoute ? undefined : { grant, session, csrf }, timeout, signal: cancellation.signal,
        })).then(({ status, data }) => complete(status, data))
          .catch(reason => fail(reason instanceof InvalidPrivateApiResponse ? "invalid_api_response" : "api_unavailable"))
          .finally(() => body?.fill(0));
      } else if (upstream && body) {
        const scrub = () => { body.fill(0); };
        upstream.once("close", scrub);
        upstream.end(body, scrub);
      } else upstream?.end();
    };
    if(read){submit();return;}
    req.on("data",(chunk:Buffer)=>{
      if(done){chunk.fill(0);return;}
      size+=chunk.length;
      if(size>7000){chunk.fill(0);fail();return;}
      chunks.push(chunk);
    });
    req.on("aborted",()=>fail());
    req.on("error",()=>fail());
    req.on("end",()=>{
      if(done)return;
      if(size!==Number(req.headers["content-length"])){fail();return;}
      submit(Buffer.concat(chunks));
    });
  };
}
