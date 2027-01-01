import assert from "node:assert/strict";
import type { IncomingMessage, ServerResponse } from "node:http";
import { remoteGateway } from "../server/remote-gateway.ts";
import type { RemoteOptions } from "../server/remote-gateway.ts";
import type { IncidentJournalSink } from "../server/remote-observability.ts";
import { PERMISSION_KEYS } from "../src/lib/roles.ts";
import { ACCESS_ROUTES } from "../src/lib/access.ts";
import { snapshot } from "./fixtures.ts";
import type { RemoteRateLimitStore } from "../server/remote-rate-limit-store.ts";

const origin = "https://localhost:8443";
export const token = "a".repeat(64);
export const grant = "b".repeat(64);
export const apiSession = "c".repeat(32);
export const apiCsrf = "d".repeat(64);
export type Failure = Error & { status?: number };
const failure = (status: number): Failure => Object.assign(new Error("private_failure"), { status });

export function harness(mfaConfigured = true, strictAudit = false, rateLimits?: RemoteRateLimitStore,
  incidentJournal?: IncidentJournalSink, socket?: string) {
  let time = 100_000;
  const calls: string[] = [];
  const events: string[] = [];
  const state = {
    role: "administrator", actor: "7", active: true, allowed: true,
    loginFailure: 0, managementFailure: 0,
    mfaAccepted: true, mfaFailure: false,
    auditHealthy: true, auditFailure: false,
    managementGate: async () => {},
    statusResponse: async () => snapshot as unknown,
  };
  const fakeUpstream: NonNullable<RemoteOptions["upstream"]> = async (_config, path, method, body, session) => {
    calls.push(method + " " + path);
    if (path === "/api/v1/admin/access") {
      if (state.loginFailure) throw failure(state.loginFailure);
      const form = new URLSearchParams(body);
      if (form.get("actor_id") !== "7" || form.get("proof") !== "correct" || !state.active) throw failure(403);
      return {
        maintenance: true, restart_required: true, expires_in: 600,
        actor: { id: state.actor, role: state.role, status: "active" },
        grant, session: apiSession, csrf: apiCsrf,
        permissions: PERMISSION_KEYS.map((key) => ({
          key, granted: true, implemented: true,
        })),
        routes: ACCESS_ROUTES.map(([verb, target, permission]) => ({
          method: verb, path: target, permission, allowed: true,
        })),
      };
    }
    if (path === "/api/v1/management") {
      await state.managementGate();
      assert.equal(session?.grant, grant);
      assert.equal(session?.apiSession, apiSession);
      assert.equal(session?.apiCsrf, apiCsrf);
      if (state.managementFailure) throw failure(state.managementFailure);
      return {
        schema: 2, maintenance: true, restart_required: true,
        areas: [
          { key: "accounts", permission: "accounts.manage", implemented: true, allowed: state.allowed },
          { key: "roles", permission: "roles.manage", implemented: true, allowed: state.allowed },
          { key: "bans", permission: "users.ban+blocks.manage", implemented: true, allowed: state.allowed },
          { key: "configuration", permission: "configuration.manage", implemented: true, allowed: state.allowed },
          { key: "hub", permission: "hub.manage", implemented: true, allowed: state.allowed },
        ],
      };
    }
    if (path === "/api/v1/status") return state.statusResponse();
    throw new Error("unexpected_private_route");
  };
  const gateway = remoteGateway({ socket: socket ?? "/private/test-only.sock", token }, {
    origin, now: () => time,
    rateLimits,
    incidentJournal,
    strictAudit, auditHealthy: () => state.auditHealthy,
    audit: (event) => {
      events.push(event);
      if (state.auditFailure && event === "login_ok") throw new Error("audit_write_failed");
    },
    ...(mfaConfigured ? { mfaVerify: (_actor: string, code: string) => {
      if (state.mfaFailure) throw Error("private_mfa_failure");
      return state.mfaAccepted && code === "000000";
    } } : {}),
    ...(socket ? {} : { upstream: fakeUpstream }),
  });
  async function call(path: string, method = "GET", body = "", extra: Record<string, string> = {}, bodyGate?: Promise<void>) {
    const headers = {
      host: "localhost",
      ...(method === "POST" ? {
        origin, "content-type": "application/json", "content-length": String(Buffer.byteLength(body)),
      } : {}),
      ...extra,
    };
    const req = {
      url: path, method, headers, socket: { remoteAddress: "127.0.0.1" },
      async *[Symbol.asyncIterator]() { if (body) { if (bodyGate) await bodyGate; yield Buffer.from(body); } },
    } as unknown as IncomingMessage;
    const response = { status: 0, body: "", cookies: [] as string[], headers: {} as Record<string, unknown> };
    const res = {
      writableEnded: false, destroyed: false,
      writeHead(status: number, headers: Record<string, unknown>) {
        response.status = status;
        response.headers = headers;
        if (Array.isArray(headers["Set-Cookie"])) response.cookies = headers["Set-Cookie"] as string[];
      },
      end(body: string) { response.body = body; },
    } as unknown as ServerResponse;
    await gateway(req, res);
    return response;
  }
  async function login(actor = "7", password = "correct", priorCookie = "", otp = "000000") {
    const issued = await call("/remote/v1/challenge", "GET", "", { cookie: priorCookie });
    assert.equal(issued.status, 200);
    const challenge = JSON.parse(issued.body).csrf as string;
    const body = JSON.stringify({ actor_id: actor, password, otp });
    return call("/remote/v1/login", "POST", body, {
      cookie: issued.cookies[0]!.split(";")[0]! + (priorCookie ? "; " + priorCookie : ""),
      "x-dc24h-remote-csrf": challenge,
    });
  }
  return { state, calls, events, call, login, fakeUpstream, advance: (milliseconds: number) => { time += milliseconds; } };
}
