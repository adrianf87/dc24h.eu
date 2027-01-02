// Fixed-path operations backed by the privileged C++ Stage IV account API.
import { request } from "node:http";
import type { IncomingMessage } from "node:http";
import { accountPassword } from "../src/lib/account-password.ts";
import { parseAccess } from "../src/lib/access.ts";
import { parseManagement } from "../src/lib/management.ts";
import { parseRemoteSummary, parseSnapshot } from "../src/lib/status.ts";
import { parseHubUsers } from "../src/lib/users.ts";
import { MAXMINDDB_UPLOAD_TIMEOUT, parseMaxMindStatus } from "../src/lib/maxminddb.ts";
import type { MaxMindCommand } from "../src/lib/maxminddb.ts";
import { parseTlsRenewal } from "../src/lib/tls-renewal.ts";
import type { TlsRenewalOperation } from "../src/lib/tls-renewal.ts";
import { PublicUpstreamError, readPrivateApiJson } from "./private-api-json.ts";
import type { Identity } from "./stage4-store.ts";
import type { PublicAdminRole, PublicPasswordGrant } from "./public-email-code.ts";
import { liveModerationOperation, type PublicAdminOperation } from "./public-admin.ts";

export type PublicBackendGrant = PublicPasswordGrant & {
  grant: string;
  session: string;
  csrf: string;
};
export type PublicBackendCredentials = { socket: string; token: string };

export type HubRead = "health" | "ready" | "status" | "users";
type APIPath = "/api/v1/admin/access" | "/api/v1/management" | "/api/v1/status" |
  "/api/v1/stage4/identity-summary" | "/api/v1/stage4/admin" |
  "/api/v1/stage4/hub/kick" | "/api/v1/stage4/hub/name" | "/api/v1/stage4/hub/profile" |
  "/api/v1/stage4/hub/share-limits" | "/api/v1/stage4/hub/user-limits" | "/api/v1/stage4/hub/language" |
  "/api/v1/stage4/hub/welcome" | "/api/v1/stage4/hub/messages" |
  "/api/v1/stage4/hublist" | "/api/v1/stage4/hublist/status" | "/api/v1/stage4/hublist/entry" | "/api/v1/stage4/hublist/limit" |
  "/api/v1/stage4/tls/renewal" | "/api/v1/stage4/hub/maxminddb" | "/api/v1/stage4/hub/maxminddb/automatic" |
  `/api/v1/stage4/hub/${HubRead}`;

export type PublicBackendTransport = (path: APIPath, method: "GET" | "POST", body?: string | IncomingMessage,
  grant?: PublicBackendGrant, sessionDigest?: string) => Promise<unknown>;

export { PublicUpstreamError } from "./private-api-json.ts";

type IdentitySummary = { schema: 1; source: "stage4-account-service";
  accounts: { total: number; active: number; owners: number; administrators: number; registered: number };
  verified_emails: number };

export function parseIdentitySummary(value: unknown): IdentitySummary {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("invalid_identity_summary");
  const result = value as Record<string, unknown>;
  const stats = result.accounts;
  if (result.schema !== 1 || result.source !== "stage4-account-service" ||
      !stats || typeof stats !== "object" || Array.isArray(stats)) throw Error("invalid_identity_summary");
  const counts = stats as Record<string, unknown>;
  const count = (entry: unknown) => {
    if (typeof entry !== "number" || !Number.isSafeInteger(entry) || entry < 0 || entry > 1_000_000_000)
      throw Error("invalid_identity_summary");
    return entry;
  };
  const total = count(counts.total), active = count(counts.active);
  const owners = count(counts.owners), administrators = count(counts.administrators);
  const registered = count(counts.registered), verified_emails = count(result.verified_emails);
  if (active > total || owners + administrators + registered > total || verified_emails > total)
    throw Error("invalid_identity_summary");
  return { schema: 1, source: "stage4-account-service",
    accounts: { total, active, owners, administrators, registered }, verified_emails };
}

function unixTransport(config: PublicBackendCredentials): PublicBackendTransport {
  return (path, method, body = "", grant, sessionDigest) =>
    new Promise((resolve, reject) => {
      const upload = typeof body !== "string";
      const timeout = upload ? MAXMINDDB_UPLOAD_TIMEOUT : path === "/api/v1/stage4/tls/renewal" ? 22_000 : 4000;
      const headers: Record<string, string> = {
        Host: "localhost", Accept: "application/json", Connection: "close",
      };
      if (config.token) headers.Authorization = "Bearer " + config.token;
      if (grant) {
        headers["X-DC24H-Admin-Grant"] = grant.grant;
        headers["X-DC24H-Session"] = grant.session;
        headers["X-DC24H-Csrf"] = grant.csrf;
      }
      if (sessionDigest) headers["X-DC24H-Stage4-Session-Digest"] = sessionDigest;
      if (method === "POST") {
        headers["Content-Type"] = upload ? "application/octet-stream" : "application/x-www-form-urlencoded";
        headers["Content-Length"] = upload ? body.headers["content-length"]! : String(Buffer.byteLength(body));
      }
      let uploadResponseStarted = false;
      const upstream = request({ socketPath: config.socket, path, method, headers,
        agent: false, signal: AbortSignal.timeout(timeout) }, async res => {
        if (upload) {
          uploadResponseStarted = true;
          body.unpipe(upstream);
        }
        try {
          const data = await readPrivateApiJson(res, 65_536);
          if (upload) upstream.destroy();
          if (res.statusCode !== 200) {
            const code = data && typeof data === "object" && "error" in data ? data.error : undefined;
            reject(new PublicUpstreamError(res.statusCode ?? 503, code));
          } else resolve(data);
        } catch {
          reject(Error("upstream_unavailable"));
          upstream.destroy();
        }
      });
      upstream.setTimeout(timeout, () => upstream.destroy(Error("upstream_timeout")));
      upstream.on("error", error => { if (!uploadResponseStarted) reject(error); });
      if (upload) {
        const interrupted = () => { if (!body.complete) upstream.destroy(Error("upload_interrupted")); };
        body.once("close", interrupted);
        upstream.once("close", () => { body.off("close", interrupted); body.unpipe(upstream); });
        body.pipe(upstream);
      } else upstream.end(body);
    });
}

export function publicBackend(config: PublicBackendCredentials | PublicBackendTransport) {
  const call = typeof config === "function" ? config : unixTransport(config);
  const reauthorize = async (grant: PublicBackendGrant): Promise<boolean> => {
    try {
      const catalog = parseManagement(await call("/api/v1/management", "GET", "", grant));
      // A valid C++ grant is rechecked on every authenticated operation.
      return catalog.areas[0].allowed && catalog.areas[1].allowed;
    } catch { return false; }
  };
  const accountOperation = (values: Record<string, string>) =>
    call("/api/v1/admin/access", "POST", new URLSearchParams(values).toString());

  return {
    async prove(accountName: string, password: string): Promise<Identity | null> {
      if (!accountPassword(password)) return null;
      try {
        const { account } = await accountOperation({ action: "prove", account_name: accountName, proof: password }) as
          { account: Identity };
        const decimal = (value: unknown) => typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value);
        return account && decimal(account.id) && decimal(account.revision) &&
          ["active", "disabled"].includes(account.status) ? account : null;
      } catch { return null; }
    },
    async prepare(accountName: string, password: string): Promise<string | null> {
      if (!accountPassword(password)) return null;
      try {
        const { verifier } = await accountOperation({ action: "prepare", account_name: accountName, proof: password }) as
          { verifier: string };
        return typeof verifier === "string" &&
          /^\$dc24h-scrypt\$v=1,ln=17,r=8,p=1\$[0-9a-f]{64}\$[0-9a-f]{64}$/.test(verifier) ? verifier : null;
      } catch { return null; }
    },
    async change(sessionDigest: string, password: string): Promise<boolean> {
      if (!accountPassword(password)) return false;
      try {
        const { changed } = await call("/api/v1/stage4/admin", "POST",
          new URLSearchParams({ operation: "accounts.password", session_digest: sessionDigest, password }).toString()) as
          { changed: boolean };
        return changed === true;
      } catch (error) {
        if (error instanceof PublicUpstreamError && (error.status === 400 || error.status === 403)) return false;
        throw error;
      }
    },
    async resetPassword(token: string, password: string): Promise<void> {
      if (!accountPassword(password)) throw Error("invalid_upstream");
      const { changed } = await accountOperation({ action: "recover", token, password }) as { changed: boolean };
      if (changed !== true) throw Error("invalid_upstream");
    },
    async health(): Promise<boolean> {
      try { await call("/api/v1/status", "GET"); return true; }
      catch { return false; }
    },
    async verifyNamedPassword(accountName: string, password: string): Promise<PublicBackendGrant | null> {
      if (!accountName || Buffer.byteLength(accountName, "utf8") > 64 || !accountPassword(password)) return null;
      try {
        const form = "account_name=" + encodeURIComponent(accountName) + "&proof=" + encodeURIComponent(password);
        const access = parseAccess(await call("/api/v1/admin/access", "POST", form));
        if (!["owner", "administrator"].includes(access.actor.role)) return null;
        const grant: PublicBackendGrant = {
          actor: access.actor.id, role: access.actor.role as PublicAdminRole,
          grant: access.grant, session: access.session, csrf: access.csrf,
        };
        return await reauthorize(grant) ? grant : null;
      } catch { return null; }
    },
    async verifyPassword(actor: string, password: string): Promise<PublicBackendGrant | null> {
      if (!accountPassword(password)) return null;
      try {
        const form = "actor_id=" + encodeURIComponent(actor) + "&proof=" + encodeURIComponent(password);
        const access = parseAccess(await call("/api/v1/admin/access", "POST", form));
        if (access.actor.id !== actor || !["owner", "administrator"].includes(access.actor.role)) return null;
        const grant: PublicBackendGrant = {
          actor, role: access.actor.role as PublicAdminRole,
          grant: access.grant, session: access.session, csrf: access.csrf,
        };
        return await reauthorize(grant) ? grant : null;
      } catch { return null; }
    },
    reauthorize,
    async summary(grant: PublicBackendGrant) {
      const data = await call("/api/v1/status", "GET", "", grant);
      return parseRemoteSummary(data);
    },
    // Never present the auth process's synthetic /status as live hub metrics.
    // This route is implemented by the actual Stage IV C++ account service.
    async identitySummary() {
      return parseIdentitySummary(await call("/api/v1/stage4/identity-summary", "GET"));
    },
    async adminOperation(operation: PublicAdminOperation, values: Record<string, string>, sessionDigest: string) {
      if (liveModerationOperation(operation)) return call("/api/v1/stage4/hub/kick", "POST",
        new URLSearchParams({ ...values, ...(operation === "kick.live" ? {} : { operation }), session_digest: sessionDigest }).toString());
      if (operation === "hub.name.set") return call("/api/v1/stage4/hub/name", "POST",
        new URLSearchParams({ ...values, session_digest: sessionDigest }).toString());
      if (operation === "hub.profile.set") return call("/api/v1/stage4/hub/profile", "POST",
        new URLSearchParams({ ...values, session_digest: sessionDigest }).toString());
      if (operation === "hub.language.get" || operation === "hub.language.set") return call("/api/v1/stage4/hub/language", "POST",
        new URLSearchParams({ ...values, operation, session_digest: sessionDigest }).toString());
      if (operation === "hub.welcome.get" || operation === "hub.welcome.set") return call("/api/v1/stage4/hub/welcome", "POST",
        new URLSearchParams({ ...values, operation, session_digest: sessionDigest }).toString());
      if (operation.startsWith("hub.messages.")) return call("/api/v1/stage4/hub/messages", "POST",
        new URLSearchParams({ ...values, operation, session_digest: sessionDigest }).toString());
      if (operation === "hub.share.set") return call("/api/v1/stage4/hub/share-limits", "POST",
        new URLSearchParams({ ...values, session_digest: sessionDigest }).toString());
      if (operation === "hub.users.set") return call("/api/v1/stage4/hub/user-limits", "POST",
        new URLSearchParams({ ...values, session_digest: sessionDigest }).toString());
      if (operation === "hublist.entry") return call("/api/v1/stage4/hublist/entry", "POST",
        new URLSearchParams({ ...values, session_digest: sessionDigest }).toString());
      if (operation === "hublist.limit.set") return call("/api/v1/stage4/hublist/limit", "POST",
        new URLSearchParams({ ...values, session_digest: sessionDigest }).toString());
      if (operation === "hublist.status" || operation === "hublist.set" || operation === "hublist.settings.set")
        return call(operation === "hublist.status" ? "/api/v1/stage4/hublist/status" : "/api/v1/stage4/hublist", "POST",
          new URLSearchParams({ ...values, session_digest: sessionDigest }).toString());
      return call("/api/v1/stage4/admin", "POST",
        new URLSearchParams({ ...values, operation, session_digest: sessionDigest }).toString());
    },
    async tlsRenewal(operation: TlsRenewalOperation, sessionDigest: string) {
      return parseTlsRenewal(await call("/api/v1/stage4/tls/renewal", "POST",
        new URLSearchParams({ operation, session_digest: sessionDigest }).toString()));
    },
    async maxminddb(sessionDigest: string, input?: IncomingMessage | MaxMindCommand) {
      if (input && "action" in input)
        return parseMaxMindStatus(await call("/api/v1/stage4/hub/maxminddb/automatic", "POST",
          new URLSearchParams(input).toString(), undefined, sessionDigest));
      return parseMaxMindStatus(await call("/api/v1/stage4/hub/maxminddb",
        input ? "POST" : "GET", input, undefined, sessionDigest));
    },
    async hubRead(endpoint: HubRead) {
      const data = await call(`/api/v1/stage4/hub/${endpoint}`, "GET");
      if (endpoint === "status") {
        const status = parseSnapshot(data, Date.now());
        if (status.configuration && status.configuration.mode !== "hub") throw Error("invalid_hub_status");
        return status;
      }
      if (endpoint === "users") {
        const { truncated, users, moderation_instance } = parseHubUsers(data);
        return { truncated, ...(moderation_instance ? { moderation_instance } : {}),
          users: users.map(({ nickname, role, transport, public_muted, private_muted, session }) =>
          ({ nickname, role, transport, public_muted, private_muted, ...(moderation_instance ? { session } : {}) })) };
      }
      const status = endpoint === "health" ? "ok" : "ready";
      if (!data || typeof data !== "object" || !("status" in data) || data.status !== status)
        throw Error("invalid_hub_probe");
      return { status };
    },
  };
}

export type PublicBackend = ReturnType<typeof publicBackend>;
