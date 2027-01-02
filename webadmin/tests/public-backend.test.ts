import assert from "node:assert/strict";
import { test } from "node:test";
import { createServer } from "node:http";
import type { ServerResponse } from "node:http";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { parseIdentitySummary, publicBackend } from "../server/public-backend.ts";
import { ACCESS_ROUTES } from "../src/lib/access.ts";
import { messageFlags, parseMessageActionCheck, parseMessageActionStatus, parseMessageActions } from "../src/lib/message-actions.ts";
import { PERMISSION_KEYS } from "../src/lib/roles.ts";
import { snapshot } from "./fixtures.ts";

test("real Unix-socket bridge rechecks a scoped C++ grant and projects only public counts", async t => {
  const directory = mkdtempSync(join(tmpdir(), "dc24h-stage4-api-"));
  const socket = join(directory, "api.sock");
  const token = "c".repeat(64), grant = "d".repeat(64);
  const cSession = "e".repeat(32), csrf = "f".repeat(64);
  const messageRule = { command: "+rules", definition: "Cześć & witaj!\n%[NICK]", description: "", sender: "",
    minimum: "guest", maximum: "owner", flags: 50, interval_seconds: 0 };
  const messageResponse = { rules: [messageRule], revision: "a".repeat(64), editable: true, unavailable: [] };
  const messageForm = { ...messageRule, flags: "50", interval_seconds: "0", expected: "b".repeat(64) };
  const checkResponse = { command: "+rules", warnings: [], truncated: false };
  const draftFields = { ...messageRule, command: "+news", definition: "news_%[CC].txt", interval_seconds: "0",
    flags: String(messageFlags.broadcast | messageFlags.localizedBroadcast) };
  const draftCheckResponse = { command: "+news", warnings: [], truncated: false,
    source: { kind: "country_files", available: true, countries: ["PL", "XX"] } };
  const draftPreviewResponse = { command: "+news", message: "News Message Hub", file_variant: "XX" };
  const liveResponse = { command: "+rules", paused: false, source: "available", next_run_seconds: null,
    cooldown_seconds: null, executions: "1", queued_deliveries: "1", audience: null,
    last_run: { trigger: "manual", seconds_ago: 8, eligible: 1, queued: 1, completed: true, failures: {} } };
  const previewResponse = { command: "+rules", message: "Cześć & witaj!\n%[NICK]" };
  const copyResponse = { ...messageResponse, revision: "4".repeat(64), rules: [
    messageRule, { ...messageRule, command: "+draft", flags: messageRule.flags | messageFlags.paused },
  ] };
  let roleRevoked = false;
  let statusReply: ((res: ServerResponse) => void) | undefined;
  const seen: string[] = [];
  const api = createServer((req, res) => {
    seen.push(`${req.method} ${req.url}`);
    assert.equal(req.headers.host, "localhost");
    assert.equal(req.headers.authorization, "Bearer " + token);
    assert.equal(req.headers["x-forwarded-for"], undefined);
    let form = "";
    req.on("data", chunk => { form += chunk.toString(); });
    req.on("end", () => {
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      if (req.url === "/api/v1/admin/access") {
        assert.equal(req.method, "POST");
        const data = new URLSearchParams(form);
        if ((data.get("actor_id") !== "7" && data.get("account_name") !== "Owner") ||
            data.get("proof") !== "synthetic-correct") {
          res.writeHead(403); res.end('{"error":"denied"}'); return;
        }
        res.end(JSON.stringify({ maintenance: true, restart_required: true, expires_in: 600,
          actor: { id: "7", role: "owner", status: "active" }, grant, session: cSession, csrf,
          permissions: PERMISSION_KEYS.map(key => ({ key, granted: true,
            implemented: true })),
          routes: ACCESS_ROUTES.map(([method, path, permission]) => ({
            method, path, permission, allowed: true })),
        })); return;
      }
      if (req.url === "/api/v1/management" || req.url === "/api/v1/status") {
        assert.equal(req.headers["x-dc24h-admin-grant"], grant);
        assert.equal(req.headers["x-dc24h-session"], cSession);
        assert.equal(req.headers["x-dc24h-csrf"], csrf);
      } else {
        assert.equal(req.headers["x-dc24h-admin-grant"], undefined);
        assert.equal(req.headers["x-dc24h-session"], undefined);
        assert.equal(req.headers["x-dc24h-csrf"], undefined);
      }
      if (req.url === "/api/v1/management") {
        if (roleRevoked) { res.writeHead(403); res.end("{\"error\":\"revoked\"}"); return; }
        res.end(JSON.stringify({ schema: 2, maintenance: true, restart_required: true,
          areas: [
            ["accounts", "accounts.manage", true], ["roles", "roles.manage", true],
            ["bans", "users.ban+blocks.manage", true],
            ["configuration", "configuration.manage", true], ["hub", "hub.manage", true],
          ].map(([key, permission, implemented]) => ({ key, permission, implemented, allowed: true })),
        })); return;
      }
      if (req.url === "/api/v1/status") {
        if (statusReply) { statusReply(res); return; }
        res.end(JSON.stringify({ ...snapshot, server: { ...snapshot.server, private_key: "HIDDEN" },
          private_token: token, sensitive_actor: "owner@example.org" })); return;
      }
      if (req.url === "/api/v1/stage4/identity-summary") {
        res.end(JSON.stringify({ schema: 1, source: "stage4-account-service",
          accounts: { total: 7, active: 6, owners: 1, administrators: 2, registered: 4 },
          verified_emails: 5, private_token: token })); return;
      }
      if (req.url === "/api/v1/stage4/hub/users") {
        res.end(JSON.stringify({ schema: 1, truncated: false, users: [{ session: "1", sid: "ABCD",
          nickname: "HubFixture", transport: "adcs", role: "guest", public_muted: false, private_muted: false,
          cid: "HIDDEN", address: "192.0.2.10" }] })); return;
      }
      if (req.url === "/api/v1/stage4/admin") {
        assert.equal(req.method, "POST");
        assert.deepEqual(Object.fromEntries(new URLSearchParams(form)), {
          after: "0", operation: "accounts.list", session_digest: "e".repeat(64),
        });
        res.end(JSON.stringify({ accounts: [], maintenance: true, next_after: null })); return;
      }
      if (req.url === "/api/v1/stage4/hub/name") {
        assert.equal(req.method, "POST");
        assert.deepEqual(Object.fromEntries(new URLSearchParams(form)), {
          name: "Polska Północ", proof: "synthetic-correct", session_digest: "e".repeat(64),
        });
        res.end(JSON.stringify({ name: "Polska Północ", editable: true })); return;
      }
      if (req.url === "/api/v1/stage4/hub/user-limits") {
        assert.equal(req.method, "POST");
        assert.deepEqual(Object.fromEntries(new URLSearchParams(form)), {
          scope: "guest", max_users: "10", proof: "synthetic-correct", session_digest: "e".repeat(64),
        });
        res.end(JSON.stringify({ limits: { global: 100, guest: 10 }, editable: true })); return;
      }
      if (req.url === "/api/v1/stage4/hub/messages") {
        assert.equal(req.method, "POST");
        const fields = Object.fromEntries(new URLSearchParams(form));
        if (fields.operation === "hub.messages.check") {
          assert.deepEqual(fields, { operation: "hub.messages.check", command: "+rules", session_digest: "e".repeat(64) });
          res.end(JSON.stringify(checkResponse)); return;
        }
        if (fields.operation === "hub.messages.check_draft" || fields.operation === "hub.messages.preview_draft") {
          assert.deepEqual(fields, { ...draftFields, operation: fields.operation, session_digest: "e".repeat(64) });
          res.end(JSON.stringify(fields.operation === "hub.messages.check_draft" ? draftCheckResponse : draftPreviewResponse)); return;
        }
        if (fields.operation === "hub.messages.status" || fields.operation === "hub.messages.preview") {
          const preview = fields.operation === "hub.messages.preview";
          assert.deepEqual(fields, { operation: fields.operation, command: "+rules", expected: messageResponse.revision,
            session_digest: "e".repeat(64), ...(preview ? { topic: "Sample topic", country: "" } : {}) });
          res.end(JSON.stringify(preview ? previewResponse : liveResponse)); return;
        }
        if (fields.operation === "hub.messages.copy") {
          assert.deepEqual(fields, { operation: "hub.messages.copy", source: "+rules", command: "+draft",
            expected: messageResponse.revision, session_digest: "e".repeat(64) });
          res.end(JSON.stringify(copyResponse)); return;
        }
        assert.deepEqual(fields, {
          ...messageForm, operation: "hub.messages.add", session_digest: "e".repeat(64),
        });
        res.end(JSON.stringify(messageResponse)); return;
      }
      if (req.url === "/api/v1/stage4/hub/welcome") {
        assert.equal(req.method, "POST");
        assert.deepEqual(Object.fromEntries(new URLSearchParams(form)), {
          role: "operator", message: "Cześć & witaj!", expected: "", operation: "hub.welcome.set", session_digest: "e".repeat(64),
        });
        res.end(JSON.stringify({ role: "operator", message: "Cześć & witaj!", editable: true })); return;
      }
      res.writeHead(404); res.end('{"error":"not_found"}');
    });
  });
  try {
    try {
      api.listen(socket);
      await once(api, "listening");
    } catch (error) {
      // Managed local executors can prohibit AF_UNIX bind. Hosted Ubuntu CI
      // has normal Unix sockets and must execute the full integration test.
      if ((error as NodeJS.ErrnoException).code === "EPERM" &&
          process.env.RUNNER_ENVIRONMENT !== "github-hosted") {
        t.skip("Unix sockets are prohibited in this local sandbox"); return;
      }
      throw error;
    }
    const adapter = publicBackend({ socket, token });
    assert.equal(await adapter.verifyPassword("7", "wrong"), null);
    const account = await adapter.verifyPassword("7", "synthetic-correct");
    assert.ok(account);
    assert.equal(account.role, "owner");
    assert.equal(await adapter.verifyNamedPassword("Owner", "wrong"), null);
    const byName = await adapter.verifyNamedPassword("Owner", "synthetic-correct");
    assert.equal(byName?.actor, "7");
    assert.equal(byName?.role, "owner");
    assert.equal(await adapter.reauthorize(account), true);
    const summary = await adapter.summary(account);
    const serialized = JSON.stringify(summary);
    assert.ok(serialized.includes("active_connections"));
    assert.ok(!serialized.includes("HIDDEN"));
    assert.ok(!serialized.includes(token));
    assert.ok(!serialized.includes("owner@example.org"));
    const json = JSON.stringify(snapshot);
    for (const faulty of [
      (res: ServerResponse) => res.setHeader("Content-Type", ["application/json", "application/json"]).end(json),
      (res: ServerResponse) => res.end(Buffer.concat([
        Buffer.from('{"sample":"'), Buffer.of(0xff), Buffer.from('",' + json.slice(1)),
      ])),
      (res: ServerResponse) => res.end(Buffer.alloc(65_537, 0x20)),
      (res: ServerResponse) => {
        res.setHeader("Content-Length", Buffer.byteLength(json) + 1);
        res.write(json, () => res.socket?.end());
      },
    ]) {
      statusReply = faulty;
      await assert.rejects(adapter.summary(account), /^Error: upstream_unavailable$/);
      statusReply = undefined;
      assert.deepEqual(await adapter.summary(account), summary);
    }
    const identities = await adapter.identitySummary();
    assert.deepEqual(identities, { schema: 1, source: "stage4-account-service",
      accounts: { total: 7, active: 6, owners: 1, administrators: 2, registered: 4 },
      verified_emails: 5 });
    assert.ok(!JSON.stringify(identities).includes(token));
    assert.deepEqual(await adapter.hubRead("users"), { truncated: false, users: [{ nickname: "HubFixture",
      transport: "adcs", role: "guest", public_muted: false, private_muted: false }] });
    assert.deepEqual(await adapter.adminOperation("accounts.list", { after: "0" }, "e".repeat(64)),
      { accounts: [], maintenance: true, next_after: null });
    assert.deepEqual(await adapter.adminOperation("hub.name.set", { name: "Polska Północ", proof: "synthetic-correct" }, "e".repeat(64)),
      { name: "Polska Północ", editable: true });
    assert.deepEqual(await adapter.adminOperation("hub.users.set", { scope: "guest", max_users: "10", proof: "synthetic-correct" }, "e".repeat(64)),
      { limits: { global: 100, guest: 10 }, editable: true });
    assert.deepEqual(await adapter.adminOperation("hub.welcome.set", { role: "operator", message: "Cześć & witaj!", expected: "" }, "e".repeat(64)),
      { role: "operator", message: "Cześć & witaj!", editable: true });
    assert.deepEqual(await adapter.adminOperation("hub.messages.add", messageForm, "e".repeat(64)), messageResponse);
    assert.deepEqual(await adapter.adminOperation("hub.messages.check", { command: "+rules" }, "e".repeat(64)),
      checkResponse);
    assert.deepEqual(await adapter.adminOperation("hub.messages.check_draft", draftFields, "e".repeat(64)),
      draftCheckResponse);
    assert.deepEqual(await adapter.adminOperation("hub.messages.preview_draft", draftFields, "e".repeat(64)),
      draftPreviewResponse);
    const selection = { command: "+rules", expected: messageResponse.revision };
    assert.deepEqual(await adapter.adminOperation("hub.messages.status", selection, "e".repeat(64)), liveResponse);
    assert.deepEqual(await adapter.adminOperation("hub.messages.preview", { ...selection, topic: "Sample topic", country: "" },
      "e".repeat(64)), previewResponse);
    assert.throws(() => parseMessageActionStatus({ ...liveResponse, last_run: { ...liveResponse.last_run, queued: 2 } }));
    assert.deepEqual(await adapter.adminOperation("hub.messages.copy",
      { source: "+rules", command: "+draft", expected: messageResponse.revision }, "e".repeat(64)), copyResponse);
    roleRevoked = true;
    assert.equal(await adapter.reauthorize(account), false);
    assert.equal(await adapter.verifyPassword("7", "synthetic-correct"), null);
    assert.deepEqual(new Set(seen), new Set([
      "POST /api/v1/admin/access", "GET /api/v1/management", "GET /api/v1/status", "GET /api/v1/stage4/identity-summary",
      "GET /api/v1/stage4/hub/users", "POST /api/v1/stage4/admin", "POST /api/v1/stage4/hub/name",
      "POST /api/v1/stage4/hub/user-limits", "POST /api/v1/stage4/hub/welcome", "POST /api/v1/stage4/hub/messages",
    ]));
  } finally {
    if (api.listening)
      await new Promise<void>((resolve, reject) => api.close(error => error ? reject(error) : resolve()));
    rmSync(directory, { recursive: true, force: true });
  }
});

test("message action results validate enabled flags and bounded template warnings", () => {
  const rule = { command: "+meeting", definition: "Topic %[HUBTOPIC]", description: "", sender: "",
    minimum: "guest", maximum: "owner", interval_seconds: 0 };
  const result = { editable: true, unavailable: [], revision: "a".repeat(64) };
  const featureFlags = messageFlags.inline | messageFlags.optionalBroadcast | messageFlags.topic;
  assert.throws(() => parseMessageActions({ ...result, rules: [{ ...rule, flags: featureFlags }] }));
  const broadcast = { ...rule, flags: featureFlags | messageFlags.broadcast | messageFlags.paused };
  assert.deepEqual(parseMessageActions({ ...result, rules: [broadcast] }).rules, [broadcast]);

  const warning = { code: "topic_variable", field: "sender", variable: "NICK" };
  const check = { command: "+meeting", warnings: [warning], truncated: false };
  assert.deepEqual(parseMessageActionCheck(check), check);
  assert.throws(() => parseMessageActionCheck({ ...check, warnings: [warning, warning] }));
  assert.throws(() => parseMessageActionCheck({ ...check, truncated: true }));
  assert.throws(() => parseMessageActionCheck({ ...check, warnings: [{ ...warning, variable: "]\nextra" }] }));
  assert.throws(() => parseMessageActionCheck({ ...check, warnings: [{ ...warning, country: "PL" }] }));
  const fileWarning = { ...warning, field: "text" };
  const countryCheck = { ...check, warnings: [{ ...fileWarning, country: "PL" }, { ...fileWarning, country: "XX" }] };
  assert.deepEqual(parseMessageActionCheck(countryCheck), countryCheck);
  assert.throws(() => parseMessageActionCheck({ ...check, warnings: [{ ...fileWarning, country: "pl" }] }));
});

test("Stage IV identity summary adapter fails closed on broken/sensitive counts", () => {
  assert.throws(() => parseIdentitySummary({ schema: 1, source: "stage4-account-service",
    accounts: { total: 2, active: 3, owners: 1, administrators: 0, registered: 1 },
    verified_emails: 1 }), /invalid_identity_summary/);
  assert.throws(() => parseIdentitySummary({ schema: 1, source: "stage4-account-service",
    accounts: { total: "2", active: 1, owners: 1, administrators: 0, registered: 1 },
    verified_emails: 1 }), /invalid_identity_summary/);
});
