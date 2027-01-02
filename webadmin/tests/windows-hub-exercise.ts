import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { once } from "node:events";
import { readFileSync, renameSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { connect } from "node:net";
import { join } from "node:path";
import { setTimeout as pause } from "node:timers/promises";
import { connect as secureConnect } from "node:tls";
import { middleware } from "../server/local-api.ts";
import { WEBADMIN_VERSION, parseSnapshot } from "../src/lib/status.ts";
import { parseHubUsers } from "../src/lib/users.ts";
import { expectSocketClose, host, login } from "./windows-hub-client.ts";

async function reloadTls(executable: string, directory: string, listener: string, port: number) {
  const certificate = join(directory, "server.pem");
  const privateKey = join(directory, "server.key");
  const original = readFileSync(certificate);
  const originalKey = readFileSync(privateKey);
  const renewed = readFileSync(join(directory, "renewed.pem"));
  const renewedKey = readFileSync(join(directory, "renewed.key"));
  const command = ["--reload-tls", join(directory, "api.token")];
  async function connectWith(ca: Buffer) {
    for (const version of ["TLSv1.2", "TLSv1.3"] as const) {
      const socket = secureConnect({ host: listener, port, ca, servername: "localhost", minVersion: version, maxVersion: version });
      socket.setTimeout(8000, () => socket.destroy(new Error("TLS handshake timed out")));
      try {
        await once(socket, "secureConnect");
        assert.equal(socket.getProtocol(), version);
      } finally { socket.destroy(); }
    }
  }
  try {
    assert.throws(() => execFileSync(executable, ["--reload-tls", join(directory, "wrong.token")], { stdio: "ignore", timeout: 5000 }));
    writeFileSync(certificate, renewed);
    const refused = spawnSync(executable, command, { encoding: "utf8", timeout: 5000 });
    assert.equal(refused.status, 1);
    assert.deepEqual(JSON.parse(refused.stdout), { error: "tls_reload_refused" });
    await connectWith(original);
    writeFileSync(privateKey, renewedKey);
    const applied = execFileSync(executable, command, { encoding: "utf8", timeout: 5000 });
    assert.deepEqual(JSON.parse(applied), { status: "reloaded" });
    await connectWith(renewed);
  } finally {
    writeFileSync(certificate, original);
    writeFileSync(privateKey, originalKey);
    originalKey.fill(0);
    renewedKey.fill(0);
  }
}

async function rotateApiToken(executable: string, directory: string) {
  const active = join(directory, "api.token");
  const previous = join(directory, "previous.token");
  const replacement = join(directory, "wrong.token");
  const readUsers = (token: string) => execFileSync(executable, ["--users", token], { encoding: "utf8", timeout: 5000 });
  renameSync(active, previous);
  let published = false;
  try {
    await pause(1100);
    assert.throws(() => readUsers(previous));
    renameSync(replacement, active);
    published = true;
    await pause(1100);
    assert.throws(() => readUsers(previous));
    assert.deepEqual(parseHubUsers(JSON.parse(readUsers(active))).users, []);
  } finally {
    if (published) renameSync(active, replacement);
    renameSync(previous, active);
  }
}

export async function exercise(executable: string, directory: string) {
  const config = JSON.parse(readFileSync(join(directory, "config.json"), "utf8"));
  const tokenFile = join(directory, "api.token");
  const listener = config.address ?? host;
  const handler = middleware({ executable, tokenFile });
  const api = createServer((req, res) => handler(req, res, () => res.writeHead(404).end()));
  api.listen(0, host);
  await once(api, "listening");
  const address = api.address();
  assert(address && typeof address === "object");
  const url = "http://" + host + ":" + address.port + "/admin-api/v1/";
  const expectAccounts = Boolean(config.database?.account_key_file);
  async function status(online: number, routed = 0) {
    for (let i = 0; i < 30; ++i) {
      const response = await fetch(url + "status");
      const data = await response.json();
      assert.equal(response.status, 200, data?.error ?? "Windows status adapter");
      const value = parseSnapshot(data);
      assert.equal(value.server.version, WEBADMIN_VERSION);
      assert.equal(value.database.enabled, !!config.database);
      if (config.database) {
        assert.ok(value.database.checked_unix_ms);
      } else {
        assert.equal(value.database.ban_scheduler, undefined);
      }
      if (!expectAccounts) assert.equal(value.database.account_refresh, undefined);
      assert.equal(value.configuration?.database.transport, "tcp");
      assert.equal(value.configuration?.database.enabled, Boolean(config.database));
      assert.equal(value.dashboard?.users_online, String(value.users.online));
      assert.ok(value.search && value.transfers);
      const scheduler = value.database.ban_scheduler;
      const accounts = value.database.account_refresh;
      if ((!config.database || scheduler?.healthy) && (!expectAccounts || accounts?.healthy) &&
          value.users.online === online && Number(value.search.statistics.queries_routed) >= routed &&
          Number(value.transfers.statistics.ctm_routed) >= routed) {
        if (scheduler) assert.equal(scheduler.last_success_unix_ms, scheduler.checked_unix_ms);
        if (accounts) assert.equal(accounts.last_success_unix_ms, accounts.checked_unix_ms);
        return value;
      }
      await pause(100);
    }
    throw new Error("Hub status did not converge");
  }
  async function users(online: number) {
    for (let i = 0; i < 15; ++i) {
      const response = await fetch(url + "users");
      assert.equal(response.status, 200);
      const directory = parseHubUsers(await response.json());
      if (directory.users.length === online) return directory;
      await pause(100);
    }
    throw new Error("Hub user directory did not converge");
  }
  try {
    const [health, initial] = await Promise.all([fetch(url + "health"), status(0)]);
    assert.equal(health.status, 200);
    assert.deepEqual(initial.chat_configuration, {
      max_text_bytes: 16384, public_enabled: true, private_enabled: true, actions_enabled: true,
      welcome_enabled: true, motd_enabled: false,
      guest_slow_mode: { mode: "off", interval_seconds: 5 },
      anti_flood: { max_messages_per_second: 5, message_burst: 10, max_bytes_per_second: 32768, byte_burst: 131072 },
    });
    const readiness = execFileSync(executable, ["--ready", tokenFile], { encoding: "utf8", timeout: 5000 });
    assert.deepEqual(JSON.parse(readiness), { status: "ready" });
    assert.deepEqual(await users(0), { schema: 1, truncated: false, users: [] });
    assert.equal((await fetch(url + "management", { method: "POST" })).status, 405);
    assert.equal((await fetch(url + "status", { headers: { origin: "https://example.invalid" } })).status, 403);
    for (const name of ["wrong.token", "broad.token", "linked.token", ...(process.platform === "win32" ? ["redirect.token"] : [])]) {
      assert.throws(() => execFileSync(executable, ["--status", join(directory, name)], { stdio: "ignore", timeout: 5000 }));
      assert.throws(() => execFileSync(executable, ["--users", join(directory, name)], { stdio: "ignore", timeout: 5000 }));
    }
    const stalled = connect(config.adcs_port, listener);
    await once(stalled, "connect");
    const start = performance.now();
    await expectSocketClose(stalled);
    assert(performance.now() - start >= 800, "Handshake was closed before its deadline");
    let count = 0;
    for (const tls of [false, true]) {
      const port = tls ? config.adcs_port : config.adc_port;
      const ca = tls ? readFileSync(join(directory, "server.pem")) : null;
      for (let round = 0; round < 2; round++) {
        const first = await login(listener, port, ca, 0);
        const second = await login(listener, port, ca, 1);
        try {
          await first.until("BINF " + second.sid);
          const oversized = round === 0 ? `BMSG ${first.sid} ${"a".repeat(16_384)}\n` : "";
          first.socket.write(oversized + `BMSG ${first.sid} test${round}\n`);
          await second.until(`BMSG ${first.sid} test${round}`);
          second.socket.write(`BMSG ${second.sid} reply${round}\n`);
          await first.until(`BMSG ${second.sid} reply${round}`);
          const direct = `DMSG ${first.sid} ${second.sid} direct${round} PM${first.sid}`;
          first.socket.write(direct + "\n");
          assert.equal(await second.until(`DMSG ${first.sid}`), direct);
          const echo = `EMSG ${first.sid} ${second.sid} action${round} PM${first.sid} ME1`;
          first.socket.write(echo + "\n");
          const echoes = await Promise.all([first.until(`EMSG ${first.sid}`), second.until(`EMSG ${first.sid}`)]);
          assert.deepEqual(echoes, [echo, echo]);
          const query = `DSCH ${first.sid} ${second.sid} ANWinSearch TOWinSearch${round}`;
          first.socket.write(query + "\n");
          assert.equal(await second.until(`DSCH ${first.sid}`), query);
          const result = `DRES ${second.sid} ${first.sid} FN/windows-file SI0 TR${"A".repeat(39)} TOWinSearch${round}`;
          second.socket.write(result + "\n");
          assert.equal(await first.until(`DRES ${second.sid}`), result);
          const offer = `DCTM ${first.sid} ${second.sid} ADC/1.0 1515 WinTransfer${round}`;
          first.socket.write(offer + "\n");
          assert.equal(await second.until(`DCTM ${first.sid}`), offer);
          const routed = count / 2 + 1;
          const snapshot = await status(2, routed);
          assert.equal(snapshot.dashboard?.search_queries, String(routed));
          assert.equal(snapshot.search?.statistics.result_queued, routed);
          const sampleUptimeMs = snapshot.observation?.uptime_ms;
          assert.ok(sampleUptimeMs !== undefined);
          assert.ok(BigInt(sampleUptimeMs) / 1000n <= BigInt(snapshot.server.uptime_seconds));
          assert.equal(snapshot.dashboard?.transfers_ctm, String(routed));
          const directory = await users(2);
          const expected = new Map([["WinUser0", first.sid], ["WinUser1", second.sid]]);
          for (const user of directory.users) {
            assert.equal(user.sid, expected.get(user.nickname));
            assert.equal(user.transport, tls ? "adcs" : "adc");
            assert.equal(user.role, "guest");
          }
          const nativeUsers = execFileSync(executable, ["--users", tokenFile], { encoding: "utf8", timeout: 5000 });
          for (const row of JSON.parse(nativeUsers).users) {
            assert.deepEqual(Object.keys(row).sort(), ["nickname", "private_muted", "public_muted", "role", "session", "sid", "transport"]);
          }
          count += 2;
          assert.equal(snapshot.users.successful_logins, count);
          if (tls) assert.equal(snapshot.network.adcs_handshakes, count - 4);
        } finally {
          const closed = [first, second].map(({ socket }) => once(socket, "close"));
          first.socket.end();
          second.socket.end();
          await Promise.all(closed);
        }
        await status(0);
        await users(0);
      }
    }
    const chat = (await status(0)).chat;
    assert.deepEqual(chat, {
      received: 16, public_dispatches: 8, private_dispatches: 8, rejected: 0, flood_limited: 0, errors: 0,
      queued: 28, unavailable: 0, refused: 0,
    });
    await reloadTls(executable, directory, listener, config.adcs_port);
    await rotateApiToken(executable, directory);
    console.log("ADC + ADCS login, chat, search, transfer, TLS reload, status and users passed");
  } finally {
    api.closeAllConnections();
    api.close();
  }
}
