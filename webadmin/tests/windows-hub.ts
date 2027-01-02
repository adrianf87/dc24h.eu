import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { readFileSync, writeFileSync } from "node:fs";
import { connect, type Socket } from "node:net";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { setTimeout as pause } from "node:timers/promises";
import { connect as secureConnect } from "node:tls";
import { WEBADMIN_VERSION, parseSnapshot } from "../src/lib/status.ts";
import { exercise } from "./windows-hub-exercise.ts";
import { expectSocketClose, host, login } from "./windows-hub-client.ts";
export { expectSocketClose, login } from "./windows-hub-client.ts";
export { exercise } from "./windows-hub-exercise.ts";

export async function windowsIntegration(executable: string, directory: string) {
  const config = join(directory, "config.json");
  const child = spawn(executable, ["--stop-on-stdin", "--config", config], { stdio: ["pipe", "pipe", "inherit"] });
  const exit = once(child, "exit");
  const watchdog = setTimeout(() => child.kill(), 60000);
  try {
    const lines = createInterface({ input: child.stdout });
    const [ready] = await Promise.race([once(lines, "line"), exit]);
    assert.equal(ready, "dc24h.eu " + WEBADMIN_VERSION + " ready");
    await exercise(executable, directory);
    const settings = JSON.parse(readFileSync(config, "utf8"));
    const pending = connect(settings.adcs_port, settings.address ?? host);
    await once(pending, "connect");
    const closed = expectSocketClose(pending);
    await pause(100);
    child.stdin.end("stop\n");
    const [[code]] = await Promise.all([exit, closed]);
    assert.equal(code, 0);
    if (!settings.address && !settings.database) {
      await multipleListeners(executable, directory);
      await transportDiagnostics(executable, directory);
    }
  } finally {
    clearTimeout(watchdog);
    if (child.exitCode === null) child.kill();
  }
}

async function transportDiagnostics(executable: string, directory: string) {
  const ini = join(directory, "transport.ini");
  const eventsFile = join(directory, "transport-logs", "connections.jsonl");
  writeFileSync(ini, `[network]
listen = 127.0.0.1:16127
adcs_listen = 127.0.0.1:16128
[tls]
certificate = server.pem
private_key = server.key
[security]
tls_handshake_timeout = 1
partial_frame_timeout = 1
[logging]
connection_json_file = transport-logs/connections.jsonl
[api]
enabled = on
token_file = api.token
`);
  const hub = spawn(executable, ["--config", ini, "--stop-on-stdin"], { stdio: ["pipe", "pipe", "inherit"] });
  const exit = once(hub, "exit");
  const watchdog = setTimeout(() => hub.kill(), 20000);
  const clients: Socket[] = [];
  try {
    const lines = createInterface({ input: hub.stdout });
    const [ready] = await Promise.race([once(lines, "line"), exit]);
    assert.equal(ready, "dc24h.eu " + WEBADMIN_VERSION + " ready");
    const stalled = connect(16128, host);
    clients.push(stalled);
    await expectSocketClose(stalled);

    const input = "\nmalformed-test-frame\nHSUP ADBASE";
    const receivedBytes = Buffer.byteLength(input);
    const sentBytes = { ADC: 0, ADCS: 0 };
    for (const secure of [false, true]) {
      const socket = secure
        ? secureConnect({ host, port: 16128, ca: readFileSync(join(directory, "server.pem")), servername: "localhost" })
        : connect(16127, host);
      clients.push(socket);
      const closed = expectSocketClose(socket);
      let output = "";
      let receivedFin = false;
      socket.once("end", () => { receivedFin = true; });
      socket.setEncoding("utf8").on("data", data => { output += data; });
      await once(socket, secure ? "secureConnect" : "connect");
      socket.write(input);
      await closed;
      assert.match(output, /(?:^|\n)ISTA 240 /);
      if (!secure) assert(receivedFin, "ADC terminal output was followed by a reset");
      sentBytes[secure ? "ADCS" : "ADC"] = Buffer.byteLength(output);
    }

    const status = () => parseSnapshot(JSON.parse(execFileSync(executable,
      ["--status", join(directory, "api.token")], { encoding: "utf8", timeout: 5000 })));
    async function waitForClosed(count: number) {
      let snapshot = status();
      for (let attempt = 0; snapshot.network.closed_connections !== count && attempt < 30; ++attempt) {
        await pause(100);
        snapshot = status();
      }
      assert.equal(snapshot.network.closed_connections, count);
      return snapshot;
    }
    const sample = await waitForClosed(3);
    assert.equal(sample.network.accepted_connections, 3);
    assert.equal(sample.network.active_connections, 0);
    assert.equal(sample.network.received_bytes, receivedBytes * 2);
    assert.equal(sample.network.sent_bytes, sentBytes.ADC + sentBytes.ADCS);
    assert.equal(sample.users.successful_logins, 0);

    const halfOpen = connect({ host, port: 16127, allowHalfOpen: true });
    clients.push(halfOpen);
    await once(halfOpen, "connect");
    const fin = once(halfOpen, "end", { signal: AbortSignal.timeout(6000) });
    halfOpen.resume();
    halfOpen.write(input);
    await fin;
    assert.equal(status().user_capacity?.sessions.reserved, 1);
    assert.equal((await waitForClosed(4)).user_capacity?.sessions.reserved, 0);
    halfOpen.destroy();

    hub.stdin.end("stop\n");
    const [code] = await exit;
    assert.equal(code, 0);
    const raw = readFileSync(eventsFile, "utf8");
    assert(!raw.includes("malformed-test-frame"));
    const events = raw.trim().split("\n").map(line => JSON.parse(line));
    const listeners = events.filter(record => record.event === "listener_ready");
    assert.deepEqual(listeners.map(record => [record.category, record.transport, record.local_endpoint]), [
      ["hub", "ADC", "127.0.0.1:16127"],
      ["hub", "ADCS", "127.0.0.1:16128"],
    ]);
    const timeout = events.find(record => record.event === "handshake_timeout");
    assert.equal(timeout?.tls_timeout_stage, "no_tls_bytes_read");
    assert.equal(timeout?.transport, "ADCS");
    for (const transport of ["ADC", "ADCS"] as const) {
      const terminal = events.find(record => record.event === "partial_frame_timeout" && record.transport === transport);
      assert.equal(terminal?.terminal_cause, "partial_frame_timeout");
      assert.equal(terminal.adc_status, 240);
      assert.ok(terminal.peer_port > 0);
      assert.match(terminal.local_endpoint, /^127\.0\.0\.1:1612[78]$/);
      assert.equal(terminal.received_bytes, receivedBytes);
      assert.equal(terminal.sent_bytes, sentBytes[transport]);
      assert.ok(terminal.sent_frames > 0);
      assert.equal(terminal.keepalives, 1);
      assert.ok(terminal.invalid_frames >= 1);
      if (transport === "ADCS") {
        assert.ok(terminal.tls_version && terminal.tls_cipher);
        assert.ok(terminal.tls_handshake_calls > 0);
        assert.ok(terminal.transport_received_bytes > terminal.received_bytes);
        assert.equal(terminal.tls_close_notify_sent, true);
        assert.equal(terminal.tls_close_notify_received, true);
      }
    }
    console.log("Windows terminal ADC output, reciprocal TLS shutdown and transport diagnostics passed");
  } finally {
    clearTimeout(watchdog);
    for (const socket of clients) socket.destroy();
    if (hub.exitCode === null) hub.kill();
  }
}

async function multipleListeners(executable: string, directory: string) {
  const config = join(directory, "multiple.json");
  const port = 16127;
  writeFileSync(join(directory, "multiple.ini"), `[hub]
name = Windows policy
[network]
listen = 127.0.0.1:${port}
listen = [::1]:${port}
idle_timeout = 0
[search]
guest_queries = off
`);
  writeFileSync(config, JSON.stringify({ protocol_file: "multiple.ini", api_token_file: "api.token" }));
  assert.equal(execFileSync(executable, ["--config", config, "--check-config"], { encoding: "utf8", timeout: 5000 }).trim(),
    "Configuration OK");
  const hub = spawn(executable, ["--config", config, "--stop-on-stdin"], { stdio: ["pipe", "pipe", "inherit"] });
  const exit = once(hub, "exit");
  const watchdog = setTimeout(() => hub.kill(), 20000);
  const clients: Socket[] = [];
  try {
    const lines = createInterface({ input: hub.stdout });
    const [ready] = await Promise.race([once(lines, "line"), exit]);
    assert.equal(ready, "dc24h.eu " + WEBADMIN_VERSION + " ready");
    const ipv4 = await login("127.0.0.1", port, null, 0);
    clients.push(ipv4.socket);
    const ipv6 = await login("::1", port, null, 1);
    clients.push(ipv6.socket);
    await ipv4.until("BINF " + ipv6.sid);
    const snapshot = parseSnapshot(JSON.parse(execFileSync(executable, ["--status", join(directory, "api.token")], {
      encoding: "utf8", timeout: 5000,
    })));
    assert.equal(snapshot.server.hub_name, "Windows policy");
    assert.equal(snapshot.search?.configuration.guest_queries, false);

    const conflict = join(directory, "listener-conflict.ini");
    const logName = `listener-conflict-${randomUUID()}.jsonl`;
    writeFileSync(conflict, `[network]
listen = 127.0.0.1:0
listen = [::1]:${port}
[logging]
connection_json_file = transport-logs/${logName}
`);
    const refused = spawnSync(executable, ["--config", conflict], { encoding: "utf8", timeout: 5000 });
    assert.ifError(refused.error);
    assert.equal(refused.status, 1);
    const bindFailure = refused.stderr.match(/bind TCP listener ADC \[::1\]:16127 \(Winsock ([1-9]\d*)\)/);
    assert.ok(bindFailure, refused.stderr);
    const failureEvents = readFileSync(join(directory, "transport-logs", logName), "utf8")
      .trim().split("\n").map(line => JSON.parse(line));
    const failed = failureEvents.find(record => record.event === "listener_failed");
    assert.equal(failed?.category, "hub");
    assert.equal(failed?.operation, "bind TCP listener");
    assert.equal(failed?.transport, "ADC");
    assert.equal(failed?.local_endpoint, `[::1]:${port}`);
    assert.equal(failed.socket_error, Number(bindFailure[1]));
    assert.ok(failureEvents.every(record => record.event !== "listener_ready"));

    hub.stdin.end("stop\n");
    const [code] = await exit;
    assert.equal(code, 0);
  } finally {
    clearTimeout(watchdog);
    for (const socket of clients) socket.destroy();
    if (hub.exitCode === null) hub.kill();
  }
}
