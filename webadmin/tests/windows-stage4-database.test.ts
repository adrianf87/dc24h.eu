import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { nativeMigrationHistory, windowsStage4DatabaseInput } from "../server/windows-stage4-database.ts";

const config = {
  database: "dc24h", admin: { user: "root", password: "privileged-disposable-connection" },
  authority: { user: "dc24h_stage4_auth", password: "test-native-authority-credential" },
  gateway: { user: "dc24h_stage4_production", password: "test-specific-gateway-credential" },
};

test("Windows Stage IV database input selects distinct local SQL identities and a bounded database endpoint", () => {
  assert.deepEqual(windowsStage4DatabaseInput(config), { ...config, port: 3306 });
  assert.equal(windowsStage4DatabaseInput({ ...config, port: 3310 }).port, 3310);
  const hub = { user: "dc24h_hub", password: "fixture-distinct-hub-credential" };
  assert.deepEqual(windowsStage4DatabaseInput({ ...config, hub }).hub, hub);
  for (const value of [
    { ...config, host: "192.0.2.1" }, { ...config, port: "3306" }, { ...config, database: "mysql" },
    { ...config, database: "a`" }, { ...config, admin: { ...config.admin, user: "root@localhost" } },
    { ...config, authority: config.admin }, { ...config, authority: { ...config.authority, password: config.admin.password } },
    { ...config, gateway: { ...config.gateway, user: "interactive" } },
    { ...config, hub: config.authority }, { ...config, hub: { ...hub, password: config.admin.password } },
    { ...config, hub: null },
    { ...config, gateway: { ...config.gateway, password: "example123" } },
    { ...config, gateway: { ...config.gateway, password: config.gateway.password + "\u0000" } },
    [config], null,
  ]) assert.throws(() => windowsStage4DatabaseInput(value), /^Error: Invalid Stage IV database provisioning input$/);
});

test("Windows verifies exact native catalog bytes including multi-statement migration framing", () => {
  const root = new URL("../../", import.meta.url);
  const history = nativeMigrationHistory(fileURLToPath(root));
  assert.equal(history.length, 15);
  const manifest = JSON.parse(readFileSync(new URL("database/migrations/manifest.json", root), "utf8"));
  const inputs = manifest.migrations[13].files.map((file: string) => {
    const sql = readFileSync(new URL("database/migrations/" + file, root));
    return Buffer.concat([Buffer.from(`${sql.length}:`), sql]);
  });
  assert.deepEqual(history[13], { version: 14, name: "separate_live_kick_audit",
    checksum: createHash("sha256").update(Buffer.concat(inputs)).digest("hex") });
});

test("Windows Stage IV database command refuses extra arguments, malformed UTF-8 and oversized stdin without echoing input", () => {
  const program = fileURLToPath(new URL("../server/windows-stage4-database.ts", import.meta.url));
  for (const [args, input] of [
    [[program, config.admin.password], JSON.stringify(config)],
    [[program], Buffer.from([0xff])],
    [[program], JSON.stringify(config).padEnd(8193, " ")],
  ] as const) {
    const result = spawnSync(process.execPath, ["--import", "tsx", ...args], { input, encoding: "utf8", timeout: 5000 });
    assert.equal(result.status, 1);
    assert.equal(result.stdout, "");
    assert.equal(result.stderr.trim(), "Invalid Stage IV database provisioning input");
  }
});
