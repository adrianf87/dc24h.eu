import assert from "node:assert/strict";
import { test } from "node:test";
import { execFileSync } from "node:child_process";
import { remoteAuditEvents, remoteAuditRecord } from "../server/remote-audit.ts";
import type { RemoteEvent } from "../server/remote-gateway.ts";
import { initializeRemoteAuditStore, openRemoteAuditStore } from "../server/remote-audit-store.ts";
import { archiveStoppedRemoteAudit, openPinnedAuditSource } from "../server/remote-audit-archive.ts";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

test("all fixed gateway audit events serialize as bounded, nonidentifying JSON lines", () => {
  assert.equal(remoteAuditEvents.length, 20);
  assert.equal(new Set(remoteAuditEvents).size, remoteAuditEvents.length);
  assert.ok(remoteAuditEvents.includes("rate_limited"));
  for (const event of remoteAuditEvents) {
    const line = remoteAuditRecord(event, 1_700_000_000_000);
    assert.ok(line.endsWith("\n") && line.length < 150);
    assert.deepEqual(JSON.parse(line), {
      schema: 1, component: "remote-gateway", event, at: "2023-11-14T22:13:20.000Z",
    });
    for (const forbidden of ["password", "actor_id", "otp", "cookie", "grant", "remote_addr", "csrf"])
      assert.ok(!line.includes(forbidden), forbidden);
  }
});

test("invalid event or clock values are refused, not interpolated into journal output", () => {
  for (const item of ["login_ok\npassword=secret", "otp=123456", "unaudited_success", ""]) {
    assert.throws(() => remoteAuditRecord(item as RemoteEvent, Date.now()), /Invalid local audit event/);
  }
  for (const item of [-1, NaN, Infinity, 1.5, Date.UTC(10_000, 0, 1), Number.MAX_SAFE_INTEGER]) {
    assert.throws(() => remoteAuditRecord("login_refused", item), /Invalid local audit event/);
  }
  assert.equal(JSON.parse(remoteAuditRecord("login_ok", Date.UTC(10_000, 0, 1) - 1)).at,
    "9999-12-31T23:59:59.999Z");
});

test("durable gateway audit persists a sequential privacy-limited hash chain across restart", () => {
  const dir = mkdtempSync(join(tmpdir(), "dc24h-audit-"));
  const path = join(dir, "gateway.jsonl");
  try {
    initializeRemoteAuditStore(path);
    const first = openRemoteAuditStore(path);
    first.append("login_refused", 1_700_000_000_000);
    first.append("mfa_ok", 1_700_000_000_001);
    assert.deepEqual(first.health(), { healthy: true, dropped: 0, sequence: 2 });
    first.close();
    const second = openRemoteAuditStore(path);
    second.append("login_ok", 1_700_000_000_002);
    second.close();
    const lines = readFileSync(path, "utf8").trim().split("\n");
    assert.equal(lines.length, 3);
    const rows = lines.map(line => JSON.parse(line));
    assert.deepEqual(rows.map(r => r.sequence), [1, 2, 3]);
    assert.equal(rows[0].previous, "0".repeat(64));
    assert.equal(rows[2].previous, rows[1].digest);
    for (const name of ["password", "actor", "otp", "cookie", "ip", "csrf", "token"])
      assert.ok(!readFileSync(path, "utf8").includes('"' + name + '"'), name);
    // Modifying one record cannot be interpreted as a valid new history.
    writeFileSync(path, readFileSync(path, "utf8").replace('"mfa_ok"', '"logout"'), { mode: 0o600 });
    assert.throws(() => openRemoteAuditStore(path), /Invalid audit record/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("restored audit rows retain their field order and whitespace through append and archival", () => {
  const dir = mkdtempSync(join(tmpdir(), "dc24h-audit-restored-"));
  const source = join(dir, "audit.jsonl"), archive = join(dir, "archive.jsonl");
  try {
    initializeRemoteAuditStore(source);
    const writer = openRemoteAuditStore(source);
    try { writer.append("login_ok", 1_700_000_000_000); }
    finally { writer.close(); }
    const row: Record<string, unknown> = JSON.parse(readFileSync(source, "utf8"));
    const reordered = Object.fromEntries(Object.keys(row).sort().map(key => [key, row[key]]));
    const restored = "\t" + JSON.stringify(reordered, null, 2).replaceAll("\n", " ") + "\r\n";
    writeFileSync(source, restored);

    const reopened = openRemoteAuditStore(source);
    try {
      assert.equal(reopened.verify(), true);
      reopened.append("logout", 1_700_000_000_001);
      assert.equal(reopened.verify(), true);
      assert.equal(reopened.health().sequence, 2);
    } finally { reopened.close(); }
    const retained = readFileSync(source, "utf8");
    assert.ok(retained.startsWith(restored));
    archiveStoppedRemoteAudit(source, archive, "OWNER_STOPPED_WRITER_ACK");
    assert.equal(readFileSync(archive, "utf8"), retained);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("startup and archival refuse malformed audit bytes with a fixed error", () => {
  const dir = mkdtempSync(join(tmpdir(), "dc24h-audit-encoding-"));
  const source = join(dir, "audit.jsonl"), archive = join(dir, "archive.jsonl");
  try {
    initializeRemoteAuditStore(source);
    const writer = openRemoteAuditStore(source);
    writer.append("login_ok", 1_700_000_000_000);
    writer.close();
    const row = readFileSync(source, "utf8");
    const marker = "audit_test_marker";
    const malformedRows = [
      `{"event":${marker}}\n`,
      row.replace('"event":', `"event":"${marker}","event":`),
      row.replace('"event":', `"extra":"${marker}","event":`),
      row.replace('"login_ok"', '"login_\\u006fk"'),
    ];
    const fixedError = (error: unknown) => {
      assert.ok(error instanceof Error);
      assert.match(error.message, /^Invalid audit record/);
      assert.ok(!String(error).includes(marker));
      return true;
    };
    for (const malformed of malformedRows) {
      writeFileSync(source, malformed);
      assert.throws(() => openRemoteAuditStore(source), fixedError);
      assert.throws(() => archiveStoppedRemoteAudit(source, archive, "OWNER_STOPPED_WRITER_ACK"), fixedError);
      assert.throws(() => readFileSync(archive), /ENOENT/);
      assert.equal(readFileSync(source, "utf8"), malformed);
    }
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("audit files refuse unsafe permissions, incomplete entries and path replacement; loss is reported", () => {
  const dir = mkdtempSync(join(tmpdir(), "dc24h-audit-sec-"));
  const path = join(dir, "audit.jsonl"), alias = join(dir, "alias.jsonl");
  try {
    initializeRemoteAuditStore(path);
    const store = openRemoteAuditStore(path);
    store.append("login_refused", 1_700_000_000_000);
    renameSync(path, alias);
    writeFileSync(path, "", { mode: 0o600 });
    assert.throws(() => store.append("login_ok", 1_700_000_000_001), /rotated, corrupted or full/);
    assert.deepEqual(store.health(), { healthy: false, dropped: 1, sequence: 1 });
    assert.throws(() => store.append("login_ok", 1_700_000_000_002), /unavailable/);
    store.close();
    rmSync(path);
    chmodSync(alias, 0o644);
    assert.throws(() => openRemoteAuditStore(alias), /Unsafe or full/);
    chmodSync(alias, 0o600);
    symlinkSync(alias, path);
    assert.throws(() => openRemoteAuditStore(path));
    rmSync(path);
    writeFileSync(path, '{"schema":1}', { mode: 0o600 });
    assert.throws(() => openRemoteAuditStore(path), /Truncated audit record/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("periodic audit verification detects same-size in-place rewrites while idle", () => {
  const dir = mkdtempSync(join(tmpdir(), "dc24h-audit-verify-"));
  const path = join(dir, "audit.jsonl");
  try {
    initializeRemoteAuditStore(path);
    const audit = openRemoteAuditStore(path);
    audit.append("login_refused", 1_700_000_000_000);
    assert.equal(audit.verify(), true);
    const original = readFileSync(path, "utf8");
    // Preserve exact file length to defeat inode/size-only checks.
    const equalLength = original.replace('"login_refused"', '"route_refused"');
    assert.equal(equalLength.length, original.length);
    writeFileSync(path, equalLength, { flag: "r+" });
    assert.equal(audit.verify(), false);
    assert.deepEqual(audit.health(), { healthy: false, dropped: 1, sequence: 1 });
    assert.throws(() => audit.append("login_ok", 1_700_000_000_001), /unavailable/);
    audit.close();
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("missing audit chain never silently resets on restart", () => {
  const dir = mkdtempSync(join(tmpdir(), "dc24h-audit-missing-"));
  const path = join(dir, "audit.jsonl");
  try {
    assert.throws(() => openRemoteAuditStore(path), /ENOENT/);
    initializeRemoteAuditStore(path);
    const store = openRemoteAuditStore(path);
    store.append("login_refused", 1_700_000_000_000);
    store.close();
    const retained = readFileSync(path, "utf8");
    assert.throws(() => initializeRemoteAuditStore(path), /EEXIST/);
    assert.equal(readFileSync(path, "utf8"), retained);
    rmSync(path);
    assert.throws(() => openRemoteAuditStore(path), /ENOENT/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("pre-capacity warning precedes exact write refusal and never resets the audit chain", () => {
  const dir = mkdtempSync(join(tmpdir(), "dc24h-audit-limit-"));
  const path = join(dir, "audit.jsonl");
  try {
    initializeRemoteAuditStore(path);
    const store = openRemoteAuditStore(path, 1024);
    let count = 0;
    while (!store.capacity().near_limit && count < 10) {
      store.append("login_refused", 1_700_000_000_000 + count++);
    }
    assert.equal(store.capacity().limit_bytes, 1024);
    assert.equal(store.capacity().near_limit, true, "alert is due before hard cap");
    assert.equal(store.health().healthy, true);
    let before = readFileSync(path);
    assert.ok(before.length < 1024);
    let refused = false;
    for (let n = 0; n < 10; n++) {
      try {
        store.append("login_refused", 1_700_000_001_000 + count);
        count++;
        before = readFileSync(path);
      } catch (error) {
        assert.match(String(error), /rotated, corrupted or full/);
        refused = true;
        break;
      }
    }
    assert.equal(refused, true);
    assert.equal(store.health().healthy, false, "write failure locks the audit writer");
    assert.deepEqual(readFileSync(path), before, "a refused write cannot truncate the original chain");
    store.close();
    const recovery = openRemoteAuditStore(path, 1024);
    assert.equal(recovery.verify(), true);
    assert.equal(recovery.health().sequence, count);
    recovery.close();
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("Owner-approved stopped-writer archive preserves every original byte and refuses reuse", () => {
  const dir = mkdtempSync(join(tmpdir(), "dc24h-audit-archive-"));
  const path = join(dir, "audit.jsonl"), destination = join(dir, "audit-preserved.jsonl");
  try {
    initializeRemoteAuditStore(path);
    const writer = openRemoteAuditStore(path);
    writer.append("login_refused", 1_700_000_000_000);
    writer.append("rate_limited", 1_700_000_000_001);
    writer.close(); // The real operator must stop systemd before calling the archive CLI.
    const original = readFileSync(path);
    assert.throws(() => archiveStoppedRemoteAudit(path, destination, ""), /acknowledgment/);
    const receipt = archiveStoppedRemoteAudit(path, destination, "OWNER_STOPPED_WRITER_ACK");
    assert.deepEqual(receipt, { schema: 1, bytes_preserved: original.length, source_retained: true });
    assert.deepEqual(readFileSync(path), original);
    assert.deepEqual(readFileSync(destination), original);
    assert.throws(() => archiveStoppedRemoteAudit(path, destination, "OWNER_STOPPED_WRITER_ACK"), /already exists/);
    const restarted = openRemoteAuditStore(path);
    assert.equal(restarted.verify(), true);
    assert.equal(restarted.health().sequence, 2);
    restarted.close();
    writeFileSync(path, readFileSync(path, "utf8").replace('"rate_limited"', '"route_refused"'));
    assert.throws(() => archiveStoppedRemoteAudit(path, join(dir, "bad.jsonl"), "OWNER_STOPPED_WRITER_ACK"));
    assert.deepEqual(readFileSync(destination), original, "a bad source must not alter a prior archive");
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("offline archival source stays pinned across identical-content path swaps", () => {
  const dir = mkdtempSync(join(tmpdir(), "dc24h-audit-archive-generation-"));
  const path = join(dir, "audit.jsonl"), moved = join(dir, "previous.jsonl");
  try {
    initializeRemoteAuditStore(path);
    const writer = openRemoteAuditStore(path);
    writer.append("login_refused", 1_700_000_000_000);
    writer.close();
    const pinned = openPinnedAuditSource(path);
    try {
      const original = pinned.read();
      renameSync(path, moved);
      writeFileSync(path, original, { mode: 0o600 });
      assert.throws(() => pinned.read(), /path replaced/,
        "matching audit bytes under a new inode cannot pass the stopped-writer generation check");
      assert.deepEqual(readFileSync(moved), original);
    } finally { pinned.close(); }
    const alias = join(dir, "alias.jsonl");
    symlinkSync(path, alias);
    assert.throws(() => openPinnedAuditSource(alias), /ELOOP/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("offline audit archiving rejects symlink ancestors and a FIFO source without blocking", () => {
  const root = mkdtempSync(join(tmpdir(), "dc24h-audit-private-path-"));
  try {
    const owner = join(root, "owner"), nested = join(owner, "audits");
    mkdirSync(owner, { mode: 0o700 }); mkdirSync(nested, { mode: 0o700 });
    const source = join(nested, "audit.jsonl"), archive = join(nested, "archive.jsonl");
    initializeRemoteAuditStore(source);
    const writer = openRemoteAuditStore(source);
    writer.append("login_refused", 1_700_000_000_000); writer.close();
    const original = readFileSync(source);
    symlinkSync(owner, join(root, "alias"));
    const aliasedSource = join(root, "alias", "audits", "audit.jsonl");
    assert.throws(() => openPinnedAuditSource(aliasedSource), /Symlink/);
    assert.throws(() => archiveStoppedRemoteAudit(aliasedSource, archive, "OWNER_STOPPED_WRITER_ACK"), /Symlink/);
    assert.throws(() => archiveStoppedRemoteAudit(source,
      join(root, "alias", "audits", "archive.jsonl"), "OWNER_STOPPED_WRITER_ACK"), /Symlink/);
    assert.deepEqual(readFileSync(source), original);
    assert.throws(() => readFileSync(archive), /ENOENT/);

    const fifo = join(nested, "fifo.jsonl");
    execFileSync("mkfifo", [fifo]);
    assert.throws(() => openPinnedAuditSource(fifo), /unsafe/,
      "a nonblocking open must reject special files without hanging recovery");
  } finally { rmSync(root, { recursive: true, force: true }); }
});
