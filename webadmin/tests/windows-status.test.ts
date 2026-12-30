import assert from "node:assert/strict";
import { test } from "node:test";
import { parseWindowsStatus, parseWindowsUsers, MAX_WINDOWS_STATUS_BYTES, MAX_WINDOWS_USERS_BYTES } from "../server/windows-status.ts";
import { UnsupportedStatusContract } from "../src/lib/status.ts";
import { snapshot } from "./fixtures.ts";

test("Windows bridge accepts exact body limit with LF or CRLF and rejects truncated or oversized output", () => {
  const body = JSON.stringify(snapshot).padEnd(MAX_WINDOWS_STATUS_BYTES - 2, " ");
  for (const ending of ["\n", "\r\n"]) {
    assert.deepEqual(parseWindowsStatus(Buffer.from(body + ending)), snapshot);
    assert.throws(() => parseWindowsStatus(Buffer.from(body + " " + ending)));
  }
  assert.throws(() => parseWindowsStatus(Buffer.from(JSON.stringify(snapshot))));
});

test("Windows status rejects malformed UTF-8 rather than substituting replacement characters", () => {
  const body = JSON.stringify({ ...snapshot, server: { ...snapshot.server, hub_name: "UTF8_MARKER" } });
  const [before, after] = body.split("UTF8_MARKER");
  assert.throws(() => parseWindowsStatus(Buffer.concat([Buffer.from(before), Buffer.from([0xff]), Buffer.from(after + "\n")])));
  assert.throws(() => parseWindowsStatus(Buffer.from(JSON.stringify({ ...snapshot, api_version: "v2" }) + "\n")), UnsupportedStatusContract);
});

test("Windows adapter accepts a fresh native sample ahead of the coarser Node clock", t => {
  const received = 1_798_000_000_000;
  t.mock.method(Date, "now", () => received);
  const status = (ahead: number) => parseWindowsStatus(Buffer.from(JSON.stringify({
    ...snapshot, observation: { schema: 1, observed_unix_ms: received + ahead },
  }) + "\r\n"));
  assert.deepEqual(status(15).observation, { schema: 1, observed_unix_ms: received + 15, source_age_ms: 0 });
  assert.throws(() => status(101), /Invalid C\+\+ observation age/);
});

test("Windows users applies its own wire limit and returns only the read-only directory fields", () => {
  const user = { session: "12", sid: "ABCD", nickname: "Łukasz", transport: "adcs", role: "guest",
    public_muted: false, private_muted: true };
  const expected = { schema: 1, truncated: false, users: [user] };
  const json = Buffer.from(JSON.stringify({ ...expected, moderation_instance: "a".repeat(32),
    users: [{ ...user, ip: "192.0.2.5", account_id: 47 }] }));
  const body = Buffer.concat([json, Buffer.alloc(MAX_WINDOWS_USERS_BYTES - 2 - json.length, " ")]);
  assert.deepEqual(parseWindowsUsers(Buffer.concat([body, Buffer.from("\r\n")])), expected);
  assert.ok(body.length > MAX_WINDOWS_STATUS_BYTES);
  assert.throws(() => parseWindowsUsers(Buffer.concat([body, Buffer.from(" \r\n")])));
  assert.throws(() => parseWindowsUsers(body));
  assert.throws(() => parseWindowsUsers(Buffer.from(JSON.stringify({ ...expected, users: [user, user] }) + "\n")));
});
