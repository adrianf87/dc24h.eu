import assert from "node:assert/strict";
import { test } from "node:test";
import { parseWindowsStatus, MAX_WINDOWS_STATUS_BYTES } from "../server/windows-status.ts";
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
