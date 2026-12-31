import assert from "node:assert/strict";
import { once } from "node:events";
import type { IncomingMessage } from "node:http";
import { PassThrough } from "node:stream";
import { test } from "node:test";
import { isJsonContentType } from "../src/lib/json-content-type.ts";
import { readPrivateApiJson } from "../server/private-api-json.ts";

test("private API adapters accept only one JSON media type with optional UTF-8", () => {
  for (const valid of ["application/json", "Application/JSON", "application/json; charset=utf-8",
    'application/json; charset="UTF-8"', "application/json ; charset = UTF-8 "]) {
    assert.equal(isJsonContentType(valid), true, valid);
  }
  for (const invalid of [undefined, null, [], "application/json-attacker", "application/jsonp", "text/html", "application/json, text/plain",
    "application/json; charset=latin1", "text/json", "application/json; boundary=x", "application/json\r\n ; charset=utf-8"]) {
    assert.equal(isJsonContentType(invalid), false, String(invalid));
  }
});

test("the private API reader erases received buffers before settling", async () => {
  for (const result of ["success", "invalid", "partial", "oversized"] as const) {
    const stream = new PassThrough();
    const response = Object.assign(stream, {
      headersDistinct: { "content-type": ["application/json"] },
      complete: result !== "partial",
    }) as unknown as IncomingMessage;
    const body = Buffer.from('{"sample":"');
    const tail = Buffer.from(result === "invalid" ? 'invalid' : 'fixture"}');
    const maxBytes = result === "oversized" ? body.length + tail.length - 1 : 100;
    const read = readPrivateApiJson(response, maxBytes);
    const checked = result === "success" ? read.then(value => assert.deepEqual(value, { sample: "fixture" })) :
      assert.rejects(read, result === "partial" ? /fixture interrupted/ : /invalid_api_response/);
    stream.write(body);
    if (result === "partial") stream.destroy(Error("fixture interrupted"));
    else stream.end(tail);
    await checked;
    assert.ok(body.every(byte => byte === 0), result);
    if (result !== "partial") assert.ok(tail.every(byte => byte === 0), result);
  }
});

test("the private API reader rejects bad headers before the body and erases arriving bytes", async () => {
  for (const headersDistinct of [
    { "content-type": ["text/plain"] },
    { "content-type": ["application/json", "text/plain"] },
    { "content-type": ["application/json"], "content-length": ["101"] },
  ]) {
    const stream = new PassThrough();
    const response = Object.assign(stream, { headersDistinct }) as unknown as IncomingMessage;
    await assert.rejects(readPrivateApiJson(response, 100), /invalid_api_response/);
    const body = Buffer.from('{"sample":"private fixture"}');
    const ended = once(stream, "end");
    stream.end(body);
    await ended;
    assert.ok(body.every(byte => byte === 0));
  }
});
