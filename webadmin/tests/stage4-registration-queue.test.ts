import assert from "node:assert/strict";
import type { IncomingMessage, ServerResponse } from "node:http";
import { Readable } from "node:stream";
import { setImmediate } from "node:timers/promises";
import test from "node:test";
import type { PublicBackend } from "../server/public-backend.ts";
import { databasePublicGateway } from "../server/public-gateway.ts";
import type { Stage4Store } from "../server/stage4-store.ts";
import { createStage4PendingWork } from "../server/stage4-pending-work.ts";

function checkpoint() {
  let release!: () => void;
  const ready = new Promise<void>(resolve => { release = resolve; });
  return { ready, release };
}

test("Stage IV reserves registration capacity until preparation and mail delivery finish", { timeout: 5000 }, async () => {
  const started = checkpoint();
  const prepare = checkpoint();
  const delivery = checkpoint();
  let preparations = 0;
  let sends = 0;
  let deliveriesRecorded = 0;
  const work = createStage4PendingWork();
  const csrf = "b".repeat(64);
  const verifier = "fixture verifier";
  const origin = "https://stage4.example.test";
  const gateway = databasePublicGateway({
    origin,
    trackDelivery: work.track,
    db: {
      allowed: async () => true,
      csrf: () => csrf,
      isCsrf: (_scope: string, _token: string, value: unknown) => value === csrf,
      beginRegistration: async () => ({ ticket: "c".repeat(64), code: "12345678", expires: Date.now() + 300_000 }),
      delivery: async () => { ++deliveriesRecorded; return true; },
    } as unknown as Stage4Store,
    backend: {
      prepare: async (name: string) => {
        ++preparations;
        if (preparations === 4) started.release();
        await prepare.ready;
        if (name === "FixtureUnavailable") throw Error("verifier unavailable");
        if (name === "FixtureDuplicate") return null;
        return verifier;
      },
    } as unknown as PublicBackend,
    sendCode: async () => {
      ++sends;
      await delivery.ready;
      return true;
    },
    sendResetLink: async () => false,
  });

  async function call(endpoint: string, data?: object, cookie?: string) {
    const bytes = data ? Buffer.from(JSON.stringify(data)) : null;
    const req = Object.assign(Readable.from(bytes ? [bytes] : []), {
      method: bytes ? "POST" : "GET",
      url: "/stage4/v1/" + endpoint,
      socket: { remoteAddress: "127.0.0.1" },
      headers: { host: "127.0.0.1:4278", origin, "x-dc24h-stage4-ip": "192.0.2.10",
        ...(bytes ? { "content-type": "application/json", "content-length": String(bytes.length),
          cookie, "x-dc24h-stage4-csrf": csrf } : {}) },
    }) as unknown as IncomingMessage;
    let status = 0;
    let setCookie = "";
    const res = {
      writeHead: (code: number, headers: Record<string, string | string[]>) => {
        status = code;
        const cookies = headers["Set-Cookie"];
        if (Array.isArray(cookies)) setCookie = cookies[0] ?? "";
      },
      end: () => {},
    } as unknown as ServerResponse;
    await gateway(req, res);
    return { status, cookie: setCookie.split(";")[0] };
  }

  async function register(name: string) {
    const challenge = await call("challenge");
    assert.equal(challenge.status, 200);
    return call("register/send", {
      username: name, email: name.toLowerCase() + "@example.test",
      password: "A fixture passphrase 42!", termsVersion: "1",
    }, challenge.cookie);
  }

  const pending = ["FixtureOne", "FixtureTwo", "FixtureThree", "FixtureFour"].map(register);
  try {
    await started.ready;
    assert.equal((await register("FixtureFive")).status, 429);
    assert.equal(preparations, 4);

    prepare.release();
    assert.deepEqual((await Promise.all(pending)).map(reply => reply.status), [200, 200, 200, 200]);
    assert.equal(sends, 4);
    assert.equal((await register("FixtureLater")).status, 429);

    let drained = false;
    const drain = work.drain(2000).then(complete => { drained = complete; });
    await setImmediate();
    assert.equal(drained, false);
    assert.equal(deliveriesRecorded, 0);
    delivery.release();
    await drain;
    assert.equal(drained, true);
    assert.equal(deliveriesRecorded, 4);
    assert.equal((await register("FixtureUnavailable")).status, 503);
    assert.equal((await register("FixtureDuplicate")).status, 200);
    assert.equal((await register("FixtureRecovered")).status, 200);
    assert.equal(sends, 5);
  } finally {
    prepare.release();
    delivery.release();
    await Promise.allSettled(pending);
  }
});

test("Stage IV pending work settles rejected tasks and observes a shutdown deadline", async () => {
  const work = createStage4PendingWork();
  const blocked = checkpoint();
  work.track(blocked.ready);
  work.track(Promise.reject(Error("fixture failed")));
  try {
    assert.equal(await work.drain(10), false);
  } finally { blocked.release(); }
  assert.equal(await work.drain(1000), true);
});
