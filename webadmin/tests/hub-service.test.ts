import assert from "node:assert/strict";
import {test} from "node:test";
import {currentServiceUsers, parseHubServiceResult, parseHubServiceStatus, serviceConfirmation} from "../src/lib/hub-service.ts";

test("fixed service status is parsed and untrusted fields are stripped", () => {
  const status = {schema: 1, available: true, unit: "dc24h.service", load_state: "loaded",
    active_state: "active", sub_state: "running", result: "success"};
  assert.deepEqual(parseHubServiceStatus({...status, token: "hidden"}), status);
  assert.deepEqual(parseHubServiceStatus({schema: 1, available: false, error: "systemd_unavailable", secret: "hidden"}),
    {schema: 1, available: false, error: "systemd_unavailable"});
  for (const wrong of [{...status, unit: "ssh.service"}, {...status, unit: "dc24h-twilight.service"},
    {...status, active_state: "active\nscript"},
    {...status, available: "true"}, {...status, schema: 2},
    {schema: 1, available: false, error: "arbitrary"}]) assert.throws(() => parseHubServiceStatus(wrong));
});

test("exact action result and typed confirmation", () => {
  for (const operation of ["start", "stop", "restart"] as const) {
    const result = {operation, outcome: "succeeded" as const, active_state: operation === "stop" ? "inactive" as const : "active" as const};
    assert.deepEqual(parseHubServiceResult({...result, token: "hidden"}), result);
    assert.equal(serviceConfirmation(operation), operation.toUpperCase());
    assert.throws(() => parseHubServiceResult({...result, active_state: operation === "stop" ? "active" : "inactive"}));
  }
  assert.throws(() => parseHubServiceResult({operation: "delete", outcome: "succeeded", active_state: "active"}));
  assert.throws(() => parseHubServiceResult({operation: "start", outcome: "started", active_state: "active"}));
});

test("service user count requires a fresh snapshot from a running hub", () => {
  const snapshot = {server: {core_running: true}, users: {online: 4}};
  const now = 20000;
  assert.equal(currentServiceUsers(snapshot, 19000, true, now), 4);
  assert.equal(currentServiceUsers({...snapshot, users: {online: 0}}, now, true, now), 0);
  assert.equal(currentServiceUsers(snapshot, 19000, false, now), null);
  assert.equal(currentServiceUsers(snapshot, 5000, true, now), null);
  assert.equal(currentServiceUsers(snapshot, now + 1, true, now), null);
  assert.equal(currentServiceUsers(null, null, true, now), null);
});
