import assert from "node:assert/strict";
import { test } from "node:test";
import { readAdminInput } from "../server/public-admin.ts";
import { windowsMaintenanceRequest } from "../server/windows-stage4-maintenance.ts";
import { parseCertificateSettings } from "../src/lib/certificates.ts";
import { parseWindowsConfiguration, parseWindowsService } from "../src/lib/windows-maintenance.ts";

const revision = "a".repeat(64);

test("Windows startup settings restrict edits to the approved values and explicitly confirm disabling idle timeout", () => {
  const operation = { operation: "configuration.write", revision, network_idle_timeout: "0" };
  assert.equal(readAdminInput(operation), null);
  assert.equal(readAdminInput({ ...operation, confirm_idle_off: "yes" }), null);
  assert.equal(readAdminInput({ ...operation, confirm_idle_off: "1" })?.writes, true);
  assert.equal(readAdminInput({ operation: "configuration.validate", revision, network_idle_timeout: "0" })?.writes, false);
  assert.equal(readAdminInput({ ...operation, confirm_idle_off: "1", password_file: "outside" }), null);
  const result = { schema: 1, restart_required: true, rollback_available: false, revision, values: { network_idle_timeout: "600" } };
  assert.deepEqual(parseWindowsConfiguration(result).fields, { network_idle_timeout: "600" });
  assert.throws(() => parseWindowsConfiguration({ ...result, values: { logging_level: "arbitrary" } }));
});

test("Windows certificate sources and service state preserve their native identifiers", () => {
  const selection = { domain: "example.org", mode: "letsencrypt", directory: "/windows-acme/example.org",
    staged_directory: "C:\\ProgramData\\dc24h-maintenance\\certificates\\hub" };
  assert.deepEqual(parseCertificateSettings({ hub: selection, webadmin: null }).hub, selection);
  assert.throws(() => parseCertificateSettings({ hub: { ...selection, directory: "/windows-acme/../example.org" }, webadmin: null }));
  assert.throws(() => parseCertificateSettings({ hub: { ...selection, staged_directory: "C:\\unexpected" }, webadmin: null }));
  assert.equal(parseWindowsService({ schema: 1, available: true, unit: "dc24h", active_state: "active",
    sub_state: "running", result: "success" }).activeState, "active");
});

test("the Windows maintenance dispatcher rejects unrecognized scope and a missing session before launching a process", () => {
  const config = { executable: "unused", tokenFile: "unused" };
  assert.equal(windowsMaintenanceRequest(config, "/api/v1/stage4/admin", "POST", "operation=accounts.list"), undefined);
  assert.throws(() => windowsMaintenanceRequest(config, "/api/v1/stage4/admin", "POST", "operation=service.restart"),
    { status: 400, code: "bad_request" });
});
