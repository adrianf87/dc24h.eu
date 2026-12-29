import { win32 } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { remoteGateway } from "./remote-gateway.ts";
import { loadTotpVerifier } from "./remote-mfa.ts";
import { remoteAuditRecord } from "./remote-audit.ts";
import { openRemoteAuditStore } from "./remote-audit-store.ts";
import { openIncidentJournal } from "./remote-incident-journal.ts";
import { openPasskeyStore } from "./remote-passkeys.ts";
import { readPrivateJsonRequest } from "./remote-private-request.ts";
import { takeWindowsRemoteLease, windowsRemoteEvent, windowsRemoteServiceIdentity } from "./remote-private-fs.ts";
import { openRemoteRateLimitStore } from "./remote-rate-limit-store.ts";
import { createPeriodicAuditVerifier, createRemoteSecurityMonitor } from "./remote-security-monitor.ts";
import { passkeyCeremonies } from "./remote-webauthn.ts";
import { remoteWindowsBackend } from "./remote-windows-backend.ts";
import { readRemoteWindowsAssets, remoteWindowsHttps } from "./remote-windows-http.ts";
import { isWindowsNativePath, isWindowsServiceSid } from "./windows-stage4-transport.ts";

const origin = "https://localhost:8443", rpId = "localhost";
type Settings = {
  activation: string;
  accountTokenFile: string;
  accountAuthoritySid: string;
  hubTokenFile: string;
  limiterKey: string;
  tls: { certificate: string; key: string };
  incidentJournal?: true;
};

function parseSettings(value: unknown): Settings {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("Missing remote runtime configuration");
  const settings = value as Settings;
  if (settings.activation !== "OWNER_REMOTE_WEBADMIN_ACTIVATION_GO" ||
      !isWindowsNativePath(settings.accountTokenFile) || !isWindowsNativePath(settings.hubTokenFile) ||
      !isWindowsServiceSid(settings.accountAuthoritySid) || typeof settings.limiterKey !== "string" ||
      !/^[0-9a-f]{64}$/.test(settings.limiterKey) || (settings.incidentJournal !== undefined && settings.incidentJournal !== true) ||
      typeof settings.tls?.certificate !== "string" || typeof settings.tls.key !== "string" ||
      !settings.tls.certificate.startsWith("-----BEGIN CERTIFICATE-----") ||
      !/^-----BEGIN (?:EC |RSA )?PRIVATE KEY-----/.test(settings.tls.key)) throw Error("Invalid remote runtime configuration");
  return settings;
}

async function main() {
  const [mode, runtime, bin] = process.argv.slice(2);
  if (process.platform !== "win32" || mode !== "--scm-child" || process.argv.length !== 5 ||
      !isWindowsNativePath(runtime) || !isWindowsNativePath(bin)) throw Error("Start the isolated Windows remote service");
  windowsRemoteServiceIdentity();
  const stop = new AbortController();
  process.stdin.once("end", () => stop.abort());
  process.stdin.once("error", () => stop.abort());
  process.stdin.resume();

  const directory = win32.dirname(runtime);
  const release = takeWindowsRemoteLease(directory);
  try {
    const config = parseSettings(readPrivateJsonRequest(runtime, 65_536));
    const backend = remoteWindowsBackend(bin, config);
    const assets = readRemoteWindowsAssets(win32.join(import.meta.dirname, "dist"));
    const mfa = loadTotpVerifier(win32.join(directory, "mfa.json"), win32.join(directory, "replay.jsonl"));
    try {
      const audit = openRemoteAuditStore(win32.join(directory, "audit.jsonl"));
      try {
        const catalog = openPasskeyStore(win32.join(directory, "passkeys.json"), rpId);
        const rateLimits = openRemoteRateLimitStore(win32.join(directory, "rate-limits.json"), config.limiterKey);
        const incidentJournal = config.incidentJournal ? openIncidentJournal(win32.join(directory, "incidents.json")) : undefined;
        const mirror = (level: 0 | 1 | 2, line: string) => {
          try { windowsRemoteEvent(level, line); } catch { /* The private audit chain is authoritative. */ }
        };
        const monitor = createRemoteSecurityMonitor(line => mirror(1, line));
        const verify = createPeriodicAuditVerifier(() => audit.verify());
        const auditHealthy = () => {
          const now = Date.now();
          if (!audit.health().healthy) { monitor.signal("audit_loss", now); return false; }
          if (!verify(now)) { monitor.signal("audit_corruption", now); return false; }
          if (audit.capacity().near_limit) monitor.signal("audit_near_capacity", now);
          return true;
        };
        for (let attempt = 0; ; attempt++) {
          stop.signal.throwIfAborted();
          try { await backend.ready(); break; }
          catch (error) { if (attempt === 3) throw error; }
          await sleep(500, undefined, { signal: stop.signal });
        }
        stop.signal.throwIfAborted();
        if (!auditHealthy() || !rateLimits.healthy()) throw Error("Remote durable state unavailable");
        let nextDiagnosticAt = 0;
        const app = remoteWindowsHttps({ origin, certificate: config.tls.certificate, key: config.tls.key }, assets, remoteGateway(backend.call, {
          origin, incidentJournal, mfaVerify: mfa.verify, rateLimits, strictAudit: true, auditHealthy,
          passkeys: { store: catalog, ceremonies: passkeyCeremonies(catalog, origin, rpId) },
          diagnostic(request, outcome) {
            const now = Date.now();
            if (outcome !== "unavailable" || now < nextDiagnosticAt) return;
            nextDiagnosticAt = now + 30_000;
            mirror(1, JSON.stringify({ schema: 1, component: "remote-gateway", request, outcome }));
          },
          audit(event) {
            const now = Date.now();
            try { audit.append(event, now); }
            catch { monitor.signal("audit_loss", now); throw Error("Remote audit unavailable"); }
            if (audit.capacity().near_limit) monitor.signal("audit_near_capacity", now);
            monitor.observe(event, now);
            mirror(0, remoteAuditRecord(event, now));
          },
        }));
        const timer = setInterval(auditHealthy, 15_000).unref();
        try {
          await new Promise<void>((resolve, reject) => {
            stop.signal.addEventListener("abort", () => {
              app.close(() => resolve());
              app.closeAllConnections();
            }, { once: true });
            app.once("error", reject);
            app.listen({ host: "127.0.0.1", port: 8443, exclusive: true }, () => process.stdout.write("remote-ready\n"));
          });
        } finally { clearInterval(timer); }
      } finally { audit.close(); }
    } finally { mfa.close(); }
  } finally { release(); }
}

main().catch(() => {
  try { windowsRemoteEvent(2, "Windows Remote WebAdmin startup or listener failed"); } catch { /* SCM reports failure. */ }
  process.exitCode = 1;
}).finally(() => process.stdin.pause());
