import { win32 } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { invokePrivateProgram } from "./private-native-program.ts";
import { decodeJson } from "./private-api-json.ts";
import { publicBackend } from "./public-backend.ts";
import { databasePublicGateway } from "./public-gateway.ts";
import { openStage4Store } from "./stage4-store.ts";
import { createStage4PendingWork } from "./stage4-pending-work.ts";
import { windowsStage4Mailer } from "./windows-stage4-mail.ts";
import { windowsStage4Loopback, windowsStage4Runtime } from "./windows-stage4-runtime.ts";
import { isWindowsNativePath, windowsStage4Transport } from "./windows-stage4-transport.ts";

async function main() {
  const [mode, credentials, bin] = process.argv.slice(2);
  const checkingSetup = mode === "--check-setup";
  if (process.platform !== "win32" || (mode !== "--scm-child" && !checkingSetup) || process.argv.length !== 5 ||
      !isWindowsNativePath(credentials) || !isWindowsNativePath(bin))
    throw Error("Start Stage IV through its Windows service");

  const stop = new AbortController();
  if (!checkingSetup) {
    process.stdin.once("end", () => stop.abort());
    process.stdin.once("error", () => stop.abort());
    process.stdin.resume();
  }

  const executable = win32.join(bin, "dc24h-account-admin.exe");
  const loadSettings = async () => {
    const privateData = await invokePrivateProgram(executable, ["--read-gateway-config", credentials],
      Buffer.alloc(0), 4000, 65_536);
    try {
      const input = decodeJson(privateData);
      if (checkingSetup && input && typeof input === "object" && !Array.isArray(input)) {
        // SCM registration supplies the final service SID and protected token paths.
        return windowsStage4Runtime({ ...input,
          accountTokenFile: win32.join(win32.dirname(credentials), "account.token"),
          accountAuthoritySid: "S-1-5-80-0-0-0-0-0",
          hubTokenFile: undefined, maintenanceTokenFile: undefined, liveHubControl: undefined,
        });
      }
      return windowsStage4Runtime(input);
    }
    finally { privateData.fill(0); }
  };
  const settings = await loadSettings();
  const mailer = windowsStage4Mailer(settings.smtp, settings.mailFrom);
  if (checkingSetup) {
    windowsStage4Loopback(settings.tls, (_req, res) => res.end());
    process.stdout.write("Stage IV configuration OK\n");
    return;
  }
  const backend = publicBackend(windowsStage4Transport({ executable, tokenFile: settings.accountTokenFile,
    authoritySid: settings.accountAuthoritySid, liveHubControl: settings.liveHubControl, hub: settings.hubTokenFile ? {
      executable: win32.join(bin, "dc24h.exe"), tokenFile: settings.hubTokenFile,
    } : undefined, maintenance: settings.maintenanceTokenFile ? {
      executable: win32.join(bin, "dc24h-maintenance.exe"), tokenFile: settings.maintenanceTokenFile,
    } : undefined,
  }));
  const db = openStage4Store(settings);
  const work = createStage4PendingWork();
  try {
    await db.check();
    for (let attempt = 0; ; attempt++) {
      stop.signal.throwIfAborted();
      const monitoring = !settings.hubTokenFile || await backend.hubRead("ready").then(() => true, () => false);
      const moderation = !settings.liveHubControl || (monitoring && await backend.hubRead("users").then(value =>
        value && typeof value === "object" && "moderation_instance" in value && typeof value.moderation_instance === "string", () => false));
      if (monitoring && moderation && await backend.health()) break;
      if (attempt === 2) throw Error("Stage IV account or hub bridge unavailable");
      await sleep(500, undefined, { signal: stop.signal });
    }
    stop.signal.throwIfAborted();
    const hubMonitor = settings.hubTokenFile !== undefined;
    const windowsMaintenance = settings.maintenanceTokenFile !== undefined;
    const gateway = databasePublicGateway({ db, backend, origin: settings.origin, allowHttp: settings.allowHttp,
      trackDelivery: work.track,
      capabilities: { hubMonitor, hubControl: settings.liveHubControl === true, tlsControl: windowsMaintenance,
        windowsMaintenance, geoip: windowsMaintenance ? "manage" : hubMonitor ? "read" : "none" },
      ...mailer });
    const app = windowsStage4Loopback(settings.tls, (req, res) => work.track(gateway(req, res)));
    const cleanup = setInterval(() => work.track(db.clean()), 60_000);
    cleanup.unref();
    const moderationMail = setInterval(() => work.track(db.deliverModerationMail(mailer.sendModeration)), 15_000);
    moderationMail.unref();
    let activeCertificate = settings.tls.certificate;
    let activeKey = settings.tls.key;
    let reading = false;
    const renewal = windowsMaintenance ? setInterval(() => {
      if (reading || stop.signal.aborted) return;
      reading = true;
      void loadSettings().then(({ tls }) => {
        if (stop.signal.aborted || (tls.certificate === activeCertificate && tls.key === activeKey)) return;
        const { proxyCa, proxyFingerprint } = settings.tls;
        if (tls.proxyCa !== proxyCa || tls.proxyFingerprint !== proxyFingerprint) return;
        app.setSecureContext({ cert: tls.certificate, key: tls.key, ca: proxyCa, minVersion: "TLSv1.2" });
        activeCertificate = tls.certificate;
        activeKey = tls.key;
      }).catch(() => { process.stderr.write("Stage IV TLS refresh refused\n"); })
        .finally(() => { reading = false; });
    }, 5000) : undefined;
    renewal?.unref();
    try {
      await new Promise<void>((resolve, reject) => {
        stop.signal.addEventListener("abort", () => {
          app.close(() => resolve());
          app.closeAllConnections();
        }, { once: true });
        app.once("error", reject);
        app.listen({ port: 4278, host: "127.0.0.1", exclusive: true }, () => process.stdout.write("stage4-ready\n"));
      });
    } finally { clearInterval(cleanup); clearInterval(renewal); clearInterval(moderationMail); }
  } finally {
    // The Windows service supervisor waits five seconds for its child.
    if (!await work.drain(3_000)) process.stderr.write("[stage4] Shutdown reached the pending work limit\n");
    await db.close();
  }
}

main().catch(() => {
  process.stderr.write("Stage IV startup or listener failed\n");
  process.exitCode = 1;
}).finally(() => process.stdin.pause());
