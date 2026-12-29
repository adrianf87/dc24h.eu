import { win32 } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { invokePrivateProgram } from "./private-native-program.ts";
import { decodeJson } from "./private-api-json.ts";
import { publicBackend } from "./public-backend.ts";
import { databasePublicGateway } from "./public-gateway.ts";
import { openStage4Store } from "./stage4-store.ts";
import { windowsStage4Mailer } from "./windows-stage4-mail.ts";
import { windowsStage4Loopback, windowsStage4Runtime } from "./windows-stage4-runtime.ts";
import { isWindowsNativePath, windowsStage4Transport } from "./windows-stage4-transport.ts";

async function main() {
  const [mode, credentials, bin] = process.argv.slice(2);
  if (process.platform !== "win32" || mode !== "--scm-child" || process.argv.length !== 5 ||
      !isWindowsNativePath(credentials) || !isWindowsNativePath(bin))
    throw Error("Start Stage IV through its Windows service");

  const stop = new AbortController();
  process.stdin.once("end", () => stop.abort());
  process.stdin.once("error", () => stop.abort());
  process.stdin.resume();

  const executable = win32.join(bin, "dc24h-account-admin.exe");
  const privateData = await invokePrivateProgram(executable, ["--read-gateway-config", credentials],
    Buffer.alloc(0), 4000, 65_536);
  const settings = (() => {
    try { return windowsStage4Runtime(decodeJson(privateData)); }
    finally { privateData.fill(0); }
  })();
  const backend = publicBackend(windowsStage4Transport({ executable, tokenFile: settings.accountTokenFile,
    authoritySid: settings.accountAuthoritySid, hub: settings.hubTokenFile ? {
      executable: win32.join(bin, "dc24h.exe"), tokenFile: settings.hubTokenFile,
    } : undefined,
  }));
  const mailer = windowsStage4Mailer(settings.smtp, settings.mailFrom);
  const db = openStage4Store(settings);
  try {
    await db.check();
    for (let attempt = 0; ; attempt++) {
      stop.signal.throwIfAborted();
      if (await backend.health() && (!settings.hubTokenFile ||
          await backend.hubRead("ready").then(() => true, () => false))) break;
      if (attempt === 2) throw Error("Stage IV account or hub bridge unavailable");
      await sleep(500, undefined, { signal: stop.signal });
    }
    stop.signal.throwIfAborted();
    const hubMonitor = settings.hubTokenFile !== undefined;
    const app = windowsStage4Loopback(settings.tls,
      databasePublicGateway({ db, backend, origin: settings.origin,
        capabilities: { hubMonitor, hubControl: false, tlsControl: false, geoip: hubMonitor ? "read" : "none" },
        ...mailer }));
    const cleanup = setInterval(() => { void db.clean().catch(() => {}); }, 60_000);
    cleanup.unref();
    try {
      await new Promise<void>((resolve, reject) => {
        stop.signal.addEventListener("abort", () => {
          app.close(() => resolve());
          app.closeAllConnections();
        }, { once: true });
        app.once("error", reject);
        app.listen({ port: 4278, host: "127.0.0.1", exclusive: true }, () => process.stdout.write("stage4-ready\n"));
      });
    } finally { clearInterval(cleanup); }
  } finally { await db.close(); }
}

main().catch(() => {
  process.stderr.write("Stage IV startup or listener failed\n");
  process.exitCode = 1;
}).finally(() => process.stdin.pause());
