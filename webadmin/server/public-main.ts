import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { MAXMINDDB_UPLOAD_TIMEOUT } from "../src/lib/maxminddb.ts";
import { publicBridgeCredentials } from "./public-bridge-credentials.ts";
import { publicBackend } from "./public-backend.ts";
import { databasePublicGateway } from "./public-gateway.ts";
import { isWebAdminOrigin } from "./stage4-apache-site.ts";
import { PUBLIC_WEBADMIN_ORIGIN, UBUNTU_WEBADMIN_ORIGIN } from "./public-email-code.ts";
import { createMsmtpModerationSender, createMsmtpPasswordResetSender, createMsmtpSender, dedicatedMsmtpConfigReady, isSafeMailbox } from "./public-msmtp.ts";
import { installerDatabase, openStage4Store, stage4Identifier } from "./stage4-store.ts";
import type { RuntimeConfiguration } from "./stage4-store.ts";
import { createStage4PendingWork } from "./stage4-pending-work.ts";

async function main() {
  const origin = process.env.DC24H_STAGE4_ORIGIN;
  if (process.env.DC24H_STAGE4_STARTUP_ACK !== "OWNER_WEBADMIN_PUBLIC_ACTIVATION_GO" ||
      !process.geteuid?.())
    throw Error("Stage IV activation and dedicated service identity are required");
  const credentials = process.env.CREDENTIALS_DIRECTORY;
  if (!credentials || !dedicatedMsmtpConfigReady()) throw Error("Private Stage IV runtime settings unavailable");
  const settings = JSON.parse(readFileSync(join(credentials, "stage4-runtime.json"), "utf8")) as RuntimeConfiguration;
  const allowHttp = settings.allowHttp === true;
  if (!isWebAdminOrigin(origin, allowHttp)) throw Error("Invalid WebAdmin origin for the selected transport");
  const deploymentMatches = settings.origin === undefined ?
    [PUBLIC_WEBADMIN_ORIGIN, UBUNTU_WEBADMIN_ORIGIN].includes(origin) && settings.database === "dc24h_stage4_production" :
    settings.origin === origin && installerDatabase(settings.database);
  const socketValid = typeof settings.socketPath === "string" &&
    /^\/run\/(?:[a-z0-9_-]+\/)+[a-z0-9_.-]+\.sock$/.test(settings.socketPath);
  const tcpValid = settings.socketPath === undefined && typeof settings.host === "string" &&
    /^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$/.test(settings.host) &&
    Number.isInteger(settings.port ?? 3306) && (settings.port ?? 3306) >= 1 && (settings.port ?? 3306) <= 65535;
  if (settings.environment !== "production" || !deploymentMatches ||
      (!socketValid && !tcpValid) ||
      !stage4Identifier.test(settings.user) || (settings.externalDatabase !== true && !settings.user.endsWith("_production")) ||
      typeof settings.password !== "string" || settings.password.length < (settings.externalDatabase === true ? 1 : 20) ||
      (settings.mailFrom !== undefined && !isSafeMailbox(settings.mailFrom)) ||
      !/^[0-9a-f]{64}$/.test(settings.key)) throw Error("Stage IV production database settings refused");
  const config = publicBridgeCredentials(process.env);
  const backend = publicBackend(config);
  const db = openStage4Store(settings);
  try {
    await db.check();
    const requireHub = process.env.DC24H_STAGE4_REQUIRE_HUB === "1";
    for (let attempt = 0; ; attempt++) {
      const authReady = await backend.health();
      const hubReady = !requireHub || (authReady && await backend.hubRead("ready").then(() => true, () => false));
      if (authReady && hubReady) break;
      if (attempt === 9) throw Error("Stage IV account bridge or hub unavailable");
      await sleep(500);
    }
  } catch (error) {
    await db.close();
    throw error;
  }
  const work = createStage4PendingWork();
  const gateway = databasePublicGateway({ backend, db, origin, allowHttp, trackDelivery: work.track,
    sendCode: createMsmtpSender(undefined, settings.mailFrom),
    sendResetLink: createMsmtpPasswordResetSender(undefined, settings.mailFrom),
  });
  let stopping = false;
  const app = createServer((req, res) => {
    if (stopping) {
      res.writeHead(503, { Connection: "close" });
      res.end();
      return;
    }
    work.track(gateway(req, res));
  });
  const cleanup = setInterval(() => work.track(db.clean()), 60_000);
  cleanup.unref();
  const sendModeration = createMsmtpModerationSender(undefined,settings.mailFrom);
  const moderationMail = setInterval(() => work.track(db.deliverModerationMail(sendModeration)), 15_000);
  moderationMail.unref();
  app.requestTimeout = MAXMINDDB_UPLOAD_TIMEOUT;
  app.headersTimeout = 10_000;
  app.maxRequestsPerSocket = 50;
  const stop = () => {
    if (stopping) return;
    stopping = true;
    clearInterval(cleanup);
    clearInterval(moderationMail);
    app.close();
    // The service supervisor allows 15 seconds from SIGTERM.
    void work.drain(11_000).then(settled => {
      if (!settled) {
        app.closeAllConnections();
        process.stderr.write("[stage4] Shutdown reached the pending work limit\n");
      }
      return db.close();
    }).catch(() => { process.exitCode = 1; });
  };
  app.once("error", () => {
    process.stderr.write("Stage IV gateway listener failed\n");
    process.exitCode = 1;
    stop();
  });
  process.once("SIGTERM", stop);
  app.listen(4278, "127.0.0.1", () => process.stdout.write("[stage4] loopback gateway ready\n"));
}

main().catch(() => {
  process.stderr.write("Stage IV startup FAIL: check private configuration, database and account bridge\n");
  process.exitCode = 1;
});
