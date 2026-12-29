import { createServer } from "node:https";
import type { RequestListener } from "node:http";
import { TLSSocket } from "node:tls";
import { MAXMINDDB_UPLOAD_TIMEOUT } from "../src/lib/maxminddb.ts";
import { isSafeMailbox } from "./public-msmtp.ts";
import { isWebAdminOrigin } from "./stage4-apache-site.ts";
import { installerDatabase, stage4Identifier } from "./stage4-store.ts";
import type { RuntimeConfiguration } from "./stage4-store.ts";
import type { WindowsStage4Smtp } from "./windows-stage4-mail.ts";
import { isWindowsNativePath, isWindowsServiceSid } from "./windows-stage4-transport.ts";

const activation = "OWNER_WEBADMIN_PUBLIC_ACTIVATION_GO";
const validFingerprint = (value: unknown) => typeof value === "string" && /^(?:[0-9A-F]{2}:){31}[0-9A-F]{2}$/.test(value);
const pem = (value: unknown, type: RegExp) => typeof value === "string" && value.length < 24_576 && type.test(value);
const certificate = /^-----BEGIN CERTIFICATE-----\r?\n/;
const key = /^-----BEGIN (?:EC |RSA )?PRIVATE KEY-----\r?\n/;

type ProxyTls = { certificate: string; key: string; proxyCa: string; proxyFingerprint: string };
type WindowsRuntime = RuntimeConfiguration & {
  origin: string; mailFrom: string;
  accountTokenFile: string; accountAuthoritySid: string;
  hubTokenFile?: string;
  maintenanceTokenFile?: string;
  liveHubControl?: boolean;
  smtp: WindowsStage4Smtp;
  tls: ProxyTls;
};

export function windowsStage4Runtime(value: unknown): WindowsRuntime {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("Missing private Stage IV configuration");
  const settings = value as WindowsRuntime & { activation?: unknown };
  if (settings.activation !== activation || settings.environment !== "production" ||
      !isWebAdminOrigin(settings.origin, settings.allowHttp === true) ||
      (settings.allowHttp !== undefined && typeof settings.allowHttp !== "boolean") ||
      !installerDatabase(settings.database) || typeof settings.user !== "string" || !stage4Identifier.test(settings.user) ||
      (settings.externalDatabase !== true && !settings.user.endsWith("_production")) ||
      settings.host !== "127.0.0.1" || settings.socketPath !== undefined ||
      !Number.isInteger(settings.port ?? 3306) || (settings.port ?? 3306) < 1 || (settings.port ?? 3306) > 65535 ||
      typeof settings.password !== "string" || settings.password.length < (settings.externalDatabase === true ? 1 : 20) ||
      typeof settings.key !== "string" || !/^[0-9a-f]{64}$/.test(settings.key) || !isSafeMailbox(settings.mailFrom) ||
      !isWindowsNativePath(settings.accountTokenFile) || !isWindowsServiceSid(settings.accountAuthoritySid) ||
      (settings.hubTokenFile !== undefined && !isWindowsNativePath(settings.hubTokenFile)) ||
      (settings.maintenanceTokenFile !== undefined && (!isWindowsNativePath(settings.maintenanceTokenFile) ||
        [settings.hubTokenFile, settings.accountTokenFile].some(path => path?.toLowerCase() === settings.maintenanceTokenFile!.toLowerCase()))) ||
      (settings.liveHubControl !== undefined && (typeof settings.liveHubControl !== "boolean" ||
        (settings.liveHubControl && !settings.hubTokenFile))) ||
      !settings.tls || !pem(settings.tls.certificate, certificate) || !pem(settings.tls.key, key) ||
      !pem(settings.tls.proxyCa, certificate) || !validFingerprint(settings.tls.proxyFingerprint))
    throw Error("Invalid private Windows Stage IV configuration");
  return settings;
}

// The reverse proxy presents a dedicated client certificate and verifies the
// loopback server certificate. A different local listener cannot receive the
// proxy's requests, and a local process cannot invent a trusted client address.
export function windowsStage4Loopback(tls: ProxyTls, handle: RequestListener) {
  const app = createServer({ cert: tls.certificate, key: tls.key, ca: tls.proxyCa,
    requestCert: true, rejectUnauthorized: true, minVersion: "TLSv1.2", handshakeTimeout: 5000,
    maxHeaderSize: 16_384,
  }, (req, res) => {
    if (!(req.socket instanceof TLSSocket) || !req.socket.authorized ||
        req.socket.getPeerCertificate()?.fingerprint256 !== tls.proxyFingerprint) {
      req.socket.destroy();
      return;
    }
    handle(req, res);
  });
  app.requestTimeout = MAXMINDDB_UPLOAD_TIMEOUT + 5000;
  app.headersTimeout = 10_000;
  app.maxRequestsPerSocket = 50;
  app.maxConnections = 32;
  return app;
}
