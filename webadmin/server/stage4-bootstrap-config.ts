import { closeSync, constants, fstatSync, lstatSync, readFileSync, readSync } from "node:fs";
import { dirname } from "node:path";
import { isSafeMailbox } from "./public-msmtp.ts";
import { openPrivateLeaf } from "./remote-private-path.ts";
import { PUBLIC_WEBADMIN_ORIGIN } from "./public-email-code.ts";
import { approvedStage4Origin, checkStage4ApacheSite, isStage4BindAddress, webAdminOrigin } from "./stage4-apache-site.ts";
import { installerDatabase, stage4Identifier } from "./stage4-store.ts";

const fixed = {
  ADMIN_ROLE: "owner",
  ADMIN_REQUIRE_EMAIL_OTP: "true", SMTP_AUTH: "true",
  SMTP_TLS: "true", SMTP_VERIFY_CERTIFICATE: "true",
  WEBADMIN_INTERNAL_HOST: "127.0.0.1", WEBADMIN_INTERNAL_PORT: "4278",
  WEBADMIN_REQUIRE_PASSWORD: "true", WEBADMIN_REQUIRE_EMAIL_OTP: "true",
  WEBADMIN_REGISTRATION_EMAIL_VERIFICATION: "true",
};
const variable = [
  "STAGE4_ENVIRONMENT", "MARIADB_APPROVED_DATABASE", "ADMIN_USERNAME", "ADMIN_EMAIL", "ADMIN_INITIAL_PASSWORD", "SMTP_HOST",
  "SMTP_PORT", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_STARTTLS", "MARIADB_HOST", "MARIADB_PORT",
  "MARIADB_SOCKET", "MARIADB_ROOT_USERNAME", "MARIADB_ROOT_PASSWORD", "MARIADB_DATABASE",
  "MARIADB_APP_USERNAME", "MARIADB_APP_PASSWORD", "WEBADMIN_HOST", "WEBADMIN_PUBLIC_PORT", "WEBADMIN_HTTPS", "SMTP_FROM",
  "HUB_OWNER_ADC_PASSWORD",
] as const;
const installerFields = ["WEBADMIN_BIND_IPV4", "MARIADB_HUB_USERNAME", "MARIADB_HUB_PASSWORD",
  "MARIADB_HUB_UPDATE_PASSWORD", "INSTALLATION_ID",
  "HUB_OWNER_USERNAME", "HUB_OWNER_PASSWORD", "OWNER_ADC_CID", "MARIADB_EXISTING_USER",
  "HUB_OWNER_SHARED", "KEEP_OWNERS", "SMTP_REPLACE", "HUB_HOME"] as const;
type Key = keyof typeof fixed | typeof variable[number] | typeof installerFields[number];
const keys = new Set<string>([...Object.keys(fixed), ...variable]);
const installerKeys = new Set<string>([...keys, ...installerFields]);
const reservedUsers = ["root", "mysql", "mariadb", "admin"];
const unsafe = /^(?:password|administrator|admin|root|changeme|replace|secret|example|placeholder|1234|qwerty|test)[0-9!@#$._-]*$/i;
const passwordOK = (value: string, min: number) =>
  [...value].length >= min && Buffer.byteLength(value) <= 1024 &&
  !/[\u0000-\u001f\u007f]/u.test(value) && value === value.trim() &&
  new Set(value).size >= 8 && !unsafe.test(value);

const maxBootstrapSize = 8192;

function bootstrapFile(path: string): Buffer {
  if (!/^\/etc\/dc24h\/[a-zA-Z0-9._-]+\.env$/.test(path))
    throw Error("Bootstrap requires a private config under /etc/dc24h");
  for (let parent = dirname(path); ; parent = dirname(parent)) {
    const info = lstatSync(parent);
    if (!info.isDirectory() || info.uid !== 0 || info.mode & 0o022)
      throw Error("Unsafe bootstrap parent directory");
    if (parent === "/") break;
  }
  const fd = openPrivateLeaf(path, constants.O_RDONLY | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.uid !== 0 || stat.nlink !== 1 || (stat.mode & 0o7777) !== 0o600 ||
        stat.size < 1 || stat.size > maxBootstrapSize) throw Error("Unsafe bootstrap file");
    const bytes = readFileSync(fd);
    if (bytes.length === stat.size) return bytes;
    bytes.fill(0);
    throw Error("Bootstrap file changed during reading");
  } finally { closeSync(fd); }
}

export function loadBootstrap(path: string | undefined) {
  if (process.geteuid?.() !== 0) throw Error("Bootstrap requires root");
  const fromInstaller = path === undefined;
  const values = Object.create(null) as Record<Key, string>;
  const bytes = fromInstaller ? Buffer.alloc(maxBootstrapSize + 1) : bootstrapFile(path);
  try {
    let size = bytes.length;
    if (fromInstaller) {
      size = 0;
      while (size < bytes.length) {
        const count = readSync(0, bytes, size, bytes.length - size, null);
        if (!count) break;
        size += count;
      }
      if (!size || size > maxBootstrapSize) throw Error("Invalid bootstrap input length");
    }
    const allowed = fromInstaller ? installerKeys : keys;
    for (const line of new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(0, size)).split(/\r?\n/)) {
      if (!line.trim() || line.trimStart().startsWith("#")) continue;
      const match = /^([A-Z][A-Z0-9_]*)=([^\u0000-\u001f\u007f]*)$/u.exec(line);
      if (!match || !allowed.has(match[1]!) || Object.hasOwn(values, match[1]!))
        throw Error("Invalid or repeated bootstrap field");
      values[match[1]! as Key] = match[2]!;
    }
  } finally { bytes.fill(0); }
  const requireField = (key: Key, ok: unknown) => {
    if (!Object.hasOwn(values, key) || !ok) throw Error("Invalid bootstrap field " + key);
  };
  for (const [key, expected] of Object.entries(fixed))
    requireField(key as Key, values[key as Key] === expected);
  const externalDatabase = values.MARIADB_EXISTING_USER === "true";
  if (values.HUB_HOME !== undefined &&
      (!/^(?:\/[a-zA-Z0-9._-]{1,255}){2,}$/.test(values.HUB_HOME) || values.HUB_HOME.length > 448 ||
       values.HUB_HOME.split("/").some(part => part === "." || part === "..")))
    throw Error("Invalid bootstrap field HUB_HOME");
  const keepOwners = values.KEEP_OWNERS === "true";
  const replaceSmtp = values.SMTP_REPLACE === "true";
  if (values.SMTP_REPLACE !== undefined && (!externalDatabase || !keepOwners || !replaceSmtp))
    throw Error("Invalid bootstrap field SMTP_REPLACE");
  // The web installer provisions a shared Owner when setting up an empty database.
  const sharedOwner = externalDatabase && !keepOwners;
  for (const flag of ["MARIADB_EXISTING_USER", "HUB_OWNER_SHARED", "KEEP_OWNERS"] as const) {
    if (values[flag] !== undefined)
      requireField(flag, externalDatabase && /^(true|false)$/.test(values[flag]));
  }
  if (sharedOwner && values.HUB_OWNER_SHARED === "false")
    throw Error("Invalid bootstrap field HUB_OWNER_SHARED");
  const allowHttp = externalDatabase && values.WEBADMIN_HTTPS === "false";
  requireField("WEBADMIN_HTTPS", values.WEBADMIN_HTTPS === "true" || allowHttp);
  // WebAdmin Owner login chosen by the server administrator (same rule as the WebAdmin login form).
  const loginName = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
  requireField("ADMIN_USERNAME", loginName.test(values.ADMIN_USERNAME ?? "") &&
    (values.ADMIN_USERNAME ?? "").toLowerCase() !== "guest");
  const webHost = values.WEBADMIN_HOST ?? "";
  const bindAddress = fromInstaller ? values.WEBADMIN_BIND_IPV4 : undefined;
  const publicOrigin = fromInstaller ? webAdminOrigin(webHost, values.WEBADMIN_PUBLIC_PORT, allowHttp ? "http" : "https") :
    approvedStage4Origin(values.WEBADMIN_PUBLIC_PORT);
  if (fromInstaller) {
    requireField("WEBADMIN_BIND_IPV4", isStage4BindAddress(bindAddress ?? ""));
    requireField("INSTALLATION_ID", /^[0-9a-f]{64}$/.test(values.INSTALLATION_ID ?? ""));
  } else requireField("WEBADMIN_HOST", webHost === new URL(PUBLIC_WEBADMIN_ORIGIN).hostname);
  if (!publicOrigin) throw Error("Invalid bootstrap field WEBADMIN_PUBLIC_PORT");
  const matchEnvironment = values.STAGE4_ENVIRONMENT === "test" && !fromInstaller ? "dc24h_stage4_test" :
    values.STAGE4_ENVIRONMENT === "production" ? "dc24h_stage4_production" : "";
  requireField("STAGE4_ENVIRONMENT", matchEnvironment);
  requireField("MARIADB_DATABASE", fromInstaller ? installerDatabase(values.MARIADB_DATABASE) :
    values.MARIADB_DATABASE === matchEnvironment);
  requireField("MARIADB_APPROVED_DATABASE", values.MARIADB_APPROVED_DATABASE === values.MARIADB_DATABASE);
  requireField("MARIADB_APP_USERNAME", stage4Identifier.test(values.MARIADB_APP_USERNAME ?? "") &&
    !reservedUsers.includes(values.MARIADB_APP_USERNAME) &&
    (externalDatabase || values.MARIADB_APP_USERNAME.endsWith("_production") === (values.STAGE4_ENVIRONMENT === "production")));
  requireField("MARIADB_ROOT_USERNAME", stage4Identifier.test(values.MARIADB_ROOT_USERNAME ?? "") &&
    (externalDatabase ? values.MARIADB_ROOT_USERNAME === values.MARIADB_APP_USERNAME :
      values.MARIADB_ROOT_USERNAME !== values.MARIADB_APP_USERNAME &&
      values.MARIADB_ROOT_USERNAME !== values.MARIADB_APP_USERNAME + "_auth"));
  if (fromInstaller) {
    requireField("MARIADB_HOST", /^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$/.test(values.MARIADB_HOST ?? ""));
    requireField("MARIADB_PORT", /^[1-9]\d{0,4}$/.test(values.MARIADB_PORT ?? "") && Number(values.MARIADB_PORT) <= 65535);
    requireField("MARIADB_SOCKET", values.MARIADB_SOCKET === "" ||
      /^\/run\/(?:[a-z0-9_-]+\/)+[a-z0-9_.-]+\.sock$/.test(values.MARIADB_SOCKET ?? ""));
  } else {
    requireField("MARIADB_HOST", values.MARIADB_HOST === "127.0.0.1");
    requireField("MARIADB_SOCKET", /^\/run\/(?:[a-z0-9_-]+\/)+[a-z0-9_.-]+\.sock$/.test(values.MARIADB_SOCKET ?? ""));
    requireField("MARIADB_PORT", values.MARIADB_PORT === "3306");
  }
  requireField("ADMIN_INITIAL_PASSWORD", values.ADMIN_INITIAL_PASSWORD === "" ||
    passwordOK(values.ADMIN_INITIAL_PASSWORD ?? "", 15));
  requireField("ADMIN_EMAIL", (keepOwners && values.ADMIN_EMAIL === "") || isSafeMailbox(values.ADMIN_EMAIL));
  values.ADMIN_EMAIL = values.ADMIN_EMAIL.toLowerCase();
  requireField("MARIADB_APP_PASSWORD", externalDatabase ?
    Boolean(values.MARIADB_APP_PASSWORD) && Buffer.byteLength(values.MARIADB_APP_PASSWORD) <= 1024 :
    passwordOK(values.MARIADB_APP_PASSWORD ?? "", 20));
  requireField("MARIADB_ROOT_PASSWORD", fromInstaller ?
    Buffer.byteLength(values.MARIADB_ROOT_PASSWORD ?? "") <= 1024 :
    values.MARIADB_ROOT_PASSWORD === "" || passwordOK(values.MARIADB_ROOT_PASSWORD ?? "", 12));
  if (fromInstaller) {
    const user = values.MARIADB_HUB_USERNAME;
    requireField("MARIADB_HUB_USERNAME", stage4Identifier.test(user ?? "") && !reservedUsers.includes(user) &&
      (externalDatabase ? user === values.MARIADB_APP_USERNAME :
        ![values.MARIADB_APP_USERNAME, values.MARIADB_APP_USERNAME + "_auth", values.MARIADB_ROOT_USERNAME].includes(user)));
    requireField("MARIADB_HUB_PASSWORD", externalDatabase ?
      values.MARIADB_HUB_PASSWORD === values.MARIADB_APP_PASSWORD &&
      values.MARIADB_ROOT_PASSWORD === values.MARIADB_APP_PASSWORD :
      passwordOK(values.MARIADB_HUB_PASSWORD ?? "", 20));
    if (values.MARIADB_HUB_UPDATE_PASSWORD !== undefined &&
        !/^(true|false)$/.test(values.MARIADB_HUB_UPDATE_PASSWORD)) {
      throw Error("Invalid bootstrap field MARIADB_HUB_UPDATE_PASSWORD");
    }
  }
  if (fromInstaller) {
    const hubLogin = values.HUB_OWNER_USERNAME ?? "";
    const sameLogin = sharedOwner || values.HUB_OWNER_SHARED === "true";
    requireField("HUB_OWNER_USERNAME", loginName.test(hubLogin) &&
      hubLogin.toLowerCase() !== "guest" &&
      (sameLogin ? hubLogin === values.ADMIN_USERNAME :
        hubLogin.toLowerCase() !== values.ADMIN_USERNAME.toLowerCase()));
    requireField("HUB_OWNER_PASSWORD", (keepOwners && values.HUB_OWNER_PASSWORD === "") ||
      (passwordOK(values.HUB_OWNER_PASSWORD ?? "", 15) &&
       (!sameLogin || values.HUB_OWNER_PASSWORD === values.ADMIN_INITIAL_PASSWORD)));
    const cid = values.OWNER_ADC_CID ?? "";
    if (cid && !/^[A-Z2-7]{38}[AIQY]$/.test(cid)) throw Error("Invalid bootstrap field OWNER_ADC_CID");
  }
  const adcPassword = values.HUB_OWNER_ADC_PASSWORD ?? "";
  if (adcPassword && !passwordOK(adcPassword, 15)) throw Error("Invalid bootstrap field HUB_OWNER_ADC_PASSWORD");
  if (!keepOwners || replaceSmtp) {
    requireField("SMTP_FROM", externalDatabase ? isSafeMailbox(values.SMTP_FROM) : values.SMTP_FROM === "admin@dc24h.eu");
    requireField("SMTP_HOST", /^[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$/.test(values.SMTP_HOST ?? ""));
    requireField("SMTP_PORT", /^[1-9]\d{0,4}$/.test(values.SMTP_PORT ?? "") && Number(values.SMTP_PORT) <= 65535);
    requireField("SMTP_STARTTLS", /^(true|false)$/.test(values.SMTP_STARTTLS ?? ""));
    requireField("SMTP_USERNAME", /^[a-zA-Z0-9@._+%-]{1,254}$/.test(values.SMTP_USERNAME ?? ""));
    requireField("SMTP_PASSWORD", passwordOK(values.SMTP_PASSWORD ?? "", 12));
  }
  const passwords = [values.ADMIN_INITIAL_PASSWORD, sharedOwner ? "" : values.HUB_OWNER_PASSWORD, adcPassword, values.SMTP_PASSWORD,
    values.MARIADB_APP_PASSWORD, externalDatabase ? "" : values.MARIADB_HUB_PASSWORD].filter(Boolean);
  if (new Set(passwords).size !== passwords.length) throw Error("Use distinct Stage IV credentials");
  if (!checkStage4ApacheSite(publicOrigin, undefined, bindAddress)) throw Error("Stage IV Apache site is missing");
  return Object.assign(values, { publicOrigin, fromInstaller, externalDatabase, allowHttp, sharedOwner, keepOwners, replaceSmtp });
}

export function msmtpConfig(values: ReturnType<typeof loadBootstrap>) {
  // msmtp's password directive takes the rest of the line literally.
  return [
    "defaults", "auth on", "tls on", "tls_certcheck on", "tls_trust_file system",
    "tls_starttls " + (values.SMTP_STARTTLS === "true" ? "on" : "off"),
    "timeout 8", "account default", "host " + values.SMTP_HOST, "port " + values.SMTP_PORT,
    "from " + values.SMTP_FROM, "user " + values.SMTP_USERNAME, 'password "' + values.SMTP_PASSWORD + '"', "",
  ].join("\n");
}
