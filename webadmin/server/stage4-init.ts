import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { chownSync, chmodSync, mkdtempSync, readFileSync, realpathSync, rmSync, unlinkSync } from "node:fs";
import { join } from "node:path";
import mariadb from "mariadb";
import { loadBootstrap, msmtpConfig } from "./stage4-bootstrap-config.ts";
import { stage4InitSafeMessage } from "./stage4-init-status.ts";
import { CURRENT_HUB_VERSION, CURRENT_RELEASE_NAME, CURRENT_WEBADMIN_VERSION, syncSchemaVersion } from "./stage4-inventory.ts";
import { withPinnedPrivateParent } from "./remote-private-path.ts";
import {
  accountSQL, dbConnectionOptions, escaped, migrateStage4Database, provisionStage4Authority, provisionStage4Gateway,
  provisionStage4Hub, sqlAccountHost, type DbEndpoint,
} from "./stage4-database-setup.ts";
import { binary, command, defaultConfig, existingSecret, install, nativeConfig, privateDirectory, publish, runDatabaseOperation, runRecordInventory, safeToken, uidGid, verifyInstallation } from "./stage4-init-commands.ts";

// Migration-only path for a disposable isolated upgrade rehearsal, never for
// the active service database. No bootstrap, grants or runtime state writes.
async function runUpgradeSchema(args: string[]) {
  const [socket, name, installationId, nativeBinary, source, productionDatadir] = args;
  if (process.geteuid?.() !== 0 || args.length !== 6 ||
      !socket || !/^\/run\/(?:[a-zA-Z0-9_-]+\/)+[a-zA-Z0-9_.-]+\.sock$/.test(socket) ||
      !name || !/^[a-z][a-z0-9_]{0,26}$/.test(name) ||
      ["mysql", "sys", "information_schema", "performance_schema", "dc24h_stage4_test"].includes(name) ||
      !installationId || !/^[0-9a-f]{64}$/.test(installationId) ||
      !nativeBinary?.startsWith("/") || !source?.startsWith("/") || !productionDatadir?.startsWith("/"))
    throw Error("Invalid upgrade rehearsal arguments");
  const db = await mariadb.createConnection({ socketPath: socket, user: "root",
    database: name, connectTimeout: 3000, socketTimeout: 30000 });
  const scratch = mkdtempSync("/run/dc24h-upgrade-schema-");
  try {
    const rows = await db.query("SELECT @@skip_networking network, @@log_bin binlog, " +
      "@@event_scheduler events, @@datadir datadir, @@socket socket") as
      { network: number; binlog: number; events: string; datadir: string; socket: string }[];
    if (Number(rows[0]?.network) !== 1 || Number(rows[0]?.binlog) !== 0 ||
        !["OFF", "DISABLED"].includes(String(rows[0]?.events).toUpperCase()) ||
        !rows[0] || realpathSync(rows[0].datadir) === realpathSync(productionDatadir) ||
        realpathSync(rows[0].socket) !== realpathSync(socket))
      throw Error("Upgrade rehearsal requires isolated MariaDB");
    const schemas = await db.query("SELECT SCHEMA_NAME name FROM information_schema.SCHEMATA") as { name: string }[];
    if (schemas.some(row => !["mysql", "sys", "information_schema", "performance_schema", name].includes(row.name)))
      throw Error("Upgrade rehearsal contains unexpected databases");
    await verifyInstallation(db, installationId);
    const secret = join(scratch, "sql.password");
    publish(secret, safeToken()); // root authentication uses the isolated Unix socket
    publish(join(scratch, "native.ini"), nativeConfig({ socketPath: socket, host: "127.0.0.1", port: 3306 },
      name, "root", secret));
    command(nativeBinary, ["--config", join(scratch, "native.ini"), "--migrate-database"]);
    command(nativeBinary, ["--config", join(scratch, "native.ini"), "--database-status"]);
    await migrateStage4Database(db, source);
  } finally {
    await db.end().catch(() => {});
    rmSync(scratch, { recursive: true, force: true });
  }
}

async function main() {
  const args = process.argv.slice(2);
  if (args[0] === "--upgrade-schema") {
    await runUpgradeSchema(args.slice(1));
    return;
  }
  if (args.length === 1 && !process.stdin.isTTY) {
    if (args[0] === "--record-inventory") {
      await runRecordInventory();
      return;
    }
    if (args[0] === "--inspect-db" || args[0] === "--export-users" ||
        args[0] === "--clear-db" || args[0] === "--import-users") {
      await runDatabaseOperation(args[0]);
      return;
    }
  }
  const fromInstaller = args.length === 1 && args[0] === "--stdin" && !process.stdin.isTTY;
  if (!fromInstaller && args.length && (args.length !== 2 || args[0] !== "--config"))
    throw Error("Usage: dc24h-stage4-init [--config /etc/dc24h/file.env | --stdin | --record-inventory | --inspect-db | --export-users | --clear-db | --import-users]");
  const config = loadBootstrap(fromInstaller ? undefined : args[1] ?? defaultConfig);
  const production = config.STAGE4_ENVIRONMENT === "production";
  const home = config.HUB_HOME;
  const hubState = home ? join(home, "hub/state") : "/var/lib/dc24h-stage3";
  const webPath = home ? join(home, "webadmin/mail") : "/var/lib/dc24h-stage4";
  const authPath = home ? join(home, "webadmin/auth") : "/var/lib/dc24h-stage4-auth";
  const state = home ? join(home, "webadmin/private") : production ? "/etc/dc24h" : "/etc/dc24h/stage4-test";
  const web = production ? uidGid("dc24h-webadmin") : { uid: 0, gid: 0 };
  const auth = production ? uidGid("dc24h-stage3") : { uid: 0, gid: 0 };
  if (production) {
    const units = ["dc24h.eu.service"];
    for (const prefix of ["dc24h", "dc24h-twilight"]) {
      units.push(`${prefix}-stage3-adcs.service`);
      for (const component of ["webadmin", "bridge", "auth"])
        units.push(`${prefix}-stage4-${component}.service`);
    }
    for (const unit of units) {
      const status = spawnSync("/usr/bin/systemctl", ["show", "-p", "ActiveState", "--value", unit],
        { encoding: "utf8", timeout: 5000 });
      if (status.status !== 0 || status.stdout.trim() !== "inactive")
        throw Error("Stop Stage IV services before provisioning");
    }
    privateDirectory(webPath, web.uid, web.gid);
    privateDirectory(authPath, auth.uid, auth.gid);
  }
  privateDirectory(state, 0, 0);
  const authDir = production ? authPath : state;
  const mailDir = production ? webPath : state;
  const authFile = join(authDir, "auth-db.password");
  const authPassword = config.externalDatabase ? config.MARIADB_APP_PASSWORD :
    existingSecret(authFile, auth.uid) ?? safeToken();
  const keyFile = join(state, "stage4-auth-key");
  const key = existingSecret(keyFile) ?? safeToken();
  publish(authFile, authPassword, auth.uid, auth.gid);
  publish(keyFile, key);

  const name = config.MARIADB_DATABASE;
  const endpoint: DbEndpoint = {
    socketPath: config.MARIADB_SOCKET || undefined,
    host: config.MARIADB_HOST,
    port: Number(config.MARIADB_PORT),
  };
  const migratorHost = sqlAccountHost(endpoint);
  const db = await mariadb.createConnection({ ...dbConnectionOptions(endpoint), user: config.MARIADB_ROOT_USERNAME,
    ...(config.externalDatabase ? { database: name } : {}),
    password: config.MARIADB_ROOT_PASSWORD, connectTimeout: 3000, socketTimeout: 15000 });
  const lock = "dc24h:stage4:init:" + name;
  let phase = "database provisioning";
  try {
    const lockResult = await db.query("SELECT GET_LOCK(?,0) acquired", [lock]) as { acquired: number }[];
    if (Number(lockResult[0]?.acquired) !== 1) throw Error("Bootstrap already in progress");
    if (!config.externalDatabase) {
      await db.query("CREATE DATABASE IF NOT EXISTS " + escaped(name) + " CHARACTER SET utf8mb4 COLLATE utf8mb4_bin");
      await db.query("USE " + escaped(name));
    }
    if (config.fromInstaller) await verifyInstallation(db, config.INSTALLATION_ID);
    const migrator = config.externalDatabase ? config.MARIADB_APP_USERNAME : "stage4_init_" + randomBytes(8).toString("hex");
    const scratch = mkdtempSync("/run/dc24h-stage4-init-");
    try {
      chmodSync(scratch, 0o700);
      const pass = config.externalDatabase ? config.MARIADB_APP_PASSWORD : safeToken();
      if (!config.externalDatabase) {
        await db.query("CREATE USER " + accountSQL(migrator, migratorHost) + " IDENTIFIED BY ?", [pass]);
        await db.query("GRANT ALL PRIVILEGES ON " + escaped(name) + ".* TO " + accountSQL(migrator, migratorHost));
      }
      publish(join(scratch, "sql.password"), pass);
      publish(join(scratch, "native.ini"), nativeConfig(endpoint, name, migrator, join(scratch, "sql.password")));
      phase = "native MariaDB migration";
      command(binary("dc24h"), ["--config", join(scratch, "native.ini"), "--migrate-database"]);
      command(binary("dc24h"), ["--config", join(scratch, "native.ini"), "--database-status"]);
      phase = "Stage IV schema";
      await migrateStage4Database(db, install);
      await syncSchemaVersion(db, {
        schema_version: CURRENT_RELEASE_NAME,
        hub_version: CURRENT_HUB_VERSION,
        webadmin_version: CURRENT_WEBADMIN_VERSION,
      });
      phase = "Owner bootstrap";
      const webName = config.ADMIN_USERNAME;
      const hubName = config.sharedOwner ? webName : config.fromInstaller ? config.HUB_OWNER_USERNAME : undefined;
      let owner = "PRESERVED";
      if (!config.keepOwners) {
        const existing = await db.query("SELECT a.role, a.name, e.initial_owner, e.email, e.verified_at, " +
          "c.account_id credential FROM dc24h_accounts a LEFT JOIN dc24h_emails e ON e.account_id=a.id " +
          "LEFT JOIN dc24h_account_credentials c ON c.account_id=a.id " +
          "WHERE a.role='owner' OR LOWER(CONVERT(a.name USING utf8mb4)) IN (?,?)",
          [webName.toLowerCase(), (hubName ?? webName).toLowerCase()]) as
          { role: Buffer; name: Buffer; initial_owner: number | null; email: string | null; credential: bigint | null;
            verified_at: bigint | null }[];
        const webRows = existing.filter(row => row.initial_owner === 1);
        const hubRows = existing.filter(row => row.initial_owner !== 1);
        const webOwner = webRows[0];
        const hubOwner = hubRows[0];
        if (webRows.length > 1 || hubRows.length > 1 || (config.sharedOwner && hubRows.length > 0) ||
            (webOwner && (webOwner.role.toString() !== "owner" || webOwner.name.toString() !== webName ||
              webOwner.email !== config.ADMIN_EMAIL || !webOwner.credential)) ||
            (hubOwner && (!hubName || hubOwner.role.toString() !== "owner" || hubOwner.name.toString() !== hubName ||
              hubOwner.email !== null || !hubOwner.credential)))
          throw Error("Existing Owner requires an audited operator migration");
        owner = webOwner && webOwner.verified_at !== null ? "PASS" : "PENDING";
        const bootstrapOwner = (flag: string, accountName: string, secret: string, email?: string) => {
          const passwordFile = join(scratch, "owner.password");
          const emailFile = join(scratch, "owner.email");
          publish(passwordFile, secret);
          if (email) publish(emailFile, email);
          try {
            command(binary("dc24h-owner"), ["--config", join(scratch, "native.ini"), flag, accountName,
              "--password-file", passwordFile, ...(email ? ["--email-file", emailFile] : []), "--confirm-stopped"]);
          } finally {
            unlinkSync(passwordFile);
            if (email) unlinkSync(emailFile);
          }
        };
        if (!webOwner) {
          if (!config.ADMIN_INITIAL_PASSWORD) throw Error("ADMIN_INITIAL_PASSWORD is required for a fresh database");
          bootstrapOwner("--stage4-bootstrap", webName, config.ADMIN_INITIAL_PASSWORD, config.ADMIN_EMAIL);
        }
        if (hubName && !hubOwner && !config.sharedOwner) {
          phase = "Hub Owner bootstrap";
          if (!config.HUB_OWNER_PASSWORD) throw Error("HUB_OWNER_PASSWORD is required for a fresh database");
          bootstrapOwner("--bootstrap", hubName, config.HUB_OWNER_PASSWORD);
        }
        if (hubName && (config.sharedOwner || config.OWNER_ADC_CID)) {
          // The hub verifies a shared Owner's session CID at login.
          // Legacy independent Owners keep explicit nickname/CID enrollment.
          const sessionCid = config.sharedOwner && !config.OWNER_ADC_CID;
          phase = "Hub Owner credential";
          const enrolled = await db.query("SELECT i.nickname, i.cid, LEFT(c.secret,9) AS format FROM dc24h_account_adc_credentials c " +
            "JOIN dc24h_accounts a ON a.id=c.account_id LEFT JOIN dc24h_account_identities i ON i.account_id=a.id " +
            "WHERE a.name=? AND a.role='owner'", [hubName]) as { nickname: Buffer | null; cid: Buffer | null; format: Buffer }[];
          if (enrolled.length) {
            const row = enrolled[0]!;
            const compatible = sessionCid
              ? row.format.toString() === "DC24HADC2" && row.nickname === null && row.cid === null
              : row.format.toString() === "DC24HADC1" && row.nickname?.toString() === hubName &&
                row.cid?.toString() === config.OWNER_ADC_CID;
            if (!compatible) throw Error("Existing Owner requires an audited operator migration");
          } else {
            const adcKey = join(hubState, "adc.key");
            const password = config.sharedOwner ? config.ADMIN_INITIAL_PASSWORD : config.HUB_OWNER_PASSWORD;
            if (!password || !existingSecret(adcKey, auth.uid)) throw Error("Hub ADC key is missing");
            if (!config.HUB_OWNER_ADC_PASSWORD) throw Error("HUB_OWNER_ADC_PASSWORD is required to enroll the Hub Owner");
            const hubScratch = mkdtempSync("/run/dc24h-stage4-init-hub-");
            try {
              chownSync(hubScratch, auth.uid, auth.gid);
              chmodSync(hubScratch, 0o700);
              const sqlPassword = join(hubScratch, "sql.password");
              const ownerPassword = join(hubScratch, "owner.password");
              const adcPassword = join(hubScratch, "adc.password");
              publish(sqlPassword, pass, auth.uid, auth.gid);
              publish(join(hubScratch, "native.ini"), nativeConfig(endpoint, name, migrator, sqlPassword), auth.uid, auth.gid);
              publish(ownerPassword, password, auth.uid, auth.gid);
              publish(adcPassword, config.HUB_OWNER_ADC_PASSWORD, auth.uid, auth.gid);
              command(binary("dc24h-owner"), ["--config", join(hubScratch, "native.ini"),
                "--hub-enroll-owner", hubName,
                ...(sessionCid ? ["--session-cid"] : ["--nickname", hubName, "--cid", config.OWNER_ADC_CID]),
                "--adc-key-file", adcKey, "--password-file", ownerPassword, "--adc-password-file", adcPassword,
                ...(config.sharedOwner ? ["--share-webadmin-owner"] : []), "--confirm-stopped"], auth);
            } finally { rmSync(hubScratch, { recursive: true, force: true }); }
          }
        }
      }
      phase = "least-privilege SQL grants";
      const authUser = config.externalDatabase ? config.MARIADB_APP_USERNAME : config.MARIADB_APP_USERNAME + "_auth";
      if (!config.externalDatabase) {
        await provisionStage4Gateway(db, name, config.MARIADB_APP_USERNAME, config.MARIADB_APP_PASSWORD, endpoint);
        await provisionStage4Authority(db, name, authUser, authPassword, endpoint);
        if (config.fromInstaller) {
          await provisionStage4Hub(db, name, config.MARIADB_HUB_USERNAME, config.MARIADB_HUB_PASSWORD,
            endpoint, true, config.MARIADB_HUB_UPDATE_PASSWORD === "true");
        }
      }
      phase = "private runtime configuration";
      const apiToken = join(authDir, "api.token");
      publish(apiToken, existingSecret(apiToken, auth.uid) ?? safeToken(), auth.uid, auth.gid);
      publish(join(authDir, "auth.ini"),
        nativeConfig(endpoint, name, authUser, authFile, apiToken), auth.uid, auth.gid);
      const runtimePath = join(state, "stage4-runtime.json");
      const keepSmtp = config.keepOwners && !config.replaceSmtp;
      const mailFrom = keepSmtp ?
        (JSON.parse(readFileSync(runtimePath, "utf8")) as { mailFrom?: string }).mailFrom : config.SMTP_FROM;
      if (!keepSmtp) publish(join(mailDir, ".msmtprc"), msmtpConfig(config), web.uid, web.gid);
      withPinnedPrivateParent(runtimePath, () => publish(runtimePath,
        JSON.stringify({
          environment: config.STAGE4_ENVIRONMENT, database: name,
          ...(endpoint.socketPath ? { socketPath: endpoint.socketPath } : { host: endpoint.host, port: endpoint.port }),
          user: config.MARIADB_APP_USERNAME, password: config.MARIADB_APP_PASSWORD, key,
          origin: config.fromInstaller ? config.publicOrigin : undefined,
          ...(config.allowHttp ? { allowHttp: true } : {}),
          ...(config.externalDatabase ? { externalDatabase: true, mailFrom } : {}),
        }) + "\n"));
      if (production) publish(join(state, "stage4-activation.env"),
        "DC24H_STAGE4_STARTUP_ACK=OWNER_WEBADMIN_PUBLIC_ACTIVATION_GO\n" +
        `DC24H_STAGE4_ORIGIN=${config.publicOrigin}\n`);
      const result = { environment: config.STAGE4_ENVIRONMENT, database: name, schema: "PASS",
        schema_version: CURRENT_RELEASE_NAME, sql_grants: config.externalDatabase ? "PRECONFIGURED" : "PASS", administrator: "PASS",
        administrator_email: owner, hub_owner: hubName ? "PASS" : "NOT REQUESTED", smtp_delivery: "NOT TESTED" };
      process.stdout.write(JSON.stringify(result) + "\n");
    } finally {
      try {
        if (!config.externalDatabase) await db.query("DROP USER IF EXISTS " + accountSQL(migrator, migratorHost));
      }
      finally { rmSync(scratch, { recursive: true, force: true }); }
    }
  } catch (error) {
    // The connector can include SQL text and parameters in errors. Only
    // predefined phase names, numeric server codes and fixed diagnostics leave here.
    if (error instanceof Error && (/^(?:Existing Owner|ADMIN_INITIAL_PASSWORD|HUB_OWNER_PASSWORD|HUB_OWNER_ADC_PASSWORD)/.test(error.message) ||
        error.message === "Installer database belongs to another installation")) throw error;
    const errno = (error as { errno?: unknown }).errno;
    throw Error(phase + " failed" + (Number.isInteger(errno) ? " (MariaDB " + errno + ")" : ""));
  } finally {
    await db.query("DO RELEASE_LOCK(?)", [lock]).catch(() => {});
    await db.end().catch(() => {});
  }
}

main().catch(error => {
  const message = typeof error?.message === "string" ? error.message : "";
  process.stderr.write("Stage IV initialization FAIL: " + (stage4InitSafeMessage(message) ? message : "private input or connection error") + "\n");
  process.exitCode = 1;
});
