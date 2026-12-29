import { parseAccount, parseAccounts, parseStaff } from "../src/lib/accounts.ts";
import { parseAdmin } from "../src/lib/admin.ts";
import { parseAudit } from "../src/lib/audit.ts";
import { BAN_FILTERS, parseBanResult, parseBans } from "../src/lib/bans.ts";
import { CERTIFICATE_TARGETS, isCertbotDirectory, isWindowsAcmeDirectory, parseCertificateSettings } from "../src/lib/certificates.ts";
import { EDITABLE_SETTINGS, validSetting } from "../src/lib/configuration-editor.ts";
import type { EditableSetting } from "../src/lib/configuration-editor.ts";
import { parseHubServiceResult } from "../src/lib/hub-service.ts";
import { isBotNickname, isHubName, isHubProfileField, parseHubName, parseHubProfile } from "../src/lib/hub-name.ts";
import {
  HUBLIST_INTERVAL_MAX, isHublistAddress, isHublistEntryAddress, isHublistEntryNumber, isHublistMetadata,
  isHublistPort, isHublistPublished, isHublistTargets, isHublistWebsite, parseHublistSettings,
} from "../src/lib/hublist.ts";
import { parseManagement } from "../src/lib/management.ts";
import { accountPassword } from "../src/lib/account-password.ts";
import { ACCOUNT_ROLES } from "../src/lib/roles.ts";
import { isLimitScope, isShareBytes, isUserLimitCount, parseShareLimitsResult, parseUserLimitsResult } from "../src/lib/user-limits.ts";
import { maintenanceRevision, parseWindowsConfiguration, parseWindowsService } from "../src/lib/windows-maintenance.ts";
import { maxStage4SessionIdleSeconds } from "./stage4-store.ts";

type Validator = (value: string) => boolean;
const decimal: Validator = value => /^(0|[1-9][0-9]{0,18})$/.test(value) && BigInt(value) <= 9223372036854775807n;
const id: Validator = value => decimal(value) && value !== "0";
const text = (bytes: number, min = 1): Validator => value =>
  value.length >= min && Buffer.byteLength(value) <= bytes && !/[\u0000-\u001f\u007f]/u.test(value);
const switchValue: Validator = value => value === "on" || value === "off";
const password = accountPassword;
const cursor = { after: decimal };
const target = { id, revision: id };
const expiry: Validator = value => value === "permanent" ||
  (value.startsWith("duration:") && id(value.slice(9)) && Number(value.slice(9)) <= 31536000) ||
  (value.startsWith("until:") && id(value.slice(6)) && Number(value.slice(6)) <= 253402300799);

const record = (value: unknown) => {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("Invalid administrator response");
  return value as Record<string, unknown>;
};
const accountResult = (value: unknown) => {
  const data = record(value);
  if (data.maintenance !== true) throw Error("Invalid account response");
  return { account: parseAccount(data.account) };
};
function parseSessionIdle(value: unknown) {
  const { seconds } = record(value);
  if (typeof seconds !== "number" || !Number.isInteger(seconds) || seconds < 1 || seconds > maxStage4SessionIdleSeconds)
    throw Error("Invalid WebAdmin session policy");
  return { seconds };
}

const languageCode = (value: unknown): value is string =>
  typeof value === "string" && value.length === 2 && /^[a-z]{2}$/.test(value);

function parseHubLanguage(value: unknown) {
  const { code, available, editable } = record(value);
  if (!languageCode(code) || !Array.isArray(available) || !available.every(languageCode) ||
      !available.includes(code) || typeof editable !== "boolean") throw Error("Invalid hub language settings");
  return { code, available, editable };
}

const hublistSettingsFields = {
  enabled: switchValue, ping_enabled: switchValue, register_on_startup: switchValue,
  registration_interval: (value: string) => decimal(value) && Number(value) <= HUBLIST_INTERVAL_MAX,
  address: isHublistAddress, website: isHublistWebsite, network: isHublistMetadata, owner: isHublistMetadata,
  published: isHublistPublished,
};
const hublistEntryValue = { entry: (value: string) => value === "", address: isHublistEntryAddress, port: isHublistPort };
const botFields = { bot_nickname: isBotNickname, bot_description: isHubProfileField };
const sendUserInfoField = { send_user_info: (value: string) => value === "0" || value === "1" };

const operations = {
  "management": { fields: {}, parse: parseManagement },
  "session.idle.get": { fields: {}, parse: parseSessionIdle },
  "session.idle.set": { writes: true, fields: { seconds: value => id(value) && Number(value) <= maxStage4SessionIdleSeconds },
    parse: parseSessionIdle },
  "hub.name.set": { writes: true, fields: { name: isHubName }, parse: parseHubName },
  "hub.profile.set": { writes: true, fields: { name: isHubName, description: isHubProfileField, topic: isHubProfileField },
    parse: parseHubProfile },
  "hub.language.get": { fields: {}, parse: parseHubLanguage },
  "hub.language.set": { writes: true, fields: { code: languageCode }, parse: parseHubLanguage },
  "hub.share.set": { writes: true, fields: { scope: isLimitScope, min_share: isShareBytes, max_share: isShareBytes },
    parse: parseShareLimitsResult },
  "hub.users.set": { writes: true, fields: { scope: isLimitScope, max_users: isUserLimitCount }, parse: parseUserLimitsResult },
  "hublist.status": { fields: {}, parse: parseHublistSettings },
  "hublist.set": { writes: true, fields: { ...hublistSettingsFields, targets: isHublistTargets }, parse: parseHublistSettings },
  "hublist.settings.set": { writes: true, fields: hublistSettingsFields, parse: parseHublistSettings },
  "hublist.entry": {
    writes: true,
    fields: { action: value => value === "add" || value === "del",
      slot: isHublistEntryNumber,
      field: value => Object.hasOwn(hublistEntryValue, value), value: value => value.length <= 256 },
    parse: parseHublistSettings,
  },
  "hublist.limit.set": { writes: true, fields: { max_entries: isHublistEntryNumber }, parse: parseHublistSettings },
  "certificates.status": { fields: {}, parse: parseCertificateSettings },
  "certificates.set": { writes: true, fields: { target: value => (CERTIFICATE_TARGETS as readonly string[]).includes(value),
    mode: value => value === "custom" || value === "letsencrypt",
    directory: value => value === "" || isCertbotDirectory(value) || isWindowsAcmeDirectory(value) }, parse: parseCertificateSettings },
  "service.status": { fields: {}, parse: parseWindowsService },
  "service.start": { writes: true, fields: {}, parse: value => parseHubServiceResult(value, "start") },
  "service.stop": { writes: true, fields: {}, parse: value => parseHubServiceResult(value, "stop") },
  "service.restart": { writes: true, fields: {}, parse: value => parseHubServiceResult(value, "restart") },
  "configuration.read": { fields: {}, parse: parseWindowsConfiguration },
  "configuration.validate": { fields: { revision: maintenanceRevision }, parse: parseWindowsConfiguration },
  "configuration.write": { writes: true, fields: { revision: maintenanceRevision }, parse: parseWindowsConfiguration },
  "configuration.restore": { writes: true, fields: { revision: maintenanceRevision }, parse: parseWindowsConfiguration },
  "admin": { fields: {}, parse: parseAdmin },
  "accounts.list": { fields: cursor, parse: parseAccounts },
  "accounts.staff": { fields: cursor, parse: parseStaff },
  "accounts.detail": { fields: { id }, parse: accountResult },
  "accounts.create": { writes: true, fields: { name: text(64), password }, parse: accountResult },
  "accounts.activate": { writes: true, fields: target, parse: accountResult },
  "accounts.disable": { writes: true, fields: target, parse: accountResult },
  "accounts.reset": { writes: true, fields: { ...target, password }, parse: accountResult },
  "accounts.role": { writes: true, fields: { ...target, role: value => value !== "owner" &&
    (ACCOUNT_ROLES as readonly string[]).includes(value) }, parse: accountResult },
  "kick.live": { writes: true, fields: { target_session: value => /^[1-9][0-9]{0,18}$/.test(value) && BigInt(value)<=9223372036854775807n,
    instance: value => /^[a-f0-9]{32}$/.test(value), reason: text(256), confirm: value => value === "KICK" },
    parse: (value: unknown) => {
      if (!value || typeof value !== "object" || !("kicked" in value) || value.kicked !== true) throw Error("invalid_kick_result");
      return { kicked: true as const };
    } },
  "bans.list": { fields: { ...cursor, state: value => (BAN_FILTERS as readonly string[]).includes(value) }, parse: parseBans },
  "bans.create": { writes: true, fields: { kind: value => ["account", "cid", "ip"].includes(value),
    subject: text(64), reason: text(256), expiry },
  parse: parseBanResult },
  "bans.revoke": { writes: true, fields: target, parse: parseBanResult },
  "audit.list": { fields: cursor, parse: parseAudit },
} satisfies Record<string, { fields: Record<string, Validator>; parse: (value: unknown) => unknown; writes?: true }>;

export type PublicAdminOperation = keyof typeof operations;
export type PublicAdminInput<K extends PublicAdminOperation> =
  Record<keyof typeof operations[K]["fields"], string> &
  (K extends "hub.profile.set" ? Partial<Record<keyof typeof botFields | keyof typeof sendUserInfoField, string>> : unknown) &
  (K extends "configuration.validate" | "configuration.write" ? Partial<Record<EditableSetting, string>> : unknown) &
  (K extends "configuration.write" | "configuration.restore" ? { confirm_idle_off?: "1" } : unknown);
export type PublicAdminResult<K extends PublicAdminOperation> = ReturnType<typeof operations[K]["parse"]>;

export function readAdminInput(input: Record<string, unknown>) {
  const { operation, ...values } = input;
  if (typeof operation !== "string" || !Object.hasOwn(operations, operation)) return null;
  const name = operation as PublicAdminOperation;
  const { fields, parse } = operations[name];
  const hasBot = name === "hub.profile.set" && (Object.hasOwn(values, "bot_nickname") || Object.hasOwn(values, "bot_description"));
  const hasSendUserInfo = name === "hub.profile.set" && Object.hasOwn(values, "send_user_info");
  const changes = name === "configuration.validate" || name === "configuration.write"
    ? EDITABLE_SETTINGS.filter(key => Object.hasOwn(values, key)) : [];
  if ((name === "configuration.validate" || name === "configuration.write") && !changes.length) return null;
  const idleConfirmation = (name === "configuration.write" || name === "configuration.restore") &&
    Object.hasOwn(values, "confirm_idle_off");
  if (name === "configuration.write" && values.network_idle_timeout === "0" && !idleConfirmation) return null;
  const entries = Object.entries<Validator>({
    ...fields, ...(hasBot ? botFields : {}), ...(hasSendUserInfo ? sendUserInfoField : {}),
    ...Object.fromEntries(changes.map(key => [key, (value: string) => validSetting(key, value)])),
    ...(idleConfirmation ? { confirm_idle_off: (value: string) => value === "1" } : {}),
  });
  if (Object.keys(values).length !== entries.length || !entries.every(([field, valid]) =>
    Object.hasOwn(values, field) && typeof values[field] === "string" && valid(values[field]))) return null;
  const validated = values as Record<string, string>;
  if (name === "hub.users.set" && validated.scope === "global" && Number(validated.max_users) === 0) return null;
  if (name === "hublist.entry" && !hublistEntryValue[validated.field as keyof typeof hublistEntryValue](validated.value)) return null;
  return { operation: name, values: validated, parse, writes: "writes" in operations[name] };
}
