import { parseAccount, parseAccounts, parseStaff } from "../src/lib/accounts.ts";
import { parseAdmin } from "../src/lib/admin.ts";
import { parseAudit } from "../src/lib/audit.ts";
import { BAN_FILTERS, parseBanResult, parseBans } from "../src/lib/bans.ts";
import { CERTIFICATE_TARGETS, isCertbotDirectory, parseCertificateSettings } from "../src/lib/certificates.ts";
import { isBotNickname, isHubName, isHubProfileField, parseHubName, parseHubProfile } from "../src/lib/hub-name.ts";
import {
  HUBLIST_INTERVAL_MAX, isHublistAddress, isHublistEntryAddress, isHublistEntryNumber, isHublistMetadata,
  isHublistPort, isHublistPublished, isHublistTargets, isHublistWebsite, parseHublistSettings,
} from "../src/lib/hublist.ts";
import { parseManagement } from "../src/lib/management.ts";
import { ACCOUNT_ROLES } from "../src/lib/roles.ts";
import { isLimitScope, isShareBytes, isUserLimitCount, parseShareLimitsResult, parseUserLimitsResult } from "../src/lib/user-limits.ts";

type Validator = (value: string) => boolean;
const decimal: Validator = value => /^(0|[1-9][0-9]{0,18})$/.test(value) && BigInt(value) <= 9223372036854775807n;
const id: Validator = value => decimal(value) && value !== "0";
const text = (bytes: number, min = 1): Validator => value =>
  value.length >= min && Buffer.byteLength(value) <= bytes && !/[\u0000-\u001f\u007f]/u.test(value);
const proof = text(1024);
const switchValue: Validator = value => value === "on" || value === "off";
const password = text(1024, 15);
const cursor = { after: decimal };
const target = { proof, id, revision: id };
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

const hublistSettingsFields = {
  enabled: switchValue, ping_enabled: switchValue, register_on_startup: switchValue,
  registration_interval: (value: string) => decimal(value) && Number(value) <= HUBLIST_INTERVAL_MAX,
  address: isHublistAddress, website: isHublistWebsite, network: isHublistMetadata, owner: isHublistMetadata,
  published: isHublistPublished, proof,
};
const hublistEntryValue = { entry: (value: string) => value === "", address: isHublistEntryAddress, port: isHublistPort };
const botFields = { bot_nickname: isBotNickname, bot_description: isHubProfileField };

const operations = {
  "management": { fields: {}, parse: parseManagement },
  "hub.name.set": { fields: { name: isHubName, proof }, parse: parseHubName },
  "hub.profile.set": { fields: { name: isHubName, description: isHubProfileField, topic: isHubProfileField, proof },
    parse: parseHubProfile },
  "hub.share.set": { fields: { scope: isLimitScope, min_share: isShareBytes, max_share: isShareBytes, proof },
    parse: parseShareLimitsResult },
  "hub.users.set": { fields: { scope: isLimitScope, max_users: isUserLimitCount, proof }, parse: parseUserLimitsResult },
  "hublist.status": { fields: {}, parse: parseHublistSettings },
  "hublist.set": { fields: { ...hublistSettingsFields, targets: isHublistTargets }, parse: parseHublistSettings },
  "hublist.settings.set": { fields: hublistSettingsFields, parse: parseHublistSettings },
  "hublist.entry": {
    fields: { action: value => value === "add" || value === "del",
      slot: isHublistEntryNumber,
      field: value => Object.hasOwn(hublistEntryValue, value), value: value => value.length <= 256, proof },
    parse: parseHublistSettings,
  },
  "hublist.limit.set": { fields: { max_entries: isHublistEntryNumber, proof }, parse: parseHublistSettings },
  "certificates.status": { fields: {}, parse: parseCertificateSettings },
  "certificates.set": { fields: { target: value => (CERTIFICATE_TARGETS as readonly string[]).includes(value),
    mode: value => value === "custom" || value === "letsencrypt",
    directory: value => value === "" || isCertbotDirectory(value), proof }, parse: parseCertificateSettings },
  "admin": { fields: {}, parse: parseAdmin },
  "accounts.list": { fields: cursor, parse: parseAccounts },
  "accounts.staff": { fields: cursor, parse: parseStaff },
  "accounts.detail": { fields: { id }, parse: accountResult },
  "accounts.create": { fields: { proof, name: text(64), password }, parse: accountResult },
  "accounts.activate": { fields: target, parse: accountResult },
  "accounts.disable": { fields: target, parse: accountResult },
  "accounts.reset": { fields: { ...target, password }, parse: accountResult },
  "accounts.role": { fields: { ...target, role: value => value !== "owner" &&
    (ACCOUNT_ROLES as readonly string[]).includes(value) }, parse: accountResult },
  "kick.live": { fields: { target_session: value => /^[1-9][0-9]{0,18}$/.test(value) && BigInt(value)<=9223372036854775807n,
    instance: value => /^[a-f0-9]{32}$/.test(value), proof, reason: text(256), confirm: value => value === "KICK" },
    parse: (value: unknown) => {
      if (!value || typeof value !== "object" || !("kicked" in value) || value.kicked !== true) throw Error("invalid_kick_result");
      return { kicked: true as const };
    } },
  "bans.list": { fields: { ...cursor, state: value => (BAN_FILTERS as readonly string[]).includes(value) }, parse: parseBans },
  "bans.create": { fields: { proof, kind: value => ["account", "cid", "ip"].includes(value),
    subject: text(64), reason: text(256), expiry },
  parse: parseBanResult },
  "bans.revoke": { fields: target, parse: parseBanResult },
  "audit.list": { fields: { ...cursor, proof }, parse: parseAudit },
} satisfies Record<string, { fields: Record<string, Validator>; parse: (value: unknown) => unknown }>;

export type PublicAdminOperation = keyof typeof operations;
export type PublicAdminInput<K extends PublicAdminOperation> =
  Record<keyof typeof operations[K]["fields"], string> &
  (K extends "hub.profile.set" ? Partial<Record<keyof typeof botFields, string>> : unknown);
export type PublicAdminResult<K extends PublicAdminOperation> = ReturnType<typeof operations[K]["parse"]>;

export function readAdminInput(input: Record<string, unknown>) {
  const { operation, ...values } = input;
  if (typeof operation !== "string" || !Object.hasOwn(operations, operation)) return null;
  const name = operation as PublicAdminOperation;
  const { fields, parse } = operations[name];
  const hasBot = name === "hub.profile.set" && (Object.hasOwn(values, "bot_nickname") || Object.hasOwn(values, "bot_description"));
  const entries = Object.entries<Validator>(hasBot ? { ...fields, ...botFields } : fields);
  if (Object.keys(values).length !== entries.length || !entries.every(([field, valid]) =>
    Object.hasOwn(values, field) && typeof values[field] === "string" && valid(values[field]))) return null;
  const validated = values as Record<string, string>;
  if (name === "hub.users.set" && validated.scope === "global" && Number(validated.max_users) === 0) return null;
  if (name === "hublist.entry" && !hublistEntryValue[validated.field as keyof typeof hublistEntryValue](validated.value)) return null;
  return { operation: name, values: validated, parse };
}
