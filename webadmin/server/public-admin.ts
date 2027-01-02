import { parseAccount, parseAccounts, parseStaff } from "../src/lib/accounts.ts";
import { parseAdmin } from "../src/lib/admin.ts";
import { parseAudit } from "../src/lib/audit.ts";
import { BAN_FILTERS, parseBanResult, parseBans } from "../src/lib/bans.ts";
import { CERTIFICATE_TARGETS, isCertbotDirectory, isWindowsAcmeDirectory, parseCertificateSettings } from "../src/lib/certificates.ts";
import { EDITABLE_SETTINGS, validSetting } from "../src/lib/configuration-editor.ts";
import type { EditableSetting } from "../src/lib/configuration-editor.ts";
import { parseHubServiceResult } from "../src/lib/hub-service.ts";
import { isBotNickname, isHubDescription, isHubName, isHubProfileField, parseHubName, parseHubProfile } from "../src/lib/hub-name.ts";
import {
  HUBLIST_INTERVAL_MAX, isHublistAddress, isHublistEntryAddress, isHublistEntryNumber, isHublistMetadata,
  isHublistPort, isHublistPublished, isHublistTargets, isHublistWebsite, parseHublistSettings,
} from "../src/lib/hublist.ts";
import {
  MESSAGE_BYTE_LIMIT, messageActionText, messageCommand, messageCountryCode, messageFlagMask, messageInterval, messageRevision,
  messageRole, messageScheduleWindow, parseMessageActionCheck, parseMessageActionPreview, parseMessageActionStatus, parseMessageActions,
} from "../src/lib/message-actions.ts";
import { parseManagement } from "../src/lib/management.ts";
import {
  kickOutcomes, kickSources, moderationCategories, moderationInstance, operationId,
  parseBanPolicy, parseBanPreview, parseBanTarget, parseKickEvent, parseKickPage, parseKickResult,
  parseApproval, parseBanPlan, parseBanPlans, parseBatch, parseBatchPreview, parseCaseCreated,
  parseCaseDetail, parseCasePage, parseCaseUpdated, parseMyModeration, parseOverlaps,
  parseRestrictionResult, parseRestrictions, parseReviews,
  parseBanWatch, parseDelayedKick, parseDuties, parseExceptions, parseFloodWatch, parseKickBatch,
  parseReconnect, parseRedirects, parseWarning,
  parseModerationMetrics, parseRedaction, parseRetention,
  parseModerationMailPreference,
} from "../src/lib/moderation-records.ts";
import { accountPassword } from "../src/lib/account-password.ts";
import { ACCOUNT_ROLES } from "../src/lib/roles.ts";
import { isRoleWelcomeText, isWelcomeRole, parseRoleWelcome } from "../src/lib/role-welcome.ts";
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
const banTarget = { kind: (value: string) => ["account", "cid", "ip"].includes(value), subject: text(64) };
const liveTarget = { target_session: id, instance: moderationInstance };
const kickDetails = {
  operation_id: operationId, category: (value: string) => Object.hasOwn(moderationCategories, value), staff_note: text(512, 0),
};
const optionalOperation = { operation_id: operationId };
const kickExecution = { ...liveTarget, ...kickDetails, reason: text(256), confirm: (value: string) => value === "KICK" };
const changed = (value: unknown) => {
  if (record(value).changed !== true) throw Error("Invalid moderation update");
  return { changed: true as const };
};
const entries = { entries: text(3500) };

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
  address: isHublistAddress, website: isHublistWebsite,
  network: (value: string) => isHublistMetadata(value, "NE"), owner: (value: string) => isHublistMetadata(value, "OW"),
  published: isHublistPublished,
};
const hublistEntryValue = { entry: (value: string) => value === "", address: isHublistEntryAddress, port: isHublistPort };
const botFields = { bot_nickname: isBotNickname, bot_description: isHubDescription };
const sendUserInfoField = { send_user_info: (value: string) => value === "0" || value === "1" };

const messageSelectionFields = { command: messageCommand, expected: messageRevision };
const messageRuleFields = {
  command: messageCommand,
  definition: (value: string) => value.length > 0 && messageActionText(value, MESSAGE_BYTE_LIMIT, true),
  description: (value: string) => messageActionText(value, 160), sender: (value: string) => messageActionText(value, 64),
  minimum: messageRole, maximum: messageRole,
  flags: (value: string) => decimal(value) && messageFlagMask(Number(value)),
  interval_seconds: (value: string) => decimal(value) && messageInterval(Number(value)),
};
const messageWriteFields = { ...messageRuleFields, expected: messageRevision };
const messageWindowField = { schedule_window: messageScheduleWindow };

const operations = {
  "management": { fields: {}, parse: parseManagement },
  "session.idle.get": { fields: {}, parse: parseSessionIdle },
  "session.idle.set": { writes: true, fields: { seconds: value => id(value) && Number(value) <= maxStage4SessionIdleSeconds },
    parse: parseSessionIdle },
  "hub.name.set": { writes: true, fields: { name: isHubName }, parse: parseHubName },
  "hub.profile.set": { writes: true, fields: { name: isHubName, description: isHubDescription, topic: isHubProfileField },
    parse: parseHubProfile },
  "hub.language.get": { fields: {}, parse: parseHubLanguage },
  "hub.language.set": { writes: true, fields: { code: languageCode }, parse: parseHubLanguage },
  "hub.welcome.get": { fields: { role: isWelcomeRole }, parse: parseRoleWelcome },
  "hub.welcome.set": { writes: true, fields: { role: isWelcomeRole, message: isRoleWelcomeText, expected: isRoleWelcomeText },
    parse: parseRoleWelcome },
  "hub.messages.list": { fields: {}, parse: parseMessageActions },
  "hub.messages.check": { fields: { command: messageCommand }, parse: parseMessageActionCheck },
  "hub.messages.check_draft": { fields: messageRuleFields, parse: parseMessageActionCheck },
  "hub.messages.preview_draft": { fields: messageRuleFields, parse: parseMessageActionPreview },
  "hub.messages.status": { fields: messageSelectionFields, parse: parseMessageActionStatus },
  "hub.messages.preview": { fields: { ...messageSelectionFields, topic: isHubProfileField,
    country: value => value === "" || messageCountryCode(value) }, parse: parseMessageActionPreview },
  "hub.messages.add": { writes: true, fields: messageWriteFields, parse: parseMessageActions },
  "hub.messages.set": { writes: true, fields: messageWriteFields, parse: parseMessageActions },
  "hub.messages.delete": { writes: true, fields: messageSelectionFields, parse: parseMessageActions },
  "hub.messages.copy": { writes: true, fields: { ...messageSelectionFields, source: messageCommand }, parse: parseMessageActions },
  "hub.messages.pause": { writes: true, fields: messageSelectionFields, parse: parseMessageActions },
  "hub.messages.resume": { writes: true, fields: messageSelectionFields, parse: parseMessageActions },
  "hub.messages.reload_source": { writes: true, fields: messageSelectionFields, parse: parseMessageActions },
  "hub.share.set": { writes: true, fields: { scope: isLimitScope, min_share: isShareBytes, max_share: isShareBytes },
    parse: parseShareLimitsResult },
  "hub.users.set": { writes: true, fields: { scope: isLimitScope, max_users: value => value === "default" || isUserLimitCount(value) },
    parse: parseUserLimitsResult },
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
  "kick.live": { writes: true, fields: { ...liveTarget, reason: text(256), confirm: value => value === "KICK" }, parse: parseKickResult },
  "kicks.list": { fields: { before: decimal, actor: decimal, since: decimal, until: decimal,
    outcome: value => !value || (kickOutcomes as readonly string[]).includes(value),
    source: value => !value || (kickSources as readonly string[]).includes(value),
    category: value => !value || Object.hasOwn(moderationCategories, value) }, parse: parseKickPage },
  "kicks.detail": { fields: { id }, parse: parseKickEvent },
  "kicks.operation": { fields: optionalOperation, parse: parseKickEvent },
  "kicks.warn": { writes: true, fields: { ...liveTarget, reason: text(256) }, parse: parseWarning },
  "kicks.watch": { writes: true, fields: { ...liveTarget, reason: text(256) }, parse: parseWarning },
  "kicks.watch.status": { fields: liveTarget, parse: parseFloodWatch },
  "kicks.conditional": { writes: true, fields: kickExecution, parse: parseKickResult },
  "kicks.delay": { writes: true, fields: kickExecution, parse: parseDelayedKick },
  "kicks.cancel": { writes: true, fields: { id }, parse: changed },
  "kicks.technical": { writes: true, fields: kickExecution, parse: parseKickResult },
  "kicks.reconnect": { fields: { id }, parse: parseReconnect },
  "kicks.redirect": { writes: true, fields: { ...kickExecution, redirect_id: id, revision: id }, parse: parseKickResult },
  "kicks.batch": { writes: true, fields: { ...kickDetails, instance: moderationInstance, targets: text(100),
    reason: text(256), confirm: value => value === "KICK" }, parse: parseKickBatch },
  "bans.list": { fields: { ...cursor, state: value => (BAN_FILTERS as readonly string[]).includes(value) }, parse: parseBans },
  "bans.create": { writes: true, fields: { ...banTarget, reason: text(256), expiry },
  parse: parseBanResult },
  "bans.revoke": { writes: true, fields: target, parse: parseBanResult },
  "bans.preview": { fields: { ...banTarget, expiry }, parse: parseBanPreview },
  "bans.prepare": { fields: liveTarget, parse: parseBanTarget },
  "bans.status": { fields: { id }, parse: parseBanPolicy },
  "bans.observe": { writes: true, fields: { subject: banTarget.subject }, parse: parseBanWatch },
  "bans.observe.status": { fields: { token: moderationInstance }, parse: parseBanWatch },
  "bans.operation": { fields: optionalOperation, parse: parseBanResult },
  "bans.live.create": { writes: true, fields: { ...liveTarget, ...banTarget, reason: text(256), expiry, ...optionalOperation,
    target_role: value => value === "guest" || (ACCOUNT_ROLES as readonly string[]).includes(value),
    mode: value => value === "ban" || value === "cooldown" }, parse: parseBanResult },
  "bans.latest": { fields: {}, parse: parseBanResult },
  "bans.overlaps": { fields: { id }, parse: parseOverlaps },
  "bans.replace": { writes: true, fields: { ...target, ...optionalOperation, new_kind: banTarget.kind,
    subject: banTarget.subject, reason: text(256), expiry, mode: value => ["shorten","extend","narrow","reason"].includes(value) },
  parse: parseBanResult },
  "bans.plans": { fields: { before: decimal }, parse: parseBanPlans },
  "bans.approval.set": { writes: true, fields: { enabled: value => value === "0" || value === "1" }, parse: parseApproval },
  "bans.plan.submit": { writes: true, fields: { ...optionalOperation, ...banTarget, reason: text(256), expiry, starts_at: decimal },
    parse: parseBanPlan },
  "bans.plan.decide": { writes: true, fields: { ...target, decision: value => ["approve","cancel","return"].includes(value) },
    parse: parseBanPlan },
  "bans.batch.preview": { fields: entries, parse: parseBatchPreview },
  "bans.import.preview": { fields: entries, parse: parseBatchPreview },
  "bans.batch": { writes: true, fields: { ...entries, ...optionalOperation }, parse: parseBatch },
  "bans.import": { writes: true, fields: { ...entries, ...optionalOperation }, parse: parseBatch },
  "bans.batch.result": { fields: optionalOperation, parse: parseBatch },
  "bans.reviews": { fields: cursor, parse: parseReviews },
  "bans.review.set": { writes: true, fields: { id, assignee: id, due_at: id, note: text(512,0),
    reviewed: value => value === "0" || value === "1" }, parse: changed },
  "restrictions.list": { fields: { before: decimal }, parse: parseRestrictions },
  "restrictions.create": { writes: true, fields: { account: id, scope: value => ["public","private","search"].includes(value),
    reason: text(256), seconds: id, ban_id: decimal }, parse: parseRestrictionResult },
  "restrictions.shorten": { writes: true, fields: { ...target, end: decimal }, parse: changed },
  "duties.list": { fields: cursor, parse: parseDuties },
  "duties.set": { writes: true, fields: { account: id, starts_at: decimal, ends_at: id, max_seconds: id,
    channels: value => ["adc","webadmin","both"].includes(value), scope: value => ["kick","account","combined"].includes(value),
    revision: decimal }, parse: changed },
  "duties.revoke": { writes: true, fields: { account: id, revision: id }, parse: changed },
  "exceptions.list": { fields: { before: decimal }, parse: parseExceptions },
  "exceptions.create": { writes: true, fields: { ban_id: id, account: id, reason: text(256), seconds: id }, parse: changed },
  "exceptions.revoke": { writes: true, fields: target, parse: changed },
  "redirects.list": { fields: {}, parse: parseRedirects },
  "redirects.set": { writes: true, fields: { id: decimal, revision: decimal, label: text(64), address: text(256),
    enabled: value => value === "0" || value === "1" }, parse: changed },
  "cases.list": { fields: { before: decimal, state: value => ["open","closed","archived"].includes(value) }, parse: parseCasePage },
  "cases.detail": { fields: { ...cursor, id }, parse: parseCaseDetail },
  "cases.create": { writes: true, fields: { ...banTarget, title: text(256) }, parse: parseCaseCreated },
  "cases.change": { writes: true, fields: { ...target, change: value => ["note","assign","archive","close","reopen","ban","kick"].includes(value),
    value: text(512,0) }, parse: parseCaseUpdated },
  "cases.metrics": { fields: {}, parse: parseModerationMetrics },
  "cases.retention.preview": { fields: { before: id }, parse: parseRetention },
  "cases.retention.apply": { writes: true, fields: { before: id }, parse: parseRedaction },
  "my.moderation": { fields: { before: decimal }, parse: parseMyModeration },
  "my.moderation.mail": { writes: true, fields: { enabled: value => value === "1" || value === "0" },
    parse: parseModerationMailPreference },
  "my.appeal": { writes: true, fields: { id, message: text(512) }, parse: value => {
    if (record(value).received !== true) throw Error("Invalid appeal result");
    return { received: true as const };
  } },
  "appeals.public": { writes: true, fields: { reference: moderationInstance, message: text(384), contact: text(96,0) }, parse: value => {
    if (record(value).received !== true) throw Error("Invalid appeal result");
    return { received: true as const };
  } },
  "audit.list": { fields: cursor, parse: parseAudit },
} satisfies Record<string, { fields: Record<string, Validator>; parse: (value: unknown) => unknown; writes?: true }>;

export type PublicAdminOperation = keyof typeof operations;
export function liveModerationOperation(operation: PublicAdminOperation): boolean {
  return ["kick.live", "bans.preview", "bans.prepare", "bans.status", "bans.live.create", "bans.observe", "bans.observe.status"].includes(operation) ||
    (operation.startsWith("kicks.") && !["kicks.list","kicks.detail","kicks.operation"].includes(operation));
}
export type PublicAdminInput<K extends PublicAdminOperation> =
  Record<keyof typeof operations[K]["fields"], string> &
  (K extends "kick.live" ? Partial<Record<keyof typeof kickDetails | "rule_reference", string>> : unknown) &
  (K extends "bans.create" | "bans.revoke" ? { operation_id?: string } : unknown) &
  (K extends "hub.profile.set" ? Partial<Record<keyof typeof botFields | keyof typeof sendUserInfoField, string>> : unknown) &
  (K extends "hub.users.set" ? { expected_override?: string } : unknown) &
  (K extends "hub.messages.add" | "hub.messages.set" | "hub.messages.check_draft" | "hub.messages.preview_draft"
    ? { schedule_window?: string } : unknown) &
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
  const expectedUserLimit = name === "hub.users.set" && Object.hasOwn(values, "expected_override");
  const hasMessageWindow = (name === "hub.messages.add" || name === "hub.messages.set" ||
    name === "hub.messages.check_draft" || name === "hub.messages.preview_draft") &&
    Object.hasOwn(values, "schedule_window");
  const changes = name === "configuration.validate" || name === "configuration.write"
    ? EDITABLE_SETTINGS.filter(key => Object.hasOwn(values, key)) : [];
  if ((name === "configuration.validate" || name === "configuration.write") && !changes.length) return null;
  const idleConfirmation = (name === "configuration.write" || name === "configuration.restore") &&
    Object.hasOwn(values, "confirm_idle_off");
  if (name === "configuration.write" && values.network_idle_timeout === "0" && !idleConfirmation) return null;
  const detailedKick = name === "kick.live" && Object.hasOwn(values, "operation_id");
  const trackedBan = (name === "bans.create" || name === "bans.revoke") && Object.hasOwn(values, "operation_id");
  const entries = Object.entries<Validator>({
    ...fields, ...(hasBot ? botFields : {}), ...(hasSendUserInfo ? sendUserInfoField : {}),
    ...(hasMessageWindow ? messageWindowField : {}),
    ...(expectedUserLimit ? { expected_override: value => value === "default" || isUserLimitCount(value) } : {}),
    ...(detailedKick ? kickDetails : {}), ...(trackedBan ? optionalOperation : {}),
    ...(detailedKick && Object.hasOwn(values,"rule_reference") ? { rule_reference: text(64,0) } : {}),
    ...Object.fromEntries(changes.map(key => [key, (value: string) => validSetting(key, value)])),
    ...(idleConfirmation ? { confirm_idle_off: (value: string) => value === "1" } : {}),
  });
  if (Object.keys(values).length !== entries.length || !entries.every(([field, valid]) =>
    Object.hasOwn(values, field) && typeof values[field] === "string" && valid(values[field]))) return null;
  const validated = values as Record<string, string>;
  if (name === "hub.users.set" && validated.scope === "global" &&
      [validated.max_users, validated.expected_override].some(value => Number(value) === 0)) return null;
  if (hasMessageWindow && validated.interval_seconds === "0") return null;
  if (name === "hublist.entry" && !hublistEntryValue[validated.field as keyof typeof hublistEntryValue](validated.value)) return null;
  return { operation: name, values: validated, parse, writes: "writes" in operations[name] };
}
