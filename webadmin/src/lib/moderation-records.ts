import { parseBan, parseObservedAt } from "./bans.ts";
import { ROLE_KEYS } from "./roles.ts";

export const moderationCategories = {
  other: { en: "", pl: "" },
  flood: { en: "Too many chat messages.", pl: "Zbyt wiele wiadomości na czacie." },
  harassment: { en: "Harassment of hub users.", pl: "Nękanie użytkowników huba." },
  private_messages: { en: "Disruptive private messages.", pl: "Uciążliwe wiadomości prywatne." },
  hub_rules: { en: "Violation of the hub rules.", pl: "Naruszenie regulaminu huba." },
  technical: { en: "Reconnect to the hub.", pl: "Połącz się ponownie z hubem." },
  cooldown: { en: "A short break from hub access.", pl: "Krótka przerwa w dostępie do huba." },
} as const;

export const kickOutcomes = ["started", "succeeded", "failed"] as const;
export const kickSources = ["adc", "webadmin"] as const;

export const operationId = (value: string) => /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(value);

export function newModerationOperationId(): string {
  // getRandomValues is also available on explicitly configured HTTP panels.
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join("-");
}

export const moderationInstance = (value: string) => /^[a-f0-9]{32}$/.test(value);
const object = (value: unknown) => {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("Invalid moderation response");
  return value as Record<string, unknown>;
};
const decimal = (value: unknown): value is string =>
  typeof value === "string" && /^(0|[1-9][0-9]{0,18})$/.test(value) && BigInt(value) <= 9223372036854775807n;
const id = (value: unknown): value is string => decimal(value) && value !== "0";
const finiteTime = (value: unknown) => {
  const time = parseObservedAt(value);
  if (time === undefined) throw Error("Invalid moderation timestamp");
  return time;
};
const string = (value: unknown, bytes: number) => {
  if (typeof value !== "string" || new TextEncoder().encode(value).length > bytes ||
      /[\u0000-\u001f\u007f]/u.test(value)) throw Error("Invalid moderation text");
  return value;
};
const boolean = (value: unknown): boolean => {
  if (typeof value !== "boolean") throw Error("Invalid moderation flag");
  return value;
};

export function parseKickEvent(value: unknown) {
  const r = object(value);
  const outcome = string(r.outcome, 16);
  const source = string(r.source, 8);
  const instance = string(r.instance, 32);
  if (!id(r.id) || !id(r.actor_id) || !id(r.target_session) ||
      !(kickOutcomes as readonly string[]).includes(outcome) ||
      (source && !(kickSources as readonly string[]).includes(source)) ||
      (instance && !moderationInstance(instance))) throw Error("Invalid kick history");
  return {
    id: r.id, actor_id: r.actor_id, target_session: r.target_session, outcome, source, instance,
    category: string(r.category, 24), result: string(r.result, 24), reason: string(r.reason, 256),
    rule_reference: r.rule_reference === undefined ? "" : string(r.rule_reference,64),
    rule_version: r.rule_version === undefined ? "" : string(r.rule_version,32),
    operation_kind: r.operation_kind === undefined ? "" : string(r.operation_kind,16),
    operation_reference: r.operation_reference === undefined ? "" : string(r.operation_reference,104),
    occurred_at: finiteTime(r.occurred_at), resolved_at: r.resolved_at === null ? null : finiteTime(r.resolved_at),
    ...(r.staff_note === undefined ? {} : { staff_note: string(r.staff_note, 512) }),
  };
}

export function parseKickPage(value: unknown) {
  const { events, next_before } = object(value);
  if (!Array.isArray(events) || events.length > 16 || !(next_before === null || id(next_before))) throw Error("Invalid kick page");
  const rows = events.map(parseKickEvent);
  if (rows.some((row, i) => i > 0 && BigInt(row.id) >= BigInt(rows[i - 1].id)) ||
      (next_before !== null && (rows.length !== 16 || next_before !== rows.at(-1)?.id))) throw Error("Invalid kick page order");
  return { events: rows, next_before };
}

export function parseKickResult(value: unknown) {
  const { kicked, audit_id, audit_saved } = object(value);
  if (kicked !== true || (audit_id !== undefined && !id(audit_id))) throw Error("Invalid kick result");
  return { kicked, audit_id, audit_saved: audit_saved === undefined ? undefined : boolean(audit_saved) };
}

const kind = (value: unknown) => {
  if (value !== "account" && value !== "cid" && value !== "ip") throw Error("Invalid moderation target");
  return value;
};

export function parseBanPreview(value: unknown) {
  const r = object(value);
  const targetKind = kind(r.kind);
  const count = (value: unknown) => {
    if (typeof value !== "number" || !Number.isInteger(value) || value < 0 || value > 64) throw Error("Invalid ban impact");
    return value;
  };
  const instance = string(r.instance, 32);
  if (!moderationInstance(instance)) throw Error("Invalid hub instance");
  const ip = targetKind === "ip";
  const family = r.family;
  const prefix = r.prefix;
  if (ip ? ((family !== 4 && family !== 6) || typeof prefix !== "number" ||
      !Number.isInteger(prefix) || prefix < 0 || prefix > (family === 4 ? 32 : 128)) :
      (family !== null || prefix !== null)) throw Error("Invalid network scope");
  const ready = count(r.ready), logging_in = count(r.logging_in), staff = count(r.staff), sampled = count(r.sampled);
  if (staff > ready || ready + logging_in > sampled) throw Error("Invalid ban impact totals");
  return {
    kind: targetKind, subject: string(r.subject, 64), family: family as number | null, prefix: prefix as number | null,
    ready, logging_in, staff, sampled, truncated: boolean(r.truncated), instance,
    observed_at: finiteTime(r.observed_at), expires_at: r.expires_at === null ? null : finiteTime(r.expires_at),
  };
}

export function parseBanTarget(value: unknown) {
  const r = object(value);
  if (!id(r.target_session) || (r.kind !== "account" && r.kind !== "cid") || typeof r.instance !== "string" ||
      !moderationInstance(r.instance) || typeof r.role !== "string" || !(ROLE_KEYS as readonly string[]).includes(r.role)) {
    throw Error("Invalid session target");
  }
  return { target_session: r.target_session, kind: r.kind as "account" | "cid", instance: r.instance, subject: string(r.subject, 64), role: r.role };
}

export function parseBanPolicy(value: unknown) {
  const r = object(value);
  if (!decimal(r.sql_revision) || !decimal(r.hub_revision) || !id(r.observation) ||
      typeof r.instance !== "string" || !moderationInstance(r.instance) ||
      (r.state !== "permanent" && r.state !== "temporary" && r.state !== "revoked" && r.state !== "expired")) {
    throw Error("Invalid policy observation");
  }
  return {
    ban: parseBan(r.ban), state: r.state, sql_revision: r.sql_revision, hub_revision: r.hub_revision,
    observation: r.observation, instance: r.instance,
    observed_at: finiteTime(r.observed_at), applied_at: finiteTime(r.applied_at),
    previously_applied_at: r.previously_applied_at == null ? null : finiteTime(r.previously_applied_at),
    applied: boolean(r.applied), active_in_hub: boolean(r.active_in_hub), degraded: boolean(r.degraded),
  };
}

const requiredId = (value: unknown) => {
  if (!id(value)) throw Error("Invalid moderation ID");
  return value;
};
const nullableId = (value: unknown) => value === null ? null : requiredId(value);
const nullableTime = (value: unknown) => value === null ? null : finiteTime(value);
const boundedRows = <T>(value: unknown, parse: (row: unknown) => T, limit = 16) => {
  if (!Array.isArray(value) || value.length > limit) throw Error("Invalid moderation page");
  return value.map(parse);
};

export function parseBanPlan(value: unknown) {
  const r = object(value);
  return {
    id: requiredId(r.id), actor: requiredId(r.actor), revision: requiredId(r.revision),
    kind: kind(r.kind), subject: string(r.subject, 64), reason: string(r.reason, 256), state: string(r.state, 16),
    issued_at: finiteTime(r.issued_at), proposal_until: finiteTime(r.proposal_until),
    starts_at: nullableTime(r.starts_at), ends_at: nullableTime(r.ends_at),
    duration_seconds: nullableTime(r.duration_seconds), reviewer: nullableId(r.reviewer), ban_id: nullableId(r.ban_id),
    requires_approval: boolean(r.requires_approval),
  };
}
export function parseApproval(value: unknown) {
  return { require_approval: boolean(object(value).require_approval) };
}
export function parseBanPlans(value: unknown) {
  const r = object(value);
  return { plans: boundedRows(r.plans, parseBanPlan), next_before: nullableId(r.next_before), ...parseApproval(value) };
}
export function parseBatch(value: unknown) {
  const r = object(value);
  return { bans: boundedRows(r.bans, parseBan, 5), observed_at: finiteTime(r.observed_at) };
}
export function parseBatchPreview(value: unknown) {
  const r = object(value);
  if (!decimal(r.active) || r.capacity !== 4096) throw Error("Invalid ban catalog size");
  return {
    active: r.active, capacity: r.capacity,
    rows: boundedRows(r.rows, value => {
      const row = object(value);
      const state = string(row.state, 24);
      return {
        state, kind: typeof row.kind === "string" ? row.kind : "",
        subject: typeof row.subject === "string" ? string(row.subject, 64) : "",
        reason: typeof row.reason === "string" ? string(row.reason, 256) : "",
        expiry: typeof row.expiry === "string" ? string(row.expiry, 40) : "",
      };
    }, 5),
  };
}
export function parseOverlaps(value: unknown) {
  const r = object(value);
  return { bans: boundedRows(r.bans, parseBan), replaces: nullableId(r.replaces), successor: nullableId(r.successor) };
}
export function parseReviews(value: unknown) {
  const r = object(value);
  return { next_after: nullableId(r.next_after), reviews: boundedRows(r.reviews, value => {
    const row = object(value);
    return { ban: requiredId(row.ban), assignee: requiredId(row.assignee), writer: requiredId(row.writer),
      due_at: finiteTime(row.due_at), note: string(row.note, 512), reviewed_at: nullableTime(row.reviewed_at) };
  }) };
}
export function parseRestrictions(value: unknown) {
  const r = object(value);
  return { next_before: nullableId(r.next_before), observed_at: finiteTime(r.observed_at), rules: boundedRows(r.rules, value => {
    const row = object(value);
    return { id: requiredId(row.id), account: requiredId(row.account), ban_id: nullableId(row.ban_id),
      scope: string(row.scope, 16), reason: string(row.reason, 256), starts_at: finiteTime(row.starts_at),
      ends_at: finiteTime(row.ends_at), shortened_until: nullableTime(row.shortened_until),
      revoked_at: nullableTime(row.revoked_at), revision: requiredId(row.revision) };
  }) };
}
export function parseRestrictionResult(value: unknown) {
  const r = object(value);
  return { id: requiredId(r.id), starts_at: finiteTime(r.starts_at), ends_at: finiteTime(r.ends_at) };
}
function parseCase(value: unknown) {
  const r = object(value);
  const reference = string(r.reference, 32);
  if (!moderationInstance(reference) || !decimal(r.assignee)) throw Error("Invalid case reference");
  return {
    id: requiredId(r.id), reference, kind: kind(r.kind), subject: string(r.subject, 64),
    title: string(r.title, 256), assignee: r.assignee, created_by: requiredId(r.created_by),
    created_at: finiteTime(r.created_at), state: string(r.state, 16), revision: requiredId(r.revision),
  };
}
export function parseCasePage(value: unknown) {
  const r = object(value);
  return { cases: boundedRows(r.cases, parseCase), next_before: nullableId(r.next_before) };
}
export function parseCaseDetail(value: unknown) {
  const r = object(value);
  return {
    case: parseCase(r.case), next_after: nullableId(r.next_after), confirmed_kicks_7d: finiteTime(r.confirmed_kicks_7d),
    largest_category: finiteTime(r.largest_category),
    by_category: boundedRows(r.by_category,value => {
      const row = object(value);
      return { category: string(row.category,24), count: finiteTime(row.count) };
    },8),
    events: boundedRows(r.events,value => {
      const row = object(value);
      return { id: requiredId(row.id), record_id: nullableId(row.record_id), actor: nullableId(row.actor),
        type: string(row.type, 24), message: string(row.message, 512), at: finiteTime(row.at) };
    }),
  };
}
export function parseCaseCreated(value: unknown) {
  const r = object(value);
  const ref = string(r.reference,32);
  if (!moderationInstance(ref)) throw Error("Invalid case reference");
  return { id: requiredId(r.id), reference: ref };
}
export function parseCaseUpdated(value: unknown) {
  const r = object(value);
  return { revision: requiredId(r.revision), state: string(r.state,16) };
}
export function parseMyModeration(value: unknown) {
  const r = object(value);
  return { next_before: nullableId(r.next_before), observed_at: finiteTime(r.observed_at), mail_enabled: boolean(r.mail_enabled),
    messages: boundedRows(r.messages,value => {
      const row = object(value);
      return { id: requiredId(row.id), reason: string(row.reason,256), state: string(row.state,16),
        created_at: finiteTime(row.created_at), expires_at: nullableTime(row.expires_at), revoked_at: nullableTime(row.revoked_at),
        replaces: nullableId(row.replaces), case_reference: row.case_reference === null ? null : string(row.case_reference,32),
        mail_state: row.mail_state === null ? null : string(row.mail_state,16) };
    }),
  };
}
export function parseModerationMailPreference(value: unknown) {
  return { mail_enabled:boolean(object(value).mail_enabled) };
}

export function parseKickBatch(value: unknown) {
  return { results: boundedRows(object(value).results,value => {
    const row = object(value);
    return { session: requiredId(row.session), id: nullableId(row.id), result: string(row.result,32),
      audit_saved: boolean(row.audit_saved) };
  }, 5) };
}
export function parseWarning(value: unknown) {
  return { queued_at: finiteTime(object(value).queued_at) };
}
export function parseDelayedKick(value: unknown) {
  const r = object(value);
  return { id: requiredId(r.id), due_at: finiteTime(r.due_at) };
}
export function parseReconnect(value: unknown) {
  const r = object(value);
  return { id: requiredId(r.id), state: string(r.state,24) };
}
export function parseFloodWatch(value: unknown) {
  const r = object(value);
  return { refused: finiteTime(r.refused), ends_at: finiteTime(r.ends_at) };
}
export function parseBanWatch(value: unknown) {
  const r = object(value);
  const token = string(r.token,32);
  if (!moderationInstance(token) || !decimal(r.start_revision) || !decimal(r.latest_revision)) throw Error("Invalid observation");
  return { token, attempts: finiteTime(r.attempts), ready: finiteTime(r.ready), refused: finiteTime(r.refused),
    start_revision: r.start_revision, latest_revision: r.latest_revision, started_at: finiteTime(r.started_at),
    ends_at: finiteTime(r.ends_at), partial: boolean(r.partial), finished: boolean(r.finished) };
}
export function parseDuties(value: unknown) {
  const r = object(value);
  return { next_after: nullableId(r.next_after), observed_at: finiteTime(r.observed_at), duties: boundedRows(r.duties,value => {
    const row = object(value);
    return { account: requiredId(row.account), starts_at: finiteTime(row.starts_at), ends_at: finiteTime(row.ends_at),
      max_seconds: finiteTime(row.max_seconds), channels: string(row.channels,8), scope: string(row.scope,16),
      revoked_at: nullableTime(row.revoked_at), revision: requiredId(row.revision) };
  }) };
}
export function parseExceptions(value: unknown) {
  const r = object(value);
  return { next_before: nullableId(r.next_before), exceptions: boundedRows(r.exceptions,value => {
    const row = object(value);
    return { id: requiredId(row.id), ban_id: requiredId(row.ban_id), account: requiredId(row.account), reason: string(row.reason,256),
      ends_at: finiteTime(row.ends_at), revoked_at: nullableTime(row.revoked_at), revision: requiredId(row.revision) };
  }) };
}
export function parseRedirects(value: unknown) {
  return { redirects: boundedRows(object(value).redirects,value => {
    const row = object(value);
    return { id: requiredId(row.id), label: string(row.label,64), address: string(row.address,256),
      revision: requiredId(row.revision), enabled: boolean(row.enabled) };
  }) };
}
export function parseRetention(value: unknown) {
  const r = object(value);
  return { cases: finiteTime(r.cases), entries: finiteTime(r.entries), first: nullableTime(r.first), last: nullableTime(r.last) };
}
export function parseRedaction(value: unknown) {
  return { redacted: finiteTime(object(value).redacted) };
}
export function parseModerationMetrics(value: unknown) {
  const r = object(value);
  return { started: finiteTime(r.started), succeeded: finiteTime(r.succeeded), failed: finiteTime(r.failed),
    waiting_plans: finiteTime(r.waiting_plans), corrections: finiteTime(r.corrections), appeals: finiteTime(r.appeals),
    open_appeals: finiteTime(r.open_appeals) };
}
