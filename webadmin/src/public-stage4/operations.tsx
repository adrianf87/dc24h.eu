import { Fragment, useEffect, useRef, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import {
  Activity, ArrowDownToLine, ArrowLeft, ArrowRight, ArrowRightLeft, Ban, ClipboardList, Database, Gavel, Globe2,
  LayoutDashboard, LockKeyhole, MessageSquare, RefreshCw, Search, Server, Settings2, ShieldCheck,
  UserRound, UsersRound,
} from "lucide-react";
import { Dashboard } from "../components/Dashboard.tsx";
import { ChatStatistics } from "../components/ChatStatistics.tsx";
import { SearchStatistics } from "../components/SearchStatistics.tsx";
import { TransferStatistics } from "../components/TransferStatistics.tsx";
import { TransferConfiguration } from "../components/TransferConfiguration.tsx";
import { KickStatistics } from "../components/KickStatistics.tsx";
import { MuteStatistics } from "../components/MuteStatistics.tsx";
import { ModerationRules } from "../components/ModerationRules.tsx";
import { Roles } from "../components/Roles.tsx";
import { StartupConfiguration } from "../components/StartupConfiguration.tsx";
import { ACCOUNT_ROLES } from "../lib/roles.ts";
import { isLimitScope, isShareBytes, isUserLimitCount, LIMIT_SCOPES } from "../lib/user-limits.ts";
import type { LimitScope, ShareLimits, UserLimits } from "../lib/user-limits.ts";
import { ADMIN_COUNTERS } from "../lib/admin.ts";
import { BAN_FILTERS, banState } from "../lib/bans.ts";
import { downloadSnapshot } from "../lib/export-snapshot.ts";
import { CERTIFICATE_TARGETS, isCertbotDirectory } from "../lib/certificates.ts";
import type { CertificateMode, CertificateSelection, CertificateTarget } from "../lib/certificates.ts";
import { isBotNickname, isHubName, isHubProfileField, MAX_HUB_NAME_BYTES, MAX_HUB_PROFILE_FIELD_BYTES } from "../lib/hub-name.ts";
import {
  HUBLIST_FIELDS, HUBLIST_INTERVAL_MAX, MAX_HUBLIST_ENTRY_COUNT, isHublistEntryAddress, isHublistPort, isHublistTargets,
} from "../lib/hublist.ts";
import type { HublistField, HublistSettings } from "../lib/hublist.ts";
import {
  MAXMINDDB_EDITIONS, MAXMINDDB_LENGTH_BYTES, MAXMINDDB_UPLOAD_BYTES, MAXMINDDB_UPLOAD_TIMEOUT, parseMaxMindStatus,
} from "../lib/maxminddb.ts";
import type { MaxMindCommand, MaxMindStatus, MaxMindUpdateResult } from "../lib/maxminddb.ts";
import { pl } from "../languages/pl/index.ts";
import { us } from "../languages/us/index.ts";
import { readBoundedJson } from "../lib/read-bounded-json.ts";
import { accountPassword, accountPasswordRule } from "../lib/account-password.ts";
import { parseSnapshot, UnsupportedStatusContract } from "../lib/status.ts";
import type { HubSnapshot } from "../lib/status.ts";
import { useHub } from "../lib/useHub.ts";
import { parseTlsRenewal } from "../lib/tls-renewal.ts";
import type { TlsRenewalError, TlsRenewalStatus } from "../lib/tls-renewal.ts";
import type { PublicAdminInput, PublicAdminOperation, PublicAdminResult } from "../../server/public-admin.ts";

const polish = document.documentElement.lang.toLowerCase().startsWith("pl");
const local = (english: string, translated: string) => polish ? translated : english;
const t = polish ? pl : us;
const locale = polish ? "pl-PL" : "en-US";
const formatter = new Intl.NumberFormat(locale);
const number = (value: number | string | undefined) =>
  value === undefined ? "—" : formatter.format(typeof value === "string" ? BigInt(value) : value);
const roleLabel = (role: keyof typeof roleRank) => t[`role_${role}`];
const roleRank = { pinger: -1, registered: 1, vip: 2, moderator: 3, operator: 4, administrator: 5, owner: 6 };

class ApiError extends Error {
  constructor(readonly status: number, readonly outcomeUnknown: boolean, readonly code = "") { super("API unavailable"); }
}

async function api<T>(endpoint: string, signal: AbortSignal, csrf?: string, input?: object, background = false): Promise<T> {
  const upload = input instanceof Blob;
  const timeout = upload ? MAXMINDDB_UPLOAD_TIMEOUT + 10_000 : (endpoint.startsWith("tls/") ? 26_000 : 18_000);
  const reply = await fetch("/stage4/v1/" + endpoint, {
    method: input ? "POST" : "GET", credentials: "same-origin", cache: "no-store", redirect: "error",
    signal: AbortSignal.any([signal, AbortSignal.timeout(timeout)]),
    ...(input ? { headers: { "Content-Type": upload ? "application/octet-stream" : "application/json",
      "X-DC24H-Stage4-Csrf": csrf ?? "" }, body: upload ? input : JSON.stringify(input) }
      : background ? { headers: { "X-DC24H-Background-Refresh": "1" } } : {}),
  });
  if (reply.status === 401 && !signal.aborted) document.dispatchEvent(new Event("stage4:expired"));
  if (!reply.headers.get("content-type")?.startsWith("application/json")) throw new ApiError(reply.status, !!input);
  // The gateway's bounded C++ status response gains a small JSON envelope.
  const raw: unknown = endpoint === "hub/status"
    ? await readBoundedJson(reply, 65_600).catch(() => { throw new ApiError(reply.status, false); })
    : await reply.json();
  const payload = raw as { schema?: number; data?: T; error?: string } | null;
  if (!reply.ok || payload?.schema !== 1 || payload.data === undefined)
    throw new ApiError(reply.status, payload?.error === "outcome_unknown", payload?.error);
  return payload.data;
}

async function readChatStatus(signal: AbortSignal, automatic: boolean) {
  let data: unknown;
  try {
    data = await api<unknown>("hub/status", signal, undefined, undefined, automatic);
  } catch (error) {
    if (error instanceof ApiError) {
      if (error.status === 429) return { failure: "busy" } as const;
      if (error.status < 400) return { failure: "invalid" } as const;
    }
    return { failure: "offline" } as const;
  }
  try {
    return { snapshot: parseSnapshot(data) };
  } catch (error) {
    return { failure: error instanceof UnsupportedStatusContract ? "incompatible" : "invalid" } as const;
  }
}

const labels = {
  denied: local("Access denied or invalid request.", "Odmowa dostępu lub nieprawidłowe żądanie."),
  stale: local("The record changed. Reload it before making changes.", "Rekord się zmienił. Wczytaj go przed ponowną zmianą."),
  expired: local("Session expired. Sign in again.", "Sesja wygasła. Zaloguj się ponownie."),
  limit: local("Request limit reached. Wait a minute.", "Osiągnięto limit żądań. Poczekaj minutę."),
  unknown: local("Could not confirm the outcome. Reload the record before retrying.", "Nie można potwierdzić wyniku. Wczytaj rekord przed ponowną próbą."),
  down: local("API unavailable.", "API niedostępne."),
  loading: local("Loading…", "Wczytywanie…"),
  confirm: local("I confirm this change.", "Potwierdzam tę zmianę."),
  saved: local("Change saved.", "Zapisano zmianę."),
  refresh: local("Refresh", "Odśwież"),
};
function errorMessage(error: unknown, writes: boolean) {
  if (error instanceof ApiError) {
    if (error.code === "maxminddb_unavailable")
      return local("MaxMindDB storage is unavailable.", "Magazyn MaxMindDB jest niedostępny.");
    if (error.code === "maxminddb_busy")
      return local("A GeoLite2 installation is already in progress.", "Instalacja baz GeoLite2 już trwa.");
    if (error.code === "maxminddb_not_configured")
      return local("Save your MaxMind account ID and license key first.", "Najpierw zapisz identyfikator konta i klucz MaxMind.");
    if (error.code === "invalid_maxminddb_settings")
      return local("Check the MaxMind account ID and license key.", "Sprawdź identyfikator konta i klucz MaxMind.");
    if (error.code === "invalid_archives")
      return local("Select all three GeoLite2 .tar.gz archives.", "Wybierz wszystkie trzy archiwa GeoLite2 .tar.gz.");
    const invalidArchive = /^invalid_(asn|city|country)_archive$/.exec(error.code)?.[1];
    if (invalidArchive) {
      const suffix = invalidArchive === "asn" ? "ASN" : invalidArchive[0]!.toUpperCase() + invalidArchive.slice(1);
      return local(`Select a valid GeoLite2-${suffix} .tar.gz archive.`,
        `Wybierz poprawne archiwum GeoLite2-${suffix} .tar.gz.`);
    }
    if (error.status === 413)
      return local("The three archives must fit within 128 MiB.", "Trzy archiwa muszą się zmieścić w limicie 128 MiB.");
    if (error.code === "tls_unavailable")
      return local("The host TLS renewal service is unavailable.", "Usługa odnawiania certyfikatów na serwerze jest niedostępna.");
    if (error.code === "certificates_unavailable")
      return local("Certificate settings are unavailable.", "Ustawienia certyfikatów są niedostępne.");
    if (error.code === "hublist_limit_in_use")
      return local("Remove entries above the new limit first.", "Najpierw usuń pozycje o numerach powyżej nowego limitu.");
    if (error.code === "invalid_share_limits")
      return local("The share limits must leave a valid range for every role.",
        "Limity udziału muszą zostawić prawidłowy zakres dla każdej rangi.");
    if (error.code === "invalid_certificate")
      return local("Select a valid certificate and matching key for this domain.",
        "Wybierz ważny certyfikat dla tej domeny i pasujący klucz.");
    if (error.status === 401) return labels.expired;
    if (error.status === 409) return labels.stale;
    if (error.status === 429) return labels.limit;
    if (error.outcomeUnknown) return labels.unknown;
    if ([400, 403, 404].includes(error.status)) return labels.denied;
  }
  return writes ? labels.unknown : labels.down;
}

function useOperation(successMessage = labels.saved) {
  const current = useRef<AbortController | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  useEffect(() => () => current.current?.abort(), []);
  async function run<T>(task: (signal: AbortSignal) => Promise<T>, apply: (value: T) => void, writes = false) {
    if (current.current) return;
    const request = new AbortController();
    current.current = request;
    setBusy(true);
    setMessage("");
    try {
      const result = await task(request.signal);
      if (!request.signal.aborted) { apply(result); if (writes) setMessage(successMessage); }
    } catch (error) {
      if (!request.signal.aborted) setMessage(errorMessage(error, writes));
    } finally {
      current.current = null;
      if (!request.signal.aborted) setBusy(false);
    }
  }
  return { run, busy, message };
}

function Notice({ busy, message, busyMessage = labels.loading }:
  { busy: boolean; message: string; busyMessage?: string }) {
  return <p className="operation-notice" role="status">{busy ? busyMessage : message}</p>;
}

function Confirm() {
  return <label className="api-confirm"><input type="checkbox" required/>{labels.confirm}</label>;
}

function Pages({ next, busy, load }: { next: string | null; busy: boolean; load: (after: string) => void }) {
  return <div className="table-pagination">
    <button type="button" disabled={busy} onClick={() => load("0")}><ArrowLeft size={15} aria-hidden="true"/>{t.accountsFirst}</button>
    <button type="button" disabled={busy || !next} onClick={() => next && load(next)}>{t.accountsNext}<ArrowRight size={15} aria-hidden="true"/></button>
  </div>;
}

function RecordStatus({ children, tone }: { children: ReactNode; tone: "positive" | "warning" | "neutral" }) {
  return <span className={`record-status status-${tone}`}>{children}</span>;
}

function useAdmin(csrf: string) {
  return <K extends PublicAdminOperation>(operation: K, input: PublicAdminInput<K>, signal: AbortSignal) =>
    api<PublicAdminResult<K>>("admin", signal, csrf, { ...input, operation });
}

function AccountsPanel({ csrf, role }: { csrf: string; role: "owner" | "administrator" }) {
  const request = useAdmin(csrf);
  const activity = useOperation();
  const [staff, setStaff] = useState(false);
  const [accounts, setAccounts] = useState<PublicAdminResult<"accounts.list"> | null>(null);
  const [selected, setSelected] = useState<PublicAdminResult<"accounts.detail">["account"] | null>(null);
  type Action = "create" | "activate" | "disable" | "reset" | "role";
  const [action, setAction] = useState<Action>("create");
  const [passwordNotice, setPasswordNotice] = useState("");

  function load(after: string, staffOnly = staff) {
    setSelected(null);
    setAction("create");
    setPasswordNotice("");
    setAccounts(null);
    void activity.run(signal => request(staffOnly ? "accounts.staff" : "accounts.list", { after }, signal), setAccounts);
  }
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const password = String(data.get("password") ?? "");
    if ((action === "create" || action === "reset") && !accountPassword(password)) {
      setPasswordNotice(local(accountPasswordRule.en, accountPasswordRule.pl));
      return;
    }
    setPasswordNotice("");
    form.reset();
    const apply = ({ account }: PublicAdminResult<"accounts.detail">) => {
      setSelected(account);
      setAction("activate");
      setAccounts(null);
    };
    if (action === "create") {
      void activity.run(signal => request("accounts.create", { name: String(data.get("name")), password }, signal), apply, true);
    } else if (selected) {
      const target = { id: selected.id, revision: selected.revision };
      if (action === "reset") void activity.run(signal => request("accounts.reset", { ...target, password }, signal), apply, true);
      else if (action === "role") void activity.run(signal => request("accounts.role", { ...target, role: String(data.get("role")) }, signal), apply, true);
      else void activity.run(signal => request(action === "activate" ? "accounts.activate" : "accounts.disable", target, signal), apply, true);
    }
  }
  const permitted = selected && roleRank[selected.role] < roleRank[role];
  return <div className="operation-split">
    <section className="surface operation-card" aria-labelledby="accounts-list-heading">
      <div className="api-heading">
        <h2 id="accounts-list-heading">{local("Account directory", "Lista kont")}</h2>
        <label className="api-confirm"><input type="checkbox" checked={staff} disabled={activity.busy}
          onChange={event => { setStaff(event.target.checked); load("0", event.target.checked); }}/>{local("Staff only", "Tylko personel")}</label>
      </div>
      {accounts ? <div className="api-table"><table><thead><tr>
        <th scope="col">{t.accountsName}</th><th scope="col">{t.accountsRole}</th><th scope="col">{t.accountsStatus}</th><th scope="col">{t.accountsRevision}</th>
      </tr></thead><tbody>{accounts.accounts.map(account =>
        <tr key={account.id} className={selected?.id === account.id ? "selected-row" : undefined}>
          <td><button type="button" className="table-action" disabled={activity.busy} onClick={() => {
            setSelected(null);
            void activity.run(signal => request("accounts.detail", { id: account.id }, signal),
              ({ account }) => { setSelected(account); setAction(roleRank[account.role] < roleRank[role] ? "activate" : "create"); });
          }}>{account.name}</button></td><td>{roleLabel(account.role)}</td>
          <td><RecordStatus tone={account.status === "active" ? "positive" : "neutral"}>
            {account.status === "active" ? local("Active", "Aktywne") : local("Disabled", "Wyłączone")}
          </RecordStatus></td><td className="numeric">{account.revision}</td>
        </tr>
      )}</tbody></table>{!accounts.accounts.length && <p className="empty-panel">{t.accountsEmpty}</p>}</div> :
        !activity.busy && <p className="empty-panel">{local("Load the first page to see accounts.", "Wczytaj pierwszą stronę, aby zobaczyć konta.")}</p>}
      <Notice {...activity}/>
      <Pages next={accounts?.next_after ?? null} busy={activity.busy} load={load}/>
    </section>
    <section className="surface operation-card action-card" aria-labelledby="accounts-action-heading">
      <h2 id="accounts-action-heading">{local("Account actions", "Działania na koncie")}</h2>
      {selected && <p className="selection-note"><strong>{selected.name}</strong> · {roleLabel(selected.role)} · {t.accountsRevision} {selected.revision}</p>}
      <form onSubmit={submit}>
        <fieldset disabled={activity.busy}>
          <label>{t.accountsAction}<select value={action} onChange={event => { setAction(event.target.value as Action); setPasswordNotice(""); }}>
            <option value="create">{t.accountsCreate}</option>
            {permitted && <>
              <option value="activate">{t.accountsActivate}</option><option value="disable">{t.accountsDisable}</option>
              <option value="reset">{t.accountsReset}</option><option value="role">{t.accountsChangeRole}</option>
            </>}
          </select></label>
          {action === "create" && <label>{t.accountsName}<input name="name" required maxLength={64} autoComplete="off"/></label>}
          {(action === "create" || action === "reset") && <label>{local("New account password", "Nowe hasło konta")}
            <input name="password" type="password" required minLength={15} maxLength={1024} autoComplete="new-password"/>
          </label>}
          {action === "create" && <p className="api-note">{local("Creates a disabled account without email enrollment.", "Tworzy wyłączone konto bez rejestracji adresu e-mail.")}</p>}
          {(action === "reset" || action === "disable" || action === "role") && <p className="api-note">{local("A running hub keeps the previous ADC credential and role until restart.", "Działający hub zachowuje poprzednie poświadczenie ADC i rolę do restartu.")}</p>}
          {action === "role" && <label>{t.accountsNewRole}<select name="role">
            {ACCOUNT_ROLES.filter(candidate => roleRank[candidate] < roleRank[role]).map(candidate =>
              <option key={candidate} value={candidate}>{roleLabel(candidate)}</option>)}
          </select></label>}
          <Confirm/><button className="button-primary" type="submit">{local("Save", "Zapisz")}</button>
        </fieldset>
      </form>
      {passwordNotice && <p className="operation-notice" role="status">{passwordNotice}</p>}
    </section>
  </div>;
}

function BansPanel({ csrf }: { csrf: string }) {
  const request = useAdmin(csrf);
  const activity = useOperation();
  const [rows, setRows] = useState<PublicAdminResult<"bans.list"> | null>(null);
  const [selected, setSelected] = useState<PublicAdminResult<"bans.create">["ban"] | null>(null);
  const [filter, setFilter] = useState("all");
  const [expiry, setExpiry] = useState("permanent");
  const load = (after: string, state = filter) => {
    setRows(null);
    setSelected(null);
    void activity.run(signal => request("bans.list", { after, state }, signal), setRows);
  };
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const input = new FormData(form);
    const get = (key: string) => String(input.get(key) ?? "");
    form.reset();
    const apply = ({ ban }: PublicAdminResult<"bans.create">) => { setSelected(ban); setRows(null); };
    if (selected) void activity.run(signal => request("bans.revoke", {
      id: selected.id, revision: selected.revision,
    }, signal), apply, true);
    else void activity.run(signal => request("bans.create", {
      kind: get("kind"), subject: get("subject"),
      reason: get("reason"), expiry: expiry === "permanent" ? "permanent" : expiry === "duration" ?
        "duration:" + get("duration_seconds") : "until:" + Math.floor(new Date(get("expires_at")).getTime() / 1000),
    }, signal), apply, true);
  }
  return <div className="operation-split">
    <section className="surface operation-card" aria-labelledby="ban-list-heading">
      <div className="api-heading">
        <h2 id="ban-list-heading">{local("Ban list", "Lista blokad")}</h2>
        <label className="inline-field">{t.bansFilter}<select value={filter} disabled={activity.busy} onChange={event => {
          const state = event.target.value; setFilter(state); load("0", state);
        }}>{BAN_FILTERS.map(state => <option key={state} value={state}>{t[`bansFilter_${state}`]}</option>)}</select></label>
      </div>
      {rows ? <div className="api-table"><table><thead><tr><th scope="col">ID</th><th scope="col">{t.bansKind}</th><th scope="col">{t.bansSubject}</th>
        <th scope="col">{t.bansReason}</th><th scope="col">{t.accountsStatus}</th></tr></thead>
        <tbody>{rows.bans.map(ban => {
          const state = banState(ban, rows.observed_at ?? null);
          return <tr key={ban.id} className={selected?.id === ban.id ? "selected-row" : undefined}>
            <td><button className="table-action numeric" type="button" disabled={activity.busy} onClick={() => setSelected(ban)}>{ban.id}</button></td>
            <td>{t[`ban_${ban.kind}`]}</td><td>{ban.subject}</td><td>{ban.reason}</td>
            <td><RecordStatus tone={state === "permanent" || state === "temporary" ? "warning" : "neutral"}>{t[`bansState_${state}`]}</RecordStatus></td>
          </tr>;
        })}</tbody>
      </table>{!rows.bans.length && <p className="empty-panel">{local("No bans match this filter.", "Brak blokad pasujących do filtra.")}</p>}</div> :
        !activity.busy && <p className="empty-panel">{local("Load the first page to see bans.", "Wczytaj pierwszą stronę, aby zobaczyć blokady.")}</p>}
      <Notice {...activity}/>
      <Pages next={rows?.next_after ?? null} busy={activity.busy} load={load}/>
    </section>
    <section className="surface operation-card action-card" aria-labelledby="ban-action-heading">
      <h2 id="ban-action-heading">{selected ? t.bansRevoke : t.bansCreate}</h2>
      <p className="api-note">{local("Changes are saved to the account database. Enforcement requires a hub using that database and a refreshed ban snapshot.",
        "Zmiany trafiają do bazy kont. Wyegzekwowanie bana wymaga huba korzystającego z tej bazy i odświeżenia listy banów.")}</p>
      {selected && <div className="selection-note api-actions"><p>{t.accountsSelected} <strong>{selected.id}</strong> · {selected.subject}</p>
        <button type="button" disabled={activity.busy} onClick={() => setSelected(null)}>{t.bansCreate}</button></div>}
      <form onSubmit={submit}>
        <fieldset disabled={activity.busy || !!selected?.revoked_at}>
          {!selected && <>
            <label>{t.bansKind}<select name="kind">{(["account", "cid", "ip"] as const).map(kind =>
              <option key={kind} value={kind}>{t[`ban_${kind}`]}</option>)}</select></label>
            <label>{t.bansSubject}<input name="subject" required maxLength={64} placeholder="192.0.2.0/24 · 2001:db8::/32"/></label>
            <label>{t.bansReason}<input name="reason" required maxLength={256}/></label>
            <label>{t.bansExpiryMode}<select value={expiry} onChange={event => setExpiry(event.target.value)}>
              <option value="permanent">{t.bansPermanent}</option><option value="duration">{t.bansForDuration}</option>
              <option value="until">{t.bansUntil}</option>
            </select></label>
            {expiry === "duration" && <label>{local("Duration in seconds", "Czas w sekundach")}
              <input name="duration_seconds" type="number" min="1" max="31536000" required/></label>}
            {expiry === "until" && <label>{t.bansExpiry}<input name="expires_at" type="datetime-local" required/></label>}
          </>}
          <Confirm/><button className={selected ? "" : "button-primary"} type="submit">{selected ? t.bansRevoke : t.bansCreate}</button>
        </fieldset>
      </form>
    </section>
  </div>;
}

function AuditPanel({ csrf }: { csrf: string }) {
  const request = useAdmin(csrf);
  const activity = useOperation();
  const [page, setPage] = useState<PublicAdminResult<"audit.list"> | null>(null);
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form, (event.nativeEvent as SubmitEvent).submitter);
    form.reset();
    setPage(null);
    void activity.run(signal => request("audit.list",
      { after: String(data.get("after") ?? "0") }, signal), setPage);
  }
  return <section className="surface operation-card" aria-label={t.auditTitle}>
    <form onSubmit={submit} className="audit-form"><fieldset disabled={activity.busy}>
      <div className="api-actions">
        <button className="button-primary" type="submit" name="after" value="0">{t.auditShow}</button>
        {page?.next_after && <button type="submit" name="after" value={page.next_after}>{t.accountsNext}</button>}
      </div>
    </fieldset></form>
    {page ? <div className="api-table"><table><thead><tr>
      <th scope="col">{t.auditWhen}</th><th scope="col">{t.auditActor}</th><th scope="col">{t.auditAction}</th>
      <th scope="col">{t.auditTarget}</th><th scope="col">{t.auditOutcome}</th>
    </tr></thead><tbody>{page.events.map(event => <tr key={event.id}>
      <td className="numeric">{new Date(event.occurred_at * 1000).toLocaleString(locale)}</td>
      <td>{event.actor_id}</td><td><code>{event.action}</code></td><td>{event.target_kind} {event.target_id}</td>
      <td><RecordStatus tone={event.outcome === "succeeded" ? "positive" : event.outcome === "failed" ? "warning" : "neutral"}>
        {event.outcome === "succeeded" ? t.auditSucceeded : event.outcome === "failed" ? t.auditFailed : t.auditStarted}
      </RecordStatus></td>
    </tr>)}</tbody></table>{!page.events.length && <p className="empty-panel">{t.auditEmpty}</p>}</div> :
      !activity.busy && <p className="empty-panel">{local("Load the audit history to see past actions.", "Wczytaj historię działań.")}</p>}
    <Notice {...activity}/>
  </section>;
}

type Presence = {
  truncated: boolean;
  moderation_instance?: string;
  users: {
    session?: string;
    nickname: string;
    role: keyof typeof roleRank | "guest";
    transport: "adc" | "adcs";
    public_muted: boolean;
    private_muted: boolean;
  }[];
};

const hubUnavailable = local("Live hub telemetry is unavailable.", "Dane bieżące huba są niedostępne.");
const publicDetailLinks = {
  users: "#users", chat: "#chat", search: "#search", transfers: "#transfers", moderation: "#moderation",
};

function HubPanel() {
  const activity = useOperation();
  const [snapshot, setSnapshot] = useState<HubSnapshot | null>(null);
  const [probes, setProbes] = useState<{ live: boolean; ready: boolean } | null>(null);

  function load() {
    void activity.run(async signal => {
      const [status, liveness, readiness] = await Promise.allSettled([
        api<HubSnapshot>("hub/status", signal),
        api<{ status: "ok" }>("hub/health", signal),
        api<{ status: "ready" }>("hub/ready", signal),
      ]);
      return {
        snapshot: status.status === "fulfilled" ? status.value : null,
        live: liveness.status === "fulfilled" && liveness.value.status === "ok",
        ready: readiness.status === "fulfilled" && readiness.value.status === "ready",
      };
    }, ({ snapshot, live, ready }) => {
      setSnapshot(snapshot);
      setProbes({ live, ready });
    });
  }
  useEffect(() => { load(); }, []);

  const checks = [
    { label: local("Process health", "Stan procesu"), success: probes?.live, value: local("Running", "Działa") },
    { label: local("Readiness", "Gotowość"), success: probes?.ready, value: local("Ready", "Gotowy") },
  ];

  return <div className="view-stack">
    <section className="surface operation-card" aria-labelledby="hub-probes-heading">
      <div className="api-heading">
        <div className="section-title"><span className="stat-icon tone-sky"><Server size={18} aria-hidden="true"/></span>
          <h2 id="hub-probes-heading">{local("ADCS hub status", "Stan huba ADCS")}</h2></div>
        <button type="button" disabled={activity.busy} onClick={load}><RefreshCw size={16} aria-hidden="true"/>{labels.refresh}</button>
      </div>
      <div className="probe-grid">
        {checks.map(({ label, success, value }) => <div className="probe-card" key={label}>
          <span>{label}</span>
          <RecordStatus tone={success ? "positive" : probes ? "warning" : "neutral"}>
            {success ? value : probes ? local("Unconfirmed", "Niepotwierdzony") : "—"}
          </RecordStatus>
        </div>)}
      </div>
      {snapshot && <dl className="tls-details">
        <dt>{t.hubDisplayName}</dt><dd>{snapshot.server.hub_name ?? "—"}</dd>
        <dt>{t.serverVersion}</dt><dd>{snapshot.server.version}</dd>
        <dt>{t.apiVersion}</dt><dd>{snapshot.api_version}</dd>
      </dl>}
      {probes && !snapshot && !activity.busy && <p className="api-note">{hubUnavailable}</p>}
      <Notice {...activity}/>
    </section>
    {snapshot && <div className="hub-metrics">
      <Dashboard snapshot={snapshot} t={t} locale={locale} detailLinks={publicDetailLinks}/>
    </div>}
  </div>;
}

function OnlineUsersPanel({ csrf, role }: { csrf: string; role: "owner" | "administrator" }) {
  const request = useAdmin(csrf);
  const activity = useOperation();
  const [presence, setPresence] = useState<Presence | null>(null);
  const [selected, setSelected] = useState<Presence["users"][number] | null>(null);

  function load() {
    setSelected(null);
    setPresence(null);
    void activity.run(signal => api<Presence>("hub/users", signal), setPresence);
  }
  useEffect(() => { load(); }, []);

  function kick(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selected?.session || !presence?.moderation_instance) return;
    const data = new FormData(event.currentTarget);
    const target_session = selected.session;
    const instance = presence.moderation_instance;
    event.currentTarget.reset();
    setSelected(null);
    void activity.run(signal => request("kick.live", {
      target_session, instance, reason: String(data.get("reason")), confirm: "KICK",
    }, signal), () => setPresence(current => current && {
      ...current, users: current.users.filter(user => user.session !== target_session),
    }), true);
  }

  return <section className="surface operation-card">
    <div className="api-heading">
      <h2>{local("Active sessions", "Aktywne sesje")}</h2>
      <button type="button" disabled={activity.busy} onClick={load}><RefreshCw size={16} aria-hidden="true"/>{labels.refresh}</button>
    </div>
    <Notice {...activity}/>
    {presence?.truncated && <p className="api-note">{t.usersTruncated}</p>}
    {presence && (presence.users.length ? <ul className="data-list">{presence.users.map((user, index) =>
      <li key={user.session ?? index}><strong>{user.nickname}</strong><span>{user.transport.toUpperCase()} · {t[`role_${user.role}`]}
        {user.public_muted || user.private_muted ? " · " + t.mute : ""}</span>
        {presence.moderation_instance && user.session && (user.role === "guest" || roleRank[user.role] < roleRank[role]) &&
          <button type="button" disabled={activity.busy} onClick={() => setSelected(user)}>{local("Kick", "Wyrzuć")}</button>}
      </li>)}</ul> : <p className="empty-panel">{local("No users online.", "Brak użytkowników online.")}</p>)}
    {selected && <form onSubmit={kick}>
      <h3>{t.kick} · {selected.nickname}</h3>
      <label>{local("Reason", "Powód")}<input name="reason" required maxLength={256}/></label>
      <Confirm/>
      <button type="submit" disabled={activity.busy}>{local("Disconnect user", "Rozłącz użytkownika")}</button>
      <button type="button" onClick={() => setSelected(null)}>{local("Cancel", "Anuluj")}</button>
    </form>}
  </section>;
}

function useHubSnapshot() {
  const activity = useOperation();
  const [snapshot, setSnapshot] = useState<HubSnapshot | null>(null);
  function refresh() {
    setSnapshot(null);
    void activity.run(signal => api<HubSnapshot>("hub/status", signal), setSnapshot);
  }
  useEffect(() => { refresh(); }, []);
  return { ...activity, snapshot, setSnapshot, refresh };
}

function LimitScopeSelect({ scope, change, disabled }: { scope: LimitScope; change: (scope: LimitScope) => void; disabled: boolean }) {
  return <label>{local("Scope", "Zakres")}<select value={scope} disabled={disabled} onChange={event => {
    const selected = event.currentTarget.value;
    if (isLimitScope(selected)) change(selected);
  }}>
    {LIMIT_SCOPES.map(key => <option key={key} value={key}>{key === "global" ?
      local("Global", "Globalny") : t[`role_${key}`]}</option>)}
  </select></label>;
}

function ShareLimitsPanel({ csrf, limits, editable, onSaved }: {
  csrf: string; limits: ShareLimits; editable: boolean; onSaved: (limits: ShareLimits) => void;
}) {
  const request = useAdmin(csrf);
  const work = useOperation();
  const [scope, setScope] = useState<LimitScope>("global");
  const range = limits[scope];

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const minimum = form.elements.namedItem("min_share") as HTMLInputElement;
    const maximum = form.elements.namedItem("max_share") as HTMLInputElement;
    for (const field of [minimum, maximum]) {
      if (!isShareBytes(field.value)) {
        field.setCustomValidity(local("Enter a whole number from 0 to 9223372036854775807.",
          "Podaj liczbę całkowitą od 0 do 9223372036854775807."));
        field.reportValidity();
        return;
      }
    }
    const data = { scope, min_share: minimum.value, max_share: maximum.value };
    void work.run(signal => request("hub.share.set", data, signal), saved => onSaved(saved.limits), true);
  }

  return <section aria-label={local("Share limits", "Limity udziału")}>
    <h3>{local("Share limits", "Limity udziału")}</h3>
    <p>{local("Global limits apply to all roles. Enter 0 to disable a bound.",
      "Limity globalne obowiązują wszystkie rangi. Wpisz 0, aby wyłączyć daną granicę.")}</p>
    <Notice {...work}/>
    <LimitScopeSelect scope={scope} change={setScope} disabled={work.busy}/>
    <form key={JSON.stringify([scope, range.min_share, range.max_share])} onSubmit={save}>
      <fieldset disabled={work.busy || !editable}>
        {([ ["min_share", local("Minimum share (bytes)", "Minimalny udział (bajty)")],
            ["max_share", local("Maximum share (bytes)", "Maksymalny udział (bajty)")] ] as const).map(([field, label]) =>
          <label key={field}>{label}<input name={field} required inputMode="numeric" maxLength={19}
            defaultValue={range[field]} onInput={event => event.currentTarget.setCustomValidity("")}/></label>)}
        {editable && <button type="submit">{local("Save share limits", "Zapisz limity udziału")}</button>}
      </fieldset>
    </form>
  </section>;
}

function UserLimitsPanel({ csrf, limits, editable, onSaved }: {
  csrf: string; limits: UserLimits; editable: boolean; onSaved: (limits: UserLimits) => void;
}) {
  const request = useAdmin(csrf);
  const work = useOperation();
  const [scope, setScope] = useState<LimitScope>("global");
  const title = local("User count limits", "Limity liczby użytkowników");

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const maximum = form.elements.namedItem("max_users") as HTMLInputElement;
    if (!isUserLimitCount(maximum.value) || (scope === "global" && Number(maximum.value) === 0)) {
      maximum.setCustomValidity(local("Enter 1 to 65535 globally or 0 to 65535 for a role.",
        "Podaj od 1 do 65535 dla limitu globalnego lub od 0 do 65535 dla rangi."));
      maximum.reportValidity();
      return;
    }
    const data = { scope, max_users: maximum.value };
    void work.run(signal => request("hub.users.set", data, signal), saved => onSaved(saved.limits), true);
  }

  return <section aria-label={title}>
    <h3>{title}</h3>
    <p>{local("The global limit applies to all roles. Enter 0 to disable the additional cap for a role.",
      "Limit globalny obowiązuje wszystkie rangi. Wpisz 0, aby wyłączyć dodatkowy limit danej rangi.")}</p>
    <Notice {...work}/>
    <LimitScopeSelect scope={scope} change={setScope} disabled={work.busy}/>
    <form key={JSON.stringify([scope, limits[scope]])} onSubmit={save}>
      <fieldset disabled={work.busy || !editable}>
        <label>{local("Maximum users", "Maksymalna liczba użytkowników")}<input name="max_users" required inputMode="numeric"
          maxLength={5} defaultValue={limits[scope]} onInput={event => event.currentTarget.setCustomValidity("")}/></label>
        {editable && <button type="submit">{local("Save user limits", "Zapisz limity użytkowników")}</button>}
      </fieldset>
    </form>
  </section>;
}

function HubProfilePanel({ csrf }: { csrf: string }) {
  const request = useAdmin(csrf);
  const work = useHubSnapshot();
  const server = work.snapshot?.server;
  const sendUserInfoLabel = local("Send connection details after login", "Wysyłaj użytkownikowi dane po zalogowaniu");

  function saveProfile(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const input = form.elements.namedItem("hub_name") as HTMLInputElement;
    if (!isHubName(input.value)) {
      input.setCustomValidity(local("Enter a name of at most 64 UTF-8 bytes.", "Podaj nazwę o długości do 64 bajtów UTF-8."));
      input.reportValidity();
      return;
    }
    const data = { name: input.value };
    const description = form.elements.namedItem("description") as HTMLInputElement | null;
    const topic = form.elements.namedItem("topic") as HTMLInputElement | null;
    const botNickname = form.elements.namedItem("bot_nickname") as HTMLInputElement | null;
    const botDescription = form.elements.namedItem("bot_description") as HTMLInputElement | null;
    const sendUserInfo = form.elements.namedItem("send_user_info") as HTMLInputElement | null;
    if (botNickname && !isBotNickname(botNickname.value)) {
      botNickname.setCustomValidity(local("Enter a nickname of at most 64 UTF-8 bytes without spaces.",
        "Podaj nick bez spacji o długości do 64 bajtów UTF-8."));
      botNickname.reportValidity();
      return;
    }
    for (const field of [description, topic, botDescription]) {
      if (field && !isHubProfileField(field.value)) {
        field.setCustomValidity(local("Enter at most 256 UTF-8 bytes on one line.", "Wpisz do 256 bajtów UTF-8 w jednym wierszu."));
        field.reportValidity();
        return;
      }
    }
    if (description && topic) {
      const notice = sendUserInfo ? (sendUserInfo.checked ? 1 : 0) : undefined;
      const profile = { ...data, description: description.value, topic: topic.value,
        ...(botNickname && botDescription ? { bot_nickname: botNickname.value, bot_description: botDescription.value } : {}),
        ...(notice === undefined || notice === server?.hub_send_user_info ? {} : { send_user_info: String(notice) }) };
      void work.run(signal => request("hub.profile.set", profile, signal), saved =>
        work.setSnapshot(current => current && { ...current, server: { ...current.server,
          hub_name: saved.name, hub_description: saved.description, hub_topic: saved.topic,
          ...(saved.bot_nickname === undefined ? {} : { bot_nickname: saved.bot_nickname, bot_description: saved.bot_description }),
          ...(saved.send_user_info === undefined ? {} : { hub_send_user_info: saved.send_user_info }),
          hub_name_editable: saved.editable, hub_profile_editable: saved.editable } }), true);
      return;
    }
    void work.run(signal => request("hub.name.set", data, signal), ({ name, editable }) =>
      work.setSnapshot(current => current && { ...current, server: { ...current.server, hub_name: name, hub_name_editable: editable } }), true);
  }

  return <section className="surface operation-card hub-profile">
    <div className="api-heading">
      <h2>{local("Public hub information", "Publiczne dane huba")}</h2>
      <button type="button" disabled={work.busy} onClick={work.refresh}><RefreshCw size={16} aria-hidden="true"/>{labels.refresh}</button>
    </div>
    <Notice {...work}/>
    {server && !server.hub_profile_editable &&
      (!server.hub_name_editable || server.hub_description !== undefined || server.hub_topic !== undefined) &&
      <dl className="tls-details">
        {!server.hub_name_editable && <><dt>{t.hubDisplayName}</dt><dd>{server.hub_name ?? "—"}</dd></>}
        {server.hub_description !== undefined && <><dt>{local("Hub description", "Opis huba")}</dt>
          <dd>{server.hub_description || "—"}</dd></>}
        {server.hub_topic !== undefined && <><dt>{local("Hub topic", "Temat huba")}</dt>
          <dd>{server.hub_topic || "—"}</dd></>}
        {server.bot_nickname !== undefined && <>
          <dt>{local("Bot nickname", "Nick bota")}</dt><dd>{server.bot_nickname}</dd>
          <dt>{local("Bot description", "Opis bota")}</dt><dd>{server.bot_description || "—"}</dd>
        </>}
        {server.hub_send_user_info !== undefined && <>
          <dt>{sendUserInfoLabel}</dt><dd>{server.hub_send_user_info === 1 ? t.enabled : t.disabled}</dd>
        </>}
      </dl>}
    {server?.hub_name_editable && <form onSubmit={saveProfile}
      key={JSON.stringify([server.hub_name, server.hub_description, server.hub_topic, server.bot_nickname,
        server.bot_description, server.hub_send_user_info])}>
      <fieldset disabled={work.busy}>
        <label>{local("New hub name", "Nowa nazwa huba")}
          <input name="hub_name" required defaultValue={server.hub_name} maxLength={MAX_HUB_NAME_BYTES}
            onInput={event => event.currentTarget.setCustomValidity("")}/>
        </label>
        {server.hub_profile_editable && <>
          <label>{local("Edit hub description", "Edytuj opis huba")}<input name="description"
            defaultValue={server.hub_description} maxLength={MAX_HUB_PROFILE_FIELD_BYTES}
            onInput={event => event.currentTarget.setCustomValidity("")}/></label>
          <label>{local("Edit hub topic", "Edytuj temat huba")}<input name="topic"
            defaultValue={server.hub_topic} maxLength={MAX_HUB_PROFILE_FIELD_BYTES}
            onInput={event => event.currentTarget.setCustomValidity("")}/></label>
          {server.bot_nickname !== undefined && <>
            <label>{local("Bot nickname", "Nick bota")}<input name="bot_nickname" required
              defaultValue={server.bot_nickname} maxLength={MAX_HUB_NAME_BYTES}
              onInput={event => event.currentTarget.setCustomValidity("")}/></label>
            <label>{local("Bot description", "Opis bota")}<input name="bot_description"
              defaultValue={server.bot_description} maxLength={MAX_HUB_PROFILE_FIELD_BYTES}
              onInput={event => event.currentTarget.setCustomValidity("")}/></label>
          </>}
          {server.hub_send_user_info !== undefined && <label className="api-confirm">
            <input name="send_user_info" type="checkbox" defaultChecked={server.hub_send_user_info === 1}/>
            {sendUserInfoLabel}
          </label>}
        </>}
        <button type="submit">{server.hub_profile_editable ?
          local("Save hub profile", "Zapisz profil huba") : local("Save hub name", "Zapisz nazwę huba")}</button>
      </fieldset>
    </form>}
    {server && !server.hub_name_editable && <RecordStatus tone="neutral">{t.readOnly}</RecordStatus>}
    {server?.hub_profile_editable && <HubLanguageSettings csrf={csrf}/>}
    {server?.share_limits && <ShareLimitsPanel csrf={csrf} limits={server.share_limits} editable={!!server.hub_profile_editable}
      onSaved={limits => work.setSnapshot(current => current && { ...current, server: { ...current.server, share_limits: limits } })}/>}
    {server?.user_limits && <UserLimitsPanel csrf={csrf} limits={server.user_limits} editable={!!server.hub_profile_editable}
      onSaved={limits => work.setSnapshot(current => current && { ...current, server: { ...current.server, user_limits: limits } })}/>}
  </section>;
}

function HubLanguageSettings({ csrf }: { csrf: string }) {
  const request = useAdmin(csrf);
  const work = useOperation();
  const [settings, setSettings] = useState<PublicAdminResult<"hub.language.get"> | null>(null);
  const [code, setCode] = useState("");
  const apply = (current: PublicAdminResult<"hub.language.get">) => {
    setSettings(current);
    setCode(current.code);
  };
  const load = () => { void work.run(signal => request("hub.language.get", {}, signal), apply); };
  useEffect(load, [csrf]);

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void work.run(signal => request("hub.language.set", { code }, signal), apply, true);
  }

  return <section className="surface operation-card" aria-labelledby="hub-language-heading">
    <div className="api-heading">
      <h3 id="hub-language-heading">{local("Hub language", "Język huba")}</h3>
      <button type="button" disabled={work.busy} onClick={load}>
        <RefreshCw size={16} aria-hidden="true"/>{local("Refresh languages", "Odśwież języki")}
      </button>
    </div>
    <Notice {...work}/>
    {settings && <form onSubmit={save}>
      <fieldset disabled={work.busy || !settings.editable}>
        <label>{local("Message language", "Język komunikatów")}
          <select value={code} onChange={event => setCode(event.currentTarget.value)}>
            {settings.available.map(value => <option value={value} key={value}>
              {value === "us" ? "English (US) · us" : value === "pl" ? "Polski · pl" : value}
            </option>)}
          </select>
        </label>
        {settings.editable && <button type="submit" disabled={code === settings.code}>
          {local("Save hub language", "Zapisz język huba")}
        </button>}
      </fieldset>
    </form>}
  </section>;
}

function BanRefresh({ stats }: { stats: NonNullable<HubSnapshot["ban_refresh"]> }) {
  return <section className="surface operation-card">
    <h2>{local("Live ban refresh", "Odświeżanie banów na żywo")}</h2>
    <p>{!stats.enabled ? t.disabled : stats.degraded ?
      local("SQL unavailable; last complete policy retained", "SQL niedostępny; zachowano ostatnią kompletną politykę") : t.enabled}</p>
    <dl className="tls-details">
      <dt>{local("Successful reads", "Udane odczyty")}</dt><dd>{formatter.format(BigInt(stats.reads))}</dd>
      <dt>{local("Failed reads", "Błędy odczytu")}</dt><dd>{formatter.format(BigInt(stats.failures))}</dd>
      <dt>{local("Applied snapshots", "Wczytane migawki")}</dt><dd>{formatter.format(BigInt(stats.applied))}</dd>
      <dt>{local("Sessions blocked by refresh", "Sesje zamknięte przez odświeżenie")}</dt><dd>{formatter.format(BigInt(stats.sessions_closed))}</dd>
      <dt>{local("Last successful read", "Ostatni poprawny odczyt")}</dt>
      <dd>{stats.last_success_at ? new Date(stats.last_success_at * 1000).toLocaleString(locale) : "—"}</dd>
    </dl>
  </section>;
}

function ChatPanel() {
  const [autoRefresh, setAutoRefresh] = useState(true);
  const hub = useHub(autoRefresh, true, readChatStatus);
  const { snapshot, checked, connection, refreshing } = hub;
  const status = t[connection === "live" ? "connected" : connection];
  return <div className="view-stack hub-metrics">
    <div className="view-toolbar chat-toolbar">
      <label><input type="checkbox" checked={autoRefresh} onChange={event => setAutoRefresh(event.currentTarget.checked)}/>
        {t.autoRefresh} ({t.everyFive})</label>
      <button type="button" disabled={!snapshot || checked === null}
        title={!snapshot ? t.exportHint : hub.isHistorical() ? t.historicalExport : undefined}
        onClick={() => { if (snapshot && checked !== null) downloadSnapshot(snapshot, checked, hub.isHistorical()); }}>
        <ArrowDownToLine size={16} aria-hidden="true"/>{t.export}
      </button>
      <button type="button" disabled={refreshing} onClick={() => void hub.refresh()}>
        <RefreshCw size={16} aria-hidden="true"/>{refreshing ? t.refreshing : t.refresh}
      </button>
    </div>
    <p className="operation-notice" role="status">{status}</p>
    <ChatStatistics snapshot={snapshot} t={t} number={number}/>
  </div>;
}

type HubMetricsView = "search" | "transfers" | "moderation" | "configuration";

function HubMetricsPanel({ view }: { view: HubMetricsView }) {
  const { snapshot, refresh, busy, message } = useHubSnapshot();
  return <div className="view-stack hub-metrics">
    <div className="view-toolbar">
      <Notice busy={busy} message={message}/>
      <button type="button" disabled={busy} onClick={refresh}><RefreshCw size={16} aria-hidden="true"/>{labels.refresh}</button>
    </div>
    {snapshot && <>
      {view === "search" && <SearchStatistics snapshot={snapshot} t={t} number={number}/>}
      {view === "transfers" && <>
        <TransferStatistics snapshot={snapshot} t={t} number={number}/>
        <TransferConfiguration snapshot={snapshot} t={t} number={number}/>
      </>}
      {view === "moderation" && <>
        <ModerationRules snapshot={snapshot} t={t}/>
        <KickStatistics snapshot={snapshot} t={t}/>
        <MuteStatistics snapshot={snapshot} t={t}/>
        {snapshot.ban_refresh && <BanRefresh stats={snapshot.ban_refresh}/>}
      </>}
      {view === "configuration" && <>
        <StartupConfiguration snapshot={snapshot} t={t} number={number}/>
        <Roles snapshot={snapshot} t={t}/>
      </>}
    </>}
  </div>;
}

function PermissionsPanel({ csrf }: { csrf: string }) {
  const request = useAdmin(csrf);
  const activity = useOperation();
  const [catalog, setCatalog] = useState<PublicAdminResult<"management"> | null>(null);
  const [stats, setStats] = useState<PublicAdminResult<"admin"> | null>(null);
  const areaLabels = { accounts: t.managementAccounts, roles: t.managementRoles, bans: t.managementBans,
    configuration: t.managementConfiguration, hub: t.managementHub };
  return <div className="view-stack">
    <div className="view-toolbar">
      <Notice {...activity}/>
      <button type="button" disabled={activity.busy} onClick={() => {
        setCatalog(null);
        setStats(null);
        void activity.run(signal => Promise.all([request("management", {}, signal), request("admin", {}, signal)]),
          ([catalog, stats]) => { setCatalog(catalog); setStats(stats); });
      }}><RefreshCw size={16} aria-hidden="true"/>{labels.refresh}</button>
    </div>
    <div className="operation-split balanced-split">
      <section className="surface operation-card" aria-labelledby="permission-catalog-heading">
        <h2 id="permission-catalog-heading">{local("Access areas", "Obszary dostępu")}</h2>
        {catalog ? <dl className="data-list">{catalog.areas.map(area => {
          const privateControl = area.key === "configuration" || area.key === "hub";
          return <div key={area.key}><dt>{areaLabels[area.key]}</dt><dd>
            <RecordStatus tone={area.allowed && !privateControl ? "positive" : "neutral"}>
              {privateControl ? local("Private tools", "Narzędzia prywatne") : area.allowed ? local("Allowed", "Dozwolone") : local("Denied", "Brak dostępu")}
            </RecordStatus>
          </dd></div>;
        })}</dl> : !activity.busy && <p className="empty-panel">{local("Refresh to read permissions.", "Odśwież, by odczytać uprawnienia.")}</p>}
      </section>
      <section className="surface operation-card" aria-labelledby="admin-counters-heading">
        <h2 id="admin-counters-heading">{local("Administrative counters", "Liczniki administracyjne")}</h2>
        {stats ? <dl className="data-list">{ADMIN_COUNTERS.map(key =>
          <div key={key}><dt>{t[`admin_${key}`]}</dt><dd className="numeric">{stats.statistics[key]}</dd></div>)}</dl> :
          !activity.busy && <p className="empty-panel">{local("Refresh to read counters.", "Odśwież, by odczytać liczniki.")}</p>}
      </section>
    </div>
  </div>;
}

const tlsErrors: Record<TlsRenewalError, string> = {
  not_configured: local("The host is awaiting TLS renewal configuration and Owner approval.", "Serwer oczekuje na konfigurację odnawiania TLS i zgodę właściciela."),
  invalid_config: local("The host TLS settings are invalid.", "Ustawienia TLS serwera są nieprawidłowe."),
  unsupported_acme: local("The Certbot lineage does not match the approved standalone HTTP-01 configuration.", "Konfiguracja certyfikatu w Certbocie nie odpowiada zatwierdzonej metodzie standalone HTTP-01."),
  dns_mismatch: local("DNS does not resolve to the approved IPv4 address.", "DNS nie wskazuje zatwierdzonego adresu IPv4."),
  http01_unavailable: local("The approved HTTP-01 address or port 80 is unavailable.", "Zatwierdzony adres HTTP-01 lub port 80 jest niedostępny."),
  competing_scheduler: local("Another Certbot schedule is enabled.", "Działa inny harmonogram Certbota."),
  certbot_unavailable: local("Certbot or its deploy hook is unavailable.", "Certbot lub jego hook wdrożeniowy jest niedostępny."),
  invalid_certificate: local("A certificate failed validation. Check the host TLS audit.", "Certyfikat nie przeszedł weryfikacji. Sprawdź audyt TLS serwera."),
  state_unavailable: local("The host could not read or save TLS renewal state.", "Serwer nie mógł odczytać lub zapisać stanu odnawiania TLS."),
  missing_baseline: local("The shared certificate bundle has not been prepared.", "Wspólny zestaw certyfikatów wymaga przygotowania."),
  hub_reload_unavailable: local("The ADCS hub is unready for managed TLS reloads.", "Hub ADCS jest niegotowy do zarządzanego przeładowania TLS."),
  apache_reload_unavailable: local("Apache2 is unready for managed TLS reloads.", "Apache2 jest niegotowy do zarządzanego przeładowania TLS."),
  services_not_verified: local("Verification of the certificate served by Apache2 or ADCS failed.", "Weryfikacja certyfikatu używanego przez Apache2 lub ADCS nie powiodła się."),
  schedule_unavailable: local("The systemd timer is unavailable.", "Timer systemd jest niedostępny."),
  busy: local("A TLS operation is in progress. Try again after it finishes.", "Trwa operacja TLS. Spróbuj ponownie po jej zakończeniu."),
  certbot_failed: local("Certbot reported a renewal error. Check its logs on the host.", "Certbot zgłosił błąd odnawiania. Sprawdź jego logi na serwerze."),
  hook_missing: local("The deploy hook did not confirm the renewed certificate.", "Hook wdrożeniowy nie potwierdził odnowionego certyfikatu."),
  activation_failed: local("Certificate activation failed and both services were verified on the previous certificate.", "Wdrożenie certyfikatu nie powiodło się. Potwierdzono powrót obu usług do poprzedniego certyfikatu."),
  rollback_failed: local("The host could not verify recovery of both services. Check the TLS audit now.", "Serwer nie mógł potwierdzić przywrócenia obu usług. Sprawdź teraz audyt TLS."),
  rollback_pending: local("The previous certificate needs to be verified after an interrupted deployment.", "Po przerwanym wdrożeniu trzeba zweryfikować poprzedni certyfikat."),
  audit_unavailable: local("The host could not save the TLS audit. Check the reported schedule before retrying.", "Serwer nie mógł zapisać audytu TLS. Sprawdź widoczny harmonogram przed ponowną próbą."),
  timer_change_failed: local("The host could not confirm the requested timer state.", "Serwer nie potwierdził żądanego stanu timera."),
};

const tlsDate = (time: number | null | undefined) => time == null ? "—" :
  new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short" }).format(time * 1000);
const certificateLabels = {
  valid: local("Valid", "Ważny"), expiring: local("Expiring soon", "Wkrótce wygasa"), expired: local("Expired", "Wygasł"),
  invalid: local("Validation failed", "Weryfikacja nieudana"), unavailable: local("Unavailable", "Niedostępny"),
};
const scheduleLabels = {
  active: local("Enabled", "Włączone"), disabled: local("Disabled", "Wyłączone"),
  inconsistent: local("Inconsistent timer state", "Niespójny stan timera"), unknown: local("Unavailable", "Niedostępne"),
};
const applicationLabels = {
  applied: local("Verified", "Zweryfikowano"), mismatch: local("Certificate differs", "Inny certyfikat"),
  unavailable: local("Unverified", "Nie zweryfikowano"),
};

function CertificateForm({ target, certificate, busy, save }: {
  target: CertificateTarget;
  certificate: CertificateSelection;
  busy: boolean;
  save: (data: PublicAdminInput<"certificates.set">) => void;
}) {
  const [mode, setMode] = useState<CertificateMode>(certificate.mode);
  const [directory, setDirectory] = useState(certificate.mode === "letsencrypt"
    ? certificate.directory : "/etc/letsencrypt/live/" + certificate.domain);
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    if (mode === "letsencrypt" && !isCertbotDirectory(directory)) {
      const input = form.elements.namedItem("directory") as HTMLInputElement;
      input.setCustomValidity(local("Enter a directory in /etc/letsencrypt/live.",
        "Wpisz katalog w /etc/letsencrypt/live."));
      input.reportValidity();
      return;
    }
    save({ target, mode, directory: mode === "letsencrypt" ? directory : "" });
  }
  return <form onSubmit={submit}><fieldset disabled={busy}>
    <label>{local("Certificate source", "Źródło certyfikatu")}
      <select value={mode} onChange={event => setMode(event.target.value === "letsencrypt" ? "letsencrypt" : "custom")}>
        <option value="custom">{local("Custom", "Własny")}</option>
        <option value="letsencrypt">Let’s Encrypt</option>
      </select>
    </label>
    {mode === "letsencrypt" ? <label>{local("Let’s Encrypt directory", "Katalog Let’s Encrypt")}
      <input name="directory" required value={directory} maxLength={277}
        onChange={event => { event.currentTarget.setCustomValidity(""); setDirectory(event.currentTarget.value); }}/>
    </label> : <p>{local("Place fullchain.pem and privkey.pem in", "Umieść fullchain.pem i privkey.pem w katalogu")}{" "}
      <code>{certificate.staged_directory}</code></p>}
    <button type="submit">{local("Save certificate selection", "Zapisz wybór certyfikatu")}</button>
  </fieldset></form>;
}

const certificateTargetLabels = { hub: local("ADCS hub", "Hub ADCS"), webadmin: "WebAdmin HTTPS" };

function CertificateSettings({ csrf, owner }: { csrf: string; owner: boolean }) {
  const request = useAdmin(csrf);
  const work = useOperation();
  const [settings, setSettings] = useState<PublicAdminResult<"certificates.status"> | null>(null);
  const refresh = () => work.run(signal => request("certificates.status", {}, signal), setSettings);
  useEffect(() => { void refresh(); }, []);
  const save = (data: PublicAdminInput<"certificates.set">) =>
    void work.run(signal => request("certificates.set", data, signal), setSettings, true);
  return <section className="surface operation-card">
    <div className="api-heading">
      <h2>{local("Certificate settings", "Ustawienia certyfikatów")}</h2>
      <button type="button" disabled={work.busy} onClick={() => void refresh()}>
        {local("Refresh certificates", "Odśwież certyfikaty")}
      </button>
    </div>
    <Notice {...work}/>
    {settings && CERTIFICATE_TARGETS.map(target => {
      const certificate = settings[target];
      return <section className="operation-card" key={target}>
        <h3>{certificateTargetLabels[target]}</h3>
        {certificate ? <>
          <dl className="tls-details">
            <dt>{local("Domain", "Domena")}</dt><dd>{certificate.domain}</dd>
            <dt>{local("Selected source", "Wybrane źródło")}</dt>
            <dd>{certificate.mode === "letsencrypt" ? "Let’s Encrypt" : local("Custom", "Własny")}</dd>
            <dt>{local("Certificate directory", "Katalog certyfikatu")}</dt><dd><code>{certificate.directory}</code></dd>
          </dl>
          {owner && <>
            <CertificateForm target={target} certificate={certificate} busy={work.busy} save={save}
              key={certificate.directory}/>
            <p className="api-note">{target === "hub"
              ? local("Applies after restarting dc24h.eu.service.", "Zmiana zacznie działać po restarcie dc24h.eu.service.")
              : local("Applies after reloading Apache.", "Zmiana zacznie działać po przeładowaniu Apache.")}</p>
          </>}
        </> : <p>{local("Managed TLS is unavailable for this listener.", "Ten punkt końcowy nie ma zarządzanego TLS.")}</p>}
      </section>;
    })}
  </section>;
}

const hublistFields: Record<HublistField, string> = {
  website: local("Website", "Witryna"),
  network: local("Network", "Sieć"),
  owner: local("Public owner name", "Publiczna nazwa właściciela"),
  software: local("Software", "Oprogramowanie"),
  version: local("Software version", "Wersja oprogramowania"),
  users: local("Online users", "Użytkownicy online"),
  total_share: local("Total share", "Łączny rozmiar udziałów"),
  total_files: local("Total files", "Liczba udostępnionych plików"),
  minimum_share: local("Minimum share", "Minimalny rozmiar udziału"),
  maximum_share: local("Maximum share", "Maksymalny rozmiar udziału"),
  minimum_slots: local("Minimum slots", "Minimalna liczba slotów"),
  maximum_slots: local("Maximum slots", "Maksymalna liczba slotów"),
  minimum_hubs: local("Minimum hubs", "Minimalna liczba hubów"),
  maximum_hubs: local("Maximum hubs", "Maksymalna liczba hubów"),
  maximum_users: local("Maximum users", "Limit użytkowników"),
  uptime: local("Uptime", "Czas działania"),
};
const reservedHublistFields = new Set<HublistField>([
  "minimum_share", "maximum_share", "minimum_slots", "maximum_slots", "minimum_hubs", "maximum_hubs",
]);
const hublistOutcomes = {
  accepted: local("Accepted", "Przyjęte"),
  sent: local("Sent", "Wysłane"),
  rejected: local("Rejected by the registry", "Odrzucone przez katalog"),
  unavailable: local("Connection failed", "Połączenie nieudane"),
  protocol_error: local("Registry did not negotiate ADC PING", "Katalog nie uzgodnił ADC PING"),
};

const hublistEntryActions = {
  create: { label: local("Add entry", "Dodaj pozycję"), action: "add", field: "entry" },
  address: { label: local("Set address", "Ustaw adres"), action: "add", field: "address" },
  port: { label: local("Set port", "Ustaw port"), action: "add", field: "port" },
  clearAddress: { label: local("Remove address", "Usuń adres"), action: "del", field: "address" },
  clearPort: { label: local("Remove port", "Usuń port"), action: "del", field: "port" },
  remove: { label: local("Delete entry", "Usuń pozycję"), action: "del", field: "entry" },
} as const;
type HublistEntryAction = keyof typeof hublistEntryActions;

function HublistLimitForm({ limit, busy, save }: {
  limit: number;
  busy: boolean;
  save: (input: PublicAdminInput<"hublist.limit.set">) => void;
}) {
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const input = form.elements.namedItem("max_entries") as HTMLInputElement;
    save({ max_entries: String(input.valueAsNumber) });
  }
  return <form className="hublist-limit" aria-label={local("Entry limit", "Limit pozycji")} onSubmit={submit}>
    <fieldset disabled={busy}>
      <label>{local("Maximum entries", "Maksymalna liczba pozycji")}
        <input key={limit} name="max_entries" type="number" min={1} max={MAX_HUBLIST_ENTRY_COUNT}
          step={1} required defaultValue={limit}/>
      </label>
      <button type="submit">{local("Save entry limit", "Zapisz limit pozycji")}</button>
    </fieldset>
  </form>;
}

function HublistEntries({ entries, registration, busy, save }: {
  entries: NonNullable<HublistSettings["entries"]>;
  registration: HublistSettings["registration"];
  busy: boolean;
  save?: (input: PublicAdminInput<"hublist.entry">) => void;
}) {
  const [selectedSlot, setSlot] = useState(1);
  const slot = Math.min(selectedSlot, entries.length);
  const [choice, setChoice] = useState<HublistEntryAction>("create");
  const entry = entries[slot - 1];
  const choices: HublistEntryAction[] = entry ? ["address", "port"] : ["create", "address", "port"];
  if (entry?.address) choices.push("clearAddress");
  if (entry?.port != null) choices.push("clearPort");
  if (entry) choices.push("remove");
  const selected = choices.includes(choice) ? choice : choices[0];
  const { action, field } = hublistEntryActions[selected];
  const editValue = action === "add" && field !== "entry";
  const currentValue = field === "address" ? entry?.address : field === "port" ? entry?.port : "";

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const value = editValue ? String(data.get("entry-value") ?? "").trim() : String(currentValue ?? "");
    if (editValue && !(field === "address" ? isHublistEntryAddress(value) : isHublistPort(value))) {
      const input = form.elements.namedItem("entry-value") as HTMLInputElement;
      input.setCustomValidity(field === "address" ?
        local("Enter a host or a supported URL without a port.", "Podaj host lub obsługiwany adres URL bez portu.") :
        local("Enter a port from 1 to 65535.", "Podaj port od 1 do 65535."));
      input.reportValidity();
      return;
    }
    save?.({ slot: String(slot), action, field, value });
  }

  return <section className="hublist-registrations" aria-labelledby="hublist-entries-heading">
    <h3 id="hublist-entries-heading">{local("Registration entries", "Pozycje rejestracji")}</h3>
    <div className="api-table"><table>
      <thead><tr>
        <th scope="col">{local("Entry", "Pozycja")}</th>
        <th scope="col">{local("Directory address", "Adres katalogu")}</th>
        <th scope="col">{local("Port", "Port")}</th>
        <th scope="col">{t.accountsStatus}</th>
      </tr></thead>
      <tbody>{entries.map((item, index) => {
        const outcome = registration?.attempts.find(attempt => attempt.target === item?.target)?.outcome;
        const status = outcome ? hublistOutcomes[outcome] : item?.target ?
          local("Configured", "Skonfigurowana") : item ? local("Incomplete", "Do uzupełnienia") : local("Empty", "Wolna");
        return <tr key={index} className={save && index + 1 === slot ? "selected-row" : undefined}>
          <th scope="row">{index + 1}</th><td>{item?.address || "—"}</td><td>{item?.port ?? "—"}</td><td>{status}</td>
        </tr>;
      })}</tbody>
    </table></div>
    {save && <form onSubmit={submit}><fieldset disabled={busy}>
      <div className="hublist-entry-fields">
        <label>{local("Entry number", "Numer pozycji")}
          <select value={slot} onChange={event => setSlot(Number(event.currentTarget.value))}>
            {entries.map((_, index) => <option key={index} value={index + 1}>{index + 1}</option>)}
          </select>
        </label>
        <label>{local("Entry action", "Operacja na pozycji")}
          <select value={selected} onChange={event => setChoice(event.currentTarget.value as HublistEntryAction)}>
            {choices.map(key => <option key={key} value={key}>{hublistEntryActions[key].label}</option>)}
          </select>
        </label>
      </div>
      {editValue && <label>{field === "address" ? local("Directory address", "Adres katalogu") : local("Directory port", "Port katalogu")}
        <input key={JSON.stringify([slot, selected, currentValue])} name="entry-value"
          defaultValue={currentValue ?? ""} required maxLength={field === "port" ? 5 : 256}
          inputMode={field === "port" ? "numeric" : "text"}
          onInput={event => event.currentTarget.setCustomValidity("")}/>
      </label>}
      <button type="submit">{hublistEntryActions[selected].label}</button>
    </fieldset></form>}
  </section>;
}

function HublistForm({ settings, busy, save }: {
  settings: HublistSettings;
  busy: boolean;
  save: (data: PublicAdminInput<"hublist.settings.set">, targets?: string) => void;
}) {
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const text = (name: string) => String(data.get(name) ?? "").trim();
    const selected = (name: string) => data.has(name) ? "on" : "off";
    const targets = settings.entries ? undefined : text("targets").split(/\s+/).join(" ");
    if (targets !== undefined && (!isHublistTargets(targets) || targets.split(" ").length > 4)) {
      const input = form.elements.namedItem("targets") as HTMLTextAreaElement;
      input.setCustomValidity(local("Enter up to four distinct registration addresses.",
        "Wpisz do czterech różnych adresów rejestracji."));
      input.reportValidity();
      return;
    }
    save({
      enabled: selected("enabled"), ping_enabled: selected("ping_enabled"),
      register_on_startup: selected("register_on_startup"),
      registration_interval: text("registration_interval"), address: text("address"), website: text("website"),
      network: text("network"), owner: text("owner"),
      published: data.getAll("published").join(" "),
    }, targets);
  }
  const fieldChoice = (field: HublistField) => <label className="api-confirm" key={field}>
    <input type="checkbox" name="published" value={field} defaultChecked={settings.published.includes(field)}/>
    {hublistFields[field]}
  </label>;
  return <form onSubmit={submit}><fieldset disabled={busy}>
    <label className="api-confirm"><input name="enabled" type="checkbox" defaultChecked={settings.enabled}/>
      {local("Enable hublist support", "Włącz obsługę katalogów")}</label>
    <label className="api-confirm"><input name="ping_enabled" type="checkbox" defaultChecked={settings.ping_enabled}/>
      {local("Answer ADC PING", "Odpowiadaj na ADC PING")}</label>
    <label className="api-confirm"><input name="register_on_startup" type="checkbox" defaultChecked={settings.register_on_startup}/>
      {local("Register at startup", "Rejestruj przy starcie")}</label>
    <label>{local("Registration interval in seconds", "Interwał rejestracji w sekundach")}
      <input name="registration_interval" type="number" min={0} max={HUBLIST_INTERVAL_MAX}
        required defaultValue={settings.registration_interval}/>
    </label>
    <p className="api-note">{local("Set the interval to 0 to disable automatic registration.",
      "Ustaw interwał na 0, aby wyłączyć automatyczną rejestrację.")}</p>
    {!settings.entries && <label>{local("Registration addresses", "Adresy rejestracji")}
      <textarea name="targets" rows={3} maxLength={1024} defaultValue={settings.targets.join("\n")}
        placeholder="https://registry.example.org:8443/register"
        onInput={event => event.currentTarget.setCustomValidity("")}/>
    </label>}
    <label>{local("Public ADC or ADCS address", "Publiczny adres ADC lub ADCS")}
      <input name="address" maxLength={256} defaultValue={settings.address} placeholder="adcs://hub.example.org:1512"/>
    </label>
    <label>{local("Website URL", "Adres witryny")}<input name="website" type="url" maxLength={256} defaultValue={settings.website}/></label>
    <label>{local("Network", "Sieć")}<input name="network" maxLength={128} defaultValue={settings.network}/></label>
    <label>{local("Public owner name", "Publiczna nazwa właściciela")}
      <input name="owner" maxLength={128} defaultValue={settings.owner}/>
    </label>
    <fieldset>
      <legend>{local("Optional data to publish", "Opcjonalne dane do publikacji")}</legend>
      <div className="hublist-fields">{HUBLIST_FIELDS.filter(field => !reservedHublistFields.has(field)).map(fieldChoice)}</div>
      <details>
        <summary>{local("Reserved API fields", "Zarezerwowane pola API")}</summary>
        <p className="api-note">{local("The API saves these choices for future publication support.",
          "API zapisuje ten wybór na potrzeby przyszłej obsługi publikacji.")}</p>
        <div className="hublist-fields">{Array.from(reservedHublistFields, fieldChoice)}</div>
      </details>
    </fieldset>
    <button type="submit">{local("Save hublist settings", "Zapisz ustawienia katalogów")}</button>
  </fieldset></form>;
}

function HublistPanel({ csrf, owner }: { csrf: string; owner: boolean }) {
  const request = useAdmin(csrf);
  const work = useOperation();
  const [settings, setSettings] = useState<HublistSettings | null>(null);
  const refresh = () => work.run(signal => request("hublist.status", {}, signal), setSettings);
  useEffect(() => { void refresh(); }, []);
  const save = (data: PublicAdminInput<"hublist.settings.set">, targets?: string) =>
    void work.run(signal => targets === undefined ? request("hublist.settings.set", data, signal) :
      request("hublist.set", { ...data, targets }, signal), setSettings, true);
  const saveEntry = (input: PublicAdminInput<"hublist.entry">) =>
    void work.run(signal => request("hublist.entry", input, signal), setSettings, true);
  const saveLimit = (input: PublicAdminInput<"hublist.limit.set">) =>
    void work.run(signal => request("hublist.limit.set", input, signal), setSettings, true);
  return <section className="surface operation-card">
    <div className="api-heading">
      <h2>{local("Hub directories", "Katalogi hubów")}</h2>
      <button type="button" disabled={work.busy} onClick={() => void refresh()}>
        {local("Refresh directory status", "Odśwież stan katalogów")}
      </button>
    </div>
    <Notice {...work}/>
    {settings && <>
      <dl className="tls-details">
        <dt>{local("ADC PING", "ADC PING")}</dt>
        <dd>{settings.enabled && settings.ping_enabled ? local("Enabled", "Włączone") : local("Disabled", "Wyłączone")}</dd>
        <dt>{local("Automatic registration", "Automatyczna rejestracja")}</dt>
        <dd>{settings.enabled && settings.registration_interval > 0 && settings.targets.length > 0
          ? local("Enabled", "Włączona") : local("Disabled", "Wyłączona")}</dd>
        <dt>{local("Last registration attempt", "Ostatnia próba rejestracji")}</dt>
        <dd>{settings.registration ? new Date(settings.registration.attempted_at * 1000).toLocaleString(locale) : "—"}</dd>
        {settings.max_entries !== undefined && (!owner || !settings.editable) && <>
          <dt>{local("Maximum entries", "Maksymalna liczba pozycji")}</dt><dd>{settings.max_entries}</dd>
        </>}
        {!settings.entries && settings.targets.map(target => {
          const attempt = settings.registration?.attempts.find(item => item.target === target);
          return <Fragment key={target}><dt><code>{target}</code></dt>
            <dd>{attempt ? hublistOutcomes[attempt.outcome] : "—"}</dd></Fragment>;
        })}
      </dl>
      {settings.max_entries !== undefined && owner && settings.editable &&
        <HublistLimitForm limit={settings.max_entries} busy={work.busy} save={saveLimit}/>}
      {settings.entries && <HublistEntries entries={settings.entries} registration={settings.registration}
        busy={work.busy} save={owner && settings.editable ? saveEntry : undefined}/>}
      {owner && settings.editable && <HublistForm settings={settings} busy={work.busy} save={save}
        key={JSON.stringify({ ...settings, registration: undefined, entries: undefined, max_entries: undefined,
          targets: settings.entries ? undefined : settings.targets })}/>}
      {(!owner || !settings.editable) && <details>
        <summary>{t.configuration}</summary>
        <dl className="tls-details">
          <dt>{local("Hub directories", "Katalogi hubów")}</dt><dd>{settings.enabled ? t.enabled : t.disabled}</dd>
          <dt>{local("Register at startup", "Rejestruj przy starcie")}</dt><dd>{settings.register_on_startup ? t.enabled : t.disabled}</dd>
          <dt>{local("Registration interval in seconds", "Interwał rejestracji w sekundach")}</dt>
          <dd>{number(settings.registration_interval)}</dd>
          <dt>{local("Public ADC or ADCS address", "Publiczny adres ADC lub ADCS")}</dt><dd>{settings.address || "—"}</dd>
          <dt>{hublistFields.website}</dt><dd>{settings.website || "—"}</dd>
          <dt>{hublistFields.network}</dt><dd>{settings.network || "—"}</dd>
          <dt>{hublistFields.owner}</dt><dd>{settings.owner || "—"}</dd>
          <dt>{local("Optional data to publish", "Opcjonalne dane do publikacji")}</dt>
          <dd>{settings.published.filter(field => !reservedHublistFields.has(field)).map(field => hublistFields[field]).join(", ") || "—"}</dd>
          <dt>{local("Reserved API fields", "Zarezerwowane pola API")}</dt>
          <dd>{settings.published.filter(field => reservedHublistFields.has(field)).map(field => hublistFields[field]).join(", ") || "—"}</dd>
        </dl>
      </details>}
    </>}
  </section>;
}

function TlsPanel({ csrf, owner }: { csrf: string; owner: boolean }) {
  const work = useOperation();
  const [status, setStatus] = useState<TlsRenewalStatus | null>(null);
  const [selection, setSelection] = useState<boolean | null>(null);
  const request = async (endpoint: string, signal: AbortSignal, input?: object) =>
    parseTlsRenewal(await api<unknown>(endpoint, signal, csrf, input));
  const refresh = () => work.run(signal => request("tls/renewal", signal), setStatus);
  useEffect(() => { void refresh(); }, []);
  const desired = selection ?? status?.enabled ?? false;
  const change = (event: FormEvent) => {
    event.preventDefault();
    void work.run(async signal => {
      try { return await request("tls/renewal", signal, { enabled: desired }); }
      catch (error) {
        if (error instanceof ApiError) throw error;
        throw new ApiError(503, true);
      }
    }, value => { setStatus(value); setSelection(null); });
  };
  const errors = new Set([status?.request_error, status?.readiness_error, status?.renewal_error]);
  return <section className="surface operation-card">
    <h2>{local("TLS certificates", "Certyfikaty TLS")}</h2>
    <div className="api-actions">
      <button type="button" disabled={work.busy} onClick={() => void refresh()}>{labels.refresh}</button>
      <button type="button" disabled={work.busy} onClick={() => void work.run(
        signal => request("tls/renewal/check", signal, {}), setStatus)}>
        {local("Check readiness", "Sprawdź gotowość")}
      </button>
    </div>
    <Notice busy={work.busy} message={work.message}/>
    {[...errors].filter((error): error is TlsRenewalError => !!error).map(error =>
      <p key={error} role="status">{tlsErrors[error]}</p>)}
    {status && <>
      <dl className="tls-details">
        <dt>{local("Domain", "Domena")}</dt><dd>{status.certificate?.hostname ?? "—"}</dd>
        <dt>{local("Issuer", "Wystawca")}</dt><dd>{status.certificate?.issuer ?? "—"}</dd>
        <dt>{local("Valid from", "Data wystawienia")}</dt><dd>{tlsDate(status.certificate?.not_before)}</dd>
        <dt>{local("Expires", "Data wygaśnięcia")}</dt><dd>{tlsDate(status.certificate?.not_after)}</dd>
        <dt>{local("Days until expiry", "Dni do wygaśnięcia")}</dt><dd>{number(status.days_remaining ?? undefined)}</dd>
        <dt>{local("Certificate status", "Status certyfikatu")}</dt><dd>{certificateLabels[status.certificate_status]}</dd>
        <dt>{local("Automatic renewal", "Automatyczne odnawianie")}</dt><dd>{scheduleLabels[status.schedule]}</dd>
        <dt>{local("Readiness", "Gotowość")}</dt>
        <dd>{status.ready ? local("Ready", "Gotowy") : local("Unconfirmed", "Niepotwierdzona")}</dd>
        <dt>{local("Last attempt", "Ostatnia próba")}</dt><dd>{tlsDate(status.last_attempt)}</dd>
        <dt>{local("Last successful renewal", "Ostatnie udane odnowienie")}</dt><dd>{tlsDate(status.last_renewal)}</dd>
        <dt>{local("Next scheduled check", "Następna planowana kontrola")}</dt><dd>{tlsDate(status.next_check)}</dd>
        <dt>{local("Last verification", "Ostatnia weryfikacja")}</dt><dd>{tlsDate(status.checked_at)}</dd>
        <dt>Apache2</dt><dd>{applicationLabels[status.apache]}</dd>
        <dt>{local("ADCS hub", "Hub ADCS")}</dt><dd>{applicationLabels[status.hub]}</dd>
      </dl>
      {owner && <form onSubmit={change}><fieldset disabled={work.busy}>
        <label>{local("Automatic certificate renewal", "Automatyczne odnawianie certyfikatu")}
          <select value={desired ? "on" : "off"}
            onChange={event => setSelection(event.target.value === "on")}>
            <option value="on">{scheduleLabels.active}</option>
            <option value="off">{scheduleLabels.disabled}</option>
          </select>
        </label>
        <button type="submit">{local("Apply renewal setting", "Zastosuj ustawienie odnawiania")}</button>
      </fieldset></form>}
    </>}
  </section>;
}

const maxMindUpdateResults: Record<MaxMindUpdateResult, string> = {
  updated: local("Databases updated.", "Zaktualizowano bazy."),
  up_to_date: local("Databases are current.", "Bazy są aktualne."),
  credentials_refused: local("MaxMind rejected the account ID or license key.", "MaxMind odrzucił identyfikator konta lub klucz."),
  download_limited: local("MaxMind returned a download limit.", "MaxMind zgłosił limit pobierania."),
  download_failed: local("Could not download the databases from MaxMind.", "Nie udało się pobrać baz z MaxMind."),
  invalid_database: local("A downloaded database failed validation.", "Pobrana baza nie przeszła weryfikacji."),
  storage_unavailable: local("The update could not be saved.", "Nie udało się zapisać aktualizacji."),
};

function MaxMindPanel({ csrf, owner }: { csrf: string; owner: boolean }) {
  const work = useOperation(local("The GeoLite2 databases are installed.", "Zainstalowano komplet baz GeoLite2."));
  const automaticWork = useOperation();
  const [status, setStatus] = useState<MaxMindStatus | null>(null);
  const [uploading, setUploading] = useState(false);
  const read = () => work.run(async signal => parseMaxMindStatus(await api("maxminddb", signal)), setStatus);
  useEffect(() => { void read(); }, []);
  const automatic = status?.automatic;
  const pending = automatic?.state === "queued" || automatic?.state === "running";
  useEffect(() => {
    if (!pending || work.busy || automaticWork.busy) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function refresh() {
      try {
        const value = parseMaxMindStatus(await api("maxminddb", controller.signal));
        if (!controller.signal.aborted) setStatus(value);
      } catch {
        // The next check can recover from a temporary connection error.
      } finally {
        if (!controller.signal.aborted) timer = setTimeout(() => void refresh(), 4000);
      }
    }
    timer = setTimeout(() => void refresh(), 4000);
    return () => { controller.abort(); clearTimeout(timer); };
  }, [pending, work.busy, automaticWork.busy]);

  function updateAutomatic(command: MaxMindCommand, form?: HTMLFormElement) {
    void automaticWork.run(async signal => parseMaxMindStatus(await api("maxminddb/automatic", signal, csrf, command)),
      value => { setStatus(value); form?.reset(); }, command.action !== "check");
  }

  function saveCredentials(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    updateAutomatic({ action: "save", account_id: String(data.get("account_id") ?? "").trim(),
      license_key: String(data.get("license_key") ?? "").trim() }, form);
  }

  function install(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const input = new FormData(form);
    const files = MAXMINDDB_EDITIONS.map(edition => input.get(edition));
    void work.run(async signal => {
      if (!files.every((file): file is File => file instanceof File && file.size > 0 && /\.tar\.gz$/i.test(file.name)))
        throw new ApiError(400, false, "invalid_archives");
      if (files.reduce((bytes, file) => bytes + file.size, MAXMINDDB_LENGTH_BYTES) > MAXMINDDB_UPLOAD_BYTES)
        throw new ApiError(413, false);
      // Three big-endian size fields precede the ASN, City and Country archives.
      const lengths = new DataView(new ArrayBuffer(MAXMINDDB_LENGTH_BYTES));
      files.forEach((file, index) => lengths.setUint32(index * Uint32Array.BYTES_PER_ELEMENT, file.size));
      setUploading(true);
      try {
        return parseMaxMindStatus(await api("maxminddb", signal, csrf, new Blob([lengths.buffer, ...files])));
      } finally {
        if (!signal.aborted) setUploading(false);
      }
    }, installed => { setStatus(installed); form.reset(); }, true);
  }

  const date = new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeZone: "UTC" });
  const dateTime = new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short" });
  const automaticStates = {
    disabled: local("Disabled", "Wyłączone"),
    enabled: local("Enabled", "Włączone"),
    queued: local("Waiting to check", "Oczekuje na sprawdzenie"),
    running: local("Checking and updating", "Sprawdzanie i aktualizacja"),
    unavailable: local("Settings unavailable", "Ustawienia niedostępne"),
  };
  return <div className="operation-split">
    <section className="surface operation-card" aria-labelledby="maxminddb-status">
      <div className="section-title">
        <h2 id="maxminddb-status">{local("Installed databases", "Zainstalowane bazy")}</h2>
        <button type="button" disabled={work.busy} onClick={() => void read()}>{labels.refresh}</button>
      </div>
      {status?.databases.length === 0 && <p className="empty-panel">
        {local("The hub has no GeoLite2 databases installed.", "Hub nie ma zainstalowanych baz GeoLite2.")}
      </p>}
      {!!status?.databases.length && <div className="api-table"><table aria-labelledby="maxminddb-status">
        <thead><tr><th scope="col">{local("Edition", "Edycja")}</th>
          <th scope="col">{local("Build date (UTC)", "Data kompilacji (UTC)")}</th>
          <th scope="col">{local("Size (bytes)", "Rozmiar (bajty)")}</th></tr></thead>
        <tbody>{status.databases.map(database => <tr key={database.edition}>
          <td>{database.edition}</td>
          <td>{date.format(new Date(database.build_epoch * 1000))}</td>
          <td className="numeric">{number(database.size)}</td>
        </tr>)}</tbody>
      </table></div>}
      <Notice {...work} busyMessage={uploading ?
        local("Uploading and checking the archives…", "Przesyłanie i sprawdzanie archiwów…") : labels.loading}/>
    </section>
    <div className="view-stack">
      {automatic && <section className="surface operation-card" aria-labelledby="maxminddb-automatic">
        <h2 id="maxminddb-automatic">{local("Automatic updates", "Automatyczne aktualizacje")}</h2>
        <dl className="tls-details" aria-live="polite">
          <dt>{local("Status", "Status")}</dt><dd>{automaticStates[automatic.state]}</dd>
          {automatic.last_checked_at !== null && <>
            <dt>{local("Last check", "Ostatnie sprawdzenie")}</dt>
            <dd>{dateTime.format(new Date(automatic.last_checked_at * 1000))}</dd>
          </>}
          {automatic.next_check_at !== null && !pending && <>
            <dt>{local("Next check", "Następne sprawdzenie")}</dt>
            <dd>{dateTime.format(new Date(automatic.next_check_at * 1000))}</dd>
          </>}
          {automatic.result && <>
            <dt>{local("Last result", "Ostatni wynik")}</dt><dd>{maxMindUpdateResults[automatic.result]}</dd>
          </>}
        </dl>
        {owner && <>
          <p className="api-note">{local("WebAdmin checks MaxMind for new databases every six hours.",
            "WebAdmin sprawdza dostępność nowych baz w MaxMind co 6 godzin.")}</p>
          <form onSubmit={saveCredentials}><fieldset disabled={automaticWork.busy}>
            <label>{local("MaxMind account ID", "Identyfikator konta MaxMind")}
              <input name="account_id" inputMode="numeric" pattern="[1-9][0-9]{0,18}" maxLength={19}
                autoComplete="off" required/>
            </label>
            <label>{local("MaxMind license key", "Klucz licencyjny MaxMind")}
              <input name="license_key" type="password" maxLength={128} autoComplete="new-password" required/>
            </label>
            <button type="submit">{local("Save and update", "Zapisz i aktualizuj")}</button>
          </fieldset></form>
          {automatic.state !== "disabled" && <div className="api-actions">
            <button type="button" disabled={pending || automaticWork.busy || automatic.state === "unavailable"}
              onClick={() => updateAutomatic({ action: "check" })}>{local("Update now", "Aktualizuj teraz")}</button>
            <button type="button" disabled={automaticWork.busy} onClick={() => updateAutomatic({ action: "disable" })}>
              {local("Disable and remove key", "Wyłącz i usuń klucz")}
            </button>
          </div>}
          <Notice {...automaticWork}/>
        </>}
      </section>}
      {owner && <section className="surface operation-card" aria-labelledby="maxminddb-install">
        <h2 id="maxminddb-install">{local("Manual database installation", "Ręczna instalacja baz")}</h2>
        <p className="api-note">{local("Select the three binary .tar.gz archives from MaxMind, up to 128 MiB in total.",
          "Wybierz trzy binarne archiwa .tar.gz z MaxMind. Łączny limit to 128 MiB.")}</p>
        <form onSubmit={install}><fieldset disabled={work.busy}>
          {MAXMINDDB_EDITIONS.map(edition => <label key={edition}>{edition}
            <input type="file" name={edition} accept=".tar.gz,.gz,application/gzip" required/>
          </label>)}
          <button className="button-primary" type="submit">{local("Install databases", "Zainstaluj bazy")}</button>
        </fieldset></form>
      </section>}
    </div>
  </div>;
}

const views = {
  overview: { title: t.overview, icon: LayoutDashboard },
  hub: { title: local("Live hub", "Hub na żywo"), icon: Activity },
  users: { title: t.onlineUsers, icon: UsersRound },
  chat: { title: t.chatTitle, label: t.chat, icon: MessageSquare },
  search: { title: t.searchTitle, label: t.search, icon: Search },
  transfers: { title: t.dashboardTransfers, icon: ArrowRightLeft },
  accounts: { title: t.accountsTitle, label: t.accounts, icon: UserRound },
  permissions: { title: local("Permissions", "Uprawnienia"), icon: ShieldCheck },
  moderation: { title: local("Moderation rules and counters", "Reguły i statystyki moderacji"),
    label: local("Rules and counters", "Reguły i statystyki"), icon: Gavel },
  bans: { title: t.bansTitle, label: t.bans, icon: Ban },
  audit: { title: t.auditTitle, label: t.audit, icon: ClipboardList },
  profile: { title: local("Hub profile", "Profil huba"), icon: Server },
  configuration: { title: local("Startup configuration", "Konfiguracja startowa"),
    label: local("Startup settings", "Parametry startowe"), icon: Settings2 },
  hublist: { title: local("Hub directory registration", "Rejestracja w katalogach"), label: local("Hub directories", "Katalogi hubów"), icon: Globe2 },
  maxminddb: { title: "MaxMindDB", icon: Database },
  certificates: { title: local("Certificate sources", "Źródła certyfikatów"), icon: LockKeyhole },
  renewal: { title: local("TLS renewal", "Odnawianie TLS"), icon: RefreshCw },
};
type View = keyof typeof views;
const navigation: { label: string; items: View[] }[] = [
  { label: t.monitoring, items: ["overview", "hub", "users", "chat", "search", "transfers"] },
  { label: t.navAccess, items: ["accounts", "permissions"] },
  { label: t.navModeration, items: ["moderation", "bans", "audit"] },
  { label: t.navSettings, items: ["profile", "configuration", "hublist", "maxminddb", "certificates", "renewal"] },
];
const viewLabel = (view: typeof views[View]) => "label" in view ? view.label : view.title;
const currentView = (): View => {
  const hash = window.location.hash.slice(1);
  return Object.hasOwn(views, hash) ? hash as View : "overview";
};

export function Operations({ csrf, role, overview }: { csrf: string; role: "owner" | "administrator"; overview: ReactNode }) {
  const [section, setSection] = useState(currentView);
  const content = useRef<HTMLDivElement>(null);
  const activeGroup = navigation.find(group => group.items.includes(section));
  const owner = role === "owner";

  useEffect(() => {
    function updateView() {
      setSection(currentView());
      window.scrollTo(0, 0);
    }
    window.addEventListener("hashchange", updateView);
    return () => window.removeEventListener("hashchange", updateView);
  }, []);

  return <div className="workspace-grid">
    <a className="skip-link" href="#workspace-content" onClick={event => {
      event.preventDefault();
      content.current?.focus();
    }}>{t.skip}</a>
    <aside className="workspace-sidebar">
      <div className="mobile-view-picker">
        <label htmlFor="workspace-view">{local("View", "Widok")}</label>
        <select id="workspace-view" value={section} onChange={event => {
          window.location.hash = event.currentTarget.value;
        }}>
          {navigation.map(group => <optgroup key={group.label} label={group.label}>
            {group.items.map(key => <option key={key} value={key}>{viewLabel(views[key])}</option>)}
          </optgroup>)}
        </select>
      </div>
      <nav className="workspace-nav" aria-label={local("Administration", "Administracja")}>
        {navigation.map((group, index) => <section className="workspace-nav-group" key={group.label}
          aria-labelledby={`workspace-nav-${index}`}>
          <h2 id={`workspace-nav-${index}`}>{group.label}</h2>
          <ul>{group.items.map(key => {
            const { icon: Icon } = views[key];
            return <li key={key}><a href={`#${key}`} aria-current={section === key ? "page" : undefined}>
              <Icon size={17} aria-hidden="true"/><span>{viewLabel(views[key])}</span>
            </a></li>;
          })}</ul>
        </section>)}
      </nav>
    </aside>
    <div className="workspace-content" id="workspace-content" tabIndex={-1} ref={content}>
      <header className="workspace-heading">
        <p className="workspace-section">{activeGroup?.label}</p>
        <h1>{views[section].title}</h1>
      </header>
      <div className="api-panel">
        {section === "overview" && overview}
        {section === "hub" && <HubPanel/>}
        {section === "users" && <OnlineUsersPanel csrf={csrf} role={role}/>}
        {section === "chat" && <ChatPanel/>}
        {(section === "search" || section === "transfers" ||
          section === "moderation" || section === "configuration") && <HubMetricsPanel view={section}/>}
        {section === "accounts" && <AccountsPanel csrf={csrf} role={role}/>}
        {section === "bans" && <BansPanel csrf={csrf}/>}
        {section === "audit" && <AuditPanel csrf={csrf}/>}
        {section === "permissions" && <PermissionsPanel csrf={csrf}/>}
        {section === "profile" && <HubProfilePanel csrf={csrf}/>}
        {section === "hublist" && <HublistPanel csrf={csrf} owner={owner}/>}
        {section === "maxminddb" && <MaxMindPanel csrf={csrf} owner={owner}/>}
        {section === "certificates" && <CertificateSettings csrf={csrf} owner={owner}/>}
        {section === "renewal" && <TlsPanel csrf={csrf} owner={owner}/>}
      </div>
    </div>
  </div>;
}
