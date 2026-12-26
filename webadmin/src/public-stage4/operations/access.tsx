import { useState } from "react";
import type { FormEvent } from "react";
import { RefreshCw } from "lucide-react";
import type { PublicAdminResult } from "../../../server/public-admin.ts";
import { accountPassword, accountPasswordRule } from "../../lib/account-password.ts";
import { ADMIN_COUNTERS } from "../../lib/admin.ts";
import { BAN_FILTERS, banState, durationSeconds, remainingSeconds, type BanFilter } from "../../lib/bans.ts";
import { isStaff } from "../../lib/accounts.ts";
import { auditTargetLabel } from "../../lib/audit.ts";
import { ACCOUNT_ROLES } from "../../lib/roles.ts";
import { useBanClock } from "../../lib/useBanClock.ts";
import {
  Confirm, Notice, Pages, RecordStatus, labels, local, locale, roleLabel, roleRank, t, useAdmin, useOperation,
} from "./shared.tsx";

export function AccountsPanel({ csrf, role }: { csrf: string; role: "owner" | "administrator" }) {
  const request = useAdmin(csrf);
  const activity = useOperation();
  const [staff, setStaff] = useState(false);
  const [accounts, setAccounts] = useState<PublicAdminResult<"accounts.list"> | null>(null);
  const [selected, setSelected] = useState<PublicAdminResult<"accounts.detail">["account"] | null>(null);
  type Action = "create" | "activate" | "disable" | "reset" | "role";
  const [action, setAction] = useState<Action>("create");
  const [passwordNotice, setPasswordNotice] = useState("");
  const permitted = selected && roleRank[selected.role] < roleRank[role];

  function load(after: string, staffOnly = staff) {
    setSelected(null);
    setAction(staffOnly ? "activate" : "create");
    setPasswordNotice("");
    setAccounts(null);
    void activity.run(signal => request(staffOnly ? "accounts.staff" : "accounts.list", { after }, signal), setAccounts);
  }
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (action === "create" ? staff : !permitted) return;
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
      const visible = !staff || isStaff(account);
      setSelected(visible ? account : null);
      setAction(visible ? "activate" : staff ? "activate" : "create");
      setAccounts(page => page && { ...page, accounts: page.accounts
        .map(entry => entry.id === account.id ? account : entry)
        .filter(entry => !staff || isStaff(entry)) });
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
              ({ account }) => {
                if (staff && !isStaff(account)) { setSelected(null); setAction("activate"); return; }
                setSelected(account);
                setAction(roleRank[account.role] < roleRank[role] ? "activate" : staff ? "activate" : "create");
              });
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
            {!staff && <option value="create">{t.accountsCreate}</option>}
            {(permitted || (staff && !selected)) && <>
              <option value="activate">{t.accountsActivate}</option><option value="disable">{t.accountsDisable}</option>
              <option value="reset">{t.accountsReset}</option><option value="role">{t.accountsChangeRole}</option>
            </>}
          </select></label>
          {action === "create" && !staff && <label>{t.accountsName}<input name="name" required maxLength={64} autoComplete="off"/></label>}
          {((action === "create" && !staff) || action === "reset") && <label>{local("New account password", "Nowe hasło konta")}
            <input name="password" type="password" required minLength={15} maxLength={1024} autoComplete="new-password"/>
          </label>}
          {action === "create" && !staff && <p className="api-note">{local("Creates a disabled account without email enrollment.", "Tworzy wyłączone konto bez rejestracji adresu e-mail.")}</p>}
          {(action === "reset" || action === "disable" || action === "role") && <p className="api-note">{local("A running hub keeps the previous ADC credential and role until restart.", "Działający hub zachowuje poprzednie poświadczenie ADC i rolę do restartu.")}</p>}
          {action === "role" && selected && <label>{t.accountsNewRole}<select name="role" required defaultValue="">
            <option value="">{t.accountsRoleChoose}</option>
            {ACCOUNT_ROLES.filter(candidate => candidate !== selected.role && roleRank[candidate] < roleRank[role]).map(candidate =>
              <option key={candidate} value={candidate}>{roleLabel(candidate)}</option>)}
          </select></label>}
          <Confirm/><button className="button-primary" type="submit" disabled={action === "create" ? staff : !permitted}>{local("Save", "Zapisz")}</button>
        </fieldset>
      </form>
      {passwordNotice && <p className="operation-notice" role="status">{passwordNotice}</p>}
    </section>
  </div>;
}

export function BansPanel({ csrf }: { csrf: string }) {
  const request = useAdmin(csrf);
  const activity = useOperation();
  const [rows, setRows] = useState<PublicAdminResult<"bans.list"> | null>(null);
  const [selected, setSelected] = useState<PublicAdminResult<"bans.create">["ban"] | null>(null);
  const [filter, setFilter] = useState<BanFilter>("all");
  const [cursor, setCursor] = useState("0");
  const [expiry, setExpiry] = useState("permanent");
  const [invalidDuration, setInvalidDuration] = useState(false);
  const [refreshFailed, setRefreshFailed] = useState(false);
  const { now, observe } = useBanClock();
  const load = (after: string, state = filter) => {
    setCursor(after);
    setRows(null);
    setSelected(null);
    setInvalidDuration(false);
    setRefreshFailed(false);
    observe(undefined);
    void activity.run(signal => request("bans.list", { after, state }, signal), page => {
      observe(page.observed_at);
      setRows(page);
    });
  };
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const input = new FormData(form);
    const get = (key: string) => String(input.get(key) ?? "");
    let expiryField = "permanent";
    if (!selected && expiry === "duration") {
      try {
        expiryField = "duration:" + durationSeconds(get("duration_seconds"), "seconds");
      } catch {
        setInvalidDuration(true);
        return;
      }
    } else if (!selected && expiry === "until") {
      expiryField = "until:" + Math.floor(new Date(get("expires_at")).getTime() / 1000);
    }
    setInvalidDuration(false);
    setRefreshFailed(false);
    form.reset();
    setExpiry("permanent");
    void activity.run(async signal => {
      const saved = selected
        ? await request("bans.revoke", { id: selected.id, revision: selected.revision }, signal)
        : await request("bans.create", {
          kind: get("kind"), subject: get("subject"), reason: get("reason"), expiry: expiryField,
        }, signal);
      // The write is confirmed even when the subsequent history read fails.
      const page = await request("bans.list", { after: cursor, state: filter }, signal).catch(() => null);
      return { saved, page };
    }, ({ saved, page }) => {
      observe(page ? page.observed_at : saved.observed_at);
      setSelected(page?.bans.find(ban => ban.id === saved.ban.id) ?? saved.ban);
      setRows(page);
      setRefreshFailed(page === null);
    }, true);
  }
  const selectedRemaining = selected ? remainingSeconds(selected, now) : null;
  const selectedOutsidePage = selected && !rows?.bans.some(ban => ban.id === selected.id);
  return <div className="operation-split">
    <section className="surface operation-card" aria-labelledby="ban-list-heading">
      <div className="api-heading">
        <h2 id="ban-list-heading">{local("Ban list", "Lista blokad")}</h2>
        <label className="inline-field">{t.bansFilter}<select value={filter} disabled={activity.busy} onChange={event => {
          const state = event.target.value as BanFilter; setFilter(state); load("0", state);
        }}>{BAN_FILTERS.map(state => <option key={state} value={state}>{t[`bansFilter_${state}`]}</option>)}</select></label>
        <button type="button" disabled={activity.busy} onClick={() => load(cursor)}>{t.bansRefresh}</button>
      </div>
      {rows && <p className="api-note">{t.bansClockNote}</p>}
      {rows ? <div className="api-table"><table><thead><tr><th scope="col">ID</th><th scope="col">{t.bansKind}</th><th scope="col">{t.bansSubject}</th>
        <th scope="col">{t.bansReason}</th><th scope="col">{t.accountsStatus}</th><th scope="col">{t.bansRemaining}</th></tr></thead>
        <tbody>{rows.bans.map(ban => {
          const state = banState(ban, now);
          const remaining = remainingSeconds(ban, now);
          return <tr key={ban.id} className={selected?.id === ban.id ? "selected-row" : undefined}>
            <td><button className="table-action numeric" type="button" disabled={activity.busy} onClick={() => {
              setInvalidDuration(false); setSelected(ban);
            }}>{ban.id}</button></td>
            <td>{t[`ban_${ban.kind}`]}</td><td>{ban.subject}</td><td>{ban.reason}</td>
            <td><RecordStatus tone={state === "permanent" || state === "temporary" ? "warning" : "neutral"}>{t[`bansState_${state}`]}</RecordStatus></td>
            <td className="numeric">{remaining === null ? "—" : `${remaining} ${t.bansSecondsShort}`}</td>
          </tr>;
        })}</tbody>
      </table>{!rows.bans.length && <p className="empty-panel">{local("No bans match this filter.", "Brak blokad pasujących do filtra.")}</p>}</div> :
        !activity.busy && <p className="empty-panel">{refreshFailed ? t.bansHistoryUnavailable :
          local("Load the first page to see bans.", "Wczytaj pierwszą stronę, aby zobaczyć blokady.")}</p>}
      <Notice {...activity}/>
      <Pages next={rows?.next_after ?? null} busy={activity.busy} load={load}/>
    </section>
    <section className="surface operation-card action-card" aria-labelledby="ban-action-heading">
      <h2 id="ban-action-heading">{selected ? t.bansRevoke : t.bansCreate}</h2>
      <p className="api-note">{local("Changes are saved to the account database. Enforcement requires a hub using that database and a refreshed ban snapshot.",
        "Zmiany trafiają do bazy kont. Wyegzekwowanie bana wymaga huba korzystającego z tej bazy i odświeżenia listy banów.")}</p>
      {selected && <div className="selection-note api-actions"><p>{t.accountsSelected} <strong>{selected.id}</strong> · {selected.subject}
        {selectedOutsidePage && <> · {t[`bansState_${banState(selected, now)}`]}{selectedRemaining !== null && ` · ${selectedRemaining} ${t.bansSecondsShort}`}</>}
      </p><button type="button" disabled={activity.busy} onClick={() => {
        setSelected(null);
        if (!rows) observe(undefined);
      }}>{t.bansCreate}</button></div>}
      <form onSubmit={submit}>
        <fieldset disabled={activity.busy || selected?.revoked_at != null}>
          {!selected && <>
            <label>{t.bansKind}<select name="kind">{(["account", "cid", "ip"] as const).map(kind =>
              <option key={kind} value={kind}>{t[`ban_${kind}`]}</option>)}</select></label>
            <label>{t.bansSubject}<input name="subject" required maxLength={64} placeholder="192.0.2.0/24 · 2001:db8::/32"/></label>
            <label>{t.bansReason}<input name="reason" required maxLength={256}/></label>
            <label>{t.bansExpiryMode}<select value={expiry} onChange={event => {
              setInvalidDuration(false); setExpiry(event.target.value);
            }}>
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
      {invalidDuration && <p className="operation-notice" role="status">{t.bansInvalidDuration}</p>}
    </section>
  </div>;
}

export function AuditPanel({ csrf }: { csrf: string }) {
  const request = useAdmin(csrf);
  const activity = useOperation();
  const [page, setPage] = useState<PublicAdminResult<"audit.list"> | null>(null);
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form, (event.nativeEvent as SubmitEvent).submitter);
    form.reset();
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
      <th scope="col">{t.auditWhen}</th><th scope="col">{t.auditActorId}</th><th scope="col">{t.auditAction}</th>
      <th scope="col">{t.auditTarget}</th><th scope="col">{t.auditOutcome}</th>
    </tr></thead><tbody>{page.events.map(event => <tr key={event.id}>
      <td className="numeric">{new Date(event.occurred_at * 1000).toLocaleString(locale)}</td>
      <td>{event.actor_id}</td><td><code>{event.action}</code></td><td>{t[auditTargetLabel[event.target_kind]]} {event.target_id}</td>
      <td><RecordStatus tone={event.outcome === "succeeded" ? "positive" : event.outcome === "failed" ? "warning" : "neutral"}>
        {event.outcome === "succeeded" ? t.auditSucceeded : event.outcome === "failed" ? t.auditFailed : t.auditStarted}
      </RecordStatus></td>
    </tr>)}</tbody></table>{!page.events.length && <p className="empty-panel">{t.auditEmpty}</p>}</div> :
      !activity.busy && <p className="empty-panel">{local("Load the audit history to see past actions.", "Wczytaj historię działań.")}</p>}
    <Notice {...activity}/>
  </section>;
}

export function PermissionsPanel({ csrf }: { csrf: string }) {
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
