import { useRef, useState } from "react";
import type { FormEvent } from "react";
import type { PublicAdminResult } from "../../../server/public-admin.ts";
import type { Ban } from "../../lib/bans.ts";
import { newModerationOperationId } from "../../lib/moderation-records.ts";
import { Confirm, Notice, Pages, labels, local, locale, t, useAdmin, useOperation } from "./shared.tsx";

const timestamp = (value: string) => value ? String(Math.floor(new Date(value).getTime() / 1000)) : "0";
const date = (value: number | null) => value === null ? "—" : new Date(value * 1000).toLocaleString(locale);
const value = (form: FormData, key: string) => String(form.get(key) ?? "").trim();
const kinds = ["account", "cid", "ip"] as const;
const stateNames: Record<string,string> = {
  pending: local("Pending", "Oczekuje"), active: local("Saved", "Zapisano"), canceled: local("Canceled", "Anulowano"),
  expired: local("Expired", "Wygasła"), missed: local("Window elapsed", "Przedział minął"), refused: local("Refused", "Odmowa"),
  returned: local("Returned for editing", "Zwrócono do korekty"), capacity: local("Catalog full", "Pełny katalog"),
};

export function BanRecordActions({ csrf, ban, onSaved }: { csrf: string; ban: Ban; onSaved: (record: Ban) => void }) {
  const request = useAdmin(csrf);
  const activity = useOperation();
  const [detail, setDetail] = useState<PublicAdminResult<"bans.overlaps"> | null>(null);
  const [mode, setMode] = useState("shorten");
  const [whichKind, setWhichKind] = useState<Ban["kind"]>(ban.kind);
  const [proposedEnd, setProposedEnd] = useState("");
  const [pending, setPending] = useState<string | null>(null);
  const narrowed = mode === "narrow";
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const operation_id = newModerationOperationId();
    const expiry = mode === "reason" || narrowed ? ban.expires_at === null ? "permanent" : "until:" + ban.expires_at :
      proposedEnd ? "until:" + timestamp(proposedEnd) : "permanent";
    const subject = narrowed ? value(form, "subject") : ban.subject;
    setPending(operation_id);
    void activity.run(async signal => {
      try {
        return await request("bans.replace", { id: ban.id, revision: ban.revision, operation_id, mode,
          new_kind: narrowed ? whichKind : ban.kind, subject, reason: value(form, "reason"), expiry }, signal);
      } catch (error) {
        const saved = await request("bans.operation", { operation_id }, signal).catch(() => null);
        if (!saved) throw error;
        return saved;
      }
    }, saved => { setPending(null); onSaved(saved.ban); }, true);
  }
  return <details>
    <summary>{local("Correction and overlapping rules", "Korekta i nakładające się reguły")}</summary>
    <button type="button" disabled={activity.busy} onClick={() =>
      void activity.run(signal => request("bans.overlaps", { id: ban.id }, signal), setDetail)}>
      {local("Check overlapping rules", "Sprawdź nakładające się reguły")}</button>
    {detail && <>
      {detail.replaces && <p>{local("Replaces", "Zastępuje")} #{detail.replaces}</p>}
      {detail.successor && <p>{local("Replaced by", "Zastąpiono przez")} #{detail.successor}</p>}
      <p>{local("Other active rules for this known target", "Inne aktywne reguły dla znanego celu")}</p>
      {detail.bans.length ? <ul>{detail.bans.map(row => <li key={row.id}>#{row.id} · {row.subject} · {date(row.expires_at)}</li>)}</ul> : <p>—</p>}
    </>}
    {ban.revoked_at === null && <form onSubmit={submit}>
      <fieldset disabled={activity.busy}>
        <label>{local("Change", "Zmiana")}<select value={mode} onChange={event => {
          setMode(event.target.value); setProposedEnd("");
        }}>
          <option value="shorten">{local("Shorten", "Skróć")}</option>
          <option value="extend">{local("Extend", "Przedłuż")}</option>
          {ban.kind === "ip" && <option value="narrow">{local("Narrow scope", "Zawęź zakres")}</option>}
          <option value="reason">{local("Change reason", "Zmień powód")}</option>
        </select></label>
        <p>#{ban.id} · {ban.subject} · {date(ban.expires_at)} · {ban.reason}</p>
        {narrowed && <>
          <label>{t.bansKind}<select value={whichKind} onChange={event => setWhichKind(event.target.value as Ban["kind"])}>
            {kinds.map(key => <option key={key} value={key}>{t[`ban_${key}`]}</option>)}
          </select></label>
          <label>{t.bansSubject}<input name="subject" required maxLength={64}/></label>
        </>}
        {mode !== "reason" && !narrowed && <label>{local("New end time", "Nowy termin")}
          <input type="datetime-local" value={proposedEnd} onChange={event => setProposedEnd(event.target.value)} required={mode === "shorten"}/>
          {mode === "extend" && local("Blank selects a permanent ban.", "Puste pole oznacza ban stały.")}</label>}
        <label>{t.bansReason}<input key={ban.id} name="reason" defaultValue={ban.reason} required maxLength={256}/></label>
        <Confirm/><button type="submit" disabled={!!pending}>{local("Save correction", "Zapisz korektę")}</button>
      </fieldset>
    </form>}
    {pending && !activity.busy && <div className="api-actions">
      <button type="button" onClick={() => void activity.run(signal => request("bans.operation", { operation_id: pending }, signal),
        result => { setPending(null); onSaved(result.ban); })}>{local("Check correction", "Sprawdź korektę")}</button>
      <button type="button" onClick={() => setPending(null)}>{local("Start a separate correction", "Rozpocznij osobną korektę")}</button>
    </div>}
    <Notice {...activity}/>
  </details>;
}

export function BanPlans({ csrf, owner }: { csrf: string; owner: boolean }) {
  const request = useAdmin(csrf);
  const activity = useOperation();
  const pending = useRef<{ draft: string; id: string } | null>(null);
  const [page, setPage] = useState<PublicAdminResult<"bans.plans"> | null>(null);
  const [selected, setSelected] = useState<PublicAdminResult<"bans.plan.submit"> | null>(null);
  const [scheduled, setScheduled] = useState(false);
  const read = (before: string) => void activity.run(signal => request("bans.plans", { before }, signal), setPage);
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const end = timestamp(value(form,"end"));
    const fields = {
      kind: value(form,"kind"), subject: value(form,"subject"), reason: value(form,"reason"),
      expiry: end === "0" ? "permanent" : "until:" + end, starts_at: timestamp(value(form,"start")),
    };
    const draft = JSON.stringify(fields);
    void activity.run(signal => {
      const operation_id = pending.current?.draft === draft ? pending.current.id : newModerationOperationId();
      pending.current = { draft, id: operation_id };
      return request("bans.plan.submit", { ...fields, operation_id }, signal);
    }, plan => {
      pending.current = null;
      setSelected(plan);
    }, true);
  }
  return <section className="surface operation-card">
    <h2>{local("Ban plans and approvals", "Plany i akceptacje banów")}</h2>
    <details><summary>{local("Prepare a decision", "Przygotuj decyzję")}</summary>
      <form onSubmit={submit}><fieldset disabled={activity.busy}>
        <label><input type="checkbox" checked={scheduled} onChange={event => setScheduled(event.target.checked)}/>
          {local("Schedule a fixed time window", "Zaplanuj stały przedział czasu")}</label>
        <label>{t.bansKind}<select name="kind" key={String(scheduled)}>
          {kinds.filter(kind => !scheduled || kind !== "ip").map(kind => <option key={kind} value={kind}>{t[`ban_${kind}`]}</option>)}
        </select></label>
        <label>{t.bansSubject}<input name="subject" required maxLength={64}/></label>
        <label>{t.bansReason}<input name="reason" required maxLength={256}/></label>
        {scheduled && <label>{local("Start", "Początek")}<input type="datetime-local" name="start" required/></label>}
        <label>{local("End", "Koniec")}<input type="datetime-local" name="end" required={scheduled}/></label>
        {!scheduled && <p>{local("A blank end time proposes a permanent ban.", "Pusty termin końca oznacza wniosek o ban stały.")}</p>}
        <Confirm/><button type="submit">{scheduled ? local("Save plan", "Zapisz plan") : local("Submit for approval", "Przekaż do akceptacji")}</button>
      </fieldset></form>
    </details>
    <button type="button" disabled={activity.busy} onClick={() => read("0")}>{labels.refresh}</button>
    {page && <>
      {owner && <label><input type="checkbox" checked={page.require_approval} disabled={activity.busy} onChange={event => {
        const enabled = event.target.checked ? "1" : "0";
        void activity.run(signal => request("bans.approval.set", { enabled }, signal), result => setPage(current =>
          current ? { ...current, require_approval: result.require_approval } : current), true);
      }}/>{local("Require two moderators for permanent, long or wide bans", "Wymagaj dwóch moderatorów przy banach stałych, długich lub szerokich")}</label>}
      <ul className="data-list">{page.plans.map(row => <li key={row.id}>
        <button type="button" onClick={() => setSelected(row)}>#{row.id} · {row.subject}</button>
        <span>{stateNames[row.state] ?? row.state} · {date(row.starts_at)} — {date(row.ends_at)}</span>
      </li>)}</ul>
      <Pages next={page.next_before} busy={activity.busy} load={read}/>
    </>}
    {selected && <div className="selection-note">
      <p>#{selected.id} · {selected.subject} · {selected.reason} · {stateNames[selected.state] ?? selected.state}</p>
      <p>{local("Proposer", "Wnioskodawca")} {selected.actor}
        {selected.reviewer && <> · {local("Reviewer", "Akceptujący")} {selected.reviewer}</>}
        {selected.ban_id && <> · Ban #{selected.ban_id}</>}</p>
      {selected.state === "pending" && <form onSubmit={event => {
        event.preventDefault();
        const form = new FormData(event.currentTarget, (event.nativeEvent as SubmitEvent).submitter);
        void activity.run(signal => request("bans.plan.decide", { id: selected.id, revision: selected.revision,
          decision: value(form,"decision") }, signal), result => {
          setSelected(result);
          setPage(current => current ? { ...current, plans: current.plans.map(plan => plan.id === result.id ? result : plan) } : current);
        }, true);
      }}><Confirm/><div className="api-actions">
        <button type="submit" name="decision" value="approve" disabled={activity.busy || !!selected.reviewer}>
          {local("Approve this decision", "Zaakceptuj tę decyzję")}</button>
        <button type="submit" name="decision" value="return" disabled={activity.busy || !!selected.reviewer}>
          {local("Return for editing", "Zwróć do korekty")}</button>
        <button type="submit" name="decision" value="cancel" disabled={activity.busy}>{local("Cancel plan", "Anuluj plan")}</button>
      </div></form>}
    </div>}
    <Notice {...activity}/>
  </section>;
}

export function BanBatch({ csrf, owner }: { csrf: string; owner: boolean }) {
  const request = useAdmin(csrf);
  const activity = useOperation();
  const [importer, setImporter] = useState(false);
  const [input, setInput] = useState("");
  const [approved, setApproved] = useState<PublicAdminResult<"bans.batch.preview"> | null>(null);
  const [result, setResult] = useState<PublicAdminResult<"bans.batch"> | null>(null);
  const [pending, setPending] = useState<string | null>(null);
  function preview(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const rows = input.trim().split(/\r?\n/u).map(line => {
      const [kind,subject,expires,reason] = line.split("\t");
      const time = expires === "permanent" ? expires : expires && /^\d+$/.test(expires) ? "until:" + expires : "until:" + timestamp(expires ?? "");
      return { kind, subject, expiry: importer ? time : "duration:" + value(form,"duration"), reason: importer ? reason : value(form,"reason") };
    });
    const entries = JSON.stringify(rows);
    void activity.run(signal => request(importer ? "bans.import.preview" : "bans.batch.preview", { entries }, signal), setApproved);
  }
  function apply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const entries = JSON.stringify(approved?.rows.filter(row => row.state === "ready").map(({ kind, subject, reason, expiry }) =>
      ({ kind, subject, reason, expiry })));
    if (!entries || entries === "[]") return;
    const operation_id = newModerationOperationId();
    setPending(operation_id);
    void activity.run(async signal => {
      try { return await request(importer ? "bans.import" : "bans.batch", { entries, operation_id }, signal); }
      catch (error) {
        const saved = await request("bans.batch.result", { operation_id }, signal).catch(() => null);
        if (!saved) throw error;
        return saved;
      }
    }, saved => { setResult(saved); setPending(null); setApproved(null); }, true);
  }
  return <section className="surface operation-card">
    <h2>{local("Several bans", "Kilka blokad")}</h2>
    <form onSubmit={preview} onChange={() => setApproved(null)}><fieldset disabled={activity.busy || !!pending}>
      {owner && <label><input type="checkbox" checked={importer} onChange={event => {
        setImporter(event.target.checked); setInput("");
      }}/>{local("Import from a local file", "Importuj z lokalnego pliku")}</label>}
      {importer && <label>{local("Text file", "Plik tekstowy")}<input type="file" accept=".txt,.tsv,text/plain"
        onChange={event => {
          const file = event.target.files?.[0];
          if (file && file.size <= 3500) void file.text().then(text => { setInput(text); setApproved(null); });
        }}/></label>}
      <label>{importer ? local("Up to 5 rows: kind, target, UTC seconds or permanent, reason (tab-separated)",
        "Do 5 wierszy: typ, cel, sekundy UTC lub permanent, powód (rozdzielone tabulatorem)") :
        local("Up to 5 rows: account or cid, tab, target", "Do 5 wierszy: account lub cid, tabulator, cel")}
        <textarea rows={5} value={input} required maxLength={3200} onChange={event => setInput(event.target.value)}/>
      </label>
      {!importer && <>
        <label>{t.bansReason}<input name="reason" required maxLength={256}/></label>
        <label>{local("Duration (seconds)", "Czas (sekundy)")}<input type="number" name="duration" min="1" defaultValue="900" required/></label>
      </>}
      <button type="submit">{local("Preview list", "Sprawdź listę")}</button>
    </fieldset></form>
    {approved && <form onSubmit={apply}>
      <p>{local("Active catalog", "Aktywny katalog")} {approved.active}/{approved.capacity}</p>
      <ul>{approved.rows.map((row,index) => <li key={index}>{row.kind} {row.subject} · {
        { ready: local("Ready", "Gotowy"), duplicate: local("Duplicate", "Duplikat"), expired: local("Expired", "Wygasł"),
          missing_account: local("No matching account", "Brak odpowiednika konta"), invalid: local("Invalid", "Nieprawidłowy") }[row.state] ?? row.state
      }</li>)}</ul>
      <Confirm/><button type="submit" disabled={activity.busy || !!pending ||
        (importer ? approved.rows.every(row => row.state !== "ready") : approved.rows.some(row => row.state !== "ready"))}>
        {local("Save this list", "Zapisz tę listę")}</button>
    </form>}
    {result && <p role="status">{local("Saved bans", "Zapisane blokady")} {result.bans.map(ban => "#" + ban.id).join(", ")}</p>}
    {pending && !activity.busy && <div className="api-actions">
      <button type="button" onClick={() => void activity.run(signal => request("bans.batch.result", { operation_id: pending }, signal),
        saved => { setResult(saved); setPending(null); setApproved(null); })}>{local("Check the write", "Sprawdź zapis")}</button>
      <button type="button" onClick={() => { setPending(null); setApproved(null); }}>{local("Prepare a separate list", "Przygotuj osobną listę")}</button>
    </div>}
    <Notice {...activity}/>
  </section>;
}

export function BanReviews({ csrf }: { csrf: string }) {
  const request = useAdmin(csrf);
  const activity = useOperation();
  const [page, setPage] = useState<PublicAdminResult<"bans.reviews"> | null>(null);
  const read = (after = "0") => void activity.run(signal => request("bans.reviews", { after }, signal), setPage);
  return <section className="surface operation-card">
    <h2>{local("Ban review queue", "Kolejka przeglądu banów")}</h2>
    <button type="button" onClick={() => read()} disabled={activity.busy}>{labels.refresh}</button>
    {page && <>
      <ul className="data-list">{page.reviews.map(review => <li key={review.ban}>
        <strong>#{review.ban}</strong><span>{date(review.due_at)} · {local("Assignee", "Opiekun")} {review.assignee}</span>
        <span>{review.note}</span>{review.reviewed_at !== null && <span>{local("Reviewed", "Przejrzano")} · {date(review.reviewed_at)}</span>}
      </li>)}</ul><Pages next={page.next_after} busy={activity.busy} load={read}/>
    </>}
    <form onSubmit={event => {
      event.preventDefault();
      const form = new FormData(event.currentTarget);
      void activity.run(async signal => {
        await request("bans.review.set", { id: value(form,"ban"), assignee: value(form,"assignee"),
          due_at: timestamp(value(form,"due")), note: value(form,"note"), reviewed: form.has("reviewed") ? "1" : "0" }, signal);
        return request("bans.reviews", { after: "0" }, signal);
      }, setPage, true);
    }}><fieldset disabled={activity.busy}>
      <label>{local("Ban ID", "ID bana")}<input name="ban" inputMode="numeric" pattern="[1-9][0-9]{0,18}" required/></label>
      <label>{local("Assignee ID", "ID opiekuna")}<input name="assignee" inputMode="numeric" pattern="[1-9][0-9]{0,18}" required/></label>
      <label>{local("Next review", "Następny przegląd")}<input name="due" type="datetime-local" required/></label>
      <label>{local("Review note", "Notatka z przeglądu")}<input name="note" maxLength={512}/></label>
      <label><input name="reviewed" type="checkbox"/>{local("Mark reviewed", "Oznacz jako przejrzany")}</label>
      <button type="submit">{local("Save review", "Zapisz przegląd")}</button>
    </fieldset></form>
    <Notice {...activity}/>
  </section>;
}

export function AccountRestrictions({ csrf }: { csrf: string }) {
  const request = useAdmin(csrf);
  const activity = useOperation();
  const [page, setPage] = useState<PublicAdminResult<"restrictions.list"> | null>(null);
  const [selected, setSelected] = useState<NonNullable<typeof page>["rules"][number] | null>(null);
  const refresh = (before: string) => void activity.run(signal => request("restrictions.list", { before }, signal), setPage);
  return <section className="surface operation-card">
    <h2>{local("Account feature restrictions", "Ograniczenia funkcji konta")}</h2>
    <button type="button" disabled={activity.busy} onClick={() => refresh("0")}>{labels.refresh}</button>
    {page && <>
      <ul className="data-list">{page.rules.map(rule => <li key={rule.id}>
        <button type="button" onClick={() => setSelected(rule)}>#{rule.id} · {rule.account}</button>
        <span>{rule.scope} · {date(rule.starts_at)} — {date(rule.shortened_until ?? rule.ends_at)}</span>
        {rule.revoked_at !== null && <span>{local("Revoked", "Cofnięto")} · {date(rule.revoked_at)}</span>}
      </li>)}</ul>
      <Pages next={page.next_before} busy={activity.busy} load={refresh}/>
    </>}
    <form onSubmit={event => {
      event.preventDefault();
      const form = new FormData(event.currentTarget);
      void activity.run(async signal => {
        await request("restrictions.create", { account: value(form,"account"), scope: value(form,"scope"),
          reason: value(form,"reason"), seconds: value(form,"seconds"), ban_id: value(form,"ban") || "0" }, signal);
        return request("restrictions.list", { before: "0" }, signal);
      }, setPage, true);
    }}><fieldset disabled={activity.busy}>
      <label>{local("Account ID", "ID konta")}<input name="account" inputMode="numeric" required pattern="[1-9][0-9]{0,18}"/></label>
      <label>{local("Feature", "Funkcja")}<select name="scope">
        <option value="public">{local("Public chat", "Czat publiczny")}</option>
        <option value="private">{local("Private messages", "Prywatne wiadomości")}</option>
        <option value="search">{local("Search queries", "Zapytania wyszukiwania")}</option>
      </select></label>
      <label>{t.bansReason}<input name="reason" required maxLength={256}/></label>
      <label>{local("Duration (seconds)", "Czas (sekundy)")}<input name="seconds" type="number" min="1" defaultValue="600" required/></label>
      <label>{local("Start after ban ID expires", "Rozpocznij po wygaśnięciu bana o ID")}<input name="ban" inputMode="numeric" pattern="[1-9][0-9]{0,18}"/></label>
      <Confirm/><button type="submit">{local("Save restriction", "Zapisz ograniczenie")}</button>
    </fieldset></form>
    {selected && selected.revoked_at === null && <form onSubmit={event => {
      event.preventDefault();
      const form = new FormData(event.currentTarget);
      void activity.run(async signal => {
        await request("restrictions.shorten", { id: selected.id, revision: selected.revision, end: timestamp(value(form,"end")) }, signal);
        return request("restrictions.list", { before: "0" }, signal);
      }, result => { setSelected(null); setPage(result); }, true);
    }}><fieldset disabled={activity.busy}>
      <legend>{local("Shorten restriction", "Skróć ograniczenie")} #{selected.id}</legend>
      <label>{local("New end time (blank revokes)", "Nowy termin (puste pole cofa ograniczenie)")}
        <input name="end" type="datetime-local"/></label>
      <Confirm/><button type="submit">{local("Confirm change", "Potwierdź zmianę")}</button>
    </fieldset></form>}
    <Notice {...activity}/>
  </section>;
}
