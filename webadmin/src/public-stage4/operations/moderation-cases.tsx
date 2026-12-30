import { useState } from "react";
import type { PublicAdminResult } from "../../../server/public-admin.ts";
import { Confirm, Notice, Pages, api, labels, local, locale, t, useAdmin, useOperation } from "./shared.tsx";
import { categoryLabels } from "./kick-history.tsx";

const date = (seconds: number) => new Date(seconds * 1000).toLocaleString(locale);
const v = (form: FormData, key: string) => String(form.get(key) ?? "").trim();
const states = { open: local("Open", "Otwarte"), closed: local("Closed", "Zamknięte"), archived: local("Archive", "Archiwum") };
const actions = {
  note: local("Add a staff note", "Dodaj notatkę personelu"), assign: local("Reassign", "Przekaż sprawę"),
  ban: local("Link a ban", "Powiąż ban"), kick: local("Link a kick", "Powiąż kick"),
  close: local("Close", "Zamknij"), reopen: local("Reopen", "Otwórz ponownie"), archive: local("Archive", "Archiwizuj"),
};

export function ModerationCases({ csrf, owner }: { csrf: string; owner: boolean }) {
  const request = useAdmin(csrf);
  const activity = useOperation();
  const [state, setState] = useState<keyof typeof states>("open");
  const [page, setPage] = useState<PublicAdminResult<"cases.list"> | null>(null);
  const [details, setDetails] = useState<PublicAdminResult<"cases.detail"> | null>(null);
  const [change, setChange] = useState<keyof typeof actions>("note");
  const load = (before: string, filter = state) =>
    void activity.run(signal => request("cases.list", { before, state: filter }, signal), setPage);
  const detail = (id: string, after = "0") =>
    void activity.run(signal => request("cases.detail", { id, after }, signal), setDetails);
  return <div className="operation-split">
    <section className="surface operation-card">
      <h2>{local("Case list", "Lista spraw")}</h2>
      <label>{local("State", "Stan")}<select value={state} onChange={event => {
        const next = event.target.value as keyof typeof states;
        setState(next); load("0", next);
      }}>{Object.entries(states).map(([key,title]) => <option key={key} value={key}>{title}</option>)}</select></label>
      <button type="button" onClick={() => load("0")} disabled={activity.busy}>{labels.refresh}</button>
      {page && <>
        <ul className="data-list">{page.cases.map(row => <li key={row.id}><button type="button" disabled={activity.busy}
          onClick={() => detail(row.id)}>#{row.id} · {row.title}</button><span>{row.subject} · {date(row.created_at)}</span></li>)}</ul>
        <Pages next={page.next_before} busy={activity.busy} load={load}/>
      </>}
      <form onSubmit={event => {
        event.preventDefault();
        const form = new FormData(event.currentTarget);
        void activity.run(async signal => {
          const created = await request("cases.create", { kind: v(form,"kind"), subject: v(form,"subject"), title: v(form,"title") }, signal);
          return request("cases.detail", { id: created.id, after: "0" }, signal);
        }, setDetails, true);
      }}><fieldset disabled={activity.busy}>
        <legend>{local("Open a case", "Otwórz sprawę")}</legend>
        <label>{t.bansKind}<select name="kind">{(["account","cid","ip"] as const).map(kind =>
          <option key={kind} value={kind}>{t[`ban_${kind}`]}</option>)}</select></label>
        <label>{t.bansSubject}<input name="subject" required maxLength={64}/></label>
        <label>{local("Title", "Tytuł")}<input name="title" required maxLength={256}/></label>
        <button type="submit">{local("Open case", "Otwórz sprawę")}</button>
      </fieldset></form>
      <Notice {...activity}/>
    </section>
    {details && <section className="surface operation-card">
      <h2>#{details.case.id} · {details.case.title}</h2>
      <dl className="tls-details">
        <dt>{local("Reference", "Numer do kontaktu")}</dt><dd>{details.case.reference}</dd>
        <dt>{local("Assignee", "Opiekun")}</dt><dd>{details.case.assignee === "0" ? "—" : details.case.assignee}</dd>
        <dt>{local("State", "Stan")}</dt><dd>{states[details.case.state as keyof typeof states] ?? details.case.state}</dd>
        <dt>{local("Confirmed linked kicks in seven days", "Potwierdzone powiązane kicki w siedmiu dniach")}</dt>
        <dd>{details.confirmed_kicks_7d}</dd>
      </dl>
      {details.by_category.length > 0 && <ul>{details.by_category.map(row => <li key={row.category}>
        {categoryLabels[row.category as keyof typeof categoryLabels] ?? row.category} · {row.count}</li>)}</ul>}
      {details.largest_category >= 3 && <p>{local("Review the linked incidents before deciding on a warning, mute or targeted temporary ban.",
        "Przejrzyj powiązane incydenty przed decyzją o ostrzeżeniu, wyciszeniu lub precyzyjnym banie czasowym.")}</p>}
      <ul className="data-list">{details.events.map(event => <li key={event.id}>
        <strong>{actions[event.type as keyof typeof actions] ?? event.type} · {date(event.at)}</strong>
        <span>{event.actor ?? "—"}{event.record_id && <> · #{event.record_id}</>}</span><span>{event.message}</span>
      </li>)}</ul>
      <Pages next={details.next_after} busy={activity.busy} load={after => detail(details.case.id, after)}/>
      {details.case.state !== "archived" && <form onSubmit={event => {
        event.preventDefault();
        const form = new FormData(event.currentTarget);
        void activity.run(async signal => {
          await request("cases.change", { id: details.case.id, revision: details.case.revision, change, value: v(form,"value") }, signal);
          return request("cases.detail", { id: details.case.id, after: "0" }, signal);
        }, setDetails, true);
      }}><fieldset disabled={activity.busy}>
        <label>{local("Action", "Działanie")}<select value={change} onChange={event => setChange(event.target.value as keyof typeof actions)}>
          {Object.entries(actions).filter(([key]) => key !== "archive" || (owner && details.case.state === "closed")).map(([key,label]) =>
            <option key={key} value={key}>{label}</option>)}</select></label>
        {change === "note" && <label>{local("Staff note", "Notatka personelu")}<input name="value" required maxLength={512}/></label>}
        {["assign","ban","kick"].includes(change) && <label>ID<input name="value" required inputMode="numeric" pattern="[1-9][0-9]{0,18}"/></label>}
        <Confirm/><button type="submit">{local("Record action", "Zapisz działanie")}</button>
      </fieldset></form>}
    </section>}
  </div>;
}

export function ModerationRecords({ csrf }: { csrf: string }) {
  const request = useAdmin(csrf);
  const activity = useOperation();
  const [metrics, setMetrics] = useState<PublicAdminResult<"cases.metrics"> | null>(null);
  const [preview, setPreview] = useState<PublicAdminResult<"cases.retention.preview"> | null>(null);
  const [before, setBefore] = useState("");
  const [redacted, setRedacted] = useState<number | null>(null);
  const cutoff = before ? String(Math.floor(new Date(before).getTime() / 1000)) : "";
  return <section className="surface operation-card">
    <h2>{local("Moderation records", "Zapisy moderacji")}</h2>
    <button type="button" disabled={activity.busy} onClick={() =>
      void activity.run(signal => request("cases.metrics", {}, signal),setMetrics)}>{local("Read totals", "Odczytaj podsumowanie")}</button>
    {metrics && <dl className="tls-details">
      <dt>{local("Kicks awaiting confirmation", "Kicki oczekujące na potwierdzenie")}</dt><dd>{metrics.started}</dd>
      <dt>{local("Closing started", "Rozpoczęte zamknięcia")}</dt><dd>{metrics.succeeded}</dd>
      <dt>{local("Refused kicks", "Odmowy kicka")}</dt><dd>{metrics.failed}</dd>
      <dt>{local("Pending plans", "Oczekujące plany")}</dt><dd>{metrics.waiting_plans}</dd>
      <dt>{local("Ban corrections", "Korekty banów")}</dt><dd>{metrics.corrections}</dd>
      <dt>{local("Appeals / open cases", "Odwołania / otwarte sprawy")}</dt><dd>{metrics.appeals} / {metrics.open_appeals}</dd>
    </dl>}
    <details><summary>{local("Retention of archived messages", "Retencja wiadomości w archiwum")}</summary>
      <form onSubmit={event => {
        event.preventDefault();
        void activity.run(signal => request("cases.retention.preview", { before: cutoff }, signal),setPreview);
      }}><label>{local("Messages before", "Wiadomości sprzed")}<input type="datetime-local" value={before} required
        onChange={event => { setBefore(event.target.value); setPreview(null); setRedacted(null); }}/></label>
      <button type="submit" disabled={activity.busy}>{local("Preview redaction", "Sprawdź zakres usunięcia treści")}</button></form>
      {preview && <form onSubmit={event => {
        event.preventDefault();
        void activity.run(signal => request("cases.retention.apply", { before: cutoff }, signal),result => {
          setRedacted(result.redacted); setPreview(null);
        },true);
      }}><p>{preview.entries} {local("messages in", "wiadomości w")} {preview.cases} {local("cases", "sprawach")}
        {preview.first !== null && preview.last !== null && <> · {date(preview.first)} — {date(preview.last)}</>}</p>
        <Confirm/><button type="submit" disabled={activity.busy || preview.entries === 0}>
          {local("Remove message text from archived cases", "Usuń treść wiadomości ze spraw w archiwum")}</button>
      </form>}
      {redacted !== null && <p role="status">{local("Messages redacted", "Usunięto treść wiadomości")} {redacted}</p>}
    </details>
    <Notice {...activity}/>
  </section>;
}

export function MyModeration({ csrf }: { csrf: string }) {
  const request = useAdmin(csrf);
  const activity = useOperation(local("Appeal received.", "Przyjęto odwołanie."));
  const [page, setPage] = useState<PublicAdminResult<"my.moderation"> | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const load = (before: string) => void activity.run(signal => request("my.moderation", { before }, signal), setPage);
  return <section className="surface operation-card">
    <h2>{local("My hub access", "Mój dostęp do huba")}</h2>
    <button type="button" onClick={() => load("0")} disabled={activity.busy}>{local("Read decisions", "Odczytaj decyzje")}</button>
    {page && <>
      <label><input type="checkbox" checked={page.mail_enabled} disabled={activity.busy} onChange={event => {
        const enabled = event.target.checked ? "1" : "0";
        void activity.run(signal => request("my.moderation.mail", { enabled }, signal),pref => {
          setPage(current => current ? { ...current, mail_enabled: pref.mail_enabled } : current);
        });
      }}/>{local("Email me when my hub access changes", "Powiadamiaj mnie e-mailem o zmianie dostępu do huba")}</label>
      <ul className="data-list">{page.messages.map(row => <li key={row.id}>
        <strong>#{row.id} · {row.reason}</strong>
        <span>{date(row.created_at)} · {
          ({ revoked: local("Revoked","Cofnięto"), expired: local("Expired","Wygasł"), permanent: local("Permanent","Stały"),
            temporary: local("Temporary","Czasowy") } as Record<string,string>)[row.state] ?? row.state
        }{row.expires_at !== null && <> · {date(row.expires_at)}</>}</span>
        {row.case_reference && <span>{local("Case", "Sprawa")} {row.case_reference}</span>}
        {row.replaces && <span>{local("Updates ban", "Koryguje ban")} #{row.replaces}</span>}
        {row.mail_state && <span>{local("Email", "E-mail")} · {({
          pending: local("Queued", "W kolejce"), sending: local("Sending", "Wysyłanie"),
          sent: local("Accepted by mail service", "Przyjęty przez usługę pocztową"),
          unknown: local("Delivery unconfirmed", "Wysyłka niepotwierdzona"), skipped: local("Skipped", "Pominięto"),
        } as Record<string,string>)[row.mail_state] ?? row.mail_state}</span>}
        <button type="button" onClick={() => setSelected(row.id)} disabled={activity.busy}>{local("Appeal", "Odwołaj się")}</button>
      </li>)}</ul>
      <Pages next={page.next_before} busy={activity.busy} load={load}/>
    </>}
    {selected && <form onSubmit={event => {
      event.preventDefault();
      const message = v(new FormData(event.currentTarget),"message");
      void activity.run(signal => request("my.appeal", { id: selected, message }, signal), () => setSelected(null), true);
    }}>
      <label>{local("Appeal about ban", "Odwołanie od bana")} #{selected}<input name="message" maxLength={512} required/></label>
      <button type="submit" disabled={activity.busy}>{local("Send appeal", "Wyślij odwołanie")}</button>
    </form>}
    <Notice {...activity}/>
  </section>;
}

export function PublicAppeal() {
  const activity = useOperation(local("Appeal received.", "Przyjęto odwołanie."));
  const [received, setReceived] = useState(false);
  return <details>
    <summary>{local("Appeal with a case reference", "Odwołanie z numerem sprawy")}</summary>
    {received ? <p role="status">{local("Your message was accepted.", "Wiadomość została przyjęta.")}</p> :
      <form onSubmit={event => {
        event.preventDefault();
        const form = new FormData(event.currentTarget);
        void activity.run(async signal => {
          const challenge = await fetch("/stage4/v1/challenge", {
            credentials: "same-origin", cache: "no-store", redirect: "error", signal,
          });
          const payload = await challenge.json() as { csrf?: string };
          if (!challenge.ok || typeof payload.csrf !== "string") throw Error("Appeal challenge unavailable");
          return api<{ received: true }>("appeal", signal, payload.csrf, {
            reference: v(form,"reference").toLowerCase(), message: v(form,"message"), contact: v(form,"contact"),
          });
        }, result => setReceived(result.received), true);
      }}><fieldset disabled={activity.busy}>
        <label>{local("Case reference", "Numer sprawy")}<input name="reference" required pattern="[a-fA-F0-9]{32}"/></label>
        <label>{local("Message", "Wiadomość")}<input name="message" required maxLength={384}/></label>
        <label>{local("Contact for a reply", "Kontakt do odpowiedzi")}<input name="contact" maxLength={96}/></label>
        <button type="submit">{local("Send appeal", "Wyślij odwołanie")}</button>
      </fieldset></form>}
    <Notice {...activity}/>
  </details>;
}
