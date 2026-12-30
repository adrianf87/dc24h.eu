import { useState } from "react";
import type { PublicAdminResult } from "../../../server/public-admin.ts";
import { Confirm, Notice, Pages, labels, local, locale, useAdmin, useOperation } from "./shared.tsx";

const date = (seconds: number) => new Date(seconds * 1000).toLocaleString(locale);
const v = (form: FormData,key: string) => String(form.get(key) ?? "").trim();
const timestamp = (value: string) => value ? String(Math.floor(new Date(value).getTime() / 1000)) : "0";

export function ModerationDuties({ csrf, owner }: { csrf: string; owner: boolean }) {
  const request = useAdmin(csrf);
  const activity = useOperation();
  const [page, setPage] = useState<PublicAdminResult<"duties.list"> | null>(null);
  const [selected, setSelected] = useState<PublicAdminResult<"duties.list">["duties"][number] | null>(null);
  const load = (after: string) => void activity.run(signal => request("duties.list", { after }, signal), setPage);
  return <section className="surface operation-card">
    <h2>{local("Moderation duty", "Dyżur moderacji")}</h2>
    <button type="button" disabled={activity.busy} onClick={() => load("0")}>{labels.refresh}</button>
    {page && <>
      <ul className="data-list">{page.duties.map(row => <li key={row.account}>
        <strong>{local("Account", "Konto")} {row.account} · {row.channels} · {row.scope}</strong>
        <span>{date(row.starts_at)} — {date(row.ends_at)} · {row.max_seconds} s
          {row.revoked_at !== null && <> · {local("Revoked", "Cofnięto")}</>}</span>
        {owner && <button type="button" onClick={() => setSelected(row)}>{local("Edit", "Edytuj")}</button>}
      </li>)}</ul><Pages next={page.next_after} busy={activity.busy} load={load}/>
    </>}
    {owner && <details><summary>{local("Assign a time window", "Przydziel przedział czasu")}</summary>
      <form key={selected?.account ?? "new"} onSubmit={event => {
        event.preventDefault();
        const form = new FormData(event.currentTarget);
        void activity.run(async signal => {
          await request("duties.set", { account: selected?.account ?? v(form,"account"), starts_at: timestamp(v(form,"start")),
            ends_at: timestamp(v(form,"end")), max_seconds: v(form,"seconds"), channels: v(form,"channels"),
            scope: v(form,"scope"), revision: selected?.revision ?? "0" }, signal);
          return request("duties.list", { after: "0" }, signal);
        }, result => { setPage(result); setSelected(null); }, true);
      }}><fieldset disabled={activity.busy}>
        <label>{local("Staff account ID", "ID konta personelu")}<input name="account" readOnly={!!selected}
          defaultValue={selected?.account} inputMode="numeric" pattern="[1-9][0-9]{0,18}" required/></label>
        <label>{local("Start", "Początek")}<input name="start" type="datetime-local" required/></label>
        <label>{local("End", "Koniec")}<input name="end" type="datetime-local" required/></label>
        <label>{local("Channel", "Kanał")}<select name="channels" defaultValue={selected?.channels ?? "both"}>
          <option value="both">{local("Both", "Oba")}</option><option value="adc">ADC / ADCS</option><option value="webadmin">WebAdmin</option>
        </select></label>
        <label>{local("Actions", "Działania")}<select name="scope" defaultValue={selected?.scope ?? "combined"}>
          <option value="combined">{local("Kick and account tempban", "Kick i ban czasowy konta")}</option>
          <option value="kick">Kick</option><option value="account">{local("Account tempban", "Ban czasowy konta")}</option>
        </select></label>
        <label>{local("Max ban duration (seconds)", "Maksymalny czas bana (sekundy)")}
          <input name="seconds" type="number" defaultValue={selected?.max_seconds ?? 900} min={1} required/></label>
        <Confirm/><button type="submit">{local("Save duty", "Zapisz dyżur")}</button>
        {selected && selected.revoked_at === null && <button type="button" onClick={() => void activity.run(async signal => {
          await request("duties.revoke", { account: selected.account, revision: selected.revision }, signal);
          return request("duties.list", { after: "0" }, signal);
        }, result => { setPage(result); setSelected(null); }, true)}>{local("Withdraw duty", "Wycofaj dyżur")}</button>}
      </fieldset></form>
    </details>}
    <Notice {...activity}/>
  </section>;
}

export function BanExceptions({ csrf }: { csrf: string }) {
  const request = useAdmin(csrf);
  const activity = useOperation();
  const [page, setPage] = useState<PublicAdminResult<"exceptions.list"> | null>(null);
  const load = (before: string) => void activity.run(signal => request("exceptions.list", { before }, signal), setPage);
  return <section className="surface operation-card">
    <h2>{local("Network ban exceptions", "Wyjątki od banów sieciowych")}</h2>
    <button type="button" onClick={() => load("0")} disabled={activity.busy}>{labels.refresh}</button>
    {page && <>
      <ul className="data-list">{page.exceptions.map(row => <li key={row.id}><strong>#{row.id} · Ban #{row.ban_id}</strong>
        <span>{local("Account", "Konto")} {row.account} · {date(row.ends_at)} · {row.reason}</span>
        {row.revoked_at === null && <button type="button" disabled={activity.busy} onClick={() => void activity.run(async signal => {
          await request("exceptions.revoke", { id: row.id, revision: row.revision }, signal);
          return request("exceptions.list", { before: "0" }, signal);
        }, setPage, true)}>{local("Revoke exception", "Cofnij wyjątek")}</button>}</li>)}</ul>
      <Pages next={page.next_before} busy={activity.busy} load={load}/>
    </>}
    <form onSubmit={event => {
      event.preventDefault();
      const form = new FormData(event.currentTarget);
      void activity.run(async signal => {
        await request("exceptions.create", { ban_id: v(form,"ban"), account: v(form,"account"), reason: v(form,"reason"),
          seconds: v(form,"seconds") }, signal);
        return request("exceptions.list", { before: "0" }, signal);
      }, setPage, true);
    }}><fieldset disabled={activity.busy}>
      <label>{local("IP ban ID", "ID bana IP")}<input name="ban" inputMode="numeric" pattern="[1-9][0-9]{0,18}" required/></label>
      <label>{local("Authenticated ADCS account ID", "ID uwierzytelnionego konta ADCS")}
        <input name="account" inputMode="numeric" pattern="[1-9][0-9]{0,18}" required/></label>
      <label>{local("Reason", "Powód")}<input name="reason" maxLength={256} required/></label>
      <label>{local("Duration (seconds)", "Czas (sekundy)")}<input name="seconds" type="number" min={1} max={86400} required/></label>
      <Confirm/><button type="submit">{local("Save exception", "Zapisz wyjątek")}</button>
    </fieldset></form>
    <Notice {...activity}/>
  </section>;
}

export function ApprovedRedirects({ csrf }: { csrf: string }) {
  const request = useAdmin(csrf);
  const activity = useOperation();
  const [rows, setRows] = useState<PublicAdminResult<"redirects.list"> | null>(null);
  const [selected, setSelected] = useState<PublicAdminResult<"redirects.list">["redirects"][number] | null>(null);
  return <section className="surface operation-card">
    <h2>{local("Approved backup hubs", "Zatwierdzone huby zapasowe")}</h2>
    <button type="button" disabled={activity.busy} onClick={() => void activity.run(signal => request("redirects.list", {}, signal),setRows)}>
      {labels.refresh}</button>
    {rows && <ul className="data-list">{rows.redirects.map(row => <li key={row.id}>
      <button type="button" onClick={() => setSelected(row)}>{row.label}</button><span>{row.address}</span></li>)}</ul>}
    <form key={selected?.id ?? "new"} onSubmit={event => {
      event.preventDefault();
      const form = new FormData(event.currentTarget);
      void activity.run(async signal => {
        await request("redirects.set", { id: selected?.id ?? "0", revision: selected?.revision ?? "0",
          label: v(form,"label"), address: v(form,"address"), enabled: form.has("enabled") ? "1" : "0" }, signal);
        return request("redirects.list", {}, signal);
      }, result => { setRows(result); setSelected(null); }, true);
    }}><fieldset disabled={activity.busy}>
      <label>{local("Label", "Nazwa")}<input name="label" required maxLength={64} defaultValue={selected?.label}/></label>
      <label>{local("Hub address", "Adres huba")}<input name="address" required maxLength={256} defaultValue={selected?.address}
        placeholder="adcs://backup.example.net:1511"/></label>
      <label><input name="enabled" type="checkbox" defaultChecked={selected?.enabled ?? true}/>{local("Available for redirects", "Dostępny do przekierowań")}</label>
      <Confirm/><button type="submit">{local("Save approved hub", "Zapisz zatwierdzony hub")}</button>
      {selected && <button type="button" onClick={() => setSelected(null)}>{local("New hub", "Nowy hub")}</button>}
    </fieldset></form>
    <Notice {...activity}/>
  </section>;
}
