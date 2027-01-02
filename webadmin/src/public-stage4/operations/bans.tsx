import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import type { PublicAdminResult } from "../../../server/public-admin.ts";
import { BAN_FILTERS, banState, durationSeconds, remainingSeconds, type Ban, type BanFilter } from "../../lib/bans.ts";
import { newModerationOperationId } from "../../lib/moderation-records.ts";
import { useBanClock } from "../../lib/useBanClock.ts";
import type { SelectedBan } from "./live.tsx";
import { BanRecordActions } from "./ban-advanced.tsx";
import {
  ApiError, Confirm, Notice, Pages, RecordStatus, local, locale, t, useAdmin, useModerationRequest, useOperation,
} from "./shared.tsx";

function localUtcOptions(value: string) {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(value)) return [];
  const wall = Date.parse(value + "Z");
  if (!Number.isFinite(wall)) return [];
  const offsets = new Set([-36, 0, 36].map(hour => new Date(wall + hour * 3_600_000).getTimezoneOffset()));
  // Each candidate must round-trip to the selected wall time, including on DST transitions.
  return [...offsets].map(offset => wall + offset * 60_000).filter(time => {
    const localClock = new Date(time);
    return new Date(time - localClock.getTimezoneOffset() * 60_000).toISOString().slice(0, 16) === value;
  }).sort((a, b) => a - b).map(time => Math.floor(time / 1000));
}

const localDate = (time: number) => new Date(time * 1000).toLocaleString(locale);
const utcDate = (time: number) => new Date(time * 1000).toISOString().replace("T", " ").replace(".000Z", " UTC");

type Preview = PublicAdminResult<"bans.preview">;
type Policy = PublicAdminResult<"bans.status">;
type AddressWatch = PublicAdminResult<"bans.observe"> & { subject: string };
type Draft = { kind: Ban["kind"]; subject: string; reason: string };

export function BansPanel({ csrf, live, prepared }: { csrf: string; live: boolean; prepared: SelectedBan | null }) {
  const request = useAdmin(csrf);
  const activity = useOperation();
  const observation = useOperation();
  const last = useModerationRequest("ban");
  const [rows, setRows] = useState<PublicAdminResult<"bans.list"> | null>(null);
  const [selected, setSelected] = useState<Ban | null>(null);
  const [source, setSource] = useState(prepared);
  const [draft, setDraft] = useState<Draft>({ kind: prepared?.kind ?? "account", subject: prepared?.subject ?? "", reason: "" });
  const [filter, setFilter] = useState<BanFilter>("all");
  const [cursor, setCursor] = useState("0");
  const [preset, setPreset] = useState("900");
  const [expiry, setExpiry] = useState("");
  const [utcChoice, setUtcChoice] = useState("");
  const [preview, setPreview] = useState<Preview | null>(null);
  const [watch, setWatch] = useState<AddressWatch | null>(null);
  const [policy, setPolicy] = useState<Policy | null>(null);
  const [modelError, setModelError] = useState("");
  const [refreshFailed, setRefreshFailed] = useState(false);
  const [cooldown, setCooldown] = useState(false);
  const { now, observe } = useBanClock();
  const utcOptions = localUtcOptions(expiry);
  const reason = draft.reason.normalize("NFC");
  const reasonBytes = new TextEncoder().encode(reason).length;

  function load(after: string, state = filter) {
    setRefreshFailed(false);
    void activity.run(signal => request("bans.list", { after, state }, signal), page => {
      observe(page.observed_at);
      setRows(page);
      setCursor(after);
    });
  }

  function checkPolicy(id: string) {
    if (!live) return;
    void observation.run(signal => request("bans.status", { id }, signal), next => {
      setPolicy(current => {
        if (current?.ban.id === id && current.instance === next.instance &&
            BigInt(current.observation) >= BigInt(next.observation)) return current;
        return next;
      });
      observe(next.observed_at);
      setSelected(current => current?.id === id && BigInt(current.revision) <= BigInt(next.ban.revision) ? next.ban : current);
    });
  }
  useEffect(() => {
    if (selected) checkPolicy(selected.id);
  }, [selected?.id, selected?.revision, live]);

  function expiryField(form: FormData) {
    if (preset === "permanent") return "permanent";
    if (preset === "until") {
      const end = utcOptions.length === 1 ? utcOptions[0] : Number(utcChoice);
      if (!end || !utcOptions.includes(end)) throw Error("Invalid local time");
      return "until:" + end;
    }
    const value = preset === "custom" ? String(form.get("duration_seconds") ?? "") : preset;
    return "duration:" + durationSeconds(value, "seconds");
  }

  function previewDraft(form: HTMLFormElement) {
    let end: string;
    try { end = expiryField(new FormData(form)); }
    catch {
      setModelError(t.bansInvalidDuration);
      return;
    }
    setModelError("");
    void activity.run(signal => request("bans.preview", { kind: draft.kind, subject: draft.subject, expiry: end }, signal), result => {
      setPreview(result);
      observe(result.observed_at);
    });
  }

  function showSaved(saved: PublicAdminResult<"bans.create">, page: PublicAdminResult<"bans.list"> | null) {
    observe(page ? page.observed_at : saved.observed_at);
    setPolicy(null);
    setSelected(page?.bans.find(ban => ban.id === saved.ban.id) ?? saved.ban);
    setRows(page);
    setRefreshFailed(page === null);
    last.remember(null);
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (activity.busy || last.current) return;
    let end: string;
    try { end = selected ? "permanent" : expiryField(new FormData(event.currentTarget)); }
    catch {
      setModelError(t.bansInvalidDuration);
      return;
    }
    if (!selected && (reasonBytes > 256 || (live && draft.kind === "ip" && !preview))) return;
    const operation_id = newModerationOperationId();
    setModelError("");
    setRefreshFailed(false);
    void activity.run(async signal => {
      if (!selected && live && preview?.kind === "ip") {
        const latest = await request("bans.preview", { kind: draft.kind, subject: preview.subject, expiry: end }, signal);
        const age = latest.observed_at - preview.observed_at;
        if (age < 0 || age > 30 || latest.instance !== preview.instance || latest.subject !== preview.subject ||
            latest.ready !== preview.ready || latest.logging_in !== preview.logging_in || latest.staff !== preview.staff ||
            latest.sampled !== preview.sampled || latest.truncated !== preview.truncated) {
          setPreview(latest);
          observe(latest.observed_at);
          throw new ApiError(409, false, "ban_preview_changed");
        }
      }
      last.remember(operation_id);
      let saved: PublicAdminResult<"bans.create">;
      const fields = { ...draft, subject: preview?.subject ?? draft.subject, reason, expiry: end, operation_id };
      try {
        if (selected) {
          saved = await request("bans.revoke", { id: selected.id, revision: selected.revision, operation_id }, signal);
        } else if (source) {
          saved = await request("bans.live.create", { ...fields, target_session: source.target_session, instance: source.instance,
            target_role: source.role, mode: cooldown ? "cooldown" : "ban" }, signal);
        } else {
          saved = await request("bans.create", fields, signal);
        }
      } catch (error) {
        if (error instanceof ApiError && !error.outcomeUnknown && error.status >= 400 && error.status < 500) {
          last.remember(null);
          throw error;
        }
        const result = await request("bans.operation", { operation_id }, signal).catch(() => null);
        if (!result) throw error;
        saved = result;
      }
      const page = await request("bans.list", { after: cursor, state: filter }, signal).catch(() => null);
      return { saved, page };
    }, ({ saved, page }) => showSaved(saved, page), true);
  }

  const remaining = selected ? remainingSeconds(selected, now) : null;
  const currentPolicy = selected && policy?.ban.id === selected.id && policy.ban.revision === selected.revision ? policy : null;
  const confirmation = selected ? ["revoke", selected.id, selected.revision].join("/") :
    preview ? ["preview", preview.kind, preview.subject, preview.instance, preview.observed_at, preview.ready,
      preview.logging_in, preview.staff, preview.sampled, preview.truncated].join("/") :
      ["create", draft.kind, draft.subject, preset, cooldown].join("/");

  return <div className="operation-split">
    <section className="surface operation-card" aria-labelledby="ban-list-heading">
      <div className="api-heading">
        <h2 id="ban-list-heading">{local("Ban list", "Lista blokad")}</h2>
        <label className="inline-field">{t.bansFilter}<select value={filter} disabled={activity.busy} onChange={event => {
          const state = event.target.value as BanFilter;
          setFilter(state);
          setRows(null);
          setSelected(null);
          setCursor("0");
          load("0", state);
        }}>{BAN_FILTERS.map(state => <option key={state} value={state}>{t[`bansFilter_${state}`]}</option>)}</select></label>
        <button type="button" disabled={activity.busy} onClick={() => load(cursor)}>{t.bansRefresh}</button>
        <button type="button" disabled={activity.busy} onClick={() =>
          void activity.run(signal => request("bans.latest", {}, signal), result => setSelected(result.ban))}>
          {local("My latest ban", "Mój ostatni ban")}</button>
      </div>
      {rows ? <div className="api-table"><table><thead><tr><th scope="col">ID</th><th scope="col">{t.bansKind}</th>
        <th scope="col">{t.bansSubject}</th><th scope="col">{t.bansReason}</th><th scope="col">{t.accountsStatus}</th>
        <th scope="col">{t.bansRemaining}</th></tr></thead><tbody>{rows.bans.map(ban => {
          const state = banState(ban, now);
          const seconds = remainingSeconds(ban, now);
          return <tr key={ban.id} className={selected?.id === ban.id ? "selected-row" : undefined}>
            <td><button className="table-action numeric" type="button" disabled={activity.busy}
              onClick={() => { setSelected(ban); setModelError(""); }}>{ban.id}</button></td>
            <td>{t[`ban_${ban.kind}`]}</td><td>{ban.subject}</td><td>{ban.reason}</td>
            <td><RecordStatus tone={state === "permanent" || state === "temporary" ? "warning" : "neutral"}>
              {t[`bansState_${state}`]}</RecordStatus></td>
            <td className="numeric">{seconds === null ? "—" : `${seconds} ${t.bansSecondsShort}`}</td>
          </tr>;
        })}</tbody></table>
        {!rows.bans.length && <p className="empty-panel">{local("No matching bans.", "Brak pasujących blokad.")}</p>}
      </div> : !activity.busy && <p className="empty-panel">{refreshFailed ? t.bansHistoryUnavailable :
        local("Load the first page to see bans.", "Wczytaj pierwszą stronę, aby zobaczyć blokady.")}</p>}
      <Notice {...activity}/>
      <Pages next={rows?.next_after ?? null} busy={activity.busy} load={load}/>
    </section>
    <section className="surface operation-card action-card" aria-labelledby="ban-action-heading">
      <h2 id="ban-action-heading">{selected ? t.bansRevoke : t.bansCreate}</h2>
      {last.current && <div className="api-actions">
        <button type="button" disabled={activity.busy} onClick={() => {
          const operation_id = last.current!;
          void activity.run(signal => request("bans.operation", { operation_id }, signal), saved => showSaved(saved, null));
        }}>{local("Check the last request", "Sprawdź ostatnie zlecenie")}</button>
        <button type="button" disabled={activity.busy} onClick={() => { last.remember(null); setPreview(null); }}>
          {local("Start a separate decision", "Rozpocznij osobną decyzję")}</button>
      </div>}
      {selected && <div className="selection-note">
        <p>#{selected.id} · {selected.subject} · {t[`bansState_${banState(selected, now)}`]}</p>
        <p>{local("Saved in SQL", "Zapisano w SQL")} · {localDate(selected.revoked_at ?? selected.created_at)}</p>
        {selected.expires_at !== null && <p>{t.bansExpiry} · {localDate(selected.expires_at)} · {utcDate(selected.expires_at)}
          {remaining !== null && ` · ${remaining} ${t.bansSecondsShort}`}</p>}
        {currentPolicy && <>
          <p role="status">{currentPolicy.applied ? local("Current decision applied", "Bieżąca decyzja zastosowana") :
            local("Awaiting hub confirmation", "Oczekuje na potwierdzenie huba")} · {local("Policy", "Polityka")} {currentPolicy.hub_revision}
            {" · "}{localDate(currentPolicy.applied_at)}</p>
          <p>{currentPolicy.active_in_hub ? local("This rule is active in the hub.", "Ta reguła jest aktywna w hubie.") :
            local("This rule is absent or expired in the latest observation.", "W ostatnim odczycie reguły brak lub wygasła.")}</p>
          {currentPolicy.degraded && <p>{local("SQL refresh paused", "Odświeżanie SQL wstrzymane")}</p>}
          {selected.revoked_at !== null && <p>{currentPolicy.previously_applied_at === null ?
            local("Earlier activation unconfirmed in this process.", "Wcześniejsza aktywacja niepotwierdzona w tym procesie.") :
            local("Earlier activation observed", "Zaobserwowano wcześniejszą aktywację") + " · " + localDate(currentPolicy.previously_applied_at)}</p>}
        </>}
        {live && <button type="button" disabled={observation.busy} onClick={() => checkPolicy(selected.id)}>
          {local("Check hub policy", "Sprawdź politykę huba")}</button>}
        <button type="button" disabled={activity.busy} onClick={() => {
          setSelected(null); setSource(null); setCooldown(false); setPreset("900"); setPreview(null);
          setDraft({ kind: "account", subject: "", reason: "" });
        }}>{t.bansCreate}</button>
        <Notice {...observation}/>
      </div>}
      {selected && <BanRecordActions key={selected.id} csrf={csrf} ban={selected} onSaved={setSelected}/>}
      {source && !selected && <div className="selection-note">
        <p>{source.nickname} · {local("Session", "Sesja")} {source.target_session}</p>
        <label><input type="checkbox" checked={cooldown} onChange={event => {
          const enabled = event.target.checked;
          setCooldown(enabled); setPreset(enabled ? "120" : "900"); setPreview(null);
        }}/>{local("Disconnect and pause return", "Rozłącz i wstrzymaj powrót")}</label>
      </div>}
      {selected?.revoked_at == null && <form onSubmit={submit} onChange={event => {
        if (!(event.target instanceof HTMLInputElement && event.target.type === "checkbox")) setPreview(null);
        setModelError("");
      }}>
        <fieldset disabled={activity.busy}>
          {!selected && <>
            <label>{t.bansKind}<select value={draft.kind} disabled={!!source} onChange={event =>
              setDraft(current => ({ ...current, kind: event.target.value as Ban["kind"], subject: "" }))}>
              {(["account", "cid", "ip"] as const).map(kind => <option key={kind} value={kind}>{t[`ban_${kind}`]}</option>)}
            </select></label>
            <label>{t.bansSubject}<input required maxLength={64} readOnly={!!source} value={draft.subject}
              onChange={event => setDraft(current => ({ ...current, subject: event.target.value }))}/></label>
            <label>{t.bansReason}<input required value={draft.reason} aria-describedby="ban-reason-bytes"
              onChange={event => setDraft(current => ({ ...current, reason: event.target.value }))}/></label>
            <p id="ban-reason-bytes" role="status">{reasonBytes}/256 {local("bytes", "bajtów")}</p>
            <label>{t.bansExpiryMode}<select value={preset} onChange={event => setPreset(event.target.value)}>
              {cooldown ? <><option value="120">{local("2 minutes", "2 minuty")}</option>
                <option value="300">{local("5 minutes", "5 minut")}</option>
                <option value="900">{local("15 minutes", "15 minut")}</option></> :
                <><option value="900">{local("15 minutes", "15 minut")}</option>
                  <option value="7200">{local("2 hours", "2 godziny")}</option>
                  <option value="86400">{local("24 hours", "24 godziny")}</option>
                  <option value="custom">{t.bansForDuration}</option><option value="until">{t.bansUntil}</option>
                  <option value="permanent">{t.bansPermanent}</option></>}
            </select></label>
            {preset === "custom" && <label>{local("Duration in seconds", "Czas w sekundach")}
              <input name="duration_seconds" type="number" min="1" max="31536000" required/></label>}
            {preset === "until" && <>
              <label>{t.bansExpiry}<input type="datetime-local" value={expiry} required onChange={event => {
                setExpiry(event.target.value); setUtcChoice("");
              }}/></label>
              {utcOptions.length === 1 && <p>{utcDate(utcOptions[0])}</p>}
              {utcOptions.length > 1 && <label>{local("Choose the matching UTC time", "Wybierz odpowiadający czas UTC")}
                <select value={utcChoice} required onChange={event => setUtcChoice(event.target.value)}>
                  <option value="">{local("Select time", "Wybierz godzinę")}</option>
                  {utcOptions.map(time => <option key={time} value={time}>{utcDate(time)}</option>)}
                </select></label>}
              {expiry && utcOptions.length === 0 && <p role="status">{local("This local time does not exist.", "Ta godzina lokalna nie istnieje.")}</p>}
            </>}
            {live && <button type="button" disabled={!draft.subject} onClick={event => previewDraft(event.currentTarget.form!)}>
              {local("Preview impact", "Sprawdź wpływ")}</button>}
            {preview && <div className="selection-note">
              <p>{preview.subject}{preview.family !== null && ` · IPv${preview.family} · /${preview.prefix}`}</p>
              <p>{preview.ready} {local("ready", "gotowe")} · {preview.logging_in} {local("signing in", "w trakcie logowania")}
                {" · "}{preview.staff} {local("staff", "personel")} · {localDate(preview.observed_at)}</p>
              <p>{local("Sessions sampled", "Sesje w próbce")} {preview.sampled}
                {preview.truncated && <> · {local("Partial sample; counts are lower bounds.", "Próbka częściowa. Liczby są dolną granicą.")}</>}</p>
              {preview.expires_at !== null && <p>{t.bansExpiry} · {localDate(preview.expires_at)} · {utcDate(preview.expires_at)}</p>}
              {preview.kind === "ip" && <p>{local("For one person, select an account, CID or exact address.",
                "Dla jednej osoby można wybrać konto, CID lub pojedynczy adres.")}</p>}
              {preview.kind === "ip" && <button type="button" disabled={observation.busy}
                onClick={() => void observation.run(signal => request("bans.observe", { subject: preview.subject }, signal),
                  report => setWatch({ ...report, subject: preview.subject }))}>
                {local("Observe matches for 10 minutes", "Obserwuj dopasowania przez 10 minut")}</button>}
            </div>}
          </>}
          <Confirm key={confirmation}/><button className="button-primary" type="submit"
            disabled={!!last.current || (!selected && (reasonBytes > 256 || (live && draft.kind === "ip" && !preview)))}>
            {selected ? t.bansRevoke : cooldown ? local("Apply cooldown", "Nałóż przerwę") : t.bansCreate}</button>
        </fieldset>
      </form>}
      {modelError && <p className="operation-notice" role="status">{modelError}</p>}
      {watch && <div className="selection-note ban-observation">
        <p>{local("Observation", "Obserwacja")} · {watch.subject} · {localDate(watch.started_at)} — {localDate(watch.ends_at)}</p>
        <p>{watch.attempts} {local("connection attempts", "prób połączenia")} · {watch.ready} {local("ready", "gotowe")} ·
          {" "}{watch.refused} {local("refused by IP policy", "odmów według polityki IP")}</p>
        <p>{local("Policy revisions", "Rewizje polityki")} {watch.start_revision} — {watch.latest_revision}
          {watch.partial && <> · {local("Sampling budget reached", "Wyczerpano budżet próbki")}</>}</p>
        <button type="button" disabled={observation.busy} onClick={() =>
          void observation.run(signal => request("bans.observe.status", { token: watch.token }, signal),
            report => setWatch({ ...report, subject: watch.subject }))}>{local("Read observation", "Odczytaj obserwację")}</button>
        <Notice {...observation}/>
      </div>}
    </section>
  </div>;
}
