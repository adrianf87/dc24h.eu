import { useEffect, useRef, useState, type FormEvent } from "react";
import type { PublicAdminInput, PublicAdminResult } from "../../../server/public-admin.ts";
import { RefreshCw } from "lucide-react";
import { SessionFilters } from "../../components/SessionFilters.tsx";
import { emptySessionFilter, filterSessions } from "../../lib/users.ts";
import {
  moderationCategories, newModerationOperationId, parseDelayedKick, parseKickBatch, parseKickResult, type parseBanTarget,
} from "../../lib/moderation-records.ts";
import { categoryLabels, kickOutcome, type KickEvent } from "./kick-history.tsx";
import { ApiError, Confirm, Notice, api, labels, local, locale, roleRank, t, useAdmin, useModerationRequest, useOperation } from "./shared.tsx";
import { emptySessionView, finalBatchLabels, inactiveResults, type KickSubmission, moderationRequestRefused, type Presence, type PresenceUser, removeSessions, transientBatchLabels, updateSessionView } from "./live-session-state.ts";

export type SelectedBan = ReturnType<typeof parseBanTarget> & { nickname: string };

export function OnlineUsersPanel({ csrf, role, canKick, prepareBan }: {
  csrf: string; role: "owner" | "administrator"; canKick: boolean; prepareBan: (draft: SelectedBan) => void;
}) {
  const request = useAdmin(csrf);
  const activity = useOperation();
  const [view, setView] = useState(emptySessionView);
  const { presence, selected, picked, batch } = view;
  const backgroundRead = useRef<AbortController | null>(null);
  const [filter, setFilter] = useState(emptySessionFilter);
  const visibleUsers = filterSessions(presence?.users ?? [], filter);
  const [batchRequest, setBatchRequest] = useState<PublicAdminInput<"kicks.batch"> | null>(null);
  const [batchResults, setBatchResults] = useState<PublicAdminResult<"kicks.batch"> | null>(null);
  const [action, setAction] = useState<"standard" | "delay" | "technical" | "redirect" | "watch" | "conditional" | "warn">("standard");
  const [warning, setWarning] = useState<{ session: string; at: number } | null>(null);
  const [watch, setWatch] = useState<PublicAdminResult<"kicks.watch.status"> | null>(null);
  const [scheduled, setScheduled] = useState<(PublicAdminResult<"kicks.delay"> & { operation_id: string }) | null>(null);
  const [reconnectId, setReconnectId] = useState<string | null>(null);
  const [reconnect, setReconnect] = useState<PublicAdminResult<"kicks.reconnect"> | null>(null);
  const [redirects, setRedirects] = useState<PublicAdminResult<"redirects.list"> | null>(null);
  const [category, setCategory] = useState<keyof typeof moderationCategories>("other");
  const [reason, setReason] = useState("");
  const [language, setLanguage] = useState<"en" | "pl">(local("en", "pl") === "pl" ? "pl" : "en");
  const [pendingKick, setPendingKick] = useState<KickSubmission | null>(null);
  const [kickEvent, setKickEvent] = useState<KickEvent | null>(null);
  const [receipt, setReceipt] = useState<{ audit_id?: string; audit_saved?: boolean } | null>(null);
  const last = useModerationRequest("kick");
  const message = reason.normalize("NFC");
  const bytes = new TextEncoder().encode(message).length;

  function load() {
    backgroundRead.current?.abort();
    setView(current => ({
      ...emptySessionView, selectionChanged: !!current.selected || current.picked.length > 0,
    }));
    setWatch(null);
    void activity.run(signal => api<Presence>("hub/users", signal), presence => {
      setView(current => ({ ...current, presence }));
    });
  }
  useEffect(() => { load(); }, []);
  const instance = presence?.moderation_instance;
  const hasSelection = !!selected || picked.length > 0;
  useEffect(() => {
    if (!instance || !hasSelection || activity.busy) return;
    const stop = new AbortController();
    backgroundRead.current = stop;
    const timer = window.setTimeout(async () => {
      try {
        const presence = await api<Presence>("hub/users", stop.signal, undefined, undefined, true);
        if (!stop.signal.aborted) setView(current => updateSessionView(current, presence));
      } catch {
        if (!stop.signal.aborted) setView({ ...emptySessionView, unavailable: true });
      }
    }, 5000);
    return () => {
      stop.abort();
      clearTimeout(timer);
      backgroundRead.current = null;
    };
  }, [activity.busy, hasSelection, instance, presence]);

  function runBatch(input: PublicAdminInput<"kicks.batch">) {
    void activity.run(async signal => {
      if (!batchRequest) setBatchResults(null);
      setBatchRequest(input);
      try {
        const result = parseKickBatch(await request("kicks.batch", input, signal));
        const targets = input.targets.split(",");
        if (result.results.length !== targets.length || targets.some((session, index) => result.results[index].session !== session)) {
          throw Error("Incomplete batch result");
        }
        return result;
      } catch (error) {
        if (!signal.aborted && moderationRequestRefused(error)) {
          setBatchRequest(null);
          setView(current => ({
            ...current, selected: null, batch: false, picked: [],
            ...(error.code === "stale_session" && current.presence?.moderation_instance === input.instance
              ? { presence: null, selectionChanged: true } : {}),
          }));
        }
        throw error;
      }
    }, result => {
      setBatchResults(result);
      if (result.results.some(row => !finalBatchLabels.has(row.result) &&
          !(row.id !== null && transientBatchLabels.has(row.result)))) return;
      setBatchRequest(null);
      const inactive = result.results.filter(row => inactiveResults.has(row.result)).map(row => row.session);
      setView(current => ({ ...removeSessions(current, input.instance, inactive), batch: false, picked: [] }));
    }, true, "");
  }

  function applyKickHistory(event: KickEvent) {
    setKickEvent(event);
    if (event.outcome === "started") return;
    setPendingKick(null);
    last.remember(null);
    setScheduled(current => current?.id === event.id ? null : current);
    if (inactiveResults.has(event.result)) {
      setView(current => removeSessions(current, event.instance, [event.target_session]));
    }
    if (event.outcome === "succeeded" && event.operation_kind === "technical") setReconnectId(event.id);
  }

  function runKick(submission: KickSubmission, retry = false) {
    const { operation, input } = submission;
    void activity.run(async signal => {
      last.remember(input.operation_id);
      setPendingKick(submission);
      setKickEvent(null);
      setReceipt(null);
      try {
        if (operation === "kicks.delay") return { scheduled: parseDelayedKick(await request(operation, input, signal)) };
        return { receipt: parseKickResult(await request(operation, input, signal)) };
      } catch (error) {
        if (signal.aborted) throw error;
        if (moderationRequestRefused(error)) {
          setPendingKick(null);
          if (error.code === "stale_session") {
            setView(current => current.presence?.moderation_instance === input.instance
              ? { ...emptySessionView, selectionChanged: true } : current);
          } else if (error.code === "already_closing") {
            setView(current => removeSessions(current, input.instance, [input.target_session]));
          }
          // A refused replay can still have an earlier outcome recorded under this ID.
          if (!retry || (error.code !== "stale_session" && error.code !== "already_closing")) {
            last.remember(null);
            throw error;
          }
        }
        const event = await request("kicks.operation", { operation_id: input.operation_id }, signal).catch(() => null);
        if (!signal.aborted && event?.instance === input.instance && event.target_session === input.target_session) {
          if (event.outcome !== "started") return { event };
          setKickEvent(event);
        }
        throw error;
      }
    }, result => {
      if (result.event) {
        applyKickHistory(result.event);
        return;
      }
      setPendingKick(null);
      if (result.scheduled) {
        setScheduled({ ...result.scheduled, operation_id: input.operation_id });
        return;
      }
      setReceipt(result.receipt);
      last.remember(null);
      setView(current => removeSessions(current, input.instance, [input.target_session]));
      if (operation === "kicks.technical" && result.receipt.audit_id) setReconnectId(result.receipt.audit_id);
    }, true, "");
  }

  function kick(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canKick || activity.busy || last.current || batchRequest || !presence?.moderation_instance ||
        (batch ? picked.length === 0 : !selected?.session)) return;
    if (bytes > 256) return;
    const data = new FormData(event.currentTarget);
    const target_session = selected?.session ?? "";
    const instance = presence.moderation_instance;
    const operation_id = newModerationOperationId();
    const staff_note = String(data.get("staff_note"));
    const metadata = { instance, reason: message, confirm: "KICK", operation_id, category, staff_note: staff_note.normalize("NFC") };
    if (batch) {
      runBatch({ ...metadata, targets: picked.join(",") });
      return;
    }
    if (action === "warn" || action === "watch") {
      void activity.run(signal => request(action === "warn" ? "kicks.warn" : "kicks.watch", {
        instance, target_session, reason: message,
      }, signal), result => {
        setWarning({ session: target_session, at: result.queued_at });
        if (action === "watch") setWatch({ refused: 0, ends_at: result.queued_at + 60 });
      });
      return;
    }
    const input = { ...metadata, target_session };
    if (action === "redirect") {
      const chosen = redirects?.redirects.find(item => item.id === data.get("redirect_id") && item.enabled);
      if (!chosen) {
        void activity.run(() => Promise.reject(new ApiError(400, false)), () => {});
        return;
      }
      runKick({ operation: "kicks.redirect", input: { ...input, redirect_id: chosen.id, revision: chosen.revision } });
      return;
    }
    if (action === "delay" || action === "conditional" || action === "technical") {
      runKick({ operation: `kicks.${action}`, input: {
        ...input, ...(action === "technical" ? { category: "technical" } : {}),
      } });
      return;
    }
    runKick({ operation: "kick.live", input: { ...input, rule_reference: String(data.get("rule_reference") ?? "") } });
  }

  function prepare(user: PresenceUser) {
    if (!user.session || !presence?.moderation_instance) return;
    void activity.run(signal => request("bans.prepare", {
      target_session: user.session!, instance: presence.moderation_instance!,
    }, signal), draft => prepareBan({ ...draft, nickname: user.nickname }));
  }

  return <section className="surface operation-card">
    <div className="api-heading">
      <h2>{local("Active sessions", "Aktywne sesje")}</h2>
      <button type="button" disabled={activity.busy} onClick={load}><RefreshCw size={16} aria-hidden="true"/>{labels.refresh}</button>
    </div>
    <Notice {...activity}/>
    {warning && <p role="status">{local("Private warning queued", "Ostrzeżenie prywatne w kolejce")}
      {" · "}{local("Session", "Sesja")} {warning.session} · {new Date(warning.at*1000).toLocaleTimeString(locale)}</p>}
    {scheduled && <div className="selection-note">
      <p>{local("Scheduled kick", "Zaplanowany kick")} #{scheduled.id} · {new Date(scheduled.due_at*1000).toLocaleTimeString(locale)}</p>
      <button type="button" disabled={activity.busy} onClick={() =>
        void activity.run(signal => request("kicks.cancel", { id: scheduled.id }, signal), () => {
          setScheduled(null);
          if (last.current === scheduled.operation_id) last.remember(null);
        }, true)}>{local("Cancel scheduled kick", "Anuluj zaplanowany kick")}</button>
    </div>}
    {reconnectId && <button type="button" disabled={activity.busy} onClick={() =>
      void activity.run(signal => request("kicks.reconnect", { id: reconnectId }, signal), setReconnect)}>
      {local("Check reconnect", "Sprawdź powrót")} #{reconnectId}</button>}
    {reconnect && reconnect.id === reconnectId && <p role="status">{({ returned: local("Account reconnected", "Konto zalogowało się ponownie"),
      unconfirmed: local("Return unconfirmed", "Powrót niepotwierdzony"), waiting: local("Waiting for return", "Oczekuje na powrót"),
      unobserved: local("Return unavailable", "Powrót niedostępny"), interrupted: local("Observation interrupted", "Obserwacja przerwana")
    } as Record<string,string>)[reconnect.state] ?? reconnect.state}</p>}
    {batchResults && <ul className="data-list">{batchResults.results.map(row => <li key={row.session}>
      <span>{local("Session", "Sesja")} {row.session}</span>
      <span>{finalBatchLabels.get(row.result) ?? transientBatchLabels.get(row.result) ?? local("Unconfirmed", "Niepotwierdzony")}
        {row.id && <> · #{row.id}</>}</span></li>)}</ul>}
    {canKick && batchRequest && <button type="button" disabled={activity.busy} onClick={() => runBatch(batchRequest)}>
      {local("Resume the same batch", "Wznów to samo zlecenie grupowe")}</button>}
    {receipt && <p className="operation-notice" role="status">{local("Session closing started.", "Rozpoczęto zamykanie sesji.")}
      {receipt.audit_id && <> · {local("History", "Historia")} #{receipt.audit_id}</>}
      {receipt.audit_saved === false && <> · {local("Audit update unconfirmed", "Aktualizacja audytu niepotwierdzona")}</>}</p>}
    {kickEvent && <p role="status">#{kickEvent.id} · {kickOutcome(kickEvent)}</p>}
    {canKick && pendingKick && <button type="button" disabled={activity.busy} onClick={() => runKick(pendingKick, true)}>
      {local("Retry the same kick request", "Ponów to samo zlecenie kicka")}</button>}
    {last.current && <button type="button" disabled={activity.busy} onClick={() => {
      const operation_id = last.current!;
      void activity.run(signal => request("kicks.operation", { operation_id }, signal), applyKickHistory);
    }}>{local("Check the last request", "Sprawdź ostatnie zlecenie")}</button>}
    {last.current && !pendingKick && <button type="button" disabled={activity.busy} onClick={() => {
      last.remember(null);
      load();
    }}>{local("Return to the session list", "Wróć do listy sesji")}</button>}
    <SessionFilters t={t} filter={filter} onChange={setFilter}
      counts={presence ? { visible: visibleUsers.length, total: presence.users.length } : undefined}/>
    {view.selectionChanged && <p role="status">{local("The session selection was cleared. Select current sessions to continue.",
      "Wybór sesji został wyczyszczony. Wybierz bieżące sesje, aby kontynuować.")}</p>}
    {view.unavailable && <p role="status">{t.usersUnavailable}</p>}
    {presence?.truncated && <p className="api-note">{t.usersTruncated}</p>}
    {visibleUsers.length > 0 && <ul className="data-list">{visibleUsers.map(user =>
      <li key={user.session ?? user.nickname}><strong><bdi>{user.nickname}</bdi></strong><span>{user.transport.toUpperCase()} · {t[`role_${user.role}`]}
        {user.public_muted && <> · {t.usersPublicMute} ({t.usersMuted})</>}
        {user.private_muted && <> · {t.usersPrivateMute} ({t.usersMuted})</>}</span>
        {canKick && instance && user.session && (user.role === "guest" || roleRank[user.role] < roleRank[role]) &&
          <div className="api-actions">
            <label className="inline-field"><input type="checkbox" checked={picked.includes(user.session)} disabled={activity.busy || batch || !!batchRequest ||
              (picked.length >= 5 && !picked.includes(user.session))} onChange={event => {
                const checked = event.currentTarget.checked;
                setView(current => ({
                  ...current, selectionChanged: false,
                  picked: checked ? [...current.picked, user.session!] : current.picked.filter(id => id !== user.session),
                }));
              }}/><span>{local("Select", "Zaznacz")} <bdi>{user.nickname}</bdi></span></label>
            <button type="button" disabled={activity.busy} onClick={() => {
              setAction("standard");
              setWatch(null);
              setView(current => ({ ...current, selected: user, batch: false, selectionChanged: false }));
            }}>{local("Kick", "Wyrzuć")}</button>
            <button type="button" disabled={activity.busy} onClick={() => prepare(user)}>{local("Prepare ban", "Przygotuj ban")}</button>
          </div>}
      </li>)}</ul>}
    {presence?.users.length === 0 && !presence.truncated && <p className="empty-panel">{local("No users online.", "Brak użytkowników online.")}</p>}
    {picked.length > 0 && !batch && <button type="button" disabled={activity.busy || !!batchRequest} onClick={() => {
      setView(current => ({ ...current, batch: true, selected: null }));
    }}>{local("Prepare selected kicks", "Przygotuj wybrane kicki")} ({picked.length}/5)</button>}
    {canKick && (selected || batch) && <form key={batch ? "batch" : selected?.session} onSubmit={kick}>
      <h3>{t.kick} · {batch ? local("Selected sessions", "Wybrane sesje") : <bdi>{selected?.nickname}</bdi>}</h3>
      {batch && <ul>{presence?.users.filter(user => user.session && picked.includes(user.session)).map(user =>
        <li key={user.session}><bdi>{user.nickname}</bdi> · {user.session} · {t[`role_${user.role}`]}</li>)}</ul>}
      {selected && <p>{local("Session", "Sesja")} {selected.session} · {selected.transport.toUpperCase()} · {t[`role_${selected.role}`]}</p>}
      {!batch && <label>{local("Action", "Działanie")}<select value={action} onChange={event => {
        const next = event.target.value as typeof action;
        setAction(next);
        if (next === "technical" || next === "redirect") { setCategory("technical"); setReason(moderationCategories.technical[language]); }
        if (next === "redirect") void activity.run(signal => request("redirects.list", {}, signal), setRedirects);
      }}>
        <option value="standard">{local("Disconnect now", "Rozłącz teraz")}</option>
        <option value="warn">{local("Warn privately", "Ostrzeż prywatnie")}</option>
        <option value="delay">{local("Disconnect in 20 seconds", "Rozłącz za 20 sekund")}</option>
        <option value="technical">{local("Disconnect and observe reconnect", "Rozłącz i obserwuj powrót")}</option>
        <option value="watch">{local("Warn and observe flood", "Ostrzeż i obserwuj flood")}</option>
        {watch && <option value="conditional" disabled={watch.refused < 3}>{local("Confirm conditional kick", "Potwierdź kick warunkowy")}</option>}
        {role === "owner" && <option value="redirect">{local("Redirect to an approved hub", "Przekieruj na zatwierdzony hub")}</option>}
      </select></label>}
      {action === "redirect" && !batch && <label>{local("Approved hub", "Zatwierdzony hub")}<select name="redirect_id" required>
        <option value="">{local("Select hub", "Wybierz hub")}</option>
        {redirects?.redirects.filter(item => item.enabled).map(item =>
          <option key={item.id} value={item.id}>{item.label} · {item.address}</option>)}
      </select></label>}
      {watch && selected?.session && <p role="status">{watch.refused} / 3 {local("refused public messages", "odrzuconych wiadomości publicznych")}
        {" · "}{new Date(watch.ends_at*1000).toLocaleTimeString(locale)}
        <button type="button" disabled={activity.busy} onClick={() => void activity.run(signal =>
          request("kicks.watch.status", { instance: instance!, target_session: selected.session! }, signal), setWatch)}>{labels.refresh}</button></p>}
      <label>{local("Category", "Kategoria")}<select value={category} onChange={event => {
        const next = event.target.value as keyof typeof moderationCategories;
        setCategory(next);
        if (next !== "other") setReason(moderationCategories[next][language]);
      }}>{Object.entries(categoryLabels).map(([key, title]) => <option key={key} value={key}>{title}</option>)}</select></label>
      <label>{local("Message language", "Język wiadomości")}<select value={language} onChange={event => {
        const next = event.target.value as "en" | "pl";
        setLanguage(next);
        if (category !== "other") setReason(moderationCategories[category][next]);
      }}><option value="pl">Polski</option><option value="en">English</option></select></label>
      <label>{local("Reason", "Powód")}<input name="reason" required value={reason}
        onChange={event => setReason(event.target.value)} aria-describedby="kick-reason-bytes"/></label>
      <p id="kick-reason-bytes" role="status">{bytes}/256 {local("bytes", "bajtów")}</p>
      {!batch && action === "standard" && category === "hub_rules" &&
        <label>{local("Rule reference", "Punkt regulaminu")}<input name="rule_reference" maxLength={64}/></label>}
      <label>{local("Staff note", "Notatka personelu")}<input name="staff_note" maxLength={512}/></label>
      <Confirm key={last.current ?? ""}/>
      <button type="submit" disabled={activity.busy || bytes > 256 || !!last.current || !!batchRequest ||
        (!batch && action === "conditional" && (!watch || watch.refused < 3))}>
        {batch ? local("Disconnect selected sessions", "Rozłącz wybrane sesje") :
          action === "warn" || action === "watch" ? local("Send warning", "Wyślij ostrzeżenie") :
          action === "delay" ? local("Schedule disconnect", "Zaplanuj rozłączenie") : local("Disconnect user", "Rozłącz użytkownika")}
      </button>
      <button type="button" onClick={() =>
        setView(current => ({ ...current, selected: null, batch: false }))}>{local("Cancel", "Anuluj")}</button>
    </form>}
  </section>;
}
