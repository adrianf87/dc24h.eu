import { useState } from "react";
import type { FormEvent } from "react";
import type { PublicAdminInput, PublicAdminResult } from "../../../server/public-admin.ts";
import { kickOutcomes, kickSources, moderationCategories } from "../../lib/moderation-records.ts";
import { Notice, Pages, RecordStatus, labels, local, locale, useAdmin, useOperation } from "./shared.tsx";

export type KickEvent = PublicAdminResult<"kicks.detail">;
export const categoryLabels: Record<keyof typeof moderationCategories, string> = {
  other: local("Other", "Inne"), flood: local("Flood", "Flood"), harassment: local("Harassment", "Nękanie"),
  private_messages: local("Private messages", "Wiadomości prywatne"), hub_rules: local("Hub rules", "Regulamin huba"),
  technical: local("Technical support", "Pomoc techniczna"), cooldown: local("Cooldown", "Przerwa po rozłączeniu"),
};

export function kickOutcome(event: KickEvent): string {
  if (event.result === "already_closing") return local("Session already closing", "Sesja jest już zamykana");
  if (event.result === "session_ended") return local("Session ended before execution", "Sesja zakończyła się przed wykonaniem");
  if (event.result === "forbidden") return local("Permission denied", "Odmowa uprawnienia");
  if (event.result === "unavailable") return local("Could not start the disconnect", "Nie udało się rozpocząć rozłączania");
  if (event.result === "canceled") return local("Canceled", "Anulowano");
  if (event.result === "rate_limited") return local("The scheduled kick queue was busy", "Kolejka odroczonych kicków była zajęta");
  if (event.outcome === "started" && event.operation_kind === "delayed")
    return local("Scheduled; execution unconfirmed", "Zaplanowano. Wykonanie niepotwierdzone.");
  if (event.outcome === "succeeded") return local("Closing started", "Rozpoczęto zamykanie");
  if (event.outcome === "started") return local("Execution unconfirmed", "Wykonanie niepotwierdzone");
  return local("Action refused", "Odmówiono wykonania");
}

const date = (seconds: number) => new Date(seconds * 1000).toLocaleString(locale);
const source = (key: string) => key === "adc" ? "ADC / ADCS" : key === "webadmin" ? "WebAdmin" : "—";

export function KickHistory({ csrf }: { csrf: string }) {
  const request = useAdmin(csrf);
  const activity = useOperation();
  const detailActivity = useOperation();
  const [page, setPage] = useState<PublicAdminResult<"kicks.list"> | null>(null);
  const [selected, setSelected] = useState<KickEvent | null>(null);
  const [filter, setFilter] = useState<PublicAdminInput<"kicks.list">>({
    before: "0", actor: "0", since: "0", until: "0", outcome: "", source: "", category: "",
  });

  function load(filters: PublicAdminInput<"kicks.list">) {
    void activity.run(signal => request("kicks.list", filters, signal), result => {
      setFilter(filters);
      setPage(result);
    });
  }
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const get = (key: string) => String(form.get(key) ?? "");
    const time = (value: string) => value ? String(Math.floor(new Date(value).getTime() / 1000)) : "0";
    load({ before: "0", actor: get("actor") || "0", since: time(get("since")), until: time(get("until")),
      source: get("source"), outcome: get("outcome"), category: get("category") });
  }
  function detail(id: string) {
    void detailActivity.run(signal => request("kicks.detail", { id }, signal), setSelected);
  }

  return <section className="surface operation-card" aria-labelledby="kick-history-title">
    <div className="api-heading">
      <h2 id="kick-history-title">{local("Kick history", "Historia kicków")}</h2>
      <button type="button" disabled={activity.busy} onClick={() => load(filter)}>{labels.refresh}</button>
    </div>
    <form onSubmit={submit}><fieldset disabled={activity.busy}>
      <div className="api-actions">
        <label>{local("Actor ID", "ID wykonawcy")}<input name="actor" inputMode="numeric" pattern="[1-9][0-9]{0,18}"/></label>
        <label>{local("From", "Od")}<input name="since" type="datetime-local"/></label>
        <label>{local("Until", "Do")}<input name="until" type="datetime-local"/></label>
        <label>{local("Source", "Źródło")}<select name="source"><option value="">{local("All", "Wszystkie")}</option>
          {kickSources.map(key => <option key={key} value={key}>{source(key)}</option>)}
        </select></label>
        <label>{local("Result", "Wynik")}<select name="outcome"><option value="">{local("All", "Wszystkie")}</option>
          {kickOutcomes.map((key, index) => <option key={key} value={key}>{[
            local("Unconfirmed", "Niepotwierdzone"), local("Closing started", "Rozpoczęte zamknięcia"),
            local("Refused", "Odmowy"),
          ][index]}</option>)}
        </select></label>
        <label>{local("Category", "Kategoria")}<select name="category"><option value="">{local("All", "Wszystkie")}</option>
          {Object.entries(categoryLabels).map(([key, title]) => <option key={key} value={key}>{title}</option>)}
        </select></label>
      </div>
      <button type="submit">{local("Show history", "Pokaż historię")}</button>
    </fieldset></form>
    <Notice {...activity}/>
    {page && <>
      {page.events.length === 0 && <p className="empty-panel">{local("No matching kick records.", "Brak pasujących wpisów.")}</p>}
      {page.events.length > 0 && <div className="api-table"><table><thead><tr>
        <th scope="col">ID</th><th scope="col">{local("Time", "Czas")}</th><th scope="col">{local("Actor", "Wykonawca")}</th>
        <th scope="col">{local("Session", "Sesja")}</th><th scope="col">{local("Source", "Źródło")}</th>
        <th scope="col">{local("Category", "Kategoria")}</th><th scope="col">{local("Result", "Wynik")}</th>
      </tr></thead><tbody>{page.events.map(row =>
        <tr key={row.id}><td><button className="table-action" type="button" disabled={detailActivity.busy}
          onClick={() => detail(row.id)}>{row.id}</button></td><td>{date(row.occurred_at)}</td><td>{row.actor_id}</td>
          <td>{row.target_session}</td><td>{source(row.source)}</td>
          <td>{categoryLabels[row.category as keyof typeof categoryLabels] ?? "—"}</td>
          <td><RecordStatus tone={row.outcome === "succeeded" ? "positive" : "warning"}>{kickOutcome(row)}</RecordStatus></td>
        </tr>)}</tbody></table></div>}
      <Pages next={page.next_before} busy={activity.busy} load={before => load({ ...filter, before })}/>
    </>}
    {selected && <div className="selection-note">
      <h3>{local("Kick", "Kick")} {selected.id}</h3>
      <p>{kickOutcome(selected)}{selected.resolved_at !== null && <> · {date(selected.resolved_at)}</>}</p>
      <dl className="tls-details">
        <dt>{local("Hub instance", "Instancja huba")}</dt><dd>{selected.instance || "—"}</dd>
        <dt>{local("Message to the user", "Wiadomość do użytkownika")}</dt><dd>{selected.reason || "—"}</dd>
        {selected.rule_version && <><dt>{local("Rule and version", "Punkt i wersja regulaminu")}</dt>
          <dd>{selected.rule_reference || "—"} · {selected.rule_version}</dd></>}
        {selected.operation_reference && <><dt>{local("Decision reference", "Odniesienie decyzji")}</dt>
          <dd>{selected.operation_reference}</dd></>}
        {selected.staff_note && <><dt>{local("Staff note", "Notatka personelu")}</dt><dd>{selected.staff_note}</dd></>}
      </dl>
      <button type="button" disabled={detailActivity.busy} onClick={() => detail(selected.id)}>{labels.refresh}</button>
      <button type="button" onClick={() => setSelected(null)}>{local("Close details", "Zamknij szczegóły")}</button>
    </div>}
    <Notice {...detailActivity}/>
  </section>;
}
