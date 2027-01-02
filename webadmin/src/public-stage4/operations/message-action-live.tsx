import { useState } from "react";
import type { FormEvent } from "react";
import { isHubProfileField } from "../../lib/hub-name.ts";
import {
  messageCountryCode, messageFlags, type MessageAction, type parseMessageActionPreview, type parseMessageActionStatus,
} from "../../lib/message-actions.ts";
import { enUS, messageActionError, plPL } from "./message-action-language.ts";
import { scheduleLabel } from "./message-schedule.tsx";
import { Notice, useAdmin, useOperation } from "./shared.tsx";

const timeUnits = [["day", 86400], ["hour", 3600], ["minute", 60], ["second", 1]] as const;

function formatTime(seconds: number, language: string) {
  const parts: string[] = [];
  for (const [unit, scale] of timeUnits) {
    const count = Math.floor(seconds / scale);
    if (count || (unit === "second" && parts.length === 0)) {
      parts.push(new Intl.NumberFormat(language, { style: "unit", unit }).format(count));
      seconds %= scale;
    }
  }
  return new Intl.ListFormat(language, { type: "unit" }).format(parts);
}

export function MessageActionLive({ csrf, revision, rule, language }: {
  csrf: string; revision: string; rule: MessageAction; language: "en-US" | "pl";
}) {
  const [status, setStatus] = useState<ReturnType<typeof parseMessageActionStatus> | null>(null);
  const [preview, setPreview] = useState<ReturnType<typeof parseMessageActionPreview> | null>(null);
  const [topic, setTopic] = useState("");
  const [country, setCountry] = useState("");
  const labels = language === "pl" ? plPL : enUS;
  const local = (english: string, polish: string) => language === "pl" ? polish : english;
  const work = useOperation(labels.saved, (error, writes) => messageActionError(error, writes, labels));
  const request = useAdmin(csrf);
  const selection = { command: rule.command, expected: revision };
  const countries = !(rule.flags & messageFlags.inline) && rule.definition.includes("%[CC]") &&
    (!(rule.flags & messageFlags.broadcast) || Boolean(rule.flags & messageFlags.localizedBroadcast));
  const countryValid = country === "" || messageCountryCode(country);
  const number = new Intl.NumberFormat(language);
  const sourceStates = {
    available: local("Available", "Dostępne"), partial: local("Available for some countries", "Dostępne dla części krajów"),
    unavailable: local("Unavailable", "Niedostępne"),
  };
  const triggers = {
    manual: local("Chat command", "Komenda na czacie"), login: local("Login", "Logowanie"), help: local("Hub help", "Pomoc huba"),
    topic_change: local("Topic change", "Zmiana tematu"), timer: local("Timer", "Harmonogram"),
    timer_requested: local("Send now", "Wysyłka na żądanie"),
  };
  const failures = {
    missing_source: local("Missing message file", "Brak pliku wiadomości"),
    invalid_message: local("Message could not be rendered", "Nie udało się przygotować treści"),
    chat_policy: local("Blocked by chat settings", "Zablokowane przez ustawienia czatu"),
    output_rejected: local("Output queue refused the message", "Kolejka wyjściowa odrzuciła wiadomość"),
  };

  function readStatus() {
    setStatus(null);
    void work.run(signal => request("hub.messages.status", selection, signal), setStatus);
  }

  function renderPreview(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!isHubProfileField(topic) || !countryValid) return;
    setPreview(null);
    void work.run(signal => request("hub.messages.preview", { ...selection, topic, country }, signal), setPreview);
  }

  return <details>
    <summary>{local("Live status and preview", "Stan i podgląd wiadomości")}</summary>
    <button type="button" disabled={work.busy} onClick={readStatus}>{local("Read live status", "Odczytaj stan huba")}</button>
    {status && <dl className="data-list" aria-label={local("Message action status", "Stan reguły wiadomości")}>
      <div><dt>{local("Source", "Źródło")}</dt><dd>{sourceStates[status.source]}</dd></div>
      <div><dt>{local("Next scheduled run", "Następne wysłanie")}</dt><dd>{status.next_run_seconds === null
        ? local("No active timer", "Brak aktywnego harmonogramu") : formatTime(status.next_run_seconds, language)}</dd></div>
      {rule.schedule_window && <div><dt>{local("Schedule window (UTC)", "Godziny wysyłki (UTC)")}</dt>
        <dd>{scheduleLabel(rule.schedule_window, language)}</dd></div>}
      {status.cooldown_seconds !== null && <div><dt>{local("Broadcast cooldown", "Przerwa między ogłoszeniami")}</dt>
        <dd>{formatTime(status.cooldown_seconds, language)}</dd></div>}
      <div><dt>{local("Executions", "Wykonania")}</dt><dd>{number.format(BigInt(status.executions))}</dd></div>
      <div><dt>{local("Queued deliveries", "Wiadomości przekazane do kolejki")}</dt>
        <dd>{number.format(BigInt(status.queued_deliveries))}</dd></div>
      {status.audience && <>
        <div><dt>{local("Current broadcast audience", "Bieżąca liczba odbiorców")}</dt><dd>{number.format(status.audience.eligible)}</dd></div>
        {Boolean(rule.flags & messageFlags.optionalBroadcast) &&
          <div><dt>{local("Muted sessions in range", "Sesje z wyciszonym ogłoszeniem")}</dt><dd>{number.format(status.audience.muted)}</dd></div>}
      </>}
      <div><dt>{local("Last run", "Ostatnie wykonanie")}</dt><dd>{status.last_run
        ? `${triggers[status.last_run.trigger]} · ${local("Elapsed", "Upłynęło")} ${formatTime(status.last_run.seconds_ago, language)}`
        : local("Never", "Jeszcze nie uruchomiono")}</dd></div>
      {status.last_run && <div><dt>{local("Queued / eligible in last run", "W kolejce / uprawnieni odbiorcy ostatnio")}</dt>
        <dd>{number.format(status.last_run.queued)} / {number.format(status.last_run.eligible)}</dd></div>}
      {status.last_run && (Object.keys(failures) as (keyof typeof failures)[]).map(reason => {
        const count = status.last_run?.failures[reason];
        return count === undefined ? null : <div key={reason}><dt>{failures[reason]}</dt><dd>{number.format(count)}</dd></div>;
      })}
    </dl>}
    {status?.last_run && !status.last_run.completed &&
      <p className="api-note">{local("The last delivery run ended before the hub considered every recipient.",
        "Ostatnia wysyłka zakończyła się, zanim hub sprawdził wszystkich odbiorców.")}</p>}

    <form onSubmit={renderPreview}>
      <fieldset disabled={work.busy}>
        <p className="api-note">{local("The preview uses the saved rule and hub variables. To test caller variables, use !messages preview in hub chat.",
          "Podgląd używa zapisanej reguły i zmiennych huba. Zmienne wywołującego sprawdzisz przez !messages preview na czacie.")}</p>
        <label>{local("Sample topic", "Przykładowy temat")}
          <input value={topic} maxLength={256} placeholder={local("Current hub topic", "Bieżący temat huba")}
            onChange={event => { setTopic(event.currentTarget.value); setPreview(null); }}/>
        </label>
        {countries && <label>{local("Sample country code", "Przykładowy kod kraju")}
          <input value={country} maxLength={2} placeholder="XX" aria-invalid={!countryValid}
            onChange={event => { setCountry(event.currentTarget.value.toUpperCase()); setPreview(null); }}/>
        </label>}
        <button type="submit" disabled={!isHubProfileField(topic) || !countryValid}>
          {local("Preview saved message", "Pokaż zapisaną wiadomość")}
        </button>
      </fieldset>
    </form>
    {preview && (preview.message === null ? <p role="status">{local("Message preview is unavailable.", "Podgląd wiadomości jest niedostępny.")}</p>
      : <>
        {preview.file_variant && <p className="api-note">{local("File variant", "Wariant pliku")} <code>{preview.file_variant}</code></p>}
        <pre className="message-action-preview selection-note" aria-label={local("Message preview", "Podgląd wiadomości")}>{preview.message}</pre>
      </>)}
    <Notice {...work} busyMessage={labels.loading}/>
  </details>;
}
