import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { RefreshCw } from "lucide-react";
import { downloadJson } from "../../lib/export-snapshot.ts";
import {
  MESSAGE_ACTION_IMPORT_LIMIT, MESSAGE_ACTION_LIMIT, MESSAGE_BYTE_LIMIT, MESSAGE_INTERVAL_MAX,
  messageActionText, messageCommand, messageDeliveryValid, messageFilename, messageFlags, messageInterval, messageRole,
  messageScheduleWindow, parseMessageActionImport,
  type MessageAction, type parseMessageActionCheck, type parseMessageActionPreview, type parseMessageActions,
} from "../../lib/message-actions.ts";
import { ROLE_KEYS, type RoleKey } from "../../lib/roles.ts";
import { enUS, messageActionError, plPL } from "./message-action-language.ts";
import { MessageActionLive } from "./message-action-live.tsx";
import { MessageSchedule } from "./message-schedule.tsx";
import { pl } from "../../languages/pl/index.ts";
import { us } from "../../languages/us/index.ts";
import { Notice, useAdmin, useOperation } from "./shared.tsx";

const blankAction: MessageAction = {
  command: "", definition: "", description: "", sender: "", minimum: "guest", maximum: "owner",
  flags: messageFlags.inline, interval_seconds: 0,
};

function ruleFields(rule: MessageAction) {
  const { schedule_window, ...values } = rule;
  return { ...values, command: rule.command.toLowerCase(), flags: String(rule.flags),
    interval_seconds: String(rule.interval_seconds), ...(schedule_window && rule.interval_seconds ? { schedule_window } : {}) };
}

function pausedDraft(rule: MessageAction, existing: readonly MessageAction[]): MessageAction {
  let command = rule.command;
  for (let suffix = 2; existing.some(item => item.command === command); ++suffix) {
    const tail = `-${suffix}`;
    command = rule.command.slice(0, 32 - tail.length) + tail;
  }
  return { ...rule, command, flags: rule.flags | messageFlags.paused };
}

type TemplateCheck = ReturnType<typeof parseMessageActionCheck>;

const variableGroups = {
  user: "NICK CLASS CLASSNAME CC CN CITY IP HOST TLS CLI_TLS CLI_NAT MODE SHARE SHARE_EXACT",
  hub: "HUBNAME HUBTOPIC HUBDESC USERS MAX_USERS FREE_USER_SLOTS USERS_ACTIVE USERS_PASSIVE USERSPEAK TOTAL_SHARE TOTAL_FILES SHAREPEAK UPTIME VERSION VERSION_DATE",
  command: "PARALL PAR1 END1",
  time: "DD MM YY HH mm ss",
} as const;

function RoleSelect({ label, value, onChange, language }:
  { label: string; value: RoleKey; onChange: (role: RoleKey) => void; language: typeof us | typeof pl }) {
  return <label>{label}<select value={value} onChange={event => {
    const next = event.currentTarget.value;
    if (messageRole(next)) onChange(next);
  }}>
    {ROLE_KEYS.map(role => <option value={role} key={role}>{language[`role_${role}`]}</option>)}
  </select></label>;
}

export function MessageActionsPanel({ csrf }: { csrf: string }) {
  const request = useAdmin(csrf);
  const [language, setLanguage] = useState<"en-US" | "pl">(() => {
    try { return localStorage.getItem("dc24h.message-actions.language") === "pl" ? "pl" : "en-US"; }
    catch { return "en-US"; }
  });
  const localized = language === "pl" ? plPL : enUS;
  const t = language === "pl" ? pl : us;
  const local = (english: string, polish: string) => language === "pl" ? polish : english;
  const work = useOperation(localized.saved, (error, writes) => messageActionError(error, writes, localized));
  const [settings, setSettings] = useState<ReturnType<typeof parseMessageActions> | null>(null);
  const [selected, setSelected] = useState("");
  const [draft, setDraft] = useState<MessageAction>(blankAction);
  const [starter, setStarter] = useState("");
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [copyName, setCopyName] = useState<string | null>(null);
  const [checkResult, setCheckResult] = useState<{ result: TemplateCheck; draft?: MessageAction } | null>(null);
  const [previewResult, setPreviewResult] = useState<{ result: ReturnType<typeof parseMessageActionPreview>; draft: MessageAction } | null>(null);
  const [sourceVersion, setSourceVersion] = useState(0);
  const [importError, setImportError] = useState("");
  const [importing, setImporting] = useState(false);
  const selectedRule = settings?.rules.find(rule => rule.command === selected);
  const paused = Boolean(selectedRule && (selectedRule.flags & messageFlags.paused));
  const copyAvailable = copyName !== null && messageCommand(copyName) &&
    !settings?.rules.some(rule => rule.command === copyName.toLowerCase());
  const inline = Boolean(draft.flags & messageFlags.inline);
  const broadcast = Boolean(draft.flags & messageFlags.broadcast);
  const hasRoom = !!selected || (settings?.rules.length ?? 0) < MESSAGE_ACTION_LIMIT;
  const definitionValid = inline
    ? !!draft.definition && messageActionText(draft.definition, MESSAGE_BYTE_LIMIT, true)
    : messageFilename(draft.definition);
  const rolesValid = ROLE_KEYS.indexOf(draft.minimum) <= ROLE_KEYS.indexOf(draft.maximum);
  const scheduleWindow = draft.schedule_window;
  const scheduleValid = scheduleWindow === undefined || draft.interval_seconds === 0 || messageScheduleWindow(scheduleWindow);
  const valid = messageCommand(draft.command) && definitionValid && rolesValid &&
    messageActionText(draft.description, 160) && messageActionText(draft.sender, 64) &&
    messageInterval(draft.interval_seconds) && scheduleValid &&
    messageDeliveryValid(draft.flags, draft.definition, draft.interval_seconds);
  const busy = work.busy || importing;
  const templateCheck = checkResult && (!checkResult.draft || checkResult.draft === draft) ? checkResult.result : null;
  const draftPreview = previewResult?.draft === draft ? previewResult.result : null;
  const warningMessages = {
    substitution_disabled: local("Variable substitution is disabled.", "Podstawianie zmiennych jest wyłączone."),
    malformed_variable: local("Malformed variable placeholder.", "Nieprawidłowy zapis zmiennej."),
    unknown_variable: local("Unknown variable.", "Nieznana zmienna."),
    sender_variable: local("This variable is unavailable in sender labels.", "Ta zmienna jest niedostępna w etykiecie nadawcy."),
    broadcast_variable: local("This variable is omitted in broadcasts.", "Ta zmienna jest pomijana w ogłoszeniach."),
    timer_variable: local("This variable stays as written when the timer runs.", "Harmonogram pozostawi tę zmienną w zapisanej postaci."),
    topic_variable: local("This variable stays as written when the hub topic changes.", "Zmiana tematu pozostawi tę zmienną w zapisanej postaci."),
    source_unavailable: localized.missingFile,
    broadcast_fallback: local("Broadcasts need an XX fallback file.", "Ogłoszenia wymagają pliku zapasowego XX."),
  };
  const warningFields = {
    sender: local("Sender label", "Etykieta nadawcy"),
    text: local("Message text", "Treść wiadomości"),
    source: local("Message source", "Źródło wiadomości"),
  };
  const starters = [
    { key: "rules", command: "+rules", label: local("Rules on request", "Regulamin na żądanie"),
      definition: local("Welcome to %[HUBNAME], %[NICK]. Please read the hub rules before sharing.",
        "Witaj na hubie %[HUBNAME], %[NICK]. Przeczytaj regulamin przed udostępnianiem."),
      flags: messageFlags.private, interval: 0 },
    { key: "stats", command: "+hub-stats", label: local("Hourly hub statistics", "Statystyki huba co godzinę"),
      definition: local("%[HUBNAME] has %[USERS] users online with %[TOTAL_SHARE] shared.",
        "%[HUBNAME] ma %[USERS] użytkowników online. Łączny udział to %[TOTAL_SHARE]."),
      flags: messageFlags.broadcast | messageFlags.optionalBroadcast, interval: 3600 },
    { key: "topic", command: "+topic-news", label: local("Topic change announcement", "Ogłoszenie o zmianie tematu"),
      definition: local("New topic on %[HUBNAME]\n%[HUBTOPIC]", "Nowy temat na hubie %[HUBNAME]\n%[HUBTOPIC]"),
      flags: messageFlags.broadcast | messageFlags.optionalBroadcast | messageFlags.topic, interval: 0 },
  ];

  function select(name: string, rules = settings?.rules ?? []) {
    const rule = rules.find(item => item.command === name);
    setSelected(rule?.command ?? "");
    setDraft(rule ?? blankAction);
    setStarter("");
    setConfirmDelete(false);
    setCopyName(null);
    setCheckResult(null);
    setPreviewResult(null);
    setImportError("");
  }

  function load() {
    void work.run(signal => request("hub.messages.list", {}, signal), result => {
      setSettings(result);
      select(selected, result.rules);
      setSourceVersion(version => version + 1);
    });
  }

  useEffect(load, [csrf]);

  function update<K extends keyof MessageAction>(key: K, value: MessageAction[K]) {
    setDraft(current => ({ ...current, [key]: value }));
  }

  function toggle(flag: number, checked: boolean) {
    const clear = flag === messageFlags.broadcast
      ? flag | messageFlags.optionalBroadcast | messageFlags.topic | messageFlags.localizedBroadcast : flag;
    setDraft(current => ({
      ...current,
      flags: checked ? current.flags | flag : current.flags & ~clear,
      interval_seconds: flag === messageFlags.broadcast && !checked ? 0 : current.interval_seconds,
      schedule_window: flag === messageFlags.broadcast && !checked ? undefined : current.schedule_window,
    }));
  }

  function useStarter() {
    const option = starters.find(item => item.key === starter);
    if (!settings?.editable || selected || !option || !hasRoom) return;
    setDraft(pausedDraft({ ...blankAction, command: option.command, definition: option.definition,
      flags: option.flags | messageFlags.inline | messageFlags.variables, interval_seconds: option.interval }, settings.rules));
    setImportError("");
  }

  async function importRule(file: File) {
    if (!settings?.editable || selected || !hasRoom) return;
    setImportError("");
    setImporting(true);
    try {
      if (file.size > MESSAGE_ACTION_IMPORT_LIMIT) throw Error();
      const contents = new TextDecoder("utf-8", { fatal: true }).decode(await file.arrayBuffer());
      setDraft(pausedDraft(parseMessageActionImport(contents), settings.rules));
      setStarter("");
    } catch {
      setImportError(local("Choose a JSON file for one message action, up to 4,096 bytes.",
        "Wybierz plik JSON jednej reguły wiadomości o rozmiarze do 4096 bajtów."));
    } finally {
      setImporting(false);
    }
  }

  async function importText(file: File) {
    setImportError("");
    setImporting(true);
    try {
      if (file.size > MESSAGE_BYTE_LIMIT * 2 + 3) throw Error();
      const contents = new TextDecoder("utf-8", { fatal: true }).decode(await file.arrayBuffer())
        .replaceAll("\r\n", "\n").normalize("NFC");
      if (!contents || !messageActionText(contents, MESSAGE_BYTE_LIMIT, true)) throw Error();
      update("definition", contents);
    } catch {
      setImportError(local("Choose a UTF-8 text file up to 1,024 bytes after line ending conversion.",
        "Wybierz plik tekstowy UTF-8 o rozmiarze do 1024 bajtów po konwersji końców wierszy."));
    } finally {
      setImporting(false);
    }
  }

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!settings?.editable || !valid || !hasRoom) return;
    const command = draft.command.toLowerCase();
    const operation = selected ? "hub.messages.set" : "hub.messages.add";
    void work.run(signal => request(operation, {
      ...ruleFields(draft), expected: settings.revision,
    }, signal), result => {
      setSettings(result);
      select(command, result.rules);
    }, true);
  }

  function remove() {
    if (!settings?.editable || !selected || !confirmDelete) return;
    void work.run(signal => request("hub.messages.delete", { command: selected, expected: settings.revision }, signal), result => {
      setSettings(result);
      select("", result.rules);
    }, true);
  }

  function changePause() {
    if (!settings?.editable || !selectedRule) return;
    const operation = paused ? "hub.messages.resume" : "hub.messages.pause";
    void work.run(signal => request(operation, { command: selected, expected: settings.revision }, signal), result => {
      setSettings(result);
      const saved = result.rules.find(rule => rule.command === selected);
      if (saved) toggle(messageFlags.paused, Boolean(saved.flags & messageFlags.paused));
      else select("", result.rules);
    }, true);
  }

  function copyAction(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!settings?.editable || !selectedRule || settings.rules.length >= MESSAGE_ACTION_LIMIT ||
        copyName === null || !copyAvailable) return;
    const command = copyName.toLowerCase();
    void work.run(signal => request("hub.messages.copy", {
      source: selected, command, expected: settings.revision,
    }, signal), result => {
      setSettings(result);
      select(command, result.rules);
    }, true);
  }

  function checkTemplate() {
    if (!selectedRule) return;
    setCheckResult(null);
    void work.run(signal => request("hub.messages.check", { command: selected }, signal), result => setCheckResult({ result }));
  }

  function checkDraft() {
    if (!settings?.editable || !valid) return;
    setCheckResult(null);
    void work.run(signal => request("hub.messages.check_draft", ruleFields(draft), signal),
      result => setCheckResult({ result, draft }));
  }

  function previewDraft() {
    if (!settings?.editable || !valid) return;
    setPreviewResult(null);
    void work.run(signal => request("hub.messages.preview_draft", ruleFields(draft), signal),
      result => setPreviewResult({ result, draft }));
  }

  function reloadSource() {
    if (!settings?.editable || !selectedRule || (selectedRule.flags & messageFlags.inline)) return;
    void work.run(signal => request("hub.messages.reload_source", { command: selected, expected: settings.revision }, signal), result => {
      setSettings(result);
      setCheckResult(null);
      setPreviewResult(null);
      setSourceVersion(version => version + 1);
    }, true, local("Message source reloaded.", "Ponownie wczytano pliki wiadomości."));
  }

  return <section className="surface operation-card" lang={language} aria-label={local("Message action settings", "Ustawienia reguł wiadomości")}>
    <div className="api-heading">
      <h2>{local("Manage messages", "Zarządzaj wiadomościami")}</h2>
      <button type="button" disabled={busy} onClick={load}><RefreshCw size={16} aria-hidden="true"/>{localized.refresh}</button>
    </div>
    <label className="inline-field">{localized.language}
      <select value={language} disabled={busy} onChange={event => {
        const next = event.currentTarget.value === "pl" ? "pl" : "en-US";
        setLanguage(next);
        try { localStorage.setItem("dc24h.message-actions.language", next); } catch { /* Optional preference */ }
      }}>
        <option value="en-US" lang="en-US">English (US)</option>
        <option value="pl" lang="pl">Polski</option>
      </select>
    </label>
    {settings && <>
      {!settings.editable && <p>{t.readOnly}</p>}
      <form onSubmit={save}>
        <fieldset disabled={busy}>
          <label>{local("Message action", "Reguła wiadomości")}
            <select value={selected} onChange={event => select(event.currentTarget.value)}>
              <option value="">{local("New message action", "Nowa reguła wiadomości")}</option>
              {settings.rules.map(rule => <option value={rule.command} key={rule.command}>
                {rule.command}{rule.flags & messageFlags.paused ? local(" (paused)", " (wstrzymana)") : ""}
              </option>)}
            </select>
          </label>
        </fieldset>
        {paused && <p role="status">{local("This message action is paused.", "Ta reguła wiadomości jest wstrzymana.")}</p>}
        {selected && settings.unavailable.includes(selected) && <p role="status">{localized.missingFile}</p>}
        <fieldset disabled={!settings.editable || busy || !hasRoom}>
          {!selected && <div className="api-actions">
            <label>{local("Start from a template", "Wybierz szablon reguły")}
              <select value={starter} onChange={event => setStarter(event.currentTarget.value)}>
                <option value="">{local("Choose a template", "Wybierz z listy")}</option>
                {starters.map(option => <option value={option.key} key={option.key}>{option.label}</option>)}
              </select>
            </label>
            <button type="button" disabled={!starter} onClick={useStarter}>{local("Use template", "Użyj szablonu")}</button>
          </div>}
          {!selected && <label>{local("Import a rule from JSON", "Wczytaj regułę z JSON")}
            <input type="file" accept=".json,application/json" onChange={event => {
              const file = event.currentTarget.files?.[0];
              event.currentTarget.value = "";
              if (file) void importRule(file);
            }}/>
          </label>}
          <label>{local("Chat command", "Komenda czatu")}
            <input value={draft.command} required readOnly={!!selected} maxLength={32}
              placeholder="+rules" aria-invalid={!!draft.command && !messageCommand(draft.command)}
              onChange={event => update("command", event.currentTarget.value)}/>
          </label>
          <label>{local("Administrator note", "Notatka administratora")}
            <input value={draft.description} maxLength={160} onChange={event => update("description", event.currentTarget.value)}/>
          </label>
          <label>{local("Sender label", "Etykieta nadawcy")}
            <input value={draft.sender} maxLength={64} onChange={event => update("sender", event.currentTarget.value)}/>
          </label>
          <label>{local("Message source", "Źródło wiadomości")}
            <select value={inline ? "text" : "file"} onChange={event => {
              const nextInline = event.currentTarget.value === "text";
              setImportError("");
              setDraft(current => ({
                ...current, definition: "",
                flags: nextInline ? (current.flags | messageFlags.inline) & ~messageFlags.localizedBroadcast
                  : current.flags & ~messageFlags.inline,
              }));
            }}>
              <option value="text">{local("Message text", "Treść wiadomości")}</option>
              <option value="file">{local("Server text file", "Plik tekstowy na serwerze")}</option>
            </select>
          </label>
          {inline ? <>
            <label>{local("Message text", "Treść wiadomości")}
              <textarea rows={5} value={draft.definition} required maxLength={MESSAGE_BYTE_LIMIT}
                aria-describedby="message-definition-limit" onChange={event => update("definition", event.currentTarget.value)}/>
            </label>
            <p id="message-definition-limit">{local("Up to 1,024 UTF-8 bytes.", "Do 1024 bajtów UTF-8.")}</p>
            <label>{local("Import text from a file", "Wczytaj treść z pliku")}
              <input type="file" accept=".txt,text/plain" onChange={event => {
                const file = event.currentTarget.files?.[0];
                event.currentTarget.value = "";
                if (file) void importText(file);
              }}/>
            </label>
          </> : <>
            <label>{local("Server file name", "Nazwa pliku na serwerze")}
              <input value={draft.definition} required maxLength={127} placeholder="rules.txt"
                onChange={event => update("definition", event.currentTarget.value)}/>
            </label>
            <p>{local("Use a .txt file from the messages folder beside the hub profile. Use %[CC] for a country code and XX for the fallback file.",
              "Podaj plik .txt z folderu messages obok profilu huba. Użyj %[CC] dla kodu kraju i XX w nazwie pliku zapasowego.")}</p>
          </>}
          <div className="operation-split balanced-split">
            <RoleSelect language={t} label={local("Minimum role", "Najniższa ranga")} value={draft.minimum} onChange={value => update("minimum", value)}/>
            <RoleSelect language={t} label={local("Maximum role", "Najwyższa ranga")} value={draft.maximum} onChange={value => update("maximum", value)}/>
          </div>
          {!rolesValid && <p role="alert">{local("The maximum role must be at least the minimum role.",
            "Najwyższa ranga nie może być niższa od najniższej.")}</p>}
          <label>{local("Delivery", "Sposób dostarczenia")}
            <select value={draft.flags & messageFlags.private ? "private" : "chat"}
              onChange={event => toggle(messageFlags.private, event.currentTarget.value === "private")}>
              <option value="chat">{local("Main chat", "Czat główny")}</option>
              <option value="private">{local("Private message", "Wiadomość prywatna")}</option>
            </select>
          </label>
          {([
            [messageFlags.broadcast, local("Send to everyone in the role range", "Wyślij do wszystkich w zakresie rang")],
            [messageFlags.login, local("Send on login", "Wyślij po zalogowaniu")],
            [messageFlags.help, local("Send with !help or +help", "Wyślij po !help lub +help")],
            [messageFlags.variables, local("Substitute message variables", "Podstaw zmienne w wiadomości")],
          ] as const).map(([flag, label]) => <label className="api-confirm" key={flag}>
            <input type="checkbox" checked={Boolean(draft.flags & flag)} onChange={event => toggle(flag, event.currentTarget.checked)}/>
            {label}
          </label>)}
          {broadcast && <label className="api-confirm">
            <input type="checkbox" checked={Boolean(draft.flags & messageFlags.optionalBroadcast)}
              onChange={event => toggle(messageFlags.optionalBroadcast, event.currentTarget.checked)}/>
            {local("Let recipients mute this announcement", "Pozwól odbiorcom wyłączyć to ogłoszenie")}
          </label>}
          {broadcast && <label className="api-confirm">
            <input type="checkbox" checked={Boolean(draft.flags & messageFlags.topic)}
              onChange={event => toggle(messageFlags.topic, event.currentTarget.checked)}/>
            {local("Send when the hub topic changes", "Wyślij po zmianie tematu huba")}
          </label>}
          {broadcast && !inline && <>
            <label className="api-confirm">
              <input type="checkbox" checked={Boolean(draft.flags & messageFlags.localizedBroadcast)}
                aria-describedby="message-country-help"
                onChange={event => toggle(messageFlags.localizedBroadcast, event.currentTarget.checked)}/>
              {local("Choose a message file for each recipient's country", "Dobierz plik wiadomości do kraju odbiorcy")}
            </label>
            <p id="message-country-help">{local("Use %[CC] in the file name. Recipients without a matching country use the XX file.",
              "Użyj %[CC] w nazwie pliku. Odbiorcy bez dopasowanego kraju otrzymają treść z pliku XX.")}</p>
          </>}
          {broadcast && <label>{local("Repeat every (seconds)", "Powtarzaj co (sekundy)")}
            <input type="number" min={0} max={MESSAGE_INTERVAL_MAX} step={1} value={draft.interval_seconds}
              aria-describedby="message-interval-help" onChange={event => update("interval_seconds", Number(event.currentTarget.value))}/>
            <span id="message-interval-help">{local("Enter 0 to turn off the timer, or 10 to 604,800 seconds.",
              "Wpisz 0, aby wyłączyć harmonogram, albo od 10 do 604 800 sekund.")}</span>
          </label>}
          {broadcast && draft.interval_seconds > 0 && <MessageSchedule language={language} value={scheduleWindow}
            change={value => update("schedule_window", value)}/>}
          {!selected && <label className="api-confirm">
            <input type="checkbox" checked={Boolean(draft.flags & messageFlags.paused)}
              onChange={event => toggle(messageFlags.paused, event.currentTarget.checked)}/>
            {local("Create paused", "Utwórz jako wstrzymaną")}
          </label>}
          {importError && <p role="alert">{importError}</p>}
          <button type="submit" disabled={!valid}>{local("Save message action", "Zapisz regułę wiadomości")}</button>{" "}
          <button type="button" disabled={!valid} onClick={checkDraft}>{local("Check draft", "Sprawdź szkic")}</button>{" "}
          <button type="button" disabled={!valid} onClick={previewDraft}>{local("Preview draft", "Pokaż podgląd szkicu")}</button>
        </fieldset>
      </form>
      {!hasRoom && <p>{local("The hub has reached the limit of 16 message actions.", "Hub osiągnął limit 16 reguł wiadomości.")}</p>}
      {selected && <button type="button" disabled={busy} onClick={checkTemplate}>
        {local("Check saved template", "Sprawdź zapisany szablon")}
      </button>}{" "}
      {selectedRule && <button type="button" disabled={busy}
        onClick={() => downloadJson(selectedRule, `dc24h-${selectedRule.command.slice(1)}.json`)}>
        {local("Download saved rule", "Pobierz zapisaną regułę")}
      </button>}
      {settings.editable && selected && <div>
        {selectedRule && !(selectedRule.flags & messageFlags.inline) &&
          <button type="button" disabled={busy || confirmDelete || copyName !== null} onClick={reloadSource}>
            {local("Reload server files", "Wczytaj ponownie pliki serwera")}
          </button>}{" "}
        <button type="button" disabled={busy || confirmDelete || copyName !== null} onClick={changePause}>
          {paused ? local("Resume message action", "Wznów regułę wiadomości")
            : local("Pause message action", "Wstrzymaj regułę wiadomości")}
        </button>{" "}
        {copyName === null && !confirmDelete && settings.rules.length < MESSAGE_ACTION_LIMIT &&
          <button type="button" disabled={busy} onClick={() => setCopyName("")}>
            {local("Copy saved action", "Skopiuj zapisaną regułę")}
          </button>}{" "}
        {copyName !== null && <form onSubmit={copyAction}>
          <fieldset disabled={busy}>
            <label>{local("Command for the paused copy", "Komenda wstrzymanej kopii")}
              <input required value={copyName} maxLength={32}
                aria-invalid={Boolean(copyName) && !copyAvailable} onChange={event => setCopyName(event.currentTarget.value)}/>
            </label>
            <button type="submit" disabled={!copyAvailable}>{local("Save paused copy", "Zapisz wstrzymaną kopię")}</button>{" "}
            <button type="button" onClick={() => setCopyName(null)}>{local("Cancel copy", "Anuluj kopiowanie")}</button>
          </fieldset>
        </form>}
        {confirmDelete ? <>
          <p>{local("Delete", "Usunąć")} <code>{selected}</code>?</p>
          <button type="button" disabled={busy} onClick={remove}>{local("Confirm deletion", "Potwierdź usunięcie")}</button>{" "}
          <button type="button" disabled={busy} onClick={() => setConfirmDelete(false)}>{local("Cancel", "Anuluj")}</button>
        </> : <button type="button" disabled={busy || copyName !== null} onClick={() => setConfirmDelete(true)}>
          {local("Delete message action", "Usuń regułę wiadomości")}
        </button>}
      </div>}
      {templateCheck && <section aria-label={local("Template check", "Sprawdzenie szablonu")}>
        <h3>{checkResult?.draft ? local("Draft check", "Sprawdzenie szkicu") : local("Saved template", "Zapisany szablon")}</h3>
        {templateCheck.source?.kind === "country_files" && templateCheck.source.available &&
          <p>{local("Available file variants", "Dostępne warianty pliku")}{" "}<code>{templateCheck.source.countries.join(", ")}</code></p>}
        {templateCheck.warnings.length === 0
          ? <p role="status">{local("No template warnings.", "Brak uwag do szablonu.")}</p>
          : <ul>{templateCheck.warnings.map(issue => <li key={`${issue.field}/${issue.country ?? ""}/${issue.code}/${issue.variable}`}>
            {warningFields[issue.field]}{issue.country && ` (${issue.country})`}{" – "}{warningMessages[issue.code]}{" "}
            {issue.variable && <code>{"%[" + issue.variable + "]"}</code>}
          </li>)}</ul>}
        {templateCheck.truncated && <p>{local("Additional template warnings were omitted.", "Pominięto dalsze uwagi do szablonu.")}</p>}
      </section>}
      {draftPreview && <section aria-label={local("Draft preview", "Podgląd szkicu")}>
        <h3>{local("Draft preview", "Podgląd szkicu")}</h3>
        {draftPreview.file_variant && <p className="api-note">{local("File variant", "Wariant pliku")} <code>{draftPreview.file_variant}</code></p>}
        {draftPreview.message === null ? <p role="status">{local("Message preview is unavailable.", "Podgląd wiadomości jest niedostępny.")}</p>
          : <pre className="message-action-preview selection-note">{draftPreview.message}</pre>}
      </section>}
      {selectedRule && <MessageActionLive key={`${selected}:${settings.revision}:${sourceVersion}`} rule={selectedRule}
        revision={settings.revision} language={language} csrf={csrf}/>}
      <details>
        <summary>{local("Message variables", "Zmienne wiadomości")}</summary>
        <p>{local("Broadcasts omit private connection details and chat arguments. Country variables require GeoLite2.",
          "Rozsyłane wiadomości pomijają prywatne dane połączenia i argumenty komendy. Zmienne kraju wymagają GeoLite2.")}</p>
        <dl>{(Object.keys(variableGroups) as (keyof typeof variableGroups)[]).map(group => <div key={group}>
          <dt>{localized.groups[group]}</dt>
          <dd>{variableGroups[group].split(" ").map(key => <span key={key}><code>{"%[" + key + "]"}</code>{" "}</span>)}</dd>
        </div>)}</dl>
        <p>{local("Sender labels support %[NICK] and %[PAR1]. Private messages use the hub bot as the sender.",
          "Etykiety nadawcy obsługują %[NICK] i %[PAR1]. Nadawcą wiadomości prywatnych jest bot huba.")}</p>
      </details>
    </>}
    <Notice {...work} busyMessage={localized.loading}/>
  </section>;
}
