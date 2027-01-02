import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { RefreshCw } from "lucide-react";
import {
  MESSAGE_ACTION_LIMIT, MESSAGE_BYTE_LIMIT, MESSAGE_INTERVAL_MAX,
  messageActionText, messageCommand, messageFilename, messageFlags, messageInterval, messageRole,
  type MessageAction, type parseMessageActions,
} from "../../lib/message-actions.ts";
import { ROLE_KEYS, type RoleKey } from "../../lib/roles.ts";
import { enUS, plPL } from "./message-action-language.ts";
import { pl } from "../../languages/pl/index.ts";
import { us } from "../../languages/us/index.ts";
import { ApiError, Notice, useAdmin, useOperation } from "./shared.tsx";

const blankAction: MessageAction = {
  command: "", definition: "", description: "", sender: "", minimum: "guest", maximum: "owner",
  flags: messageFlags.inline, interval_seconds: 0,
};

const variableGroups = {
  user: "NICK CLASS CLASSNAME CC CN CITY IP HOST TLS CLI_TLS CLI_NAT MODE SHARE SHARE_EXACT",
  hub: "HUBNAME HUBTOPIC HUBDESC USERS USERS_ACTIVE USERS_PASSIVE USERSPEAK TOTAL_SHARE SHAREPEAK UPTIME VERSION VERSION_DATE",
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
  const work = useOperation(localized.saved, (error, writes) => {
    if (error instanceof ApiError) {
      if (error.code === "invalid_message_action") return localized.invalid;
      if (error.status === 401) return localized.expired;
      if (error.status === 409) return localized.stale;
      if (error.status === 429) return localized.limited;
      if (error.outcomeUnknown) return localized.unknown;
      if ([400, 403, 404].includes(error.status)) return localized.denied;
    }
    return writes ? localized.unknown : localized.unavailable;
  });
  const [settings, setSettings] = useState<ReturnType<typeof parseMessageActions> | null>(null);
  const [selected, setSelected] = useState("");
  const [draft, setDraft] = useState<MessageAction>(blankAction);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [importError, setImportError] = useState("");
  const [importing, setImporting] = useState(false);
  const inline = Boolean(draft.flags & messageFlags.inline);
  const broadcast = Boolean(draft.flags & messageFlags.broadcast);
  const hasRoom = !!selected || (settings?.rules.length ?? 0) < MESSAGE_ACTION_LIMIT;
  const definitionValid = inline
    ? !!draft.definition && messageActionText(draft.definition, MESSAGE_BYTE_LIMIT, true)
    : messageFilename(draft.definition);
  const rolesValid = ROLE_KEYS.indexOf(draft.minimum) <= ROLE_KEYS.indexOf(draft.maximum);
  const valid = messageCommand(draft.command) && definitionValid && rolesValid &&
    messageActionText(draft.description, 160) && messageActionText(draft.sender, 64) &&
    messageInterval(draft.interval_seconds) && (broadcast || draft.interval_seconds === 0);
  const busy = work.busy || importing;

  function select(name: string, rules = settings?.rules ?? []) {
    const rule = rules.find(item => item.command === name);
    setSelected(rule?.command ?? "");
    setDraft(rule ?? blankAction);
    setConfirmDelete(false);
    setImportError("");
  }

  function load() {
    void work.run(signal => request("hub.messages.list", {}, signal), result => {
      setSettings(result);
      select(selected, result.rules);
    });
  }

  useEffect(load, [csrf]);

  function update<K extends keyof MessageAction>(key: K, value: MessageAction[K]) {
    setDraft(current => ({ ...current, [key]: value }));
  }

  function toggle(flag: number, checked: boolean) {
    setDraft(current => ({
      ...current,
      flags: checked ? current.flags | flag : current.flags & ~flag,
      interval_seconds: flag === messageFlags.broadcast && !checked ? 0 : current.interval_seconds,
    }));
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
      ...draft, command, expected: settings.revision,
      flags: String(draft.flags), interval_seconds: String(draft.interval_seconds),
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
              {settings.rules.map(rule => <option value={rule.command} key={rule.command}>{rule.command}</option>)}
            </select>
          </label>
        </fieldset>
        {selected && settings.unavailable.includes(selected) && <p role="status">{localized.missingFile}</p>}
        <fieldset disabled={!settings.editable || busy || !hasRoom}>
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
                flags: nextInline ? current.flags | messageFlags.inline : current.flags & ~messageFlags.inline,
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
            {importError && <p role="alert">{importError}</p>}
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
          {broadcast && <label>{local("Repeat every (seconds)", "Powtarzaj co (sekundy)")}
            <input type="number" min={0} max={MESSAGE_INTERVAL_MAX} step={1} value={draft.interval_seconds}
              aria-describedby="message-interval-help" onChange={event => update("interval_seconds", Number(event.currentTarget.value))}/>
            <span id="message-interval-help">{local("Enter 0 to turn off the timer, or 10 to 604,800 seconds.",
              "Wpisz 0, aby wyłączyć harmonogram, albo od 10 do 604 800 sekund.")}</span>
          </label>}
          <button type="submit" disabled={!valid}>{local("Save message action", "Zapisz regułę wiadomości")}</button>
        </fieldset>
      </form>
      {!hasRoom && <p>{local("The hub has reached the limit of 16 message actions.", "Hub osiągnął limit 16 reguł wiadomości.")}</p>}
      {settings.editable && selected && <div>
        {confirmDelete ? <>
          <p>{local("Delete", "Usunąć")} <code>{selected}</code>?</p>
          <button type="button" disabled={busy} onClick={remove}>{local("Confirm deletion", "Potwierdź usunięcie")}</button>{" "}
          <button type="button" disabled={busy} onClick={() => setConfirmDelete(false)}>{local("Cancel", "Anuluj")}</button>
        </> : <button type="button" disabled={busy} onClick={() => setConfirmDelete(true)}>
          {local("Delete message action", "Usuń regułę wiadomości")}
        </button>}
      </div>}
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
