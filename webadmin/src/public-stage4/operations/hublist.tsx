import { Fragment, useEffect, useState } from "react";
import type { FormEvent } from "react";
import type { PublicAdminInput } from "../../../server/public-admin.ts";
import {
  HUBLIST_FIELDS, HUBLIST_INTERVAL_MAX, MAX_HUBLIST_ENTRY_COUNT, isHublistEntryAddress, isHublistPort, isHublistTargets,
} from "../../lib/hublist.ts";
import type { HublistField, HublistSettings } from "../../lib/hublist.ts";
import { Notice, local, locale, number, t, useAdmin, useOperation } from "./shared.tsx";

const hublistFields: Record<HublistField, string> = {
  website: local("Website", "Witryna"),
  network: local("Network", "Sieć"),
  owner: local("Public owner name", "Publiczna nazwa właściciela"),
  software: local("Software", "Oprogramowanie"),
  version: local("Software version", "Wersja oprogramowania"),
  users: local("Online users", "Użytkownicy online"),
  total_share: local("Total share", "Łączny rozmiar udziałów"),
  total_files: local("Total files", "Liczba udostępnionych plików"),
  minimum_share: local("Minimum share", "Minimalny rozmiar udziału"),
  maximum_share: local("Maximum share", "Maksymalny rozmiar udziału"),
  minimum_slots: local("Minimum slots", "Minimalna liczba slotów"),
  maximum_slots: local("Maximum slots", "Maksymalna liczba slotów"),
  minimum_hubs: local("Minimum hubs", "Minimalna liczba hubów"),
  maximum_hubs: local("Maximum hubs", "Maksymalna liczba hubów"),
  maximum_users: local("Maximum users", "Limit użytkowników"),
  uptime: local("Uptime", "Czas działania"),
};
const reservedHublistFields = new Set<HublistField>([
  "minimum_share", "maximum_share", "minimum_slots", "maximum_slots", "minimum_hubs", "maximum_hubs",
]);
const hublistOutcomes = {
  accepted: local("Accepted", "Przyjęte"),
  sent: local("Sent", "Wysłane"),
  rejected: local("Rejected by the registry", "Odrzucone przez katalog"),
  unavailable: local("Connection failed", "Połączenie nieudane"),
  protocol_error: local("Registry did not negotiate ADC PING", "Katalog nie uzgodnił ADC PING"),
};

const hublistEntryActions = {
  create: { label: local("Add entry", "Dodaj pozycję"), action: "add", field: "entry" },
  address: { label: local("Set address", "Ustaw adres"), action: "add", field: "address" },
  port: { label: local("Set port", "Ustaw port"), action: "add", field: "port" },
  clearAddress: { label: local("Remove address", "Usuń adres"), action: "del", field: "address" },
  clearPort: { label: local("Remove port", "Usuń port"), action: "del", field: "port" },
  remove: { label: local("Delete entry", "Usuń pozycję"), action: "del", field: "entry" },
} as const;
type HublistEntryAction = keyof typeof hublistEntryActions;

function HublistLimitForm({ limit, busy, save }: {
  limit: number;
  busy: boolean;
  save: (input: PublicAdminInput<"hublist.limit.set">) => void;
}) {
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const input = form.elements.namedItem("max_entries") as HTMLInputElement;
    save({ max_entries: String(input.valueAsNumber) });
  }
  return <form className="hublist-limit" aria-label={local("Entry limit", "Limit pozycji")} onSubmit={submit}>
    <fieldset disabled={busy}>
      <label>{local("Maximum entries", "Maksymalna liczba pozycji")}
        <input key={limit} name="max_entries" type="number" min={1} max={MAX_HUBLIST_ENTRY_COUNT}
          step={1} required defaultValue={limit}/>
      </label>
      <button type="submit">{local("Save entry limit", "Zapisz limit pozycji")}</button>
    </fieldset>
  </form>;
}

function HublistEntries({ entries, registration, busy, save }: {
  entries: NonNullable<HublistSettings["entries"]>;
  registration: HublistSettings["registration"];
  busy: boolean;
  save?: (input: PublicAdminInput<"hublist.entry">) => void;
}) {
  const [selectedSlot, setSlot] = useState(1);
  const slot = Math.min(selectedSlot, entries.length);
  const [choice, setChoice] = useState<HublistEntryAction>("create");
  const entry = entries[slot - 1];
  const choices: HublistEntryAction[] = entry ? ["address", "port"] : ["create", "address", "port"];
  if (entry?.address) choices.push("clearAddress");
  if (entry?.port != null) choices.push("clearPort");
  if (entry) choices.push("remove");
  const selected = choices.includes(choice) ? choice : choices[0];
  const { action, field } = hublistEntryActions[selected];
  const editValue = action === "add" && field !== "entry";
  const currentValue = field === "address" ? entry?.address : field === "port" ? entry?.port : "";

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const value = editValue ? String(data.get("entry-value") ?? "").trim() : String(currentValue ?? "");
    if (editValue && !(field === "address" ? isHublistEntryAddress(value) : isHublistPort(value))) {
      const input = form.elements.namedItem("entry-value") as HTMLInputElement;
      input.setCustomValidity(field === "address" ?
        local("Enter a host or a supported URL without a port.", "Podaj host lub obsługiwany adres URL bez portu.") :
        local("Enter a port from 1 to 65535.", "Podaj port od 1 do 65535."));
      input.reportValidity();
      return;
    }
    save?.({ slot: String(slot), action, field, value });
  }

  return <section className="hublist-registrations" aria-labelledby="hublist-entries-heading">
    <h3 id="hublist-entries-heading">{local("Registration entries", "Pozycje rejestracji")}</h3>
    <div className="api-table"><table>
      <thead><tr>
        <th scope="col">{local("Entry", "Pozycja")}</th>
        <th scope="col">{local("Directory address", "Adres katalogu")}</th>
        <th scope="col">{local("Port", "Port")}</th>
        <th scope="col">{t.accountsStatus}</th>
      </tr></thead>
      <tbody>{entries.map((item, index) => {
        const outcome = registration?.attempts.find(attempt => attempt.target === item?.target)?.outcome;
        const status = outcome ? hublistOutcomes[outcome] : item?.target ?
          local("Configured", "Skonfigurowana") : item ? local("Incomplete", "Do uzupełnienia") : local("Empty", "Wolna");
        return <tr key={index} className={save && index + 1 === slot ? "selected-row" : undefined}>
          <th scope="row">{index + 1}</th><td>{item?.address || "—"}</td><td>{item?.port ?? "—"}</td><td>{status}</td>
        </tr>;
      })}</tbody>
    </table></div>
    {save && <form onSubmit={submit}><fieldset disabled={busy}>
      <div className="hublist-entry-fields">
        <label>{local("Entry number", "Numer pozycji")}
          <select value={slot} onChange={event => setSlot(Number(event.currentTarget.value))}>
            {entries.map((_, index) => <option key={index} value={index + 1}>{index + 1}</option>)}
          </select>
        </label>
        <label>{local("Entry action", "Operacja na pozycji")}
          <select value={selected} onChange={event => setChoice(event.currentTarget.value as HublistEntryAction)}>
            {choices.map(key => <option key={key} value={key}>{hublistEntryActions[key].label}</option>)}
          </select>
        </label>
      </div>
      {editValue && <label>{field === "address" ? local("Directory address", "Adres katalogu") : local("Directory port", "Port katalogu")}
        <input key={JSON.stringify([slot, selected, currentValue])} name="entry-value"
          defaultValue={currentValue ?? ""} required maxLength={field === "port" ? 5 : 256}
          inputMode={field === "port" ? "numeric" : "text"}
          onInput={event => event.currentTarget.setCustomValidity("")}/>
      </label>}
      <button type="submit">{hublistEntryActions[selected].label}</button>
    </fieldset></form>}
  </section>;
}

function HublistForm({ settings, busy, save }: {
  settings: HublistSettings;
  busy: boolean;
  save: (data: PublicAdminInput<"hublist.settings.set">, targets?: string) => void;
}) {
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const text = (name: string) => String(data.get(name) ?? "").trim();
    const selected = (name: string) => data.has(name) ? "on" : "off";
    const targets = settings.entries ? undefined : text("targets").split(/\s+/).join(" ");
    if (targets !== undefined && (!isHublistTargets(targets) || targets.split(" ").length > 4)) {
      const input = form.elements.namedItem("targets") as HTMLTextAreaElement;
      input.setCustomValidity(local("Enter up to four distinct registration addresses.",
        "Wpisz do czterech różnych adresów rejestracji."));
      input.reportValidity();
      return;
    }
    save({
      enabled: selected("enabled"), ping_enabled: selected("ping_enabled"),
      register_on_startup: selected("register_on_startup"),
      registration_interval: text("registration_interval"), address: text("address"), website: text("website"),
      network: text("network"), owner: text("owner"),
      published: data.getAll("published").join(" "),
    }, targets);
  }
  const fieldChoice = (field: HublistField) => <label className="api-confirm" key={field}>
    <input type="checkbox" name="published" value={field} defaultChecked={settings.published.includes(field)}/>
    {hublistFields[field]}
  </label>;
  return <form onSubmit={submit}><fieldset disabled={busy}>
    <label className="api-confirm"><input name="enabled" type="checkbox" defaultChecked={settings.enabled}/>
      {local("Enable hublist support", "Włącz obsługę katalogów")}</label>
    <label className="api-confirm"><input name="ping_enabled" type="checkbox" defaultChecked={settings.ping_enabled}/>
      {local("Answer ADC PING", "Odpowiadaj na ADC PING")}</label>
    <label className="api-confirm"><input name="register_on_startup" type="checkbox" defaultChecked={settings.register_on_startup}/>
      {local("Register at startup", "Rejestruj przy starcie")}</label>
    <label>{local("Registration interval in seconds", "Interwał rejestracji w sekundach")}
      <input name="registration_interval" type="number" min={0} max={HUBLIST_INTERVAL_MAX}
        required defaultValue={settings.registration_interval}/>
    </label>
    <p className="api-note">{local("Set the interval to 0 to disable automatic registration.",
      "Ustaw interwał na 0, aby wyłączyć automatyczną rejestrację.")}</p>
    {!settings.entries && <label>{local("Registration addresses", "Adresy rejestracji")}
      <textarea name="targets" rows={3} maxLength={1024} defaultValue={settings.targets.join("\n")}
        placeholder="https://registry.example.org:8443/register"
        onInput={event => event.currentTarget.setCustomValidity("")}/>
    </label>}
    <label>{local("Public ADC or ADCS address", "Publiczny adres ADC lub ADCS")}
      <input name="address" maxLength={256} defaultValue={settings.address} placeholder="adcs://hub.example.org:1512"/>
    </label>
    <label>{local("Website URL", "Adres witryny")}<input name="website" type="url" maxLength={256} defaultValue={settings.website}/></label>
    <label>{local("Network", "Sieć")}<input name="network" maxLength={128} defaultValue={settings.network}/></label>
    <label>{local("Public owner name", "Publiczna nazwa właściciela")}
      <input name="owner" maxLength={128} defaultValue={settings.owner}/>
    </label>
    <fieldset>
      <legend>{local("Optional data to publish", "Opcjonalne dane do publikacji")}</legend>
      <div className="hublist-fields">{HUBLIST_FIELDS.filter(field => !reservedHublistFields.has(field)).map(fieldChoice)}</div>
      <details>
        <summary>{local("Reserved API fields", "Zarezerwowane pola API")}</summary>
        <p className="api-note">{local("The API saves these choices for future publication support.",
          "API zapisuje ten wybór na potrzeby przyszłej obsługi publikacji.")}</p>
        <div className="hublist-fields">{Array.from(reservedHublistFields, fieldChoice)}</div>
      </details>
    </fieldset>
    <button type="submit">{local("Save hublist settings", "Zapisz ustawienia katalogów")}</button>
  </fieldset></form>;
}

export function HublistPanel({ csrf, owner }: { csrf: string; owner: boolean }) {
  const request = useAdmin(csrf);
  const work = useOperation();
  const [settings, setSettings] = useState<HublistSettings | null>(null);
  const refresh = () => work.run(signal => request("hublist.status", {}, signal), setSettings);
  useEffect(() => { void refresh(); }, []);
  const save = (data: PublicAdminInput<"hublist.settings.set">, targets?: string) =>
    void work.run(signal => targets === undefined ? request("hublist.settings.set", data, signal) :
      request("hublist.set", { ...data, targets }, signal), setSettings, true);
  const saveEntry = (input: PublicAdminInput<"hublist.entry">) =>
    void work.run(signal => request("hublist.entry", input, signal), setSettings, true);
  const saveLimit = (input: PublicAdminInput<"hublist.limit.set">) =>
    void work.run(signal => request("hublist.limit.set", input, signal), setSettings, true);
  return <section className="surface operation-card">
    <div className="api-heading">
      <h2>{local("Hub directories", "Katalogi hubów")}</h2>
      <button type="button" disabled={work.busy} onClick={() => void refresh()}>
        {local("Refresh directory status", "Odśwież stan katalogów")}
      </button>
    </div>
    <Notice {...work}/>
    {settings && <>
      <dl className="tls-details">
        <dt>{local("ADC PING", "ADC PING")}</dt>
        <dd>{settings.enabled && settings.ping_enabled ? local("Enabled", "Włączone") : local("Disabled", "Wyłączone")}</dd>
        <dt>{local("Automatic registration", "Automatyczna rejestracja")}</dt>
        <dd>{settings.enabled && settings.registration_interval > 0 && settings.targets.length > 0
          ? local("Enabled", "Włączona") : local("Disabled", "Wyłączona")}</dd>
        <dt>{local("Last registration attempt", "Ostatnia próba rejestracji")}</dt>
        <dd>{settings.registration ? new Date(settings.registration.attempted_at * 1000).toLocaleString(locale) : "—"}</dd>
        {settings.max_entries !== undefined && (!owner || !settings.editable) && <>
          <dt>{local("Maximum entries", "Maksymalna liczba pozycji")}</dt><dd>{settings.max_entries}</dd>
        </>}
        {!settings.entries && settings.targets.map(target => {
          const attempt = settings.registration?.attempts.find(item => item.target === target);
          return <Fragment key={target}><dt><code>{target}</code></dt>
            <dd>{attempt ? hublistOutcomes[attempt.outcome] : "—"}</dd></Fragment>;
        })}
      </dl>
      {settings.max_entries !== undefined && owner && settings.editable &&
        <HublistLimitForm limit={settings.max_entries} busy={work.busy} save={saveLimit}/>}
      {settings.entries && <HublistEntries entries={settings.entries} registration={settings.registration}
        busy={work.busy} save={owner && settings.editable ? saveEntry : undefined}/>}
      {owner && settings.editable && <HublistForm settings={settings} busy={work.busy} save={save}
        key={JSON.stringify({ ...settings, registration: undefined, entries: undefined, max_entries: undefined,
          targets: settings.entries ? undefined : settings.targets })}/>}
      {(!owner || !settings.editable) && <details>
        <summary>{t.configuration}</summary>
        <dl className="tls-details">
          <dt>{local("Hub directories", "Katalogi hubów")}</dt><dd>{settings.enabled ? t.enabled : t.disabled}</dd>
          <dt>{local("Register at startup", "Rejestruj przy starcie")}</dt><dd>{settings.register_on_startup ? t.enabled : t.disabled}</dd>
          <dt>{local("Registration interval in seconds", "Interwał rejestracji w sekundach")}</dt>
          <dd>{number(settings.registration_interval)}</dd>
          <dt>{local("Public ADC or ADCS address", "Publiczny adres ADC lub ADCS")}</dt><dd>{settings.address || "—"}</dd>
          <dt>{hublistFields.website}</dt><dd>{settings.website || "—"}</dd>
          <dt>{hublistFields.network}</dt><dd>{settings.network || "—"}</dd>
          <dt>{hublistFields.owner}</dt><dd>{settings.owner || "—"}</dd>
          <dt>{local("Optional data to publish", "Opcjonalne dane do publikacji")}</dt>
          <dd>{settings.published.filter(field => !reservedHublistFields.has(field)).map(field => hublistFields[field]).join(", ") || "—"}</dd>
          <dt>{local("Reserved API fields", "Zarezerwowane pola API")}</dt>
          <dd>{settings.published.filter(field => reservedHublistFields.has(field)).map(field => hublistFields[field]).join(", ") || "—"}</dd>
        </dl>
      </details>}
    </>}
  </section>;
}
