import { useEffect, useState } from "react";
import type { PublicAdminResult } from "../../../server/public-admin.ts";
import { EDITABLE_SETTINGS, validSetting } from "../../lib/configuration-editor.ts";
import type { EditableSetting } from "../../lib/configuration-editor.ts";
import type { ServiceOperation } from "../../lib/hub-service.ts";
import { Confirm, Notice, labels, local, useAdmin, useOperation } from "./shared.tsx";

const serviceLabels = {
  start: local("Start hub", "Uruchom hub"),
  stop: local("Stop hub", "Zatrzymaj hub"),
  restart: local("Restart hub", "Zrestartuj hub"),
};
const serviceStates: Record<string, string> = {
  active: local("Running", "Uruchomiony"), inactive: local("Stopped", "Zatrzymany"),
  activating: local("Starting", "Uruchamianie"), deactivating: local("Stopping", "Zatrzymywanie"),
  failed: local("Failed", "Błąd"), paused: local("Paused", "Wstrzymany"),
};

export function WindowsHubService({ csrf, owner }: { csrf: string; owner: boolean }) {
  const request = useAdmin(csrf);
  const work = useOperation();
  const [status, setStatus] = useState<PublicAdminResult<"service.status"> | null>(null);
  const [selection, setSelection] = useState<ServiceOperation>("start");
  const load = () => work.run(signal => request("service.status", {}, signal), setStatus);
  useEffect(() => { void load(); }, []);
  const actions: ServiceOperation[] = status?.activeState === "active" ? ["stop", "restart"] :
    status?.activeState === "inactive" || status?.activeState === "failed" ? ["start"] : [];
  const action = actions.includes(selection) ? selection : actions[0];
  return <section className="surface operation-card">
    <div className="api-heading"><h2>{local("Windows hub service", "Usługa huba w Windows")}</h2>
      <button type="button" disabled={work.busy} onClick={() => void load()}>{labels.refresh}</button></div>
    <Notice busy={work.busy} message={work.message}/>
    {status && <p>{serviceStates[status.activeState] ?? status.activeState}</p>}
    {owner && action && <form onSubmit={event => {
      event.preventDefault();
      const form = event.currentTarget;
      void work.run(async signal => {
        await request(`service.${action}`, {}, signal);
        return request("service.status", {}, signal);
      }, value => { setStatus(value); form.reset(); }, true);
    }}><fieldset disabled={work.busy}>
      <label>{local("Service action", "Działanie usługi")}
        <select value={action} onChange={event => setSelection(event.target.value as ServiceOperation)}>
          {actions.map(item => <option value={item} key={item}>{serviceLabels[item]}</option>)}
        </select>
      </label>
      <Confirm/>
      <button type="submit">{serviceLabels[action]}</button>
    </fieldset></form>}
  </section>;
}

const settingLabels: Record<EditableSetting, string> = {
  network_max_connections: local("Maximum connections", "Maksymalna liczba połączeń"),
  network_idle_timeout: local("Idle timeout in seconds", "Limit bezczynności w sekundach"),
  logging_level: local("Log level", "Poziom logowania"),
  general_language: local("Default language", "Język domyślny"),
};

export function WindowsStartupSettings({ csrf, owner }: { csrf: string; owner: boolean }) {
  const request = useAdmin(csrf);
  const work = useOperation();
  const [review, setReview] = useState<PublicAdminResult<"configuration.read"> | null>(null);
  const [draft, setDraft] = useState<Partial<Record<EditableSetting, string>>>({});
  const [validation, setValidation] = useState(false);
  const [idleConfirmed, setIdleConfirmed] = useState(false);
  const apply = (value: PublicAdminResult<"configuration.read">) => {
    setReview(value); setDraft(value.fields); setValidation(false); setIdleConfirmed(false);
  };
  const load = () => work.run(signal => request("configuration.read", {}, signal), apply);
  useEffect(() => { void load(); }, []);
  const fields = EDITABLE_SETTINGS.filter(key => review?.fields[key] !== undefined);
  const changed = fields.filter(key => draft[key] !== review?.fields[key]);
  const maySubmit = !!changed.length && changed.every(key => typeof draft[key] === "string" && validSetting(key, draft[key]!));
  const disablesIdle = changed.includes("network_idle_timeout") && draft.network_idle_timeout === "0";
  const change = (operation: "configuration.validate" | "configuration.write" | "configuration.restore") => {
    if (!review) return;
    const revision = review.revision;
    const changes = Object.fromEntries(changed.map(key => [key, draft[key]!])) as Partial<Record<EditableSetting, string>>;
    if (operation === "configuration.validate") {
      void work.run(signal => request(operation, { revision, ...changes }, signal), () => setValidation(true));
    } else {
      void work.run(async signal => {
        if (operation === "configuration.restore") await request(operation, { revision, confirm_idle_off: "1" }, signal);
        else await request(operation, { revision, ...changes, ...(idleConfirmed ? { confirm_idle_off: "1" as const } : {}) }, signal);
        return request("configuration.read", {}, signal);
      }, apply, true);
    }
  };
  return <section className="surface operation-card">
    <div className="api-heading"><h2>{local("Saved Windows settings", "Zapisane ustawienia Windows")}</h2>
      <button type="button" disabled={work.busy} onClick={() => void load()}>{labels.refresh}</button></div>
    <Notice busy={work.busy} message={work.message}/>
    {review && <p>{local("Saved changes take effect after a hub restart.", "Zapisane zmiany zaczną obowiązywać po restarcie huba.")}</p>}
    {owner && review ? <form onSubmit={event => { event.preventDefault(); change("configuration.write"); }}>
      <fieldset disabled={work.busy}>
        {fields.map(key => <label key={key}>{settingLabels[key]}
          <input required value={draft[key] ?? ""} maxLength={8} onChange={event => {
            setDraft({ ...draft, [key]: event.target.value }); setValidation(false); setIdleConfirmed(false);
          }}/>
        </label>)}
        <button type="button" disabled={!maySubmit} onClick={() => change("configuration.validate")}>
          {local("Validate changes", "Sprawdź zmiany")}</button>
        {disablesIdle && <label className="api-confirm">
          <input type="checkbox" checked={idleConfirmed} onChange={event => setIdleConfirmed(event.target.checked)}/>
          {local("Disable the idle timeout", "Wyłącz limit bezczynności")}
        </label>}
        <button type="submit" disabled={!maySubmit || !validation || (disablesIdle && !idleConfirmed)}>
          {local("Save changes", "Zapisz zmiany")}</button>
        {validation && <p role="status">{local("Configuration passed validation.", "Konfiguracja przeszła weryfikację.")}</p>}
      </fieldset>
    </form> : review && <dl className="tls-details">{fields.map(key =>
      <div key={key}><dt>{settingLabels[key]}</dt><dd>{review.fields[key]}</dd></div>)}</dl>}
    {owner && review?.rollbackAvailable && <form onSubmit={event => {
      event.preventDefault(); change("configuration.restore");
    }}><fieldset disabled={work.busy}><label className="api-confirm"><input type="checkbox" required/>
      {local("Restore the prior settings, including the idle timeout.", "Przywróć poprzednie ustawienia, w tym limit bezczynności.")}
    </label>
      <button type="submit">{local("Restore previous settings", "Przywróć poprzednie ustawienia")}</button>
    </fieldset></form>}
  </section>;
}
