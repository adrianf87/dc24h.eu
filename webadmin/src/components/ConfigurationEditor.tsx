import {useEffect, useRef, useState} from "react";
import type {Copy} from "../languages/us";
import {adminHeaders} from "../lib/adminAccess";
import {EDITABLE_SETTINGS, configurationChanges, configurationForm, parseConfigurationReview,
  parseConfigurationValidation, parseConfigurationWrite, validSetting} from "../lib/configuration-editor";
import type {ConfigurationReview, EditableSetting, EditableValues} from "../lib/configuration-editor";

const paths = {
  review: "./admin-api/v1/management/configuration",
  write: "./admin-api/v1/management/configuration/write",
  restore: "./admin-api/v1/management/configuration/restore",
};
const defaultIdleDuration = "600";

type Notice = "configEditAuth" | "configEditUnavailable" | "configEditInvalid" | "configEditNoChanges" |
  "configEditValidated" | "configEditRejected" | "configEditStale" | "configEditUnknown" |
  "configEditSaved" | "configEditRestored" | "configEditIdleOwner" | "configEditIdleConfirmation" | "configEditBusy";

async function failure(response: Response, mutation: boolean): Promise<Notice> {
  if (response.status === 400 || response.status === 403) {
    const detail = await response.json().catch(() => null);
    if (response.status === 403 && detail?.error === "owner_required") return "configEditIdleOwner";
    if (response.status === 400 && detail?.error === "confirmation_required") return "configEditIdleConfirmation";
  }
  if (response.status === 401 || response.status === 403) return "configEditAuth";
  if (response.status === 409) return "configEditStale";
  if (response.status === 422) return "configEditRejected";
  if (response.status === 429) return "configEditBusy";
  return mutation ? "configEditUnknown" : "configEditUnavailable";
}

function label(key: EditableSetting, t: Copy): string {
  if (key === "network_max_connections") return t.configEditConnections;
  if (key === "network_idle_timeout") return t.configEditTimeout;
  if (key === "logging_level") return t.configEditLogLevel;
  return t.configEditLanguage;
}

function settingValue(key: EditableSetting, value: string, t: Copy): string {
  return key === "network_idle_timeout" && value === "0" ? t.configEditIdleOff : value;
}

export function ConfigurationEditor({t}: {t: Copy}) {
  const [review, setReview] = useState<ConfigurationReview | null>(null);
  const [draft, setDraft] = useState<EditableValues | null>(null);
  const [idleEnabled, setIdleEnabled] = useState(true);
  const [preview, setPreview] = useState<{revision: string; fingerprint: string; changes: Partial<EditableValues>} | null>(null);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirmWrite, setConfirmWrite] = useState(false);
  const [confirmIdleOff, setConfirmIdleOff] = useState(false);
  const [confirmRestore, setConfirmRestore] = useState(false);
  const [restoreIdleAck, setRestoreIdleAck] = useState<"unknown" | "required" | "confirmed">("unknown");
  const [restart, setRestart] = useState(false);
  const pending = useRef<AbortController | null>(null);
  useEffect(() => () => pending.current?.abort(), []);

  async function run<T>(path: string, body: URLSearchParams | null, parse: (value: unknown) => T): Promise<T> {
    const headers = adminHeaders();
    if (!headers["X-DC24H-Admin-Grant"]) throw new Error("configEditAuth");
    const mutation = path === paths.write || path === paths.restore;
    const unavailable = () => { throw new Error(mutation ? "configEditUnknown" : "configEditUnavailable"); };
    pending.current?.abort();
    const controller = new AbortController();
    pending.current = controller;
    const timer = setTimeout(() => controller.abort(), 15000);
    try {
      const response = await fetch(path, {
        method: body ? "POST" : "GET", body: body ?? undefined, signal: controller.signal,
        cache: "no-store", credentials: "same-origin", redirect: "error",
        headers: {...headers, ...(body ? {"Content-Type": "application/x-www-form-urlencoded", "X-DC24H-Admin": "1"} : {})},
      }).catch(unavailable);
      if (!response.ok) throw new Error(await failure(response, mutation));
      return await response.json().then(parse).catch(unavailable);
    } finally {
      clearTimeout(timer);
      if (pending.current === controller) pending.current = null;
    }
  }

  function clearPreview() {
    setPreview(null); setConfirmWrite(false); setConfirmIdleOff(false);
  }

  function failed(error: unknown) {
    const key = error instanceof Error ? error.message : "";
    const known: Notice[] = ["configEditAuth", "configEditStale", "configEditRejected", "configEditUnknown",
      "configEditIdleOwner", "configEditIdleConfirmation", "configEditBusy"];
    const next = known.includes(key as Notice) ? key as Notice : "configEditUnavailable";
    setNotice(next);
    if (next === "configEditBusy") return;
    if (next === "configEditStale" || next === "configEditUnknown" || next === "configEditAuth") {
      setReview(null); setDraft(null);
    }
    clearPreview();
  }

  async function load() {
    if (busy) return;
    setBusy(true); setNotice(null); clearPreview(); setConfirmRestore(false); setRestoreIdleAck("unknown");
    try {
      const value = await run(paths.review, null, parseConfigurationReview);
      const enabled = value.saved.network_idle_timeout !== "0";
      setReview(value); setIdleEnabled(enabled);
      setDraft({...value.saved, network_idle_timeout: enabled ? value.saved.network_idle_timeout : defaultIdleDuration});
    } catch (error) { failed(error); }
    finally { setBusy(false); }
  }

  function edit(key: EditableSetting, value: string) {
    if (!draft) return;
    setDraft({...draft, [key]: value});
    clearPreview(); setNotice(null);
  }

  function proposed() {
    if (!review || !draft || (idleEnabled && draft.network_idle_timeout === "0")) throw new Error("configEditInvalid");
    return configurationChanges(review.saved, idleEnabled ? draft : {...draft, network_idle_timeout: "0"});
  }

  async function validate() {
    if (busy || !review || !draft) return;
    let changes: Partial<EditableValues>;
    try {
      changes = proposed();
      if (!Object.keys(changes).length) { setNotice("configEditNoChanges"); return; }
    } catch { setNotice("configEditInvalid"); return; }
    setBusy(true); setNotice(null); clearPreview();
    try {
      const validation = await run(paths.review, configurationForm(review.revision, changes), parseConfigurationValidation);
      if (!validation.valid) { setNotice("configEditRejected"); return; }
      setPreview({revision: review.revision, fingerprint: JSON.stringify(changes), changes});
      setNotice("configEditValidated");
    } catch (error) { failed(error); }
    finally { setBusy(false); }
  }

  async function write() {
    if (busy || !review || !draft || !preview || !confirmWrite || review.revision !== preview.revision) return;
    let changes: Partial<EditableValues>;
    try { changes = proposed(); }
    catch { setNotice("configEditInvalid"); return; }
    if (JSON.stringify(changes) !== preview.fingerprint) return;
    const disablesIdle = changes.network_idle_timeout === "0";
    if (disablesIdle && (!review.can_disable_idle_timeout || !confirmIdleOff)) return;
    setBusy(true); setNotice(null);
    try {
      const body = configurationForm(review.revision, changes);
      if (disablesIdle) body.set("confirm_idle_off", "1");
      const result = await run(paths.write, body, parseConfigurationWrite);
      const saved = {...review.saved, ...changes};
      setReview({...review, revision: result.revision, saved,
        matches_active: EDITABLE_SETTINGS.every(key => saved[key] === review.active[key])});
      clearPreview(); setConfirmRestore(false); setRestoreIdleAck("unknown");
      setRestart(true); setNotice("configEditSaved");
    } catch (error) { failed(error); }
    finally { setBusy(false); }
  }

  async function restore() {
    if (busy || !review || !confirmRestore || restoreIdleAck === "required") return;
    setBusy(true); setNotice(null); clearPreview();
    try {
      const body = new URLSearchParams({revision: review.revision});
      if (restoreIdleAck === "confirmed") body.set("confirm_idle_off", "1");
      await run(paths.restore, body, parseConfigurationWrite);
      setConfirmRestore(false); setRestoreIdleAck("unknown");
      setReview(null); setDraft(null); setRestart(true); setNotice("configEditRestored");
    } catch (error) {
      if (error instanceof Error && error.message === "configEditIdleConfirmation" && review.can_disable_idle_timeout) {
        setRestoreIdleAck("required"); setNotice("configEditIdleConfirmation");
      } else {
        if (!(error instanceof Error && error.message === "configEditBusy")) {
          setConfirmRestore(false); setRestoreIdleAck("unknown");
        }
        failed(error);
      }
    }
    finally { setBusy(false); }
  }

  return <section className="card configuration-editor" data-testid="configuration-editor" aria-label={t.configEditTitle}>
    <div className="card-heading"><div><h2>{t.configEditTitle}</h2><p>{t.configEditIntro}</p></div></div>
    <p className="configuration-alert" role="note">{t.configEditLocal}</p>
    <div className="accounts-buttons"><button type="button" disabled={busy} onClick={() => void load()}>{t.configEditLoad}</button></div>
    {!review && <p className="configuration-footnote">{t.configEditAccess}</p>}
    {review && draft && <>
      <p>{t.configEditSavedScope} <strong>{review.matches_active ? t.configEditUnchanged : t.configEditDifferent}</strong></p>
      <div className="configuration-edit-grid">
        {EDITABLE_SETTINGS.map(key => {
          const idle = key === "network_idle_timeout";
          return <div className="configuration-edit-field" key={key}>
            {idle && <label className="configuration-confirm">
              <input type="checkbox" role="switch" checked={idleEnabled} aria-describedby="configuration-idle-details"
                disabled={busy || (!review.can_disable_idle_timeout && review.saved.network_idle_timeout !== "0")}
                onChange={event => {setIdleEnabled(event.target.checked); clearPreview(); setNotice(null);}}/>
              {t.configEditIdleToggle} <span aria-hidden="true">({idleEnabled ? t.configEditIdleOn : t.configEditIdleOff})</span>
            </label>}
            <label className="configuration-edit-field">
              <span>{label(key,t)}</span>
              {key === "logging_level" || key === "general_language" ?
                <select data-testid={`config-input-${key}`} value={draft[key]} disabled={busy} onChange={event => edit(key,event.target.value)}>
                  {(key === "logging_level" ? ["info","warning","error","off"] : ["us","pl"]).map(value =>
                    <option key={value} value={value}>{value}</option>)}
                </select> :
                <input data-testid={`config-input-${key}`} type="text" inputMode="numeric" autoComplete="off" maxLength={5} value={draft[key]}
                  disabled={busy || (idle && !idleEnabled)} aria-describedby={idle ? "configuration-idle-range" : undefined}
                  aria-invalid={(!idle || idleEnabled) && (!validSetting(key,draft[key]) || (idle && draft[key] === "0"))}
                  onChange={event => edit(key,event.target.value)}/>}
            </label>
            <small>{t.configEditCurrent}: <code>{settingValue(key,review.saved[key],t)}</code> · {t.configEditMaintenance}: <code>{settingValue(key,review.active[key],t)}</code></small>
            {idle && <>
              <small id="configuration-idle-range">{t.configEditIdleRange}</small>
              <small id="configuration-idle-details">{t.configEditIdleDetails}</small>
              {!review.can_disable_idle_timeout && <small>{t.configEditIdleOwner}</small>}
            </>}
          </div>;
        })}
      </div>
      <div className="accounts-buttons"><button type="button" disabled={busy} onClick={() => void validate()}>{t.configEditValidate}</button></div>
      {preview && <div className="configuration-preview" data-testid="configuration-preview">
        <h3>{t.configEditPreview}</h3>
        <table><thead><tr><th>{t.configEditSetting}</th><th>{t.configEditCurrent}</th><th>{t.configEditProposed}</th></tr></thead>
          <tbody>{EDITABLE_SETTINGS.map(key => {
            const proposedValue = preview.changes[key];
            if (proposedValue === undefined) return null;
            return <tr key={key}><th scope="row">{label(key,t)}</th><td>{settingValue(key,review.saved[key],t)}</td>
              <td>{settingValue(key,proposedValue,t)}</td></tr>;
          })}</tbody></table>
        <label className="configuration-confirm"><input type="checkbox" checked={confirmWrite} disabled={busy}
          onChange={event => setConfirmWrite(event.target.checked)}/>{t.configEditConfirm}</label>
        {preview.changes.network_idle_timeout === "0" && <label className="configuration-confirm configuration-alert">
          <input type="checkbox" checked={confirmIdleOff} disabled={busy} onChange={event => setConfirmIdleOff(event.target.checked)}/>
          {t.configEditIdleRisk}
        </label>}
        <button type="button" disabled={busy || !confirmWrite || (preview.changes.network_idle_timeout === "0" &&
          (!review.can_disable_idle_timeout || !confirmIdleOff))} onClick={() => void write()}>{t.configEditWrite}</button>
      </div>}
      <div className="configuration-restore">
        <h3>{t.configEditRestore}</h3><p>{t.configEditRestoreNote}</p>
        <label className="configuration-confirm"><input type="checkbox" checked={confirmRestore} disabled={busy}
          onChange={event => {
            setConfirmRestore(event.target.checked);
            if (!event.target.checked && restoreIdleAck === "confirmed") setRestoreIdleAck("required");
          }}/>{t.configEditRestoreConfirm}</label>
        {restoreIdleAck !== "unknown" && <label className="configuration-confirm configuration-alert">
          <input type="checkbox" checked={restoreIdleAck === "confirmed"} disabled={busy || !confirmRestore}
            onChange={event => setRestoreIdleAck(event.target.checked ? "confirmed" : "required")}/>{t.configEditIdleRisk}
        </label>}
        <button type="button" disabled={busy || !confirmRestore || restoreIdleAck === "required"}
          onClick={() => void restore()}>{t.configEditRestoreAction}</button>
      </div>
    </>}
    {notice && <p role="status" data-testid="configuration-editor-status">{t[notice]}</p>}
    {restart && <p role="alert" className="configuration-alert">{t.configEditRestart}</p>}
  </section>;
}
