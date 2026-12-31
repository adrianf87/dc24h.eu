import {useEffect, useRef, useState} from "react";
import {adminActor, adminHeaders} from "../lib/adminAccess";
import {auditTargetLabel, parseAudit} from "../lib/audit";
import type {AuditEvent} from "../lib/audit";
import {readAccountResponse} from "../lib/accounts";
import type {Copy} from "../languages/us";

type AuditNotice = "auditLoaded" | "auditUnavailable";

export function AuditLog({t, locale}:{t:Copy; locale:string}) {
  const [items, setItems] = useState<AuditEvent[]>([]);
  const [next, setNext] = useState<string | null>(null);
  const [cursor, setCursor] = useState("0");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<AuditNotice | null>(null);
  const [serviceOnly, setServiceOnly] = useState(false);
  const proof = useRef("");
  const actor = useRef("");
  const grantedActor = adminActor();
  const pending = useRef<AbortController | null>(null);
  const visibleItems = items.filter(event => !serviceOnly || event.target_kind === "service");
  useEffect(() => () => {
    proof.current = "";
    pending.current?.abort();
    pending.current = null;
  }, []);
  async function load(after: string) {
    if (!actor.current || !proof.current) { setNotice("auditUnavailable"); return; }
    pending.current?.abort();
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setNotice(null);
    const body = new URLSearchParams();
    body.set("actor_id", actor.current);
    body.set("proof", proof.current);
    body.set("after", after);
    const timer = setTimeout(() => controller.abort(), 15000);
    try {
      const response = await fetch("./admin-api/v1/audit", {
        method: "POST", cache: "no-store", credentials: "same-origin", redirect: "error", signal: controller.signal,
        headers: {"Content-Type": "application/x-www-form-urlencoded", "X-DC24H-Admin": "1", ...adminHeaders()}, body,
      });
      if (!response.ok) {
        void response.body?.cancel().catch(() => {});
        throw new Error("Audit request failed");
      }
      const result = parseAudit(await readAccountResponse(response), after);
      if (pending.current !== controller) return;
      controller.signal.throwIfAborted();
      if (after === "0" && result.next_after === null) proof.current = "";
      setItems(result.events);
      setNext(result.next_after);
      setCursor(after);
      setNotice("auditLoaded");
    } catch {
      if (pending.current === controller) {
        proof.current = "";
        setItems([]);
        setNext(null);
        setNotice("auditUnavailable");
      }
    } finally {
      body.forEach((_, key) => body.set(key, ""));
      clearTimeout(timer);
      if (pending.current === controller) {
        pending.current = null;
        setBusy(false);
      }
    }
  }
  function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const data = new FormData(event.currentTarget);
    actor.current = String(data.get("actor_id") ?? "");
    proof.current = String(data.get("proof") ?? "");
    event.currentTarget.reset();
    void load("0");
  }
  return <section className="card accounts-card" data-testid="audit">
    <div className="card-heading"><div><h2>{t.auditTitle}</h2><p>{t.auditNote}</p></div></div>
    <p className="accounts-maintenance">{t.auditMaintenance}</p>
    {notice && <p role="status">{t[notice]}</p>}
    <form onSubmit={submit}>
      <fieldset disabled={busy}>
        <legend>{t.auditShow}</legend>
        <label>{t.auditActor}<input name="actor_id" required pattern="[1-9][0-9]{0,18}" inputMode="numeric" autoComplete="off" defaultValue={grantedActor?.id ?? ""} readOnly={!!grantedActor} /></label>
        <label>{t.auditProof}<input name="proof" required type="password" maxLength={1024} autoComplete="off" /></label>
        <button className="button primary" type="submit">{busy ? t.accountsWorking : t.auditShow}</button>
      </fieldset>
    </form>
    <label className="configuration-confirm"><input type="checkbox" checked={serviceOnly} onChange={e => setServiceOnly(e.target.checked)}/>{t.auditServiceOnly}</label>
    <div className="accounts-table-wrap"><table><caption>{t.auditTable}</caption>
      <thead><tr><th>ID</th><th>{t.auditWhen}</th><th>{t.auditActorId}</th><th>{t.auditAction}</th><th>{t.auditTarget}</th><th>{t.auditOutcome}</th></tr></thead>
      <tbody>{visibleItems.length ? visibleItems.map(event => {
        const occurredAt = new Date(event.occurred_at * 1000);
        return <tr key={event.id}>
          <td>{event.id}</td>
          <td><time dateTime={occurredAt.toISOString()}>{occurredAt.toLocaleString(locale)}</time></td>
          <td>{event.actor_id}</td>
          <td><code>{event.action}</code></td><td>{t[auditTargetLabel[event.target_kind]]} {event.target_id}</td>
          <td>{event.outcome === "succeeded" ? t.auditSucceeded : event.outcome === "started" ? t.auditStarted : t.auditFailed}</td>
        </tr>;
      }) : <tr><td colSpan={6}>{t.auditEmpty}</td></tr>}</tbody>
    </table></div>
    <div className="accounts-buttons">
      <button disabled={busy || cursor === "0" || !proof.current} onClick={() => void load("0")}>{t.accountsFirst}</button>
      <button disabled={busy || !next || !proof.current} onClick={() => void load(next!)}>{t.accountsNext}</button>
    </div>
  </section>;
}
