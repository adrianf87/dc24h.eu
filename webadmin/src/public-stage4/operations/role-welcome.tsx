import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { RefreshCw } from "lucide-react";
import { isRoleWelcomeText, isWelcomeRole, MAX_ROLE_WELCOME_BYTES } from "../../lib/role-welcome.ts";
import { ROLE_KEYS } from "../../lib/roles.ts";
import type { RoleKey } from "../../lib/roles.ts";
import type { PublicAdminResult } from "../../../server/public-admin.ts";
import { local, Notice, t, useAdmin, useOperation } from "./shared.tsx";

export function RoleWelcomeSettings({ csrf, enabled }: { csrf: string; enabled?: boolean }) {
  const request = useAdmin(csrf);
  const work = useOperation();
  const [role, setRole] = useState<RoleKey>("guest");
  const [settings, setSettings] = useState<PublicAdminResult<"hub.welcome.get"> | null>(null);
  const [message, setMessage] = useState("");
  const saved = settings?.role === role ? settings : null;
  const valid = isRoleWelcomeText(message);

  function apply(current: PublicAdminResult<"hub.welcome.get">) {
    if (current.role !== role) throw Error("Mismatched welcome role");
    setSettings(current);
    setMessage(current.message ?? "");
  }

  function load() {
    void work.run(signal => request("hub.welcome.get", { role }, signal), apply);
  }

  useEffect(load, [csrf, role]);

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!saved?.editable || !valid || message === (saved.message ?? "")) return;
    void work.run(signal => request("hub.welcome.set", { role, message, expected: saved.message ?? "" }, signal), apply, true);
  }

  return <section className="surface operation-card" aria-labelledby="role-welcome-heading">
    <div className="api-heading">
      <h3 id="role-welcome-heading">{local("Welcome by role", "Powitania według rangi")}</h3>
      <button type="button" disabled={work.busy} onClick={load}>
        <RefreshCw size={16} aria-hidden="true"/>{local("Refresh welcome", "Odśwież powitanie")}
      </button>
    </div>
    {enabled === false && <p>{local("The hub’s welcome messages are disabled in chat settings.",
      "Powitania są wyłączone w ustawieniach czatu huba.")}</p>}
    <form onSubmit={save}>
      <fieldset disabled={work.busy}>
        <label>{local("Welcome role", "Ranga powitania")}
          <select value={role} onChange={event => {
            const value = event.currentTarget.value;
            if (isWelcomeRole(value)) setRole(value);
          }}>
            {ROLE_KEYS.map(key => <option value={key} key={key}>{t[`role_${key}`]}</option>)}
          </select>
        </label>
        {saved && <>
          <label>{local("Welcome message", "Treść powitania")}
            <input type="text" value={message} readOnly={!saved.editable} aria-invalid={!valid}
              aria-describedby="role-welcome-help" onChange={event => setMessage(event.currentTarget.value)}/>
          </label>
          <p id="role-welcome-help">{valid
            ? local("Leave this field empty to use the hub’s general welcome.", "Puste pole przywraca ogólne powitanie huba.")
            : local(`Enter one line of text up to ${MAX_ROLE_WELCOME_BYTES} UTF-8 bytes.`,
              `Wpisz jeden wiersz tekstu o długości do ${MAX_ROLE_WELCOME_BYTES} bajtów UTF-8.`)}</p>
          {saved.editable && <button type="submit" disabled={!valid || message === (saved.message ?? "")}>
            {local("Save welcome", "Zapisz powitanie")}
          </button>}
        </>}
      </fieldset>
    </form>
    <Notice {...work}/>
  </section>;
}
