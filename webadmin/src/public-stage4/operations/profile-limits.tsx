import { Fragment, useState } from "react";
import type { FormEvent } from "react";
import type { PublicAdminResult } from "../../../server/public-admin.ts";
import { admissionNotice, isLimitScope, isShareBytes, isUserLimitCount, LIMIT_SCOPES, previewUserLimit } from "../../lib/user-limits.ts";
import type {
  LimitScope, ShareLimits, UserCapacityUsage, UserLimitConfiguration, UserLimitOverrides, UserLimits,
} from "../../lib/user-limits.ts";
import { duration } from "../../lib/status.ts";
import { Notice, formatter, local, locale, t, useAdmin, useOperation } from "./shared.tsx";

function LimitScopeSelect({ scope, change, disabled }: { scope: LimitScope; change: (scope: LimitScope) => void; disabled: boolean }) {
  return <label>{local("Scope", "Zakres")}<select value={scope} disabled={disabled} onChange={event => {
    const selected = event.currentTarget.value;
    if (isLimitScope(selected)) change(selected);
  }}>
    {LIMIT_SCOPES.map(key => <option key={key} value={key}>{key === "global" ?
      local("Global", "Globalny") : t[`role_${key}`]}</option>)}
  </select></label>;
}

export function ShareLimitsPanel({ csrf, limits, editable, onSaved }: {
  csrf: string; limits: ShareLimits; editable: boolean; onSaved: (limits: ShareLimits) => void;
}) {
  const request = useAdmin(csrf);
  const work = useOperation();
  const [scope, setScope] = useState<LimitScope>("global");
  const range = limits[scope];

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const minimum = form.elements.namedItem("min_share") as HTMLInputElement;
    const maximum = form.elements.namedItem("max_share") as HTMLInputElement;
    for (const field of [minimum, maximum]) {
      if (!isShareBytes(field.value)) {
        field.setCustomValidity(local("Enter a whole number from 0 to 9223372036854775807.",
          "Podaj liczbę całkowitą od 0 do 9223372036854775807."));
        field.reportValidity();
        return;
      }
    }
    const data = { scope, min_share: minimum.value, max_share: maximum.value };
    void work.run(signal => request("hub.share.set", data, signal), saved => onSaved(saved.limits), true);
  }

  return <section aria-label={local("Share limits", "Limity udziału")}>
    <h3>{local("Share limits", "Limity udziału")}</h3>
    <p>{local("Global limits apply to all roles. Enter 0 to disable a bound.",
      "Limity globalne obowiązują wszystkie rangi. Wpisz 0, aby wyłączyć daną granicę.")}</p>
    <Notice {...work}/>
    <LimitScopeSelect scope={scope} change={setScope} disabled={work.busy}/>
    <form key={JSON.stringify([scope, range.min_share, range.max_share])} onSubmit={save}>
      <fieldset disabled={work.busy || !editable}>
        {([ ["min_share", local("Minimum share (bytes)", "Minimalny udział (bajty)")],
            ["max_share", local("Maximum share (bytes)", "Maksymalny udział (bajty)")] ] as const).map(([field, label]) =>
          <label key={field}>{label}<input name={field} required inputMode="numeric" maxLength={19}
            defaultValue={range[field]} onInput={event => event.currentTarget.setCustomValidity("")}/></label>)}
        {editable && <button type="submit">{local("Save share limits", "Zapisz limity udziału")}</button>}
      </fieldset>
    </form>
  </section>;
}

export function UserLimitsPanel({ csrf, limits, overrides, configuration, capacity, waiting, editable, onSaved }: {
  csrf: string; limits: UserLimits; overrides?: UserLimitOverrides; capacity?: UserCapacityUsage;
  configuration?: UserLimitConfiguration; waiting: boolean; editable: boolean;
  onSaved: (saved: PublicAdminResult<"hub.users.set">) => void;
}) {
  const request = useAdmin(csrf);
  const work = useOperation();
  const [scope, setScope] = useState<LimitScope>("global");
  const [draft, setDraft] = useState<{ value: string; expectedOverride?: string }>();
  const title = local("User count limits", "Limity liczby użytkowników");
  const slots = scope === "global" ? capacity?.global : capacity?.roles[scope];
  const override = overrides?.[scope];
  const selected = String(override ?? limits[scope]);
  const maximum = draft?.value ?? selected;
  const observedOverride = configuration && overrides ? String(override ?? "default") : undefined;
  const validMaximum = isUserLimitCount(maximum) && (scope !== "global" || Number(maximum) > 0);
  const preview = validMaximum && maximum !== selected && capacity && configuration
    ? previewUserLimit(scope, Number(maximum), limits, configuration, capacity)
    : undefined;
  const restored = override !== undefined && capacity && configuration
    ? previewUserLimit(scope, configuration.defaults[scope], limits, configuration, capacity)
    : undefined;
  const ceiling = {
    sessions: local("The session capacity sets this ceiling.", "Pułap wynika z limitu sesji."),
    cli: local("The startup option sets this ceiling.", "Pułap wynika z opcji uruchomienia."),
    global: local("The shared user capacity sets this ceiling.", "Pułap wynika ze wspólnego limitu użytkowników."),
  };
  const denials = capacity?.denials;
  const pressure = capacity?.pressure;
  const output = capacity?.output;
  const negotiation = capacity?.negotiation;
  const transports = capacity?.transports;
  const pending = negotiation?.pending_logins;
  const tls = negotiation?.tls_handshakes;
  const admission = scope === "global" ? capacity?.admission : undefined;
  const listenerNotice = scope === "global" && capacity ? admissionNotice(capacity, t) : undefined;
  let capacityNotice: string | undefined;
  if (scope === "global" && capacity?.sessions.available === 0) {
    capacityNotice = local("The full session pool blocks new connections, including Pinger.",
      "Pełna pula sesji blokuje nowe połączenia, w tym połączenia Pinger.");
  } else if (scope === "global" && pending?.available === 0) {
    capacityNotice = local("The pending login limit blocks new ADC and ADCS connections.",
      "Limit oczekujących logowań blokuje nowe połączenia ADC i ADCS.");
  } else if (capacity?.global.available === 0) {
    capacityNotice = local("The shared user limit is full.", "Wspólna pula użytkowników jest pełna.");
  } else if (scope === "global" && tls?.available === 0) {
    capacityNotice = local("The TLS handshake limit blocks new ADCS connections.",
      "Limit negocjacji TLS blokuje nowe połączenia ADCS.");
  } else if (slots?.available === 0) {
    capacityNotice = local("The selected role limit is full.", "Pula wybranej rangi jest pełna.");
  }
  const denialRows = denials && (scope === "global" ? [
    [local("Connection limit", "Limit połączeń"), denials.connections],
    [local("Session limit", "Limit sesji"), denials.sessions],
    ...(denials.pending_logins ? [[local("Pending login limit", "Limit oczekujących logowań"), denials.pending_logins] as const] : []),
    ...(tls && denials.tls_handshakes ? [[local("TLS handshake limit", "Limit negocjacji TLS"), denials.tls_handshakes] as const] : []),
    [local("Global user limit", "Globalny limit użytkowników"), denials.global],
    [local("Role changes", "Zmiany rangi"), denials.role_changes],
    ...(denials.welcome_output ? [[local("Welcome output queue", "Kolejka listy powitalnej"), denials.welcome_output] as const] : []),
  ] as const : [[local("Role limit", "Limit rangi"), denials.roles[scope]]] as const);

  function write(maximum: string, expectedOverride?: string) {
    void work.run(signal => request("hub.users.set", {
      scope, max_users: maximum, ...(expectedOverride === undefined ? {} : { expected_override: expectedOverride }),
    }, signal), saved => {
      setDraft(undefined);
      onSaved(saved);
    }, true);
  }

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const input = form.elements.namedItem("max_users") as HTMLInputElement;
    if (!validMaximum) {
      input.setCustomValidity(local("Enter 1 to 65535 globally or 0 to 65535 for a role.",
        "Podaj od 1 do 65535 dla limitu globalnego lub od 0 do 65535 dla rangi."));
      input.reportValidity();
      return;
    }
    write(maximum, draft ? draft.expectedOverride : observedOverride);
  }

  return <section aria-label={title}>
    <h3>{title}</h3>
    <Notice {...work}/>
    {waiting && <p className="api-note" aria-live="polite">{local("Waiting for the hub to apply the saved limit.",
      "Zapisany limit czeka na zastosowanie.")}</p>}
    <LimitScopeSelect scope={scope} change={value => { setScope(value); setDraft(undefined); }} disabled={work.busy}/>
    {slots && <>
      <p className="api-note">{local("Capacity at last refresh", "Pojemność z ostatniego odczytu")}</p>
      <dl className="tls-details">
        <dt>{local("Effective limit", "Efektywny limit")}</dt><dd>{formatter.format(slots.maximum)}</dd>
        <dt>{local("Occupied user slots", "Zajęte miejsca")}</dt><dd>{formatter.format(slots.reserved)}</dd>
        <dt>{local("Available user slots", "Wolne miejsca")}</dt><dd>{formatter.format(slots.available)}</dd>
        {scope === "global" && capacity && <>
          <dt>{local("Sessions in use", "Zajęte sesje")}</dt>
          <dd>{formatter.format(capacity.sessions.reserved)} / {formatter.format(capacity.sessions.maximum)}</dd>
        </>}
        {scope === "global" && transports && <>
          <dt>{local("Sessions by transport", "Sesje według transportu")}</dt>
          <dd>ADC {formatter.format(transports.adc)} · ADCS {formatter.format(transports.adcs)}</dd>
        </>}
        {scope === "global" && pending && <>
          <dt>{local("Pending logins", "Oczekujące logowania")}</dt>
          <dd>{formatter.format(pending.reserved)} / {formatter.format(pending.maximum)}</dd>
        </>}
        {scope === "global" && tls && <>
          <dt>{local("TLS handshakes", "Negocjacje TLS")}</dt>
          <dd>{formatter.format(tls.reserved)} / {formatter.format(tls.maximum)}</dd>
        </>}
        {admission && <>
          {admission.descriptor_limit !== undefined && <>
            <dt>{t.capacityDescriptorLimit}</dt>
            <dd>{formatter.format(BigInt(admission.descriptor_limit))}</dd>
          </>}
          <dt>{t.capacityDescriptorPauses}</dt><dd>{formatter.format(BigInt(admission.descriptor_pauses))}</dd>
          <dt>{t.capacityResourcePauses}</dt><dd>{formatter.format(BigInt(admission.resource_pauses))}</dd>
        </>}
        {scope === "global" && pressure && <>
          <dt>{local("Time at user occupancy ≥", "Czas przy zajętości puli użytkowników ≥")} {pressure.threshold_percent}%</dt>
          <dd>{duration(pressure.global_seconds, locale)}</dd>
          <dt>{local("Time at session occupancy ≥", "Czas przy zajętości puli sesji ≥")} {pressure.threshold_percent}%</dt>
          <dd>{duration(pressure.sessions_seconds, locale)}</dd>
        </>}
        {scope === "global" && output && <>
          <dt>{local("Output limit per session", "Budżet kolejki na sesję")}</dt>
          <dd>{formatter.format(output.per_client_bytes)} B</dd>
        </>}
      </dl>
      {listenerNotice && <p className="api-note">{listenerNotice}</p>}
      {capacityNotice && <p className="api-note">{capacityNotice}</p>}
    </>}
    {denialRows && <>
      <p className="api-note">{local("Capacity denials (last minute / since startup)",
        "Odmowy z powodu limitów (ostatnia minuta / od uruchomienia)")}</p>
      <dl className="tls-details">
        {denialRows.map(([label, count]) => <Fragment key={label}>
          <dt>{label}</dt>
          <dd>{formatter.format(BigInt(count.last_minute))} / {formatter.format(BigInt(count.total))}</dd>
        </Fragment>)}
      </dl>
    </>}
    {override !== undefined && override !== limits[scope] && <p className="api-note">{local(
      `The startup option limits this setting to ${limits[scope]}.`,
      `Opcja uruchomienia ogranicza to ustawienie do ${limits[scope]}.`,
    )}</p>}
    <form key={scope} onSubmit={save}>
      <fieldset disabled={work.busy || !editable}>
        <label>{local("Maximum users", "Maksymalna liczba użytkowników")}<input name="max_users" required inputMode="numeric"
          maxLength={5} value={maximum} onChange={event => {
            const input = event.currentTarget;
            input.setCustomValidity("");
            const value = input.value;
            setDraft(current => ({ value, expectedOverride: current ? current.expectedOverride : observedOverride }));
          }}/></label>
        {editable && scope !== "global" && <p className="api-note">{local("Enter 0 to disable this role's additional cap.",
          "Wpisz 0, aby wyłączyć dodatkowy limit tej rangi.")}</p>}
        {preview && <p className="api-note">
          {local("Effective limit after saving", "Efektywny limit po zapisie")} <strong>{formatter.format(preview.maximum)}</strong>.
          {" "}{local("Free slots at current occupancy", "Wolne miejsca przy tej zajętości")} <strong>{formatter.format(preview.available)}</strong>.
          {preview.ceiling && <> {ceiling[preview.ceiling]}</>}
          {preview.belowReservations && <> {local("Occupied slots stay reserved until sessions end.",
            "Zajęte miejsca zwolnią się po zakończeniu sesji.")}</>}
        </p>}
        {editable && restored && <p className="api-note">
          {local("Effective limit after restoring the configuration", "Efektywny limit po przywróceniu konfiguracji")}{" "}
          <strong>{formatter.format(restored.maximum)}</strong>.
        </p>}
        {editable && <div className="api-actions">
          <button type="submit">{local("Save user limits", "Zapisz limity użytkowników")}</button>
          {override !== undefined && <button type="button" onClick={() => write("default", observedOverride)}>
            {local("Restore configured limit", "Przywróć limit z konfiguracji")}
          </button>}
        </div>}
      </fieldset>
    </form>
  </section>;
}
