import { Fragment, useEffect, useState } from "react";
import type { FormEvent } from "react";
import { RefreshCw } from "lucide-react";
import type { PublicAdminResult } from "../../../server/public-admin.ts";
import {
  isBotNickname, isHubDescription, isHubName, isHubProfileField, MAX_BOT_NICKNAME_BYTES,
  MAX_HUB_NAME_BYTES, MAX_HUB_PROFILE_FIELD_BYTES,
} from "../../lib/hub-name.ts";
import { admissionNotice, isLimitScope, isShareBytes, isUserLimitCount, LIMIT_SCOPES, previewUserLimit } from "../../lib/user-limits.ts";
import type {
  LimitScope, ShareLimits, UserCapacityUsage, UserLimitConfiguration, UserLimitOverrides, UserLimits,
} from "../../lib/user-limits.ts";
import { duration, parseSnapshot } from "../../lib/status.ts";
import { useHubSnapshot } from "./live.tsx";
import { Notice, RecordStatus, api, formatter, labels, local, locale, t, useAdmin, useOperation } from "./shared.tsx";

function LimitScopeSelect({ scope, change, disabled }: { scope: LimitScope; change: (scope: LimitScope) => void; disabled: boolean }) {
  return <label>{local("Scope", "Zakres")}<select value={scope} disabled={disabled} onChange={event => {
    const selected = event.currentTarget.value;
    if (isLimitScope(selected)) change(selected);
  }}>
    {LIMIT_SCOPES.map(key => <option key={key} value={key}>{key === "global" ?
      local("Global", "Globalny") : t[`role_${key}`]}</option>)}
  </select></label>;
}

function ShareLimitsPanel({ csrf, limits, editable, onSaved }: {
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

function UserLimitsPanel({ csrf, limits, overrides, configuration, capacity, waiting, editable, onSaved }: {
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

export function HubProfilePanel({ csrf }: { csrf: string }) {
  const request = useAdmin(csrf);
  const work = useHubSnapshot();
  const { setSnapshot } = work;
  const server = work.snapshot?.server;
  const storedRevision = server?.user_limit_revision;
  const appliedRevision = work.snapshot?.user_capacity?.applied_revision;
  const waitingForLimit = storedRevision !== undefined && appliedRevision !== undefined && storedRevision !== appliedRevision;
  const sendUserInfoLabel = local("Send connection details after login", "Wysyłaj użytkownikowi dane po zalogowaniu");

  useEffect(() => {
    if (!waitingForLimit) return;
    const controller = new AbortController();
    let remaining = 3;
    let timer: number;
    async function check() {
      try {
        const status = parseSnapshot(await api<unknown>("hub/status", controller.signal, undefined, undefined, true));
        if (controller.signal.aborted) return;
        const { user_limit_revision, user_limit_overrides, user_limit_configuration, user_limits } = status.server;
        setSnapshot(current => current && current.server.user_limit_revision === storedRevision ? {
          ...current, user_capacity: status.user_capacity,
          server: { ...current.server, user_limit_revision, user_limit_overrides, user_limit_configuration, user_limits },
        } : current);
        if (user_limit_revision === status.user_capacity?.applied_revision) return;
      } catch {
        // A manual refresh is still available if the hub is busy.
      }
      if (!controller.signal.aborted && --remaining > 0) timer = window.setTimeout(check, 500);
    }
    timer = window.setTimeout(check, 500);
    return () => { controller.abort(); window.clearTimeout(timer); };
  }, [setSnapshot, storedRevision, waitingForLimit]);

  function saveProfile(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const input = form.elements.namedItem("hub_name") as HTMLInputElement;
    if (!isHubName(input.value)) {
      input.setCustomValidity(local("Enter a name of up to 64 UTF-8 bytes in ADC-compatible NFC.",
        "Podaj nazwę do 64 bajtów UTF-8 w formie NFC zgodnej z ADC."));
      input.reportValidity();
      return;
    }
    const data = { name: input.value };
    const description = form.elements.namedItem("description") as HTMLInputElement | null;
    const topic = form.elements.namedItem("topic") as HTMLInputElement | null;
    const botNickname = form.elements.namedItem("bot_nickname") as HTMLInputElement | null;
    const botDescription = form.elements.namedItem("bot_description") as HTMLInputElement | null;
    const sendUserInfo = form.elements.namedItem("send_user_info") as HTMLInputElement | null;
    if (botNickname && !isBotNickname(botNickname.value)) {
      botNickname.setCustomValidity(local("Enter a nickname without spaces, up to 256 UTF-8 bytes in ADC-compatible NFC.",
        "Podaj nick bez spacji, do 256 bajtów UTF-8 w formie NFC zgodnej z ADC."));
      botNickname.reportValidity();
      return;
    }
    for (const [field, valid] of [[description, isHubDescription], [topic, isHubProfileField], [botDescription, isHubDescription]] as const) {
      if (field && !valid(field.value)) {
        field.setCustomValidity(local("Enter one line of ADC-compatible NFC text, up to 256 UTF-8 bytes.",
          "Wpisz jeden wiersz tekstu w formie NFC zgodnej z ADC, do 256 bajtów UTF-8."));
        field.reportValidity();
        return;
      }
    }
    if (description && topic) {
      const notice = sendUserInfo ? (sendUserInfo.checked ? 1 : 0) : undefined;
      const profile = { ...data, description: description.value, topic: topic.value,
        ...(botNickname && botDescription ? { bot_nickname: botNickname.value, bot_description: botDescription.value } : {}),
        ...(notice === undefined || notice === server?.hub_send_user_info ? {} : { send_user_info: String(notice) }) };
      void work.run(signal => request("hub.profile.set", profile, signal), saved =>
        work.setSnapshot(current => current && { ...current, server: { ...current.server,
          hub_name: saved.name, hub_description: saved.description, hub_topic: saved.topic,
          ...(saved.bot_nickname === undefined ? {} : { bot_nickname: saved.bot_nickname, bot_description: saved.bot_description }),
          ...(saved.send_user_info === undefined ? {} : { hub_send_user_info: saved.send_user_info }),
          hub_name_editable: saved.editable, hub_profile_editable: saved.editable } }), true);
      return;
    }
    void work.run(signal => request("hub.name.set", data, signal), ({ name, editable }) =>
      work.setSnapshot(current => current && { ...current, server: { ...current.server, hub_name: name, hub_name_editable: editable } }), true);
  }

  return <section className="surface operation-card hub-profile">
    <div className="api-heading">
      <h2>{local("Public hub information", "Publiczne dane huba")}</h2>
      <button type="button" disabled={work.busy} onClick={work.refresh}><RefreshCw size={16} aria-hidden="true"/>{labels.refresh}</button>
    </div>
    <Notice {...work}/>
    {server && !server.hub_profile_editable &&
      (!server.hub_name_editable || server.hub_description !== undefined || server.hub_topic !== undefined) &&
      <dl className="tls-details">
        {!server.hub_name_editable && <><dt>{t.hubDisplayName}</dt><dd>{server.hub_name ?? "—"}</dd></>}
        {server.hub_description !== undefined && <><dt>{local("Hub description", "Opis huba")}</dt>
          <dd>{server.hub_description || "—"}</dd></>}
        {server.hub_topic !== undefined && <><dt>{local("Hub topic", "Temat huba")}</dt>
          <dd>{server.hub_topic || "—"}</dd></>}
        {server.bot_nickname !== undefined && <>
          <dt>{local("Bot nickname", "Nick bota")}</dt><dd>{server.bot_nickname}</dd>
          <dt>{local("Bot description", "Opis bota")}</dt><dd>{server.bot_description || "—"}</dd>
        </>}
        {server.hub_send_user_info !== undefined && <>
          <dt>{sendUserInfoLabel}</dt><dd>{server.hub_send_user_info === 1 ? t.enabled : t.disabled}</dd>
        </>}
      </dl>}
    {server?.hub_name_editable && <form onSubmit={saveProfile}
      key={JSON.stringify([server.hub_name, server.hub_description, server.hub_topic, server.bot_nickname,
        server.bot_description, server.hub_send_user_info])}>
      <fieldset disabled={work.busy}>
        <label>{local("New hub name", "Nowa nazwa huba")}
          <input name="hub_name" required defaultValue={server.hub_name} maxLength={MAX_HUB_NAME_BYTES}
            onInput={event => event.currentTarget.setCustomValidity("")}/>
        </label>
        {server.hub_profile_editable && <>
          <label>{local("Edit hub description", "Edytuj opis huba")}<input name="description"
            defaultValue={server.hub_description} maxLength={MAX_HUB_PROFILE_FIELD_BYTES}
            onInput={event => event.currentTarget.setCustomValidity("")}/></label>
          <label>{local("Edit hub topic", "Edytuj temat huba")}<input name="topic"
            defaultValue={server.hub_topic} maxLength={MAX_HUB_PROFILE_FIELD_BYTES}
            onInput={event => event.currentTarget.setCustomValidity("")}/></label>
          {server.bot_nickname !== undefined && <>
            <label>{local("Bot nickname", "Nick bota")}<input name="bot_nickname" required
              defaultValue={server.bot_nickname} maxLength={MAX_BOT_NICKNAME_BYTES}
              onInput={event => event.currentTarget.setCustomValidity("")}/></label>
            <label>{local("Bot description", "Opis bota")}<input name="bot_description"
              defaultValue={server.bot_description} maxLength={MAX_HUB_PROFILE_FIELD_BYTES}
              onInput={event => event.currentTarget.setCustomValidity("")}/></label>
          </>}
          {server.hub_send_user_info !== undefined && <label className="api-confirm">
            <input name="send_user_info" type="checkbox" defaultChecked={server.hub_send_user_info === 1}/>
            {sendUserInfoLabel}
          </label>}
        </>}
        <button type="submit">{server.hub_profile_editable ?
          local("Save hub profile", "Zapisz profil huba") : local("Save hub name", "Zapisz nazwę huba")}</button>
      </fieldset>
    </form>}
    {server && !server.hub_name_editable && <RecordStatus tone="neutral">{t.readOnly}</RecordStatus>}
    {server?.hub_profile_editable && <HubLanguageSettings csrf={csrf}/>}
    {server?.share_limits && <ShareLimitsPanel csrf={csrf} limits={server.share_limits} editable={!!server.hub_profile_editable}
      onSaved={limits => work.setSnapshot(current => current && { ...current, server: { ...current.server, share_limits: limits } })}/>}
    {server?.user_limits && <UserLimitsPanel csrf={csrf} limits={server.user_limits} overrides={server.user_limit_overrides}
      configuration={server.user_limit_configuration}
      capacity={work.snapshot?.user_capacity} waiting={waitingForLimit} editable={!!server.hub_profile_editable}
      onSaved={saved => work.setSnapshot(current => current && { ...current, server: { ...current.server,
        user_limits: saved.limits, user_limit_overrides: saved.overrides,
        user_limit_configuration: saved.configuration ?? current.server.user_limit_configuration,
        user_limit_revision: saved.revision } })}/>}
  </section>;
}

function HubLanguageSettings({ csrf }: { csrf: string }) {
  const request = useAdmin(csrf);
  const work = useOperation();
  const [settings, setSettings] = useState<PublicAdminResult<"hub.language.get"> | null>(null);
  const [code, setCode] = useState("");
  const apply = (current: PublicAdminResult<"hub.language.get">) => {
    setSettings(current);
    setCode(current.code);
  };
  const load = () => { void work.run(signal => request("hub.language.get", {}, signal), apply); };
  useEffect(load, [csrf]);

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void work.run(signal => request("hub.language.set", { code }, signal), apply, true);
  }

  return <section className="surface operation-card" aria-labelledby="hub-language-heading">
    <div className="api-heading">
      <h3 id="hub-language-heading">{local("Hub language", "Język huba")}</h3>
      <button type="button" disabled={work.busy} onClick={load}>
        <RefreshCw size={16} aria-hidden="true"/>{local("Refresh languages", "Odśwież języki")}
      </button>
    </div>
    <Notice {...work}/>
    {settings && <form onSubmit={save}>
      <fieldset disabled={work.busy || !settings.editable}>
        <label>{local("Message language", "Język komunikatów")}
          <select value={code} onChange={event => setCode(event.currentTarget.value)}>
            {settings.available.map(value => <option value={value} key={value}>
              {value === "us" ? "English (US) · us" : value === "pl" ? "Polski · pl" : value}
            </option>)}
          </select>
        </label>
        {settings.editable && <button type="submit" disabled={code === settings.code}>
          {local("Save hub language", "Zapisz język huba")}
        </button>}
      </fieldset>
    </form>}
  </section>;
}
