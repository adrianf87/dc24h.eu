import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { RefreshCw } from "lucide-react";
import type { PublicAdminResult } from "../../../server/public-admin.ts";
import {
  isBotNickname, isHubName, isHubProfileField, MAX_HUB_NAME_BYTES, MAX_HUB_PROFILE_FIELD_BYTES,
} from "../../lib/hub-name.ts";
import { isLimitScope, isShareBytes, isUserLimitCount, LIMIT_SCOPES } from "../../lib/user-limits.ts";
import type { LimitScope, ShareLimits, UserCapacityUsage, UserLimitOverrides, UserLimits } from "../../lib/user-limits.ts";
import { useHubSnapshot } from "./live.tsx";
import { Notice, RecordStatus, formatter, labels, local, t, useAdmin, useOperation } from "./shared.tsx";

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

function UserLimitsPanel({ csrf, limits, overrides, capacity, editable, onSaved }: {
  csrf: string; limits: UserLimits; overrides?: UserLimitOverrides; capacity?: UserCapacityUsage;
  editable: boolean; onSaved: (saved: PublicAdminResult<"hub.users.set">) => void;
}) {
  const request = useAdmin(csrf);
  const work = useOperation();
  const [scope, setScope] = useState<LimitScope>("global");
  const title = local("User count limits", "Limity liczby użytkowników");
  const slots = scope === "global" ? capacity?.global : capacity?.roles[scope];
  const override = overrides?.[scope];

  function write(maximum: string) {
    void work.run(signal => request("hub.users.set", { scope, max_users: maximum }, signal), onSaved, true);
  }

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const maximum = form.elements.namedItem("max_users") as HTMLInputElement;
    if (!isUserLimitCount(maximum.value) || (scope === "global" && Number(maximum.value) === 0)) {
      maximum.setCustomValidity(local("Enter 1 to 65535 globally or 0 to 65535 for a role.",
        "Podaj od 1 do 65535 dla limitu globalnego lub od 0 do 65535 dla rangi."));
      maximum.reportValidity();
      return;
    }
    write(maximum.value);
  }

  return <section aria-label={title}>
    <h3>{title}</h3>
    <Notice {...work}/>
    <LimitScopeSelect scope={scope} change={setScope} disabled={work.busy}/>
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
      </dl>
    </>}
    {override !== undefined && override !== limits[scope] && <p className="api-note">{local(
      `The startup option limits this setting to ${limits[scope]}.`,
      `Opcja uruchomienia ogranicza to ustawienie do ${limits[scope]}.`,
    )}</p>}
    <form key={JSON.stringify([scope, limits[scope], override])} onSubmit={save}>
      <fieldset disabled={work.busy || !editable}>
        <label>{local("Maximum users", "Maksymalna liczba użytkowników")}<input name="max_users" required inputMode="numeric"
          maxLength={5} defaultValue={override ?? limits[scope]} onInput={event => event.currentTarget.setCustomValidity("")}/></label>
        {editable && scope !== "global" && <p className="api-note">{local("Enter 0 to disable this role's additional cap.",
          "Wpisz 0, aby wyłączyć dodatkowy limit tej rangi.")}</p>}
        {editable && <div className="api-actions">
          <button type="submit">{local("Save user limits", "Zapisz limity użytkowników")}</button>
          {override !== undefined && <button type="button" onClick={() => write("default")}>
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
  const server = work.snapshot?.server;
  const sendUserInfoLabel = local("Send connection details after login", "Wysyłaj użytkownikowi dane po zalogowaniu");

  function saveProfile(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const input = form.elements.namedItem("hub_name") as HTMLInputElement;
    if (!isHubName(input.value)) {
      input.setCustomValidity(local("Enter a name of at most 64 UTF-8 bytes.", "Podaj nazwę o długości do 64 bajtów UTF-8."));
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
      botNickname.setCustomValidity(local("Enter a nickname of at most 64 UTF-8 bytes without spaces.",
        "Podaj nick bez spacji o długości do 64 bajtów UTF-8."));
      botNickname.reportValidity();
      return;
    }
    for (const field of [description, topic, botDescription]) {
      if (field && !isHubProfileField(field.value)) {
        field.setCustomValidity(local("Enter at most 256 UTF-8 bytes on one line.", "Wpisz do 256 bajtów UTF-8 w jednym wierszu."));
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
              defaultValue={server.bot_nickname} maxLength={MAX_HUB_NAME_BYTES}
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
      capacity={work.snapshot?.user_capacity} editable={!!server.hub_profile_editable}
      onSaved={saved => work.setSnapshot(current => current && { ...current, server: { ...current.server,
        user_limits: saved.limits, user_limit_overrides: saved.overrides } })}/>}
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
