import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { RefreshCw } from "lucide-react";
import type { PublicAdminResult } from "../../../server/public-admin.ts";
import {
  isBotNickname, isHubDescription, isHubName, isHubProfileField, MAX_BOT_NICKNAME_BYTES,
  MAX_HUB_NAME_BYTES, MAX_HUB_PROFILE_FIELD_BYTES,
} from "../../lib/hub-name.ts";
import { parseSnapshot } from "../../lib/status.ts";
import { useHubSnapshot } from "./live.tsx";
import { Notice, RecordStatus, api, labels, local, t, useAdmin, useOperation } from "./shared.tsx";
import { ShareLimitsPanel, UserLimitsPanel } from "./profile-limits.tsx";
import { RoleWelcomeSettings } from "./role-welcome.tsx";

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
    {server?.hub_role_welcome_editable && <RoleWelcomeSettings csrf={csrf}
      enabled={work.snapshot?.chat_configuration?.welcome_enabled}/>}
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
