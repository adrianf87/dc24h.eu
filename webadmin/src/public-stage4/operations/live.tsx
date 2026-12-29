import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { ArrowDownToLine, RefreshCw, Server } from "lucide-react";
import { ChatStatistics } from "../../components/ChatStatistics.tsx";
import { Dashboard } from "../../components/Dashboard.tsx";
import { KickStatistics } from "../../components/KickStatistics.tsx";
import { ModerationRules } from "../../components/ModerationRules.tsx";
import { MuteStatistics } from "../../components/MuteStatistics.tsx";
import { Roles } from "../../components/Roles.tsx";
import { SearchStatistics } from "../../components/SearchStatistics.tsx";
import { StartupConfiguration } from "../../components/StartupConfiguration.tsx";
import { TransferConfiguration } from "../../components/TransferConfiguration.tsx";
import { TransferStatistics } from "../../components/TransferStatistics.tsx";
import { downloadSnapshot } from "../../lib/export-snapshot.ts";
import { parseSnapshot, UnsupportedStatusContract } from "../../lib/status.ts";
import type { HubSnapshot } from "../../lib/status.ts";
import { useHub } from "../../lib/useHub.ts";
import {
  ApiError, Confirm, Notice, RecordStatus, api, formatter, labels, local, locale, number, roleRank, t,
  useAdmin, useOperation,
} from "./shared.tsx";

type Presence = {
  truncated: boolean;
  moderation_instance?: string;
  users: {
    session?: string;
    nickname: string;
    role: keyof typeof roleRank | "guest";
    transport: "adc" | "adcs";
    public_muted: boolean;
    private_muted: boolean;
  }[];
};

const publicDetailLinks = {
  users: "#users", chat: "#chat", search: "#search", transfers: "#transfers", moderation: "#moderation",
};

export function HubPanel() {
  const activity = useOperation();
  const [autoRefresh, setAutoRefresh] = useState(true);
  const hub = useHub(autoRefresh, true, readHubStatus);
  const { snapshot, connection } = hub;
  const [probes, setProbes] = useState<{ live: boolean; ready: boolean; checked: number } | null>(null);

  function loadProbes() {
    void activity.run(async signal => {
      const [liveness, readiness] = await Promise.allSettled([
        api<{ status: "ok" }>("hub/health", signal),
        api<{ status: "ready" }>("hub/ready", signal),
      ]);
      return {
        live: liveness.status === "fulfilled" && liveness.value.status === "ok",
        ready: readiness.status === "fulfilled" && readiness.value.status === "ready",
        checked: Date.now(),
      };
    }, setProbes);
  }
  useEffect(() => { loadProbes(); }, []);

  const checks = [
    { label: local("Process health", "Stan procesu"), success: probes?.live, value: local("Running", "Działa") },
    { label: local("Readiness", "Gotowość"), success: probes?.ready, value: local("Ready", "Gotowy") },
  ];

  return <div className="view-stack">
    <section className="surface operation-card" aria-labelledby="hub-probes-heading">
      <div className="api-heading">
        <div className="section-title"><span className="stat-icon tone-sky"><Server size={18} aria-hidden="true"/></span>
          <h2 id="hub-probes-heading">{local("ADCS hub status", "Stan huba ADCS")}</h2></div>
        <button type="button" disabled={activity.busy || hub.refreshing} onClick={() => {
          loadProbes();
          void hub.refresh();
        }}><RefreshCw size={16} aria-hidden="true"/>{labels.refresh}</button>
      </div>
      {probes && <p className="api-note">{local("Probes checked at", "Sondy sprawdzono o")} {new Date(probes.checked).toLocaleTimeString(locale)}</p>}
      <label><input type="checkbox" checked={autoRefresh} onChange={event => setAutoRefresh(event.currentTarget.checked)}/>
        {t.autoRefresh} ({t.everyFive})</label>
      <p className="operation-notice" role="status">{t[connection === "live" ? "connected" : connection]}</p>
      <div className="probe-grid">
        {checks.map(({ label, success, value }) => <div className="probe-card" key={label}>
          <span>{label}</span>
          <RecordStatus tone={success ? "positive" : probes ? "warning" : "neutral"}>
            {success ? value : probes ? local("Unconfirmed", "Niepotwierdzony") : "—"}
          </RecordStatus>
        </div>)}
      </div>
      {snapshot && <dl className="tls-details">
        <dt>{t.hubDisplayName}</dt><dd>{snapshot.server.hub_name ?? "—"}</dd>
        <dt>{t.serverVersion}</dt><dd>{snapshot.server.version}</dd>
        <dt>{t.apiVersion}</dt><dd>{snapshot.api_version}</dd>
      </dl>}
      <Notice {...activity}/>
    </section>
    {snapshot && <div className="hub-metrics">
      <Dashboard snapshot={snapshot} t={t} locale={locale} detailLinks={publicDetailLinks}/>
    </div>}
  </div>;
}

export function OnlineUsersPanel({ csrf, role, canKick }: { csrf: string; role: "owner" | "administrator"; canKick: boolean }) {
  const request = useAdmin(csrf);
  const activity = useOperation();
  const [presence, setPresence] = useState<Presence | null>(null);
  const [selected, setSelected] = useState<Presence["users"][number] | null>(null);

  function load() {
    setSelected(null);
    setPresence(null);
    void activity.run(signal => api<Presence>("hub/users", signal), setPresence);
  }
  useEffect(() => { load(); }, []);

  function kick(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canKick || !selected?.session || !presence?.moderation_instance) return;
    const data = new FormData(event.currentTarget);
    const target_session = selected.session;
    const instance = presence.moderation_instance;
    event.currentTarget.reset();
    setSelected(null);
    void activity.run(signal => request("kick.live", {
      target_session, instance, reason: String(data.get("reason")), confirm: "KICK",
    }, signal), () => setPresence(current => current && {
      ...current, users: current.users.filter(user => user.session !== target_session),
    }), true);
  }

  return <section className="surface operation-card">
    <div className="api-heading">
      <h2>{local("Active sessions", "Aktywne sesje")}</h2>
      <button type="button" disabled={activity.busy} onClick={load}><RefreshCw size={16} aria-hidden="true"/>{labels.refresh}</button>
    </div>
    <Notice {...activity}/>
    {presence?.truncated && <p className="api-note">{t.usersTruncated}</p>}
    {presence && (presence.users.length ? <ul className="data-list">{presence.users.map((user, index) =>
      <li key={user.session ?? index}><strong>{user.nickname}</strong><span>{user.transport.toUpperCase()} · {t[`role_${user.role}`]}
        {user.public_muted && <> · {t.usersPublicMute} ({t.usersMuted})</>}
        {user.private_muted && <> · {t.usersPrivateMute} ({t.usersMuted})</>}</span>
        {canKick && presence.moderation_instance && user.session && (user.role === "guest" || roleRank[user.role] < roleRank[role]) &&
          <button type="button" disabled={activity.busy} onClick={() => setSelected(user)}>{local("Kick", "Wyrzuć")}</button>}
      </li>)}</ul> : <p className="empty-panel">{local("No users online.", "Brak użytkowników online.")}</p>)}
    {canKick && selected && <form onSubmit={kick}>
      <h3>{t.kick} · {selected.nickname}</h3>
      <label>{local("Reason", "Powód")}<input name="reason" required maxLength={256}/></label>
      <Confirm/>
      <button type="submit" disabled={activity.busy}>{local("Disconnect user", "Rozłącz użytkownika")}</button>
      <button type="button" onClick={() => setSelected(null)}>{local("Cancel", "Anuluj")}</button>
    </form>}
  </section>;
}

export function useHubSnapshot() {
  const activity = useOperation();
  const [snapshot, setSnapshot] = useState<HubSnapshot | null>(null);
  function refresh() {
    setSnapshot(null);
    void activity.run(async signal => parseSnapshot(await api<unknown>("hub/status", signal)), setSnapshot);
  }
  useEffect(() => { refresh(); }, []);
  return { ...activity, snapshot, setSnapshot, refresh };
}

function BanRefresh({ stats }: { stats: NonNullable<HubSnapshot["ban_refresh"]> }) {
  return <section className="surface operation-card">
    <h2>{local("Live ban refresh", "Odświeżanie banów na żywo")}</h2>
    <p>{!stats.enabled ? t.disabled : stats.degraded ?
      local("SQL unavailable; last complete policy retained", "SQL niedostępny; zachowano ostatnią kompletną politykę") : t.enabled}</p>
    <dl className="tls-details">
      <dt>{local("Successful reads", "Udane odczyty")}</dt><dd>{formatter.format(BigInt(stats.reads))}</dd>
      <dt>{local("Failed reads", "Błędy odczytu")}</dt><dd>{formatter.format(BigInt(stats.failures))}</dd>
      <dt>{local("Applied snapshots", "Wczytane migawki")}</dt><dd>{formatter.format(BigInt(stats.applied))}</dd>
      <dt>{local("Sessions blocked by refresh", "Sesje zamknięte przez odświeżenie")}</dt><dd>{formatter.format(BigInt(stats.sessions_closed))}</dd>
      <dt>{local("Last successful read", "Ostatni poprawny odczyt")}</dt>
      <dd>{stats.last_success_at ? new Date(stats.last_success_at * 1000).toLocaleString(locale) : "—"}</dd>
    </dl>
  </section>;
}

async function readHubStatus(signal: AbortSignal, automatic: boolean) {
  let data: unknown;
  try {
    data = await api<unknown>("hub/status", signal, undefined, undefined, automatic);
  } catch (error) {
    if (error instanceof ApiError) {
      if (error.status === 429) return { failure: "busy" } as const;
      if (error.status < 400) return { failure: "invalid" } as const;
    }
    return { failure: "offline" } as const;
  }
  try {
    return { snapshot: parseSnapshot(data) };
  } catch (error) {
    return { failure: error instanceof UnsupportedStatusContract ? "incompatible" : "invalid" } as const;
  }
}

export function ChatPanel() {
  const [autoRefresh, setAutoRefresh] = useState(true);
  const hub = useHub(autoRefresh, true, readHubStatus);
  const { snapshot, checked, connection, refreshing } = hub;
  const status = t[connection === "live" ? "connected" : connection];
  return <div className="view-stack hub-metrics">
    <div className="view-toolbar chat-toolbar">
      <label><input type="checkbox" checked={autoRefresh} onChange={event => setAutoRefresh(event.currentTarget.checked)}/>
        {t.autoRefresh} ({t.everyFive})</label>
      <button type="button" disabled={!snapshot || checked === null}
        title={!snapshot ? t.exportHint : hub.isHistorical() ? t.historicalExport : undefined}
        onClick={() => { if (snapshot && checked !== null) downloadSnapshot(snapshot, checked, hub.isHistorical()); }}>
        <ArrowDownToLine size={16} aria-hidden="true"/>{t.export}
      </button>
      <button type="button" disabled={refreshing} onClick={() => void hub.refresh()}>
        <RefreshCw size={16} aria-hidden="true"/>{refreshing ? t.refreshing : t.refresh}
      </button>
    </div>
    <p className="operation-notice" role="status">{status}</p>
    <ChatStatistics snapshot={snapshot} t={t} number={number}/>
  </div>;
}

type HubMetricsView = "search" | "transfers" | "moderation" | "configuration";

export function HubMetricsPanel({ view }: { view: HubMetricsView }) {
  const { snapshot, refresh, busy, message } = useHubSnapshot();
  return <div className="view-stack hub-metrics">
    <div className="view-toolbar">
      <Notice busy={busy} message={message}/>
      <button type="button" disabled={busy} onClick={refresh}><RefreshCw size={16} aria-hidden="true"/>{labels.refresh}</button>
    </div>
    {snapshot && <>
      {view === "search" && <SearchStatistics snapshot={snapshot} t={t} number={number}/>}
      {view === "transfers" && <>
        <TransferStatistics snapshot={snapshot} t={t} number={number}/>
        <TransferConfiguration snapshot={snapshot} t={t} number={number}/>
      </>}
      {view === "moderation" && <>
        <ModerationRules snapshot={snapshot} t={t}/>
        <KickStatistics snapshot={snapshot} t={t}/>
      </>}
      {view === "configuration" && <>
        <StartupConfiguration snapshot={snapshot} t={t} number={number}/>
        <Roles snapshot={snapshot} t={t}/>
      </>}
    </>}
    {view === "moderation" && <>
      <MuteStatistics snapshot={snapshot} t={t} number={number}/>
      {snapshot?.ban_refresh && <BanRefresh stats={snapshot.ban_refresh}/>}
    </>}
  </div>;
}
