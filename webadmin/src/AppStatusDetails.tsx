import { PRODUCT_NAME } from "./lib/branding.ts";
import { Clock3, Database, LockKeyhole, Network, Server } from "lucide-react";
import type { Copy } from "./languages/us";
import { duration } from "./lib/status";
import type { DatabaseWorkerObservation, HubSnapshot } from "./lib/status";

export function Badge({
  children,
  tone = "neutral",
}: {
  children: React.ReactNode;
  tone?: string;
}) {
  return (
    <span className={`badge ${tone}`}>
      <i />
      {children}
    </span>
  );
}
function DatabaseTime({ timestamp, locale }: { timestamp: number; locale: string }) {
  const time = new Date(timestamp);
  return <time dateTime={time.toISOString()}>{time.toLocaleString(locale)}</time>;
}

function DatabaseWorker({ title, observation, blockedSince, blockedForMs, t, locale }: {
  title: string; observation?: DatabaseWorkerObservation; blockedSince?: number; blockedForMs?: number;
  t: Copy; locale: string;
}) {
  const blocked = blockedSince !== undefined;
  const lastSuccess = observation?.last_success_unix_ms ?? (observation?.healthy ? observation.checked_unix_ms : undefined);
  return <section className="database-worker" aria-label={title}>
    <h3>{title}</h3>
    <dl>
      <div>
        <dt>{t.dbWorkerOutcome}</dt>
        <dd><Badge tone={!blocked && observation?.healthy ? "green" : "amber"}>
          {blocked ? t.dbSchedulerBlocked : observation?.healthy ? t.dbWorkerSucceeded : t.dbWorkerFailed}
        </Badge></dd>
      </div>
      {blocked && <div>
        <dt>{t.dbSchedulerBlockedSince}</dt>
        <dd><DatabaseTime timestamp={blockedSince} locale={locale}/></dd>
      </div>}
      {blockedForMs !== undefined && <div>
        <dt>{t.dbSchedulerBlockedFor}</dt>
        <dd>{duration(Math.floor(blockedForMs / 1000), locale)}</dd>
      </div>}
      {observation && <div>
        <dt>{t.dbWorkerCheckedAt}</dt>
        <dd><DatabaseTime timestamp={observation.checked_unix_ms} locale={locale}/></dd>
      </div>}
      <div>
        <dt>{t.dbWorkerLastSuccess}</dt>
        <dd>{lastSuccess === undefined ? t.dbWorkerNoSuccess : <DatabaseTime timestamp={lastSuccess} locale={locale}/>}</dd>
      </div>
    </dl>
  </section>;
}

export function DatabaseStatus({ database, t, locale }: { database?: HubSnapshot["database"]; t: Copy; locale: string }) {
  const blockedSince = database?.ban_scheduler_blocked_since_unix_ms;
  const showScheduler = database?.ban_scheduler !== undefined || blockedSince !== undefined;
  return <section className="card database-card">
    <div className="database-emblem"><Database size={31}/></div>
    <span className="eyebrow">MARIADB</span>
    <h2>{t.dbTitle}</h2>
    <Badge tone={database?.enabled ? "green" : "neutral"}>
      {database ? (database.enabled ? t.enabled : t.disabled) : t.unavailable}
    </Badge>
    {!database && <p>{t.dbUnavailable}</p>}
    {database?.enabled && <p role="status">{
      database.reachable === undefined ? t.dbNoObservation : database.reachable ? t.dbReachable : t.dbUnreachable
    }</p>}
    {database?.checked_unix_ms !== undefined && <p>
      {t.dbCheckedAt}{" "}<DatabaseTime timestamp={database.checked_unix_ms} locale={locale}/>
    </p>}
    {(showScheduler || database?.account_refresh) && <div className="database-workers">
      {showScheduler && <DatabaseWorker title={t.dbBanScheduler} observation={database?.ban_scheduler}
        blockedSince={blockedSince} blockedForMs={database?.ban_scheduler_blocked_for_ms} t={t} locale={locale}/>}
      {database?.account_refresh && <DatabaseWorker title={t.dbAccountRefresh} observation={database.account_refresh} t={t} locale={locale}/>}
    </div>}
    <span className="database-footnote"><Clock3 size={14}/>{t.dbLabel}</span>
  </section>;
}

export function Details({ snapshot, t, locale }: { snapshot: HubSnapshot | null; t: Copy; locale: string }) {
  return (
    <section className="card details-card">
      <div className="card-heading">
        <div>
          <h2>{t.hubDetails}</h2>
          <p>{t.hubDetailsSub}</p>
        </div>
        <Server size={18} />
      </div>
      <dl>
        <div>
          <dt>{t.project}</dt>
          <dd>
            <span className="project-mark" />
            {PRODUCT_NAME}
          </dd>
        </div>
        {snapshot?.server.hub_name && <div>
          <dt>{t.hubDisplayName}</dt>
          <dd>{snapshot.server.hub_name}</dd>
        </div>}
        <div>
          <dt>{t.serverVersion}</dt>
          <dd>{snapshot ? <code>{snapshot.server.version}</code> : "—"}</dd>
        </div>
        {snapshot?.server.adcs_keyprint && <div>
          <dt>{t.adcsKeyprint}</dt>
          <dd className="adcs-keyprint"><code>{snapshot.server.adcs_keyprint}</code></dd>
        </div>}
        {snapshot?.server.pinned_adcs_url && <div>
          <dt>{t.adcsPinnedLink}</dt>
          <dd><a href={snapshot.server.pinned_adcs_url}>{t.adcsOpenPinnedLink}</a></dd>
        </div>}
        <div>
          <dt>{t.coreState}</dt>
          <dd>
            {snapshot ? (
              <Badge tone={snapshot.server.core_running ? "green" : "neutral"}>
                {snapshot.server.core_running ? t.running : t.notRunning}
              </Badge>
            ) : (
              <span className="muted">{t.unavailable}</span>
            )}
          </dd>
        </div>
        <div>
          <dt>{t.uptime}</dt>
          <dd>
            <Clock3 size={14} />
            {snapshot ? duration(snapshot.server.uptime_seconds, locale) : "—"}
          </dd>
        </div>
        <div>
          <dt>{t.apiVersion}</dt>
          <dd>{snapshot ? snapshot.api_version : "—"}</dd>
        </div>
      </dl>
    </section>
  );
}
export function Components({
  snapshot,
  t,
  number,
}: {
  snapshot: HubSnapshot | null;
  t: Copy;
  number: (value: number | string | undefined) => string;
}) {
  const rows = [
    {
      icon: Server,
      title: t.core,
      purpose: t.corePurpose,
      value: snapshot
        ? snapshot.server.core_running
          ? t.running
          : t.notRunning
        : t.unavailable,
      green: snapshot?.server.core_running,
    },
    {
      icon: Network,
      title: t.network,
      purpose: t.networkPurpose,
      value: snapshot
        ? `${number(snapshot.network.accepted_connections)} ${t.accepted}`
        : t.unavailable,
    },
    {
      icon: LockKeyhole,
      title: t.adcs,
      purpose: t.adcsPurpose,
      value: snapshot
        ? `${number(snapshot.network.adcs_handshakes)} ${t.completed}`
        : t.unavailable,
    },
    {
      icon: Database,
      title: "MariaDB",
      purpose: t.dbPurpose,
      value: snapshot
        ? snapshot.database.enabled
          ? t.enabled
          : t.disabled
        : t.unavailable,
    },
  ];
  return (
    <section className="card components-card">
      <div className="card-heading">
        <div>
          <h2>{t.components}</h2>
          <p>{t.componentsSub}</p>
        </div>
        <span className="outline-label">{t.componentCount}</span>
      </div>
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>{t.component}</th>
              <th>{t.purpose}</th>
              <th>{t.reportedValue}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.title}>
                <td>
                  <span className="service-icon">
                    <row.icon size={17} />
                  </span>
                  <strong>{row.title}</strong>
                </td>
                <td>{row.purpose}</td>
                <td>
                  <Badge tone={row.green ? "green" : "neutral"}>
                    {row.value}
                  </Badge>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
