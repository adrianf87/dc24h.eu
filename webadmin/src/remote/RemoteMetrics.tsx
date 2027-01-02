import type { Summary } from "../lib/remote-status.ts";
import { type RemoteCopy } from "./remote-copy.ts";

export function RemoteMetrics({ t, freshSummary, summarySeen, sourceAgeSeconds, secondsSinceReceipt, incidentAcknowledged, acknowledge }: {
  t: RemoteCopy;
  freshSummary: Summary | null;
  summarySeen: boolean;
  sourceAgeSeconds: number;
  secondsSinceReceipt: number;
  incidentAcknowledged: boolean;
  acknowledge: () => void;
}) {
  const rows: [string, string | number][] = freshSummary ? [
    [t.version, freshSummary.server.version], [t.running, freshSummary.server.running ? t.yes : t.no],
    [t.uptime, freshSummary.server.uptime_seconds], [t.connections, freshSummary.network.active_connections],
    [t.accepted, freshSummary.network.accepted_connections], [t.online, freshSummary.users.online],
    [t.peak, freshSummary.users.peak_online], [t.chat, freshSummary.chat.received],
    [t.rejected, freshSummary.chat.rejected],
    ...(freshSummary.search ? [[t.queries, freshSummary.search.queries], [t.results, freshSummary.search.results]] as [string, number][] : []),
    ...(freshSummary.transfers ? [[t.ctm, freshSummary.transfers.ctm], [t.rcm, freshSummary.transfers.rcm]] as [string, number][] : []),
  ] : [];
  const eventName = (kind: "hub_started" | "hub_stopped" | "transport_refusals" | "login_refusals" | "rate_limit_refusals") =>
    kind === "hub_started" ? t.hubStarted : kind === "hub_stopped" ? t.hubStopped :
      kind === "login_refusals" ? t.loginRefused : kind === "rate_limit_refusals" ? t.rateLimitRefused : t.transportRefused;
  return (
    <>
      {freshSummary && <section className="remote-incidents" aria-label={t.incidentTitle}>
        <h2>{t.incidentTitle}</h2>
        <dl className="remote-grid">
          <div><dt>{t.gatewayReady}</dt><dd>{t.incidentReady}</dd></div>
          <div><dt>{t.serviceReady}</dt><dd>{!freshSummary.observation ? t.sourceUnknown :
            freshSummary.server.running ? t.incidentReady : t.incidentDegraded}</dd></div>
          <div><dt>{t.lastUpdated}</dt><dd>{freshSummary.observation ? `${sourceAgeSeconds} s` : t.sourceUnknown}</dd></div>
          <div><dt>{t.chatDenied}</dt><dd>{freshSummary.chat.rejected}</dd></div>
          <div><dt>{t.maintenance}</dt><dd className="remote-unknown">{t.maintenanceUnknown}</dd></div>
        </dl>
        <button type="button" aria-pressed={incidentAcknowledged}
          onClick={() => acknowledge()} disabled={incidentAcknowledged}>{t.acknowledge}</button>
        {incidentAcknowledged && <p role="status">{t.acknowledged}</p>}
        {freshSummary.incidents?.state !== "observed" &&
          <p className="remote-unknown" role="status">{t.incidentUnknown}</p>}
        {freshSummary.incidents?.state === "observed" && <div className="remote-timeline">
          <h3>{t.timeline}</h3>
          {freshSummary.incidents.events.length ? <ul>{freshSummary.incidents.events.map((event, i) =>
            <li key={`${i}-${event.kind}`}>{eventName(event.kind)} · {event.age_seconds + secondsSinceReceipt} {t.secondsAgo}</li>)}</ul> :
            <p className="remote-hint">{t.noEvents}</p>}
          {freshSummary.incidents.alerts.length > 0 && <p role="status">{t.alertTitle}: {freshSummary.incidents.alerts.length}</p>}
        </div>}
        {freshSummary.incidents?.retained && <section className="remote-retained"
          aria-labelledby="retained-incident-title">
          <h3 id="retained-incident-title">{t.retainedTitle}</h3>
          <p className="remote-hint">{t.retainedLimit}</p>
          {freshSummary.incidents.retained.state === "unknown" ?
            <p role="status" className="remote-unknown">{t.retainedUnknown}</p> :
            freshSummary.incidents.retained.events.length ?
              <ul>{freshSummary.incidents.retained.events.map((event, i) =>
                <li key={`${i}-${event.kind}`}>{eventName(event.kind)} · {event.age_seconds + secondsSinceReceipt} {t.secondsAgo}</li>)}</ul> :
              <p className="remote-hint">{t.retainedEmpty}</p>}
        </section>}
      </section>}
      {freshSummary ? <dl className="remote-grid">{rows.map(([key, value]) =>
        <div key={key}><dt>{key}</dt><dd>{value}</dd></div>)}</dl> :
        <p role="status">{summarySeen ? t.stale : t.loading}</p>}
      {freshSummary && !freshSummary.search && !freshSummary.transfers && <p className="remote-hint">{t.noData}</p>}
    </>
  );
}
