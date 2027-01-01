import type { RefObject } from "react";
import { Activity, ArrowDownToLine, ArrowRight, ArrowUpRight, Cable, LockKeyhole, Network, Radio, RefreshCw, ShieldCheck, Users } from "lucide-react";
import type { Copy } from "./languages/us";
import { WEBADMIN_RELEASE_NAME, WEBADMIN_VERSION } from "./lib/status";
import { Metric } from "./components/Metric";
import { SearchStatistics } from "./components/SearchStatistics";
import { SearchMonitoring } from "./components/SearchMonitoring";
import { TransferMonitoring } from "./components/TransferMonitoring";
import { TransferConfiguration } from "./components/TransferConfiguration";
import { TransferStatistics } from "./components/TransferStatistics";
import { Roles } from "./components/Roles";
import { ModerationRules } from "./components/ModerationRules";
import { StartupConfiguration } from "./components/StartupConfiguration";
import { ConfigurationEditor } from "./components/ConfigurationEditor";
import {Bans} from "./components/Bans";
import {AuditLog} from "./components/AuditLog";
import {MuteStatistics} from "./components/MuteStatistics";
import {KickStatistics} from "./components/KickStatistics";
import {AdminCore} from "./components/AdminCore";
import { Accounts } from "./components/Accounts";
import { ChatStatistics } from "./components/ChatStatistics";
import { Dashboard } from "./components/Dashboard";
import { HubUsers } from "./components/HubUsers";
import { Management } from "./components/Management";
import { HubService } from "./components/HubService";
import { ApiHealth } from "./components/ApiHealth";
import { adminActor } from "./lib/adminAccess";
import { useHub } from "./lib/useHub";
import { downloadSnapshot } from "./lib/export-snapshot";
import type { Connection } from "./lib/useHub";
import { ConnectionChart } from "./components/ConnectionChart";
import { type Page, pageAllowed, pageTitles, type WebAdminMode } from "./app-navigation.ts";
import { Badge, Components, DatabaseStatus, Details } from "./AppStatusDetails.tsx";

export function AppMain({ mode, page, heading, hub, t, locale, documentation, autoRefresh, toggleAutoRefresh }: {
  mode: WebAdminMode;
  page: Page;
  heading: RefObject<HTMLHeadingElement | null>;
  hub: ReturnType<typeof useHub>;
  t: Copy;
  locale: string;
  documentation: string;
  autoRefresh: boolean;
  toggleAutoRefresh: () => void;
}) {
  const staticPreview = mode === "static-preview";
  const admin = mode === "local-admin";
  const windows = mode === "windows-read-only";
  const snapshot = hub.snapshot;
  const formatter = new Intl.NumberFormat(locale);
  const timeFormatter = new Intl.DateTimeFormat(locale, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  const number = (value: number | string | undefined) =>
    value === undefined ? "—" : formatter.format(typeof value === "string" ? BigInt(value) : value);
  const connectionCopy: Record<Exclude<Connection, "live">, [string, string]> = {
    connecting: [t.connectingTitle, t.connectingSub],
    unconfigured: [t.waitingTitle, t.waitingSub],
    offline: [t.offlineTitle, t.offlineSub],
    paused: [t.pausedTitle, t.pausedSub],
    stale: [t.staleTitle, t.staleSub],
    staticPreview: [t.staticPreviewTitle, t.staticPreviewSub],
    busy: [t.busyTitle, t.busySub],
    unauthorized: [t.unauthorizedTitle, t.unauthorizedSub],
    invalid: [t.invalidTitle, t.invalidSub],
    incompatible: [t.incompatibleTitle, t.incompatibleSub],
    timeout: [t.timeoutTitle, t.timeoutSub],
  };
  const banner = hub.connection === "live" ? null : connectionCopy[hub.connection];
  const titles = pageTitles(t, admin);
  const exportSnapshot = () => {
    if (!snapshot || hub.checked === null) return;
    downloadSnapshot(snapshot, hub.checked, hub.isHistorical());
  };
  return (
    <main id="main-content" tabIndex={-1}>
      <div className="page-heading">
        <div>
          <h1 ref={heading} tabIndex={-1}>{titles[page][0]}</h1>
          <p>{titles[page][1]}</p>
        </div>
        {!staticPreview && <div className="heading-actions">
          <button
            className="button secondary export-button"
            disabled={!snapshot}
            title={!snapshot ? t.exportHint : hub.isHistorical() ? t.historicalExport : undefined}
            onClick={exportSnapshot}
          >
            <ArrowDownToLine size={15} />
            {t.export}
          </button>
          <button
            className="button primary"
            onClick={() => void hub.refresh()}
            disabled={hub.refreshing}
          >
            <RefreshCw
              size={15}
              className={hub.refreshing ? "spinning" : ""}
            />
            {hub.refreshing ? t.refreshing : t.refresh}
          </button>
        </div>}
      </div>
      <div className="status-toolbar">
        <div role="status" className="connection-status">
          <Badge
            tone={
              hub.connection === "live"
                ? "green"
                : ["connecting", "staticPreview", "paused", "unconfigured"].includes(hub.connection)
                  ? "neutral"
                  : "amber"
            }
          >
            {t[hub.connection === "live" ? "connected" : hub.connection]}
          </Badge>
          {!staticPreview && (
            <span className="last-checked">
              {hub.checked !== null ? t.lastCheck + " " + timeFormatter.format(hub.checked) : t.never}
            </span>
          )}
        </div>
        {!staticPreview && <div className="auto-refresh">
          <span>{t.autoRefresh}</span>
          <span className="refresh-interval">{t.everyFive}</span>
          <button
            className={autoRefresh ? "switch on" : "switch"}
            role="switch"
            aria-checked={autoRefresh}
            aria-label={t.toggleRefresh}
            onClick={toggleAutoRefresh}
          >
            <span />
          </button>
        </div>}
      </div>
      {banner && (
        <section className="connection-banner" aria-labelledby="connection-title">
          <div className="banner-icon"><Radio size={23} aria-hidden="true" /></div>
          <div>
            <h2 id="connection-title">{banner[0]}</h2>
            <p>{banner[1]}</p>
          </div>
          <a href={documentation} target="_blank" rel="noreferrer">
            {t.waitingLink}
            <ArrowRight size={15} aria-hidden="true" />
          </a>
        </section>
      )}
      {page === "overview" && pageAllowed("dashboard", mode) && (
        <div className="section-heading">
          <h2>{t.dashboardTitle}</h2>
          <a href="#dashboard">
            {t.overviewDashboard}
            <ArrowRight size={14} />
          </a>
        </div>
      )}
      {page === "dashboard" && (
        <Dashboard
          snapshot={snapshot}
          t={t}
          locale={locale}
        />
      )}
      {page === "api" && <ApiHealth enabled={!staticPreview} t={t} version={snapshot?.api_version} />}
      {page === "users" && <HubUsers enabled={!staticPreview} canOpenBans={pageAllowed("bans", mode)}
        snapshot={snapshot} completedChecks={hub.completedChecks} t={t} />}
      {page === "management" && <Management t={t} />}
      {page === "hubService" && (adminActor()?.role === "owner"
        ? <HubService t={t} snapshot={snapshot} checked={hub.checked} refreshAfterServiceChange={hub.refreshAfterServiceChange} />
        : <section className="card"><p>{t.hubServiceAuth}</p><a href="#adminCore">{t.adminCore}</a></section>)}
      {(page === "overview" || page === "connections" || page === "security") && (
        <div className={`metrics-grid ${page === "security" ? "two" : ""}`}>
          <Metric
            icon={page === "security" ? ShieldCheck : Network}
            label={
              page === "security"
                ? t.rejectedConnections
                : t.activeConnections
            }
            value={number(
              page === "security"
                ? snapshot?.network.security_rejected
                : snapshot?.network.active_connections,
            )}
            hint={page === "security" ? t.rejectsHint : t.activeHint}
          />
          {page !== "security" && (
            <>
              <Metric
                icon={page === "connections" ? Cable : Activity}
                label={
                  page === "connections"
                    ? t.acceptedConnections
                    : t.adcFrames
                }
                value={number(
                  page === "connections"
                    ? snapshot?.network.accepted_connections
                    : snapshot?.network.adc_frames,
                )}
                hint={page === "connections" ? t.acceptsHint : t.adcHint}
                color="violet"
              />
              <Metric
                icon={LockKeyhole}
                label={t.tlsHandshakes}
                value={number(snapshot?.network.adcs_handshakes)}
                hint={t.tlsHint}
                color="teal"
              />
            </>
          )}
          <Metric
            icon={ShieldCheck}
            label={t.securityClosed}
            value={number(snapshot?.network.security_closed)}
            hint={t.securityHint}
            color="amber"
          />
        </div>
      )}
      {page === "overview" && (
        <div className="metrics-grid" data-testid="user-statistics">
          <Metric icon={Users} label={t.onlineUsers}
            value={number(snapshot?.users.online)} hint={t.onlineHint} />
          <Metric icon={Users} label={t.peakOnline}
            value={number(snapshot?.users.peak_online)} hint={t.peakOnlineHint} color="violet" />
          <Metric icon={Activity} label={t.successfulLogins}
            value={number(snapshot?.users.successful_logins)} hint={t.loginsHint} color="teal" />
          <Metric icon={Cable} label={t.closedConnections}
            value={number(snapshot?.network.closed_connections)} hint={t.closedHint} color="amber" />
        </div>
      )}
      {page === "overview" && (
        <section aria-label={t.chatTitle}>
          <div className="section-heading">
            <h2>{t.chatTitle}</h2>
            <a href="#chat">{t.chatDetails}<ArrowRight size={14} /></a>
          </div>
          <div className="metrics-grid" data-testid="chat-statistics">
            <Metric icon={Activity} label={t.publicChat}
              value={number(snapshot?.chat.public_dispatches)} hint={t.chatDispatchHint} />
            <Metric icon={LockKeyhole} label={t.privateChat}
              value={number(snapshot?.chat.private_dispatches)} hint={t.chatDispatchHint} color="violet" />
            <Metric icon={ShieldCheck} label={t.chatRejected}
              value={number(snapshot?.chat.rejected)} hint={t.chatRejectedHint} color="amber" />
            <Metric icon={ShieldCheck} label={t.chatFlood}
              value={number(snapshot?.chat.flood_limited)} hint={t.chatFloodHint} color="teal" />
          </div>
        </section>
      )}
      {page === "search" && <>
        <SearchMonitoring samples={hub.searchSamples} autoRefresh={autoRefresh} stale={hub.connection === "stale"}
          clear={hub.clearSearchSamples} t={t} locale={locale} />
        <SearchStatistics snapshot={snapshot} t={t} number={number} />
      </>}
      {page === "chat" && (
        <ChatStatistics snapshot={snapshot} t={t} number={number} />
      )}
      {page === "connections" && (
        <div className="metrics-grid" data-testid="connection-statistics">
          <Metric icon={Network} label={t.peakConnections}
            value={number(snapshot?.network.peak_connections)} hint={t.peakConnectionsHint} />
          <Metric icon={ShieldCheck} label={t.allRejected}
            value={number(snapshot?.network.rejected_connections)} hint={t.allRejectedHint} color="amber" />
          <Metric icon={ArrowDownToLine} label={t.receivedBytes}
            value={number(snapshot?.network.received_bytes)} hint={t.bytesHint} color="teal" />
          <Metric icon={ArrowUpRight} label={t.sentBytes}
            value={number(snapshot?.network.sent_bytes)} hint={t.bytesHint} color="violet" />
        </div>
      )}
      {page === "connections" && <>
        <TransferMonitoring samples={hub.transferSamples} available={!!snapshot?.transfers} autoRefresh={autoRefresh}
          stale={hub.connection === "stale"} clear={hub.clearTransferSamples} t={t} locale={locale} />
        <TransferStatistics snapshot={snapshot} t={t} number={number} />
        <TransferConfiguration snapshot={snapshot} t={t} number={number} />
      </>}
      {(page === "overview" || page === "connections") && (
        <div className="overview-grid">
          <ConnectionChart samples={hub.samples} t={t} locale={locale} />
          <Details snapshot={snapshot} t={t} locale={locale} />
        </div>
      )}
      {page === "security" && (
        <div className="section-note">
          <ShieldCheck size={23} />
          <p>{t.securityNote}</p>
        </div>
      )}
      {page === "bans" && <Bans t={t} />}
      {page === "audit" && <AuditLog t={t} locale={locale} />}
      {page === "mute" && <MuteStatistics snapshot={snapshot} t={t} number={number} />}
      {page === "kick" && <KickStatistics snapshot={snapshot} t={t} />}
      {page === "adminCore" && <AdminCore t={t} />}
      {page === "roles" && <Roles snapshot={snapshot} t={t} windows={windows} />}
      {page === "moderation" && <ModerationRules snapshot={snapshot} t={t} />}
      {page === "configuration" && <><StartupConfiguration snapshot={snapshot} t={t} number={number} showEditor={admin} />{admin && <ConfigurationEditor t={t} />}</>}
      {page === "accounts" && <Accounts key="accounts" t={t} />}
      {page === "operators" && <Accounts key="operators" t={t} staff />}
      {page === "database" && <DatabaseStatus database={snapshot?.database} t={t} locale={locale} />}
      {page === "overview" && (
        <Components snapshot={snapshot} t={t} number={number} />
      )}
      <div className="bottom-note">
        <span className="note-icon">
          <LockKeyhole size={17} />
        </span>
        <div>
          <strong>{t.localNote}</strong>
          <p>{(page === "accounts" || page === "operators" || page === "bans") ? t.accountsNote : admin && page === "configuration" ? t.configEditLocal : t.localNoteSub}</p>
        </div>
        <span className="outline-label">
          <LockKeyhole size={11} />
          {(page === "accounts" || page === "operators" || page === "bans" || (admin && page === "configuration")) ? t.accountsAction : t.readOnly}
        </span>
      </div>
      <footer>
        <span>
          {t.footer}
          <span className="footer-dot">·</span>
          {t.buildLabel} {WEBADMIN_RELEASE_NAME} ({WEBADMIN_VERSION})
        </span>
        <a href={documentation} target="_blank" rel="noreferrer">
          {t.documentation}
          <ArrowUpRight size={13} />
        </a>
      </footer>
    </main>
  );
}
