import { PRODUCT_NAME } from "./lib/branding.ts";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { KeyboardEvent as ReactKeyboardEvent, MouseEvent } from "react";
import {
  Activity,
  ArrowDownToLine,
  ArrowRight,
  ArrowUpRight,
  Ban,
  Cable,
  ChartNoAxesCombined,
  ChevronDown,
  ChevronRight,
  Clock3,
  Database,
  FileText,
  Gavel,
  Globe2,
  LayoutDashboard,
  LockKeyhole,
  Menu,
  MessageSquare,
  MicOff,
  Network,
  Radio,
  RefreshCw,
  ScrollText,
  Server,
  Search,
  Settings2,
  ShieldCheck,
  UserRoundCog,
  UserRoundMinus,
  Users,
  X,
} from "lucide-react";
import { us } from "./languages/us";
import type { Copy } from "./languages/us";
import { pl } from "./languages/pl";
import { duration, WEBADMIN_RELEASE_NAME, WEBADMIN_VERSION } from "./lib/status";
import type { DatabaseWorkerObservation, HubSnapshot } from "./lib/status";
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
import { webadminDocumentation } from "./lib/documentation";

export type WebAdminMode = "read-only" | "local-admin" | "static-preview" | "windows-read-only";

const navigation = [
  { label: "monitoring", items: [
    { page: "overview", icon: LayoutDashboard },
    { page: "dashboard", icon: ChartNoAxesCombined },
    { page: "users", icon: Users },
    { page: "connections", icon: Network },
    { page: "chat", icon: MessageSquare },
    { page: "search", icon: Search },
  ] },
  { label: "navSettings", items: [
    { page: "configuration", icon: Settings2 },
    { page: "management", icon: Server },
    { page: "hubService", icon: Server },
  ] },
  { label: "navAccess", items: [
    { page: "accounts", icon: Users },
    { page: "operators", icon: UserRoundCog },
    { page: "roles", icon: ShieldCheck },
  ] },
  { label: "navModeration", items: [
    { page: "moderation", icon: Gavel },
    { page: "bans", icon: Ban },
    { page: "kick", icon: UserRoundMinus },
    { page: "mute", icon: MicOff },
  ] },
  { label: "navSystem", items: [
    { page: "api", icon: Activity },
    { page: "security", icon: LockKeyhole },
    { page: "database", icon: Database },
    { page: "adminCore", icon: ShieldCheck },
    { page: "audit", icon: ScrollText },
  ] },
] as const;
type Page = typeof navigation[number]["items"][number]["page"];
const pages = navigation.flatMap<Page>(group => group.items.map(item => item.page));
const adminPages: readonly Page[] = ["accounts", "operators", "management", "hubService", "bans", "adminCore", "audit"];
const windowsPages: readonly Page[] = ["overview", "dashboard", "users", "connections", "chat", "search", "configuration",
  "roles", "moderation", "kick", "mute", "api", "security", "database"];
const pageAllowed = (page: Page, mode: WebAdminMode) =>
  mode === "windows-read-only" ? windowsPages.includes(page) :
    pages.includes(page) && (mode === "local-admin" || !adminPages.includes(page));

const currentPage = (mode: WebAdminMode): Page => {
  const page = location.hash.slice(1) as Page;
  return pageAllowed(page, mode) ? page : "overview";
};
function Badge({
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

function DatabaseStatus({ database, t, locale }: { database?: HubSnapshot["database"]; t: Copy; locale: string }) {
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

function Details({ snapshot, t, locale }: { snapshot: HubSnapshot | null; t: Copy; locale: string }) {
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
function Components({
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
export default function App({ mode }: { mode: WebAdminMode }) {
  const [language, setLanguage] = useState<"us" | "pl">(() => {
    try {
      return localStorage.getItem("dc24h-language") === "pl" ? "pl" : "us";
    } catch {
      return "us";
    }
  });
  const [page, setPage] = useState<Page>(() => currentPage(mode));
  const [menu, setMenu] = useState(false);
  const menuButton = useRef<HTMLButtonElement>(null);
  const sidebar = useRef<HTMLElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const restoreFocus = useRef<"button" | "heading" | "navigation" | null>(null);
  const closeMenu = useCallback((target: typeof restoreFocus.current = "button") => {
    restoreFocus.current = target;
    setMenu(false);
  }, []);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const t: Copy = language === "pl" ? pl : us;
  const locale = language === "pl" ? "pl-PL" : "en-US";
  const staticPreview = mode === "static-preview";
  const admin = mode === "local-admin";
  const windows = mode === "windows-read-only";
  const hub = useHub(autoRefresh, !staticPreview);
  const snapshot = hub.snapshot;
  const formatter = new Intl.NumberFormat(locale);
  const timeFormatter = new Intl.DateTimeFormat(locale, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  const number = (value: number | string | undefined) =>
    value === undefined ? "—" : formatter.format(typeof value === "string" ? BigInt(value) : value);
  const documentation = webadminDocumentation(language, windows);

  useEffect(() => {
    document.documentElement.lang = language === "pl" ? "pl" : "en-US";
    try {
      localStorage.setItem("dc24h-language", language);
    } catch {
      /* Preferences are optional. */
    }
  }, [language]);
  useEffect(() => {
    const update = () => {
      const destination = currentPage(mode);
      if (destination === page) return;
      setPage(destination);
      if (menu) closeMenu("heading");
    };
    addEventListener("hashchange", update);
    return () => removeEventListener("hashchange", update);
  }, [mode, menu, page, closeMenu]);

  useEffect(() => {
    if (!menu) return;
    const mobile = matchMedia("(max-width: 760px)");
    const resize = () => {
      if (!mobile.matches) closeMenu("navigation");
    };
    resize();
    mobile.addEventListener("change", resize);
    return () => mobile.removeEventListener("change", resize);
  }, [menu, closeMenu]);

  useLayoutEffect(() => {
    if (menu) {
      sidebar.current?.querySelector<HTMLButtonElement>(".sidebar-close")?.focus();
      return;
    }
    const target = restoreFocus.current;
    restoreFocus.current = null;
    if (target === "button") menuButton.current?.focus();
    if (target === "heading") heading.current?.focus();
    if (target === "navigation") sidebar.current?.querySelector<HTMLElement>('[aria-current="page"]')?.focus();
  }, [menu, page]);

  const onNavigation = (event: MouseEvent, destination: Page) => {
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    if (menu) closeMenu("heading");
    else if (page === destination) heading.current?.focus();
    else restoreFocus.current = "heading";
    setPage(destination);
  };

  const onMenuKey = (event: ReactKeyboardEvent) => {
    if (!menu) return;
    if (event.key === "Escape") {
      event.preventDefault();
      closeMenu();
    }
    if (event.key === "Tab") {
      const controls = sidebar.current?.querySelectorAll<HTMLElement>("a[href], button");
      if (!controls?.length) return;
      const first = controls[0], last = controls[controls.length - 1];
      if (event.shiftKey ? document.activeElement === first : document.activeElement === last) {
        event.preventDefault();
        (event.shiftKey ? last : first).focus();
      }
    }
  };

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
  const visibleNavigation = navigation.map(group => ({
    label: group.label,
    items: group.items.filter(item => pageAllowed(item.page, mode)),
  })).filter(group => group.items.length > 0);
  const activeGroup = visibleNavigation.find(group => group.items.some(item => item.page === page));
  const titles = {
    overview: [t.overviewTitle, t.overviewSub],
    dashboard: [t.dashboardTitle, t.dashboardSub],
    users: [t.usersTitle, t.usersSub],
    connections: [t.connectionsTitle, t.connectionsSub],
    chat: [t.chatTitle, t.chatSub],
    search: [t.searchTitle, t.searchSub],
    security: [t.securityTitle, t.securitySub],
    database: [t.databaseTitle, t.databaseSub],
    api: [t.api, t.apiHealthDescription],
    management: [t.managementTitle, t.managementSub],
    hubService: [t.hubServiceTitle, t.hubServiceIntro],
    accounts: [t.accountsTitle, t.accountsSub],
    roles: [t.rolesTitle, t.rolesSub],
    moderation: [t.moderationTitle, t.moderationSub],
    operators: [t.operatorsTitle, t.operatorsSub],
    adminCore: [t.adminCoreTitle,t.adminCoreSub],
    kick: [t.kickTitle,t.kickSub],
    mute: [t.muteTitle,t.muteSub],
    bans: [t.bansTitle,t.bansSub],
    audit: [t.auditTitle, t.auditSub],
    configuration: [t.configurationTitle, admin ? t.configurationSub : t.configurationReadOnlySub],
  };
  const exportSnapshot = () => {
    if (!snapshot || hub.checked === null) return;
    downloadSnapshot(snapshot, hub.checked, hub.isHistorical());
  };
  return (
    <div className="app-shell">
      <a
        className="skip-link"
        inert={menu}
        href="#main-content"
        onClick={(event) => {
          event.preventDefault();
          document.getElementById("main-content")?.focus();
        }}
      >
        {t.skip}
      </a>
      {menu && (
        <button
          type="button"
          className="sidebar-overlay"
          aria-hidden="true"
          tabIndex={-1}
          onClick={() => closeMenu()}
        />
      )}
      <aside
        id="webadmin-sidebar"
        ref={sidebar}
        className={`sidebar ${menu ? "is-open" : ""}`}
        aria-label={menu ? t.navigation : "WebAdmin"}
        role={menu ? "dialog" : undefined}
        aria-modal={menu || undefined}
        onKeyDown={onMenuKey}
      >
        <a href="#overview" className="brand" onClick={event => onNavigation(event, "overview")}>
          <span className="brand-logo" aria-hidden="true">
            <Cable size={25} />
          </span>
          <span>
            <strong>
              {PRODUCT_NAME}
            </strong>
            <small>{t.brandCaption}</small>
          </span>
        </a>
        <button className="sidebar-close icon-button" type="button" aria-label={t.closeMenu} onClick={() => closeMenu()}>
          <X size={19} aria-hidden="true" />
        </button>
        <nav className="sidebar-nav" aria-label={t.navigation}>
          {visibleNavigation.map(group => (
            <section className="nav-group" key={group.label} aria-labelledby={`nav-${group.label}`}>
              <h2 className="nav-label" id={`nav-${group.label}`}>{t[group.label]}</h2>
              <ul>
                {group.items.map(item => (
                  <li key={item.page}>
                    <a
                      href={`#${item.page}`}
                      onClick={event => onNavigation(event, item.page)}
                      className="nav-item"
                      aria-current={page === item.page ? "page" : undefined}
                    >
                      <item.icon size={17} aria-hidden="true" />
                      {t[item.page]}
                    </a>
                  </li>
                ))}
              </ul>
            </section>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <a
            href={documentation}
            target="_blank"
            rel="noreferrer"
            className="documentation"
          >
            <FileText size={17} />
            {t.documentation}
            <ArrowUpRight size={15} />
          </a>
          <div className="release-note">
            <span className="release-dot" aria-hidden="true" />
            <span>{WEBADMIN_RELEASE_NAME}</span>
          </div>
        </div>
      </aside>
      <div className="main-shell" inert={menu}>
        <header className="topbar">
          <button
            ref={menuButton}
            type="button"
            className="mobile-menu icon-button"
            onClick={() => setMenu(true)}
            aria-label={t.openMenu}
            aria-expanded={menu}
            aria-controls="webadmin-sidebar"
          >
            <Menu size={20} aria-hidden="true" />
          </button>
          <div className="breadcrumb">
            <span>{activeGroup ? t[activeGroup.label] : "WebAdmin"}</span>
            <ChevronRight size={14} aria-hidden="true" />
            <strong>{t[page]}</strong>
          </div>
          <div className="topbar-right">
            {!staticPreview && <>
              <span className="environment"><span className="tiny-dot" />{t.localEnvironment}</span>
              <span className="topbar-divider" />
            </>}
            <label className="language-selector">
              <Globe2 size={15} />
              <select
                aria-label={t.language}
                value={language}
                onChange={(event) => setLanguage(event.currentTarget.value === "pl" ? "pl" : "us")}
              >
                <option value="us">EN / US</option>
                <option value="pl">PL / Polski</option>
              </select>
              <ChevronDown size={12} />
            </label>
          </div>
        </header>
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
                onClick={() => setAutoRefresh(previous => !previous)}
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
      </div>
    </div>
  );
}
