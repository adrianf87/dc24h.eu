import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import {
  Activity, ArrowRightLeft, Ban, ClipboardList, Database, Gavel, Globe2, LayoutDashboard, LockKeyhole,
  MessageSquare, RefreshCw, Search, Server, Settings2, ShieldCheck, UserRound, UsersRound,
} from "lucide-react";
import { AccountsPanel, AuditPanel, PermissionsPanel } from "./operations/access.tsx";
import { BansPanel } from "./operations/bans.tsx";
import { AccountRestrictions, BanBatch, BanPlans, BanReviews } from "./operations/ban-advanced.tsx";
import { CertificateSettings, TlsPanel } from "./operations/certificates.tsx";
import { HublistPanel } from "./operations/hublist.tsx";
import { KickHistory } from "./operations/kick-history.tsx";
import { ModerationCases, ModerationRecords } from "./operations/moderation-cases.tsx";
import { ApprovedRedirects, BanExceptions, ModerationDuties } from "./operations/moderation-settings.tsx";
import { ChatPanel, HubMetricsPanel, HubPanel, OnlineUsersPanel, type SelectedBan } from "./operations/live.tsx";
import { MessageActionsPanel } from "./operations/message-actions.tsx";
import { MaxMindPanel } from "./operations/maxmind.tsx";
import { HubProfilePanel } from "./operations/profile.tsx";
import { WindowsHubService, WindowsStartupSettings } from "./operations/windows-maintenance.tsx";
import type { Stage4Capabilities } from "../lib/stage4-capabilities.ts";
import { local, t } from "./operations/shared.tsx";

const views = {
  overview: { title: t.overview, icon: LayoutDashboard },
  hub: { title: local("Live hub", "Hub na żywo"), icon: Activity },
  users: { title: t.onlineUsers, icon: UsersRound },
  chat: { title: t.chatTitle, label: t.chat, icon: MessageSquare },
  search: { title: t.searchTitle, label: t.search, icon: Search },
  transfers: { title: t.dashboardTransfers, icon: ArrowRightLeft },
  accounts: { title: t.accountsTitle, label: t.accounts, icon: UserRound },
  permissions: { title: local("Permissions", "Uprawnienia"), icon: ShieldCheck },
  moderation: { title: local("Moderation rules and counters", "Reguły i statystyki moderacji"),
    label: local("Rules and counters", "Reguły i statystyki"), icon: Gavel },
  bans: { title: t.bansTitle, label: t.bans, icon: Ban },
  cases: { title: local("Moderation cases", "Sprawy moderacyjne"), label: local("Cases", "Sprawy"), icon: ClipboardList },
  audit: { title: t.auditTitle, label: t.audit, icon: ClipboardList },
  messages: { title: local("Hub message actions", "Reguły wiadomości huba"),
    label: local("Message actions", "Reguły wiadomości"), icon: MessageSquare },
  profile: { title: local("Hub profile", "Profil huba"), icon: Server },
  configuration: { title: local("Startup configuration", "Konfiguracja startowa"),
    label: local("Startup settings", "Parametry startowe"), icon: Settings2 },
  hublist: { title: local("Hub directory registration", "Rejestracja w katalogach"), label: local("Hub directories", "Katalogi hubów"), icon: Globe2 },
  maxminddb: { title: "MaxMindDB", icon: Database },
  certificates: { title: local("Certificate sources", "Źródła certyfikatów"), icon: LockKeyhole },
  renewal: { title: local("TLS renewal", "Odnawianie TLS"), icon: RefreshCw },
};
type View = keyof typeof views;
const navigation: { label: string; items: View[] }[] = [
  { label: t.monitoring, items: ["overview", "hub", "users", "chat", "search", "transfers"] },
  { label: t.navAccess, items: ["accounts", "permissions"] },
  { label: t.navModeration, items: ["moderation", "bans", "cases", "audit"] },
  { label: t.navSettings, items: ["profile", "messages", "configuration", "hublist", "maxminddb", "certificates", "renewal"] },
];
const viewLabel = (view: typeof views[View]) => "label" in view ? view.label : view.title;
const currentView = (): View => {
  const hash = window.location.hash.slice(1);
  return Object.hasOwn(views, hash) ? hash as View : "overview";
};

export function Operations({ csrf, role, overview, capabilities }:
  { csrf: string; role: "owner" | "administrator"; overview: ReactNode; capabilities: Stage4Capabilities }) {
  const [requested, setRequested] = useState(currentView);
  const [banDraft, setBanDraft] = useState<SelectedBan | null>(null);
  const content = useRef<HTMLDivElement>(null);
  const owner = role === "owner";
  const available = (view: View) => {
    if (view === "hub" || view === "configuration") return capabilities.hubMonitor || capabilities.windowsMaintenance === true;
    if (["users", "chat", "search", "transfers"].includes(view)) return capabilities.hubMonitor;
    if (["profile", "messages", "hublist"].includes(view)) return capabilities.hubControl;
    if (["certificates", "renewal"].includes(view)) return capabilities.tlsControl;
    return view !== "maxminddb" || capabilities.geoip !== "none";
  };
  const groups = navigation.map(group => ({ ...group, items: group.items.filter(available) })).filter(group => group.items.length);
  const section = available(requested) ? requested : "overview";
  const activeGroup = groups.find(group => group.items.includes(section));

  useEffect(() => {
    function updateView() {
      setRequested(currentView());
      window.scrollTo(0, 0);
    }
    window.addEventListener("hashchange", updateView);
    return () => window.removeEventListener("hashchange", updateView);
  }, []);

  return <div className="workspace-grid">
    <a className="skip-link" href="#workspace-content" onClick={event => {
      event.preventDefault();
      content.current?.focus();
    }}>{t.skip}</a>
    <aside className="workspace-sidebar">
      <div className="mobile-view-picker">
        <label htmlFor="workspace-view">{local("View", "Widok")}</label>
        <select id="workspace-view" value={section} onChange={event => {
          window.location.hash = event.currentTarget.value;
        }}>
          {groups.map(group => <optgroup key={group.label} label={group.label}>
            {group.items.map(key => <option key={key} value={key}>{viewLabel(views[key])}</option>)}
          </optgroup>)}
        </select>
      </div>
      <nav className="workspace-nav" aria-label={local("Administration", "Administracja")}>
        {groups.map((group, index) => <section className="workspace-nav-group" key={group.label}
          aria-labelledby={`workspace-nav-${index}`}>
          <h2 id={`workspace-nav-${index}`}>{group.label}</h2>
          <ul>{group.items.map(key => {
            const { icon: Icon } = views[key];
            return <li key={key}><a href={`#${key}`} aria-current={section === key ? "page" : undefined}>
              <Icon size={17} aria-hidden="true"/><span>{viewLabel(views[key])}</span>
            </a></li>;
          })}</ul>
        </section>)}
      </nav>
    </aside>
    <div className="workspace-content" id="workspace-content" tabIndex={-1} ref={content}>
      <header className="workspace-heading">
        <p className="workspace-section">{activeGroup?.label}</p>
        <h1>{views[section].title}</h1>
      </header>
      <div className="api-panel">
        {section === "overview" && overview}
        {section === "hub" && capabilities.hubMonitor && <HubPanel/>}
        {section === "hub" && capabilities.windowsMaintenance && <WindowsHubService csrf={csrf} owner={owner}/>}
        {section === "users" && <OnlineUsersPanel csrf={csrf} role={role} canKick={capabilities.hubControl} prepareBan={draft => {
          setBanDraft(draft);
          window.location.hash = "bans";
        }}/>}
        {section === "chat" && <ChatPanel/>}
        {(section === "search" || section === "transfers" ||
          section === "moderation" || section === "configuration") && capabilities.hubMonitor && <HubMetricsPanel view={section}/>}
        {section === "configuration" && capabilities.windowsMaintenance && <WindowsStartupSettings csrf={csrf} owner={owner}/>}
        {section === "accounts" && <AccountsPanel csrf={csrf} role={role}/>}
        {section === "bans" && <div className="view-stack">
          <BansPanel csrf={csrf} live={capabilities.hubControl} prepared={banDraft}/>
          <div className="operation-split balanced-split"><BanPlans csrf={csrf} owner={owner}/><BanBatch csrf={csrf} owner={owner}/></div>
          <div className="operation-split balanced-split"><BanReviews csrf={csrf}/><AccountRestrictions csrf={csrf}/></div>
          {owner && <BanExceptions csrf={csrf}/>}
        </div>}
        {section === "moderation" && <KickHistory csrf={csrf}/>}
        {section === "moderation" && <ModerationDuties csrf={csrf} owner={owner}/>}
        {section === "moderation" && owner && <ApprovedRedirects csrf={csrf}/>}
        {section === "moderation" && owner && <ModerationRecords csrf={csrf}/>}
        {section === "cases" && <ModerationCases csrf={csrf} owner={owner}/>}
        {section === "audit" && <AuditPanel csrf={csrf}/>}
        {section === "permissions" && <PermissionsPanel csrf={csrf}/>}
        {section === "profile" && <HubProfilePanel csrf={csrf}/>}
        {section === "messages" && <MessageActionsPanel csrf={csrf}/>}
        {section === "hublist" && <HublistPanel csrf={csrf} owner={owner}/>}
        {section === "maxminddb" && <MaxMindPanel csrf={csrf} owner={owner && capabilities.geoip === "manage"}/>}
        {section === "certificates" && <CertificateSettings csrf={csrf} owner={owner}/>}
        {section === "renewal" && <TlsPanel csrf={csrf} owner={owner} windows={capabilities.windowsMaintenance}/>}
      </div>
    </div>
  </div>;
}
