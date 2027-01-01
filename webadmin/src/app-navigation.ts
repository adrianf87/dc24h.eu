import { Activity, Ban, ChartNoAxesCombined, Database, Gavel, LayoutDashboard, LockKeyhole, MessageSquare, MicOff, Network, ScrollText, Server, Search, Settings2, ShieldCheck, UserRoundCog, UserRoundMinus, Users } from "lucide-react";
import type { Copy } from "./languages/us";

export type WebAdminMode = "read-only" | "local-admin" | "static-preview" | "windows-read-only";

export const navigation = [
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
export type Page = typeof navigation[number]["items"][number]["page"];
const pages = navigation.flatMap<Page>(group => group.items.map(item => item.page));
const adminPages: readonly Page[] = ["accounts", "operators", "management", "hubService", "bans", "adminCore", "audit"];
const windowsPages: readonly Page[] = ["overview", "dashboard", "users", "connections", "chat", "search", "configuration",
  "roles", "moderation", "kick", "mute", "api", "security", "database"];
export const pageAllowed = (page: Page, mode: WebAdminMode) =>
  mode === "windows-read-only" ? windowsPages.includes(page) :
    pages.includes(page) && (mode === "local-admin" || !adminPages.includes(page));

export const currentPage = (mode: WebAdminMode): Page => {
  const page = location.hash.slice(1) as Page;
  return pageAllowed(page, mode) ? page : "overview";
};

export function pageTitles(t: Copy, admin: boolean) {
  return {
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
}
