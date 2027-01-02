import { PRODUCT_NAME } from "./lib/branding.ts";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { KeyboardEvent as ReactKeyboardEvent, MouseEvent } from "react";
import { ArrowUpRight, Cable, ChevronDown, ChevronRight, FileText, Globe2, Menu, X } from "lucide-react";
import { us } from "./languages/us";
import type { Copy } from "./languages/us";
import { pl } from "./languages/pl";
import { WEBADMIN_RELEASE_NAME } from "./lib/status";
import { useHub } from "./lib/useHub";
import { webadminDocumentation } from "./lib/documentation";
import { currentPage, navigation, type Page, pageAllowed, type WebAdminMode } from "./app-navigation.ts";
import { AppMain } from "./AppMain.tsx";
export { type WebAdminMode } from "./app-navigation.ts";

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
  const windows = mode === "windows-read-only";
  const hub = useHub(autoRefresh, !staticPreview);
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

  const visibleNavigation = navigation.map(group => ({
    label: group.label,
    items: group.items.filter(item => pageAllowed(item.page, mode)),
  })).filter(group => group.items.length > 0);
  const activeGroup = visibleNavigation.find(group => group.items.some(item => item.page === page));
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
        <AppMain mode={mode} page={page} heading={heading} hub={hub} t={t} locale={locale}
          documentation={documentation} autoRefresh={autoRefresh} toggleAutoRefresh={() => setAutoRefresh(previous => !previous)} />
      </div>
    </div>
  );
}
