import { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { Operations } from "./operations.tsx";
import { KickHistory } from "./operations/kick-history.tsx";
import { MyModeration, PublicAppeal } from "./operations/moderation-cases.tsx";
import { AuditPanel } from "./operations/access.tsx";
import { t } from "./operations/shared.tsx";
import { AccountOverview } from "./overview.tsx";
import { ACCOUNT_ROLES } from "../lib/roles.ts";
import { defaultStage4Capabilities, readStage4Capabilities } from "../lib/stage4-capabilities.ts";

type SessionRole = "owner" | "administrator" | "audit-reader" | "member" | "unknown";
function sessionRole(value: unknown): SessionRole {
  if (value === "owner" || value === "administrator") return value;
  if (value === "operator" || value === "moderator") return "audit-reader";
  if (typeof value === "string" && (ACCOUNT_ROLES as readonly string[]).includes(value)) return "member";
  return "unknown";
}

function ReadOnlyDashboard() {
  const [role, setRole] = useState<SessionRole>(() => sessionRole(document.querySelector<HTMLElement>("#dashboard")?.dataset.role));
  const [visible, setVisible] = useState(() => document.querySelector<HTMLElement>("#dashboard")?.hidden === false);
  const [sequence, setSequence] = useState(0);
  const [csrf, setCsrf] = useState("");
  const [capabilities, setCapabilities] = useState(defaultStage4Capabilities);

  useEffect(() => {
    const authenticated = (event: Event) => {
      const detail: unknown = (event as CustomEvent).detail;
      const value = detail && typeof detail === "object" && "role" in detail ? detail.role : "unknown";
      setRole(sessionRole(value));
      const token = detail && typeof detail === "object" && "csrf" in detail ? detail.csrf : undefined;
      setCsrf(typeof token === "string" && /^[0-9a-f]{64}$/.test(token) ? token : "");
      setCapabilities(readStage4Capabilities(detail && typeof detail === "object" && "capabilities" in detail ? detail.capabilities : undefined));
      setVisible(true); setSequence(value => value + 1);
    };
    const loggedOut = () => { setVisible(false); setRole("unknown"); setCsrf(""); };
    document.addEventListener("stage4:authenticated", authenticated);
    document.addEventListener("stage4:logout", loggedOut);
    document.dispatchEvent(new Event("stage4:session-request"));
    return () => {
      document.removeEventListener("stage4:authenticated", authenticated);
      document.removeEventListener("stage4:logout", loggedOut);
    };
  }, []);

  if (!visible || role === "unknown") return null;
  if (role === "member" || role === "audit-reader") return <div className="member-view"><h1>Moje konto</h1>
    <p>Zmień hasło lub zarządzaj swoimi sesjami w ustawieniach konta.</p>
    <button className="button-primary" type="button" aria-haspopup="dialog"
      onClick={() => document.querySelector<HTMLButtonElement>("#show-settings")?.click()}>Ustawienia konta</button>
    {csrf && <MyModeration csrf={csrf}/>}
    {role === "audit-reader" && csrf && <section>
      <h2>{t.auditTitle}</h2><AuditPanel csrf={csrf}/>
      <KickHistory csrf={csrf}/>
    </section>}
  </div>;
  const overview = <><AccountOverview key={sequence}/>
    {csrf && <MyModeration csrf={csrf}/>}</>;
  return csrf ? <Operations csrf={csrf} role={role} overview={overview} capabilities={capabilities}/> : null;
}

const element = document.querySelector("#stage4-react");
if (element) createRoot(element).render(<ReadOnlyDashboard />);
const appeal = document.querySelector("#appeal");
if (appeal) createRoot(appeal).render(<PublicAppeal/>);
