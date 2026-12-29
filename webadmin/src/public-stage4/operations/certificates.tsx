import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import type { PublicAdminInput, PublicAdminResult } from "../../../server/public-admin.ts";
import { CERTIFICATE_TARGETS, isCertbotDirectory, isWindowsAcmeDirectory, isWindowsCertificateDirectory } from "../../lib/certificates.ts";
import type { CertificateMode, CertificateSelection, CertificateTarget } from "../../lib/certificates.ts";
import { parseTlsRenewal } from "../../lib/tls-renewal.ts";
import type { TlsRenewalError, TlsRenewalStatus } from "../../lib/tls-renewal.ts";
import { ApiError, Notice, api, labels, local, locale, number, useAdmin, useOperation } from "./shared.tsx";

const tlsErrors: Record<TlsRenewalError, string> = {
  not_configured: local("The host is awaiting TLS renewal configuration and Owner approval.", "Serwer oczekuje na konfigurację odnawiania TLS i zgodę właściciela."),
  invalid_config: local("The host TLS settings are invalid.", "Ustawienia TLS serwera są nieprawidłowe."),
  unsupported_acme: local("The Certbot lineage does not match the approved standalone HTTP-01 configuration.", "Konfiguracja certyfikatu w Certbocie nie odpowiada zatwierdzonej metodzie standalone HTTP-01."),
  dns_mismatch: local("DNS does not resolve to the approved IPv4 address.", "DNS nie wskazuje zatwierdzonego adresu IPv4."),
  http01_unavailable: local("The approved HTTP-01 address or port 80 is unavailable.", "Zatwierdzony adres HTTP-01 lub port 80 jest niedostępny."),
  competing_scheduler: local("Another Certbot schedule is enabled.", "Działa inny harmonogram Certbota."),
  certbot_unavailable: local("Certbot or its deploy hook is unavailable.", "Certbot lub jego hook wdrożeniowy jest niedostępny."),
  invalid_certificate: local("A certificate failed validation. Check the host TLS audit.", "Certyfikat nie przeszedł weryfikacji. Sprawdź audyt TLS serwera."),
  state_unavailable: local("The host could not read or save TLS renewal state.", "Serwer nie mógł odczytać lub zapisać stanu odnawiania TLS."),
  missing_baseline: local("The shared certificate bundle has not been prepared.", "Wspólny zestaw certyfikatów wymaga przygotowania."),
  hub_reload_unavailable: local("The ADCS hub is unready for managed TLS reloads.", "Hub ADCS jest niegotowy do zarządzanego przeładowania TLS."),
  apache_reload_unavailable: local("Apache2 is unready for managed TLS reloads.", "Apache2 jest niegotowy do zarządzanego przeładowania TLS."),
  services_not_verified: local("Verification of the certificate served by Apache2 or ADCS failed.", "Weryfikacja certyfikatu używanego przez Apache2 lub ADCS nie powiodła się."),
  schedule_unavailable: local("The systemd timer is unavailable.", "Timer systemd jest niedostępny."),
  busy: local("A TLS operation is in progress. Try again after it finishes.", "Trwa operacja TLS. Spróbuj ponownie po jej zakończeniu."),
  certbot_failed: local("Certbot reported a renewal error. Check its logs on the host.", "Certbot zgłosił błąd odnawiania. Sprawdź jego logi na serwerze."),
  hook_missing: local("The deploy hook did not confirm the renewed certificate.", "Hook wdrożeniowy nie potwierdził odnowionego certyfikatu."),
  activation_failed: local("Certificate activation failed and both services were verified on the previous certificate.", "Wdrożenie certyfikatu nie powiodło się. Potwierdzono powrót obu usług do poprzedniego certyfikatu."),
  rollback_failed: local("The host could not verify recovery of both services. Check the TLS audit now.", "Serwer nie mógł potwierdzić przywrócenia obu usług. Sprawdź teraz audyt TLS."),
  rollback_pending: local("The previous certificate needs to be verified after an interrupted deployment.", "Po przerwanym wdrożeniu trzeba zweryfikować poprzedni certyfikat."),
  audit_unavailable: local("The host could not save the TLS audit. Check the reported schedule before retrying.", "Serwer nie mógł zapisać audytu TLS. Sprawdź widoczny harmonogram przed ponowną próbą."),
  timer_change_failed: local("The host could not confirm the requested timer state.", "Serwer nie potwierdził żądanego stanu timera."),
};

const tlsDate = (time: number | null | undefined) => time == null ? "—" :
  new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short" }).format(time * 1000);
const certificateLabels = {
  valid: local("Valid", "Ważny"), expiring: local("Expiring soon", "Wkrótce wygasa"), expired: local("Expired", "Wygasł"),
  invalid: local("Validation failed", "Weryfikacja nieudana"), unavailable: local("Unavailable", "Niedostępny"),
};
const scheduleLabels = {
  active: local("Enabled", "Włączone"), disabled: local("Disabled", "Wyłączone"),
  inconsistent: local("Inconsistent timer state", "Niespójny stan timera"), unknown: local("Unavailable", "Niedostępne"),
};
const applicationLabels = {
  applied: local("Verified", "Zweryfikowano"), mismatch: local("Certificate differs", "Inny certyfikat"),
  unavailable: local("Unverified", "Nie zweryfikowano"),
};

function CertificateForm({ target, certificate, busy, save }: {
  target: CertificateTarget;
  certificate: CertificateSelection;
  busy: boolean;
  save: (data: PublicAdminInput<"certificates.set">) => void;
}) {
  const [mode, setMode] = useState<CertificateMode>(certificate.mode);
  const windows = isWindowsCertificateDirectory(certificate.staged_directory);
  const [directory, setDirectory] = useState(certificate.mode === "letsencrypt"
    ? certificate.directory : (windows ? "/windows-acme/" : "/etc/letsencrypt/live/") + certificate.domain);
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    if (mode === "letsencrypt" && !(windows ? isWindowsAcmeDirectory(directory) : isCertbotDirectory(directory))) {
      const input = form.elements.namedItem("directory") as HTMLInputElement;
      input.setCustomValidity(windows
        ? local("Enter the lineage under /windows-acme.", "Podaj nazwę zestawu w /windows-acme.")
        : local("Enter a directory in /etc/letsencrypt/live.", "Wpisz katalog w /etc/letsencrypt/live."));
      input.reportValidity();
      return;
    }
    save({ target, mode, directory: mode === "letsencrypt" ? directory : "" });
  }
  return <form onSubmit={submit}><fieldset disabled={busy}>
    <label>{local("Certificate source", "Źródło certyfikatu")}
      <select value={mode} onChange={event => setMode(event.target.value === "letsencrypt" ? "letsencrypt" : "custom")}>
        <option value="custom">{local("Custom", "Własny")}</option>
        <option value="letsencrypt">Let’s Encrypt</option>
      </select>
    </label>
    {mode === "letsencrypt" ? <label>{local("Let’s Encrypt directory", "Katalog Let’s Encrypt")}
      <input name="directory" required value={directory} maxLength={277}
        onChange={event => { event.currentTarget.setCustomValidity(""); setDirectory(event.currentTarget.value); }}/>
    </label> : <p>{windows ? local("Place certificate.pem and key.pem in", "Umieść certificate.pem i key.pem w katalogu")
      : local("Place fullchain.pem and privkey.pem in", "Umieść fullchain.pem i privkey.pem w katalogu")}{" "}
      <code>{certificate.staged_directory + (windows ? "\\custom" : "")}</code></p>}
    <button type="submit">{local("Save certificate selection", "Zapisz wybór certyfikatu")}</button>
  </fieldset></form>;
}

const certificateTargetLabels = { hub: local("ADCS hub", "Hub ADCS"), webadmin: "WebAdmin HTTPS" };

export function CertificateSettings({ csrf, owner }: { csrf: string; owner: boolean }) {
  const request = useAdmin(csrf);
  const work = useOperation();
  const [settings, setSettings] = useState<PublicAdminResult<"certificates.status"> | null>(null);
  const refresh = () => work.run(signal => request("certificates.status", {}, signal), setSettings);
  useEffect(() => { void refresh(); }, []);
  const save = (data: PublicAdminInput<"certificates.set">) =>
    void work.run(signal => request("certificates.set", data, signal), setSettings, true);
  return <section className="surface operation-card">
    <div className="api-heading">
      <h2>{local("Certificate settings", "Ustawienia certyfikatów")}</h2>
      <button type="button" disabled={work.busy} onClick={() => void refresh()}>
        {local("Refresh certificates", "Odśwież certyfikaty")}
      </button>
    </div>
    <Notice {...work}/>
    {settings && CERTIFICATE_TARGETS.map(target => {
      const certificate = settings[target];
      return <section className="operation-card" key={target}>
        <h3>{certificateTargetLabels[target]}</h3>
        {certificate ? <>
          <dl className="tls-details">
            <dt>{local("Domain", "Domena")}</dt><dd>{certificate.domain}</dd>
            <dt>{local("Selected source", "Wybrane źródło")}</dt>
            <dd>{certificate.mode === "letsencrypt" ? "Let’s Encrypt" : local("Custom", "Własny")}</dd>
            <dt>{local("Certificate directory", "Katalog certyfikatu")}</dt><dd><code>{certificate.directory}</code></dd>
          </dl>
          {owner && <>
            <CertificateForm target={target} certificate={certificate} busy={work.busy} save={save}
              key={certificate.directory}/>
            <p className="api-note">{target === "hub"
              ? local("Applies after restarting dc24h.eu.service.", "Zmiana zacznie działać po restarcie dc24h.eu.service.")
              : local("Applies after reloading Apache.", "Zmiana zacznie działać po przeładowaniu Apache.")}</p>
          </>}
        </> : <p>{local("Managed TLS is unavailable for this listener.", "Ten punkt końcowy nie ma zarządzanego TLS.")}</p>}
      </section>;
    })}
  </section>;
}

export function TlsPanel({ csrf, owner, windows = false }: { csrf: string; owner: boolean; windows?: boolean }) {
  const work = useOperation();
  const [status, setStatus] = useState<TlsRenewalStatus | null>(null);
  const [selection, setSelection] = useState<boolean | null>(null);
  const request = async (endpoint: string, signal: AbortSignal, input?: object) =>
    parseTlsRenewal(await api<unknown>(endpoint, signal, csrf, input));
  const refresh = () => work.run(signal => request("tls/renewal", signal), setStatus);
  useEffect(() => { void refresh(); }, []);
  const desired = selection ?? status?.enabled ?? false;
  const change = (event: FormEvent) => {
    event.preventDefault();
    void work.run(async signal => {
      try { return await request("tls/renewal", signal, { enabled: desired }); }
      catch (error) {
        if (error instanceof ApiError) throw error;
        throw new ApiError(503, true);
      }
    }, value => { setStatus(value); setSelection(null); });
  };
  const errors = new Set([status?.request_error, status?.readiness_error, status?.renewal_error]);
  return <section className="surface operation-card">
    <h2>{local("TLS certificates", "Certyfikaty TLS")}</h2>
    <div className="api-actions">
      <button type="button" disabled={work.busy} onClick={() => void refresh()}>{labels.refresh}</button>
      <button type="button" disabled={work.busy} onClick={() => void work.run(
        signal => request("tls/renewal/check", signal, {}), setStatus)}>
        {local("Check readiness", "Sprawdź gotowość")}
      </button>
      {windows && owner && <button type="button" disabled={work.busy || !status?.ready || !status.enabled}
        onClick={() => void work.run(signal => request("tls/renewal/run", signal, {}), setStatus)}>
        {local("Run renewal task", "Uruchom zadanie odnawiania")}
      </button>}
    </div>
    <Notice busy={work.busy} message={work.message}/>
    {[...errors].filter((error): error is TlsRenewalError => !!error).map(error =>
      <p key={error} role="status">{windows && error === "certbot_failed"
        ? local("The Windows renewal task failed. Check win-acme logs.", "Zadanie odnawiania Windows nie powiodło się. Sprawdź logi win-acme.")
        : tlsErrors[error]}</p>)}
    {status && <>
      <dl className="tls-details">
        <dt>{local("Domain", "Domena")}</dt><dd>{status.certificate?.hostname ?? "—"}</dd>
        <dt>{local("Issuer", "Wystawca")}</dt><dd>{status.certificate?.issuer ?? "—"}</dd>
        <dt>{local("Valid from", "Data wystawienia")}</dt><dd>{tlsDate(status.certificate?.not_before)}</dd>
        <dt>{local("Expires", "Data wygaśnięcia")}</dt><dd>{tlsDate(status.certificate?.not_after)}</dd>
        <dt>{local("Days until expiry", "Dni do wygaśnięcia")}</dt><dd>{number(status.days_remaining ?? undefined)}</dd>
        <dt>{local("Certificate status", "Status certyfikatu")}</dt><dd>{certificateLabels[status.certificate_status]}</dd>
        <dt>{local("Automatic renewal", "Automatyczne odnawianie")}</dt><dd>{scheduleLabels[status.schedule]}</dd>
        <dt>{local("Readiness", "Gotowość")}</dt>
        <dd>{status.ready ? local("Ready", "Gotowy") : local("Unconfirmed", "Niepotwierdzona")}</dd>
        <dt>{local("Last attempt", "Ostatnia próba")}</dt><dd>{tlsDate(status.last_attempt)}</dd>
        <dt>{local("Last successful renewal", "Ostatnie udane odnowienie")}</dt><dd>{tlsDate(status.last_renewal)}</dd>
        <dt>{local("Next scheduled check", "Następna planowana kontrola")}</dt><dd>{tlsDate(status.next_check)}</dd>
        <dt>{local("Last verification", "Ostatnia weryfikacja")}</dt><dd>{tlsDate(status.checked_at)}</dd>
        {(!windows || status.public_https_managed) && <><dt>{windows ? local("Public HTTPS", "Publiczny HTTPS") : "Apache2"}</dt>
          <dd>{applicationLabels[status.apache]}</dd></>}
        <dt>{local("ADCS hub", "Hub ADCS")}</dt><dd>{applicationLabels[status.hub]}</dd>
      </dl>
      {owner && <form onSubmit={change}><fieldset disabled={work.busy}>
        <label>{local("Automatic certificate renewal", "Automatyczne odnawianie certyfikatu")}
          <select value={desired ? "on" : "off"}
            onChange={event => setSelection(event.target.value === "on")}>
            <option value="on">{scheduleLabels.active}</option>
            <option value="off">{scheduleLabels.disabled}</option>
          </select>
        </label>
        <button type="submit">{local("Apply renewal setting", "Zastosuj ustawienie odnawiania")}</button>
      </fieldset></form>}
    </>}
  </section>;
}
