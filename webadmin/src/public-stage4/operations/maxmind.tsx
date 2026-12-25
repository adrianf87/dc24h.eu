import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import {
  MAXMINDDB_EDITIONS, MAXMINDDB_LENGTH_BYTES, MAXMINDDB_UPLOAD_BYTES, parseMaxMindStatus,
} from "../../lib/maxminddb.ts";
import type { MaxMindCommand, MaxMindStatus, MaxMindUpdateResult } from "../../lib/maxminddb.ts";
import { ApiError, Notice, api, labels, local, locale, number, useOperation } from "./shared.tsx";

const maxMindUpdateResults: Record<MaxMindUpdateResult, string> = {
  updated: local("Databases updated.", "Zaktualizowano bazy."),
  up_to_date: local("Databases are current.", "Bazy są aktualne."),
  credentials_refused: local("MaxMind rejected the account ID or license key.", "MaxMind odrzucił identyfikator konta lub klucz."),
  download_limited: local("MaxMind returned a download limit.", "MaxMind zgłosił limit pobierania."),
  download_failed: local("Could not download the databases from MaxMind.", "Nie udało się pobrać baz z MaxMind."),
  invalid_database: local("A downloaded database failed validation.", "Pobrana baza nie przeszła weryfikacji."),
  storage_unavailable: local("The update could not be saved.", "Nie udało się zapisać aktualizacji."),
};

export function MaxMindPanel({ csrf, owner }: { csrf: string; owner: boolean }) {
  const work = useOperation(local("The GeoLite2 databases are installed.", "Zainstalowano komplet baz GeoLite2."));
  const automaticWork = useOperation();
  const [status, setStatus] = useState<MaxMindStatus | null>(null);
  const [uploading, setUploading] = useState(false);
  const read = () => work.run(async signal => parseMaxMindStatus(await api("maxminddb", signal)), setStatus);
  useEffect(() => { void read(); }, []);
  const automatic = status?.automatic;
  const pending = automatic?.state === "queued" || automatic?.state === "running";
  useEffect(() => {
    if (!pending || work.busy || automaticWork.busy) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function refresh() {
      try {
        const value = parseMaxMindStatus(await api("maxminddb", controller.signal));
        if (!controller.signal.aborted) setStatus(value);
      } catch {
        // The next check can recover from a temporary connection error.
      } finally {
        if (!controller.signal.aborted) timer = setTimeout(() => void refresh(), 4000);
      }
    }
    timer = setTimeout(() => void refresh(), 4000);
    return () => { controller.abort(); clearTimeout(timer); };
  }, [pending, work.busy, automaticWork.busy]);

  function updateAutomatic(command: MaxMindCommand, form?: HTMLFormElement) {
    void automaticWork.run(async signal => parseMaxMindStatus(await api("maxminddb/automatic", signal, csrf, command)),
      value => { setStatus(value); form?.reset(); }, command.action !== "check");
  }

  function saveCredentials(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    updateAutomatic({ action: "save", account_id: String(data.get("account_id") ?? "").trim(),
      license_key: String(data.get("license_key") ?? "").trim() }, form);
  }

  function install(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const input = new FormData(form);
    const files = MAXMINDDB_EDITIONS.map(edition => input.get(edition));
    void work.run(async signal => {
      if (!files.every((file): file is File => file instanceof File && file.size > 0 && /\.tar\.gz$/i.test(file.name)))
        throw new ApiError(400, false, "invalid_archives");
      if (files.reduce((bytes, file) => bytes + file.size, MAXMINDDB_LENGTH_BYTES) > MAXMINDDB_UPLOAD_BYTES)
        throw new ApiError(413, false);
      // Three big-endian size fields precede the ASN, City and Country archives.
      const lengths = new DataView(new ArrayBuffer(MAXMINDDB_LENGTH_BYTES));
      files.forEach((file, index) => lengths.setUint32(index * Uint32Array.BYTES_PER_ELEMENT, file.size));
      setUploading(true);
      try {
        return parseMaxMindStatus(await api("maxminddb", signal, csrf, new Blob([lengths.buffer, ...files])));
      } finally {
        if (!signal.aborted) setUploading(false);
      }
    }, installed => { setStatus(installed); form.reset(); }, true);
  }

  const date = new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeZone: "UTC" });
  const dateTime = new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short" });
  const automaticStates = {
    disabled: local("Disabled", "Wyłączone"),
    enabled: local("Enabled", "Włączone"),
    queued: local("Waiting to check", "Oczekuje na sprawdzenie"),
    running: local("Checking and updating", "Sprawdzanie i aktualizacja"),
    unavailable: local("Settings unavailable", "Ustawienia niedostępne"),
  };
  return <div className="operation-split">
    <section className="surface operation-card" aria-labelledby="maxminddb-status">
      <div className="section-title">
        <h2 id="maxminddb-status">{local("Installed databases", "Zainstalowane bazy")}</h2>
        <button type="button" disabled={work.busy} onClick={() => void read()}>{labels.refresh}</button>
      </div>
      {status?.databases.length === 0 && <p className="empty-panel">
        {local("The hub has no GeoLite2 databases installed.", "Hub nie ma zainstalowanych baz GeoLite2.")}
      </p>}
      {!!status?.databases.length && <div className="api-table"><table aria-labelledby="maxminddb-status">
        <thead><tr><th scope="col">{local("Edition", "Edycja")}</th>
          <th scope="col">{local("Build date (UTC)", "Data kompilacji (UTC)")}</th>
          <th scope="col">{local("Size (bytes)", "Rozmiar (bajty)")}</th></tr></thead>
        <tbody>{status.databases.map(database => <tr key={database.edition}>
          <td>{database.edition}</td>
          <td>{date.format(new Date(database.build_epoch * 1000))}</td>
          <td className="numeric">{number(database.size)}</td>
        </tr>)}</tbody>
      </table></div>}
      <Notice {...work} busyMessage={uploading ?
        local("Uploading and checking the archives…", "Przesyłanie i sprawdzanie archiwów…") : labels.loading}/>
    </section>
    <div className="view-stack">
      {automatic && <section className="surface operation-card" aria-labelledby="maxminddb-automatic">
        <h2 id="maxminddb-automatic">{local("Automatic updates", "Automatyczne aktualizacje")}</h2>
        <dl className="tls-details" aria-live="polite">
          <dt>{local("Status", "Status")}</dt><dd>{automaticStates[automatic.state]}</dd>
          {automatic.last_checked_at !== null && <>
            <dt>{local("Last check", "Ostatnie sprawdzenie")}</dt>
            <dd>{dateTime.format(new Date(automatic.last_checked_at * 1000))}</dd>
          </>}
          {automatic.next_check_at !== null && !pending && <>
            <dt>{local("Next check", "Następne sprawdzenie")}</dt>
            <dd>{dateTime.format(new Date(automatic.next_check_at * 1000))}</dd>
          </>}
          {automatic.result && <>
            <dt>{local("Last result", "Ostatni wynik")}</dt><dd>{maxMindUpdateResults[automatic.result]}</dd>
          </>}
        </dl>
        {owner && <>
          <p className="api-note">{local("WebAdmin checks MaxMind for new databases every six hours.",
            "WebAdmin sprawdza dostępność nowych baz w MaxMind co 6 godzin.")}</p>
          <form onSubmit={saveCredentials}><fieldset disabled={automaticWork.busy}>
            <label>{local("MaxMind account ID", "Identyfikator konta MaxMind")}
              <input name="account_id" inputMode="numeric" pattern="[1-9][0-9]{0,18}" maxLength={19}
                autoComplete="off" required/>
            </label>
            <label>{local("MaxMind license key", "Klucz licencyjny MaxMind")}
              <input name="license_key" type="password" maxLength={128} autoComplete="new-password" required/>
            </label>
            <button type="submit">{local("Save and update", "Zapisz i aktualizuj")}</button>
          </fieldset></form>
          {automatic.state !== "disabled" && <div className="api-actions">
            <button type="button" disabled={pending || automaticWork.busy || automatic.state === "unavailable"}
              onClick={() => updateAutomatic({ action: "check" })}>{local("Update now", "Aktualizuj teraz")}</button>
            <button type="button" disabled={automaticWork.busy} onClick={() => updateAutomatic({ action: "disable" })}>
              {local("Disable and remove key", "Wyłącz i usuń klucz")}
            </button>
          </div>}
          <Notice {...automaticWork}/>
        </>}
      </section>}
      {owner && <section className="surface operation-card" aria-labelledby="maxminddb-install">
        <h2 id="maxminddb-install">{local("Manual database installation", "Ręczna instalacja baz")}</h2>
        <p className="api-note">{local("Select the three binary .tar.gz archives from MaxMind, up to 128 MiB in total.",
          "Wybierz trzy binarne archiwa .tar.gz z MaxMind. Łączny limit to 128 MiB.")}</p>
        <form onSubmit={install}><fieldset disabled={work.busy}>
          {MAXMINDDB_EDITIONS.map(edition => <label key={edition}>{edition}
            <input type="file" name={edition} accept=".tar.gz,.gz,application/gzip" required/>
          </label>)}
          <button className="button-primary" type="submit">{local("Install databases", "Zainstaluj bazy")}</button>
        </fieldset></form>
      </section>}
    </div>
  </div>;
}
