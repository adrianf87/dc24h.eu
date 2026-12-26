import { useId, useState } from "react";
import type { FormEvent } from "react";
import type { Copy } from "../languages/us/index.ts";

const engines = {
  Google: "https://www.google.com/search",
  Bing: "https://www.bing.com/search",
} as const;
type Engine = keyof typeof engines;

export function WebSearch({ t, buttonClass }: { t: Copy; buttonClass: string }) {
  const id = useId();
  const [query, setQuery] = useState("");
  const [engine, setEngine] = useState<Engine>("Google");

  function search(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const text = query.trim();
    if (!text) return;
    const url = new URL(engines[engine]);
    url.searchParams.set("q", text);
    window.open(url.href, "_blank", "noopener,noreferrer");
  }

  return <section className="web-search" aria-labelledby={id}>
    <h2 id={id}>{t.webSearchTitle}</h2>
    <form onSubmit={search} role="search" aria-labelledby={id}>
      <label>
        {t.webSearchQuery}
        <input type="search" value={query} onChange={event => setQuery(event.currentTarget.value)}
          required maxLength={500} autoComplete="off" />
      </label>
      <label>
        {t.webSearchEngine}
        <select value={engine} onChange={event => setEngine(event.currentTarget.value === "Bing" ? "Bing" : "Google")}>
          {Object.keys(engines).map(name => <option key={name}>{name}</option>)}
        </select>
      </label>
      <button className={buttonClass} type="submit" disabled={!query.trim()}>{t.webSearchOpen}</button>
    </form>
  </section>;
}
