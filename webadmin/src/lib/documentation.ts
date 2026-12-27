declare const __WEBADMIN_DOC_REF__: string;

export function webadminDocumentation(language: "us" | "pl"): string {
  const source = `https://github.com/adrianf87/dc24h.eu/blob/${__WEBADMIN_DOC_REF__}`;
  return language === "pl" ? `${source}/doc/pl/WEBADMIN.md` : `${source}/doc/us/WEBADMIN.md`;
}
