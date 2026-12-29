declare const __WEBADMIN_DOC_REF__: string;

export function webadminDocumentation(language: "us" | "pl", windows = false): string {
  const source = `https://github.com/adrianf87/dc24h.eu/blob/${__WEBADMIN_DOC_REF__}`;
  const document = windows ? "WINDOWS.md" : "WEBADMIN.md";
  return `${source}/doc/${language}/${document}`;
}
