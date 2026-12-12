declare const __WEBADMIN_DOC_REF__: string;

export function webadminDocumentation(language: "us" | "pl"): string {
  return "https://github.com/adrianf87/dc24h.eu/blob/" + __WEBADMIN_DOC_REF__ + "/doc/" + language + "/WEBADMIN.md";
}
