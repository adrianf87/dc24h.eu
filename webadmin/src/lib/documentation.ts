export const WEBADMIN_DOC_REF = "13ee8c41da5e41979f2ea3d9c38e1a9e906ef05a";

export function webadminDocumentation(language: "us" | "pl"): string {
  return "https://github.com/adrianf87/dc24h.eu/blob/" + WEBADMIN_DOC_REF + "/doc/" + language + "/WEBADMIN.md";
}
