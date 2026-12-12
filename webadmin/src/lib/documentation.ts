export const WEBADMIN_DOC_REF = "80c0ee4917f33d399e554688f5d5f37e1698ca35";

export function webadminDocumentation(language: "us" | "pl"): string {
  return "https://github.com/adrianf87/dc24h.eu/blob/" + WEBADMIN_DOC_REF + "/doc/" + language + "/WEBADMIN.md";
}
