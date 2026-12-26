const form = document.querySelector("#setup");
const field = name => form.elements.namedItem(name);
const status = document.querySelector("#status");
const submit = document.querySelector("#submit");
let options;

function show(id, visible) {
  const section = document.getElementById(id);
  section.hidden = !visible;
  section.disabled = !visible;
}

function update() {
  const action = field("action").value;
  const upgrade = action === "upgrade";
  const same = field("database_mode").value === "same";
  const fresh = !upgrade || field("database_mode").value === "fresh";
  const changed = field("domain_mode").value !== "keep";
  show("upgrade", upgrade);
  show("database", Boolean(action));
  show("old-database", upgrade && !same);
  show("domains", Boolean(action));
  show("web-domain", changed);
  show("hub-domain", field("domain_mode").value === "split");
  show("hub-home", action === "new");
  show("accounts", Boolean(action) && fresh);
  show("smtp-options", upgrade && !fresh);
  show("smtp", Boolean(action) && (fresh || field("smtp_mode").value === "replace"));
  show("confirmation", Boolean(action));
  document.querySelector("#database-title").textContent = upgrade && same ? "Obecna baza danych" : "Docelowa baza danych";
  submit.textContent = upgrade ? "Aktualizuj" : "Zainstaluj";
  if (options) {
    const release = upgrade ? field("release").value : options.versions[0];
    const distinctAdc = options.adc_password_versions.includes(release);
    document.getElementById("owner-adc-password-label").hidden = !distinctAdc;
    field("owner_adc_password").disabled = !distinctAdc;
    document.getElementById("owner-password-label").textContent = distinctAdc ? "Hasło WebAdmina" : "Hasło Ownera (Hub i WebAdmin)";
    show("web-cert", options.scheme === "https");
    const webDomain = upgrade ? options.previous_web_domain : options.web_domain;
    const hubDomain = upgrade ? options.hub_domain : options.web_domain;
    document.querySelector("#default-domains").textContent = "WebAdmin " + webDomain + " · Hub " + hubDomain;
    const newHubDomain = field("domain_mode").value === "split"
      ? field("hub_domain").value : changed ? field("web_domain").value : hubDomain;
    const domain = newHubDomain.trim().toLowerCase() || hubDomain;
    const newWebDomain = (changed ? field("web_domain").value.trim().toLowerCase() : "") || webDomain;
    for (const [prefix, dns] of [["web", newWebDomain], ["hub", domain]]) {
      const custom = field(prefix + "_cert_mode").value === "custom";
      const input = field(prefix + "_cert_dir");
      input.required = custom;
      input.placeholder = custom ? "/ścieżka/do/katalogu" : "/etc/letsencrypt/live/" + dns;
    }
    const fallbackName = domain.length <= options.max_hub_name_bytes ? domain : options.default_hub_name;
    field("hub_name").placeholder = fallbackName;
    const name = field("hub_name").value || fallbackName;
    const directory = name.replaceAll("Ł", "L").replaceAll("ł", "l").normalize("NFKD")
      .replace(/[^\x00-\x7f]/g, "").toLowerCase().replace(/[^a-z0-9._-]+/g, "-")
      .replace(/^[._-]+|[._-]+$/g, "");
    field("hub_home").placeholder = options.hub_home_base + "/" + (directory || "nazwa-huba");
  }
}

function report(message, error = false) {
  status.textContent = message;
  status.toggleAttribute("data-error", error);
}

function links(result) {
  const container = document.querySelector("#ready-links");
  for (const [label, url] of [["Otwórz WebAdmin", result.webadmin], ["Połącz przez ADCS", result.adcs], ["Połącz przez ADC", result.adc]]) {
    if (!url) continue;
    const link = document.createElement("a");
    link.href = url;
    link.textContent = label;
    container.append(link);
  }
  container.hidden = false;
}

async function monitor(headers) {
  let interruptions = 0;
  for (;;) {
    let response, result;
    try {
      response = await fetch("/status", { headers, cache: "no-store" });
      result = await response.json();
      interruptions = 0;
    } catch (error) {
      if (++interruptions >= 12) throw error;
      await new Promise(resolve => setTimeout(resolve, 750));
      continue;
    }
    if (!response.ok) throw Error(result.error || "Nie można odczytać statusu instalacji.");
    report(result.message, result.state === "failed");
    if (result.state === "done") {
      links(result);
      return;
    }
    if (result.state === "failed") return;
    await new Promise(resolve => setTimeout(resolve, 750));
  }
}

form.addEventListener("change", update);
field("hub_name").addEventListener("input", update);
field("web_domain").addEventListener("input", update);
field("hub_domain").addEventListener("input", update);
form.addEventListener("submit", async event => {
  event.preventDefault();
  submit.disabled = true;
  report("Przekazywanie ustawień…");
  const headers = { "X-DC24H-Setup-Token": document.querySelector("#setup-token").value.trim() };
  let accepted = false;
  try {
    const response = await fetch("/install", {
      method: "POST",
      cache: "no-store",
      headers: { ...headers, "Content-Type": "application/json" },
      body: JSON.stringify(Object.fromEntries(new FormData(form))),
    });
    const result = await response.json();
    if (!response.ok) throw Error(result.error);
    accepted = true;
    for (const input of form.querySelectorAll('input[type="password"]')) input.value = "";
    form.hidden = true;
    await monitor(headers);
  } catch (error) {
    report(error.message || "Połączenie z instalatorem zostało przerwane.", true);
    if (!accepted) submit.disabled = false;
  }
});

fetch("/options", { cache: "no-store" }).then(response => {
  if (!response.ok) throw Error();
  return response.json();
}).then(data => {
  options = data;
  form.querySelector('option[value="upgrade"]').disabled = !data.can_upgrade;
  for (const version of data.versions) field("release").add(new Option(version, version));
  update();
}).catch(() => report("Nie można pobrać opcji instalacji.", true));
