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
  const mode = field("database_mode").value;
  const current = mode === "same" || mode === "rebuild";
  const fresh = !upgrade || mode === "fresh";
  document.querySelector("#database-mode-description").textContent =
    field("database_mode").selectedOptions[0].dataset.description || "";
  const changed = field("domain_mode").value !== "keep";
  show("upgrade", upgrade);
  show("database", Boolean(action));
  show("old-database", upgrade && !current);
  show("rebuild-confirmation", upgrade && mode === "rebuild");
  show("domains", Boolean(action));
  show("web-domain", changed);
  show("hub-domain", field("domain_mode").value === "split");
  show("accounts", Boolean(action) && fresh);
  show("smtp", Boolean(action) && fresh);
  show("confirmation", Boolean(action));
  document.querySelector("#database-title").textContent = upgrade && current ? "Obecna baza danych MySQL" : "Docelowa baza danych MySQL";
  submit.textContent = upgrade ? "Aktualizuj" : "Zainstaluj";
  if (options) {
    const webDomain = upgrade ? options.previous_web_domain : options.web_domain;
    const hubDomain = upgrade ? options.hub_domain : options.web_domain;
    document.querySelector("#default-domains").textContent = "WebAdmin " + webDomain + " · Hub " + hubDomain;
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
  document.querySelector("#web-cert").hidden = data.scheme !== "https";
  update();
}).catch(() => report("Nie można pobrać opcji instalacji.", true));
