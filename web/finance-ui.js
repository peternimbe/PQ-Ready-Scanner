"use strict";

let financeState;
let financeCatalog;
let financeStep = 0;
let financeBusy = false;

const financeTitles = ["Inventory critical services", "Assign the migration plan", "Measure the 90-day pilot"];
const financeDimensionIcons = ["✦", "◴", "◇", "↻", "◉"];

function financeInput(label, key, value = "", options = {}) {
  const {type = "text", max = 160, hint = "", required = false} = options;
  const limits = type === "number" ? `min="0" max="${max}" step="any"` : type === "date" ? 'max="9999-12-31"' : `maxlength="${max}"`;
  return `<label>${esc(label)}<input type="${type}" name="${key}" value="${esc(value ?? "")}" ${limits}${required ? " required" : ""}>
    ${hint ? `<span class="quiet">${esc(hint)}</span>` : ""}</label>`;
}

function financeSelect(label, key, value, choices) {
  return `<label>${esc(label)}<select name="${key}">${choices.map(option =>
    `<option${option === value ? " selected" : ""}>${esc(option)}</option>`).join("")}</select></label>`;
}

function financeInventory(draft) {
  return `<p>Start with one important service. Use system names and internal references. Leave unknown values blank.</p>
    <div class="finance-fields">${financeInput("Institution name", "institution", draft.institution)}
      ${financeSelect("Institution type", "type", draft.type, financeCatalog.types)}</div>
    <div class="finance-services">${draft.services.map((row, index) => `<fieldset data-finance-row="${index}">
      <legend>${esc(row.name || `Service ${index + 1}`)}</legend>
      <div class="finance-fields">${financeInput("Service name", "name", row.name, {required: true})}
        ${financeSelect("Payment service", "service", row.service, financeCatalog.services)}
        ${financeSelect("Key exchange or protection", "exchange", row.exchange, financeCatalog.crypto)}
        ${financeSelect("Digital signatures", "signature", row.signature, financeCatalog.crypto)}</div>
      <label class="check"><input type="checkbox" name="critical" ${row.critical ? "checked" : ""}> Critical to payment or banking operations</label>
      <details><summary>Data, vendors and evidence</summary>
        <div class="finance-fields">
          ${financeInput("Confidentiality needed (years)", "years", row.years, {type:"number", max:100})}
          ${financeInput("Technology provider", "provider", row.provider)}
          ${financeInput("Vendor migration target", "vendorDate", row.vendorDate, {type:"date"})}
          ${financeInput("Vendor interoperability evidence reference", "vendorEvidence", row.vendorEvidence, {max:300})}
          ${financeInput("Algorithms, key lifetimes or certificates", "keyDetails", row.keyDetails, {max:300})}
          ${financeInput("Assessment or verification reference", "serviceEvidence", row.serviceEvidence, {max:300})}
        </div>
      </details>
      <details><summary>Five readiness checks</summary><div class="finance-fields">
        ${Object.entries(financeCatalog.dimensions).map(([key, [label, hint]]) =>
          financeSelect(label, `dimension-${key}`, row.dimensions?.[key], financeCatalog.dimensionStates)
            .replace("</label>", `<span class="quiet">${esc(hint)}</span></label>`)).join("")}
      </div><p class="quiet">Add an assessment reference under Data, vendors and evidence before marking a check ready.</p></details>
      <button type="button" class="secondary finance-remove" data-finance-remove="${index}">Remove service</button>
    </fieldset>`).join("")}</div>
    <button type="button" id="finance-add" class="secondary" ${draft.services.length >= 24 ? "disabled" : ""}>＋ Add service</button>`;
}

function financePlan(draft) {
  return `<p>Name an accountable board sponsor and give each service an owner, action and target date.</p>
    <div class="finance-fields">${financeInput("Board sponsor or accountable committee", "boardOwner", draft.boardOwner)}
      ${financeSelect("Board review status", "boardStatus", draft.boardStatus, financeCatalog.board)}
      ${financeInput("Board decision reference", "boardRef", draft.boardRef)}</div>
    ${draft.services.length ? `<div class="finance-services">${draft.services.map((row, index) => `<fieldset data-finance-row="${index}">
      <legend>${esc(row.name)}</legend><div class="finance-fields">
        ${financeInput("Migration owner", "owner", row.owner)}
        ${financeInput("Next action", "action", row.action, {max:300})}
        ${financeInput("Target date", "due", row.due, {type:"date"})}
        ${financeSelect("Progress", "status", row.status, financeCatalog.states)}
      </div></fieldset>`).join("")}</div>` : "<p class='quiet'>Add a service in Inventory to assign its migration action.</p>"}`;
}

function financePilot(draft) {
  return `<p>Record your baseline and agree targets before entering pilot results. Use measurements from controlled tests only.</p>
    <div class="finance-fields">
      ${financeInput("Pilot start date", "pilotStart", draft.pilotStart, {type:"date", hint:"The proposed pilot lasts 90 days."})}
      ${financeInput("Participating institutions or roles", "participants", draft.participants, {max:300, hint:"List confirmed participants only."})}
      ${financeInput("Test evidence reference", "pilotEvidence", draft.pilotEvidence, {max:300})}
    </div>
    <details><summary>Need a practice run?</summary><p>The Payment Resilience Lab rehearses outages, fraud surges and ledger disagreements with synthetic data.</p>
      <button type="button" class="secondary" data-page="fraud">Open Payment Resilience Lab</button></details>
    <div class="finance-pilot-grid">${Object.entries(financeCatalog.metrics).map(([key, [name, unit, minimum]]) => {
      const values = draft.metrics[key];
      const field = {type:"number", max:unit === "%" ? 100 : 1000000};
      return `<fieldset data-finance-metric="${key}"><legend>${esc(name)} (${esc(unit)})</legend>
        <div class="finance-fields">${financeInput("Baseline", "baseline", values.baseline, field)}
          ${financeInput(minimum ? "Minimum target" : "Maximum target", "limit", values.limit, field)}
          ${financeInput("Pilot result", "pilot", values.pilot, field)}</div></fieldset>`;
    }).join("")}</div>`;
}

function financeReadFields(container, target, selector) {
  for (const input of container.querySelectorAll(selector)) {
    if (!input.name || input.name.startsWith("dimension-")) continue;
    target[input.name] = input.type === "checkbox" ? input.checked :
      input.type === "number" ? (input.value === "" ? null : input.valueAsNumber) : input.value.trim();
  }
}

function collectFinance() {
  const draft = financeState.brief.draft;
  const body = el("finance-step-body");
  const ownFields = [...body.querySelectorAll("input, select")].filter(node => !node.closest("fieldset"));
  for (const input of ownFields) draft[input.name] = input.value.trim();
  for (const row of body.querySelectorAll("[data-finance-row]")) {
    const service = draft.services[Number(row.dataset.financeRow)];
    financeReadFields(row, service, "input, select");
    if (financeStep === 0) service.dimensions = Object.fromEntries(
      [...row.querySelectorAll('[name^="dimension-"]')].map(input => [input.name.slice(10), input.value]));
  }
  for (const metric of body.querySelectorAll("[data-finance-metric]")) {
    financeReadFields(metric, draft.metrics[metric.dataset.financeMetric], "input");
  }
}

function showFinanceStep(step, focus = true) {
  financeStep = step;
  const draft = financeState.brief.draft;
  const body = el("finance-step-body");
  body.innerHTML = `<h3 id="finance-step-heading" tabindex="-1">${financeTitles[step]}</h3>`
    + [financeInventory, financePlan, financePilot][step](draft);
  el("finance-steps").querySelectorAll("button").forEach((button, index) => {
    if (index === step) button.setAttribute("aria-current", "step");
    else button.removeAttribute("aria-current");
  });
  el("finance-back").hidden = step === 0;
  el("finance-next").textContent = step === 2 ? "Save & review report" : "Save & continue →";
  if (focus) el("finance-step-heading").focus();
}

function financeExport(brief) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(brief, null, 2)], {type:"application/json"}));
  const link = document.createElement("a");
  link.href = url;
  link.download = "pq-ready-ghana-financial-readiness.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function renderFinanceReport(brief) {
  const target = el("finance-report");
  const {draft} = brief;
  const metrics = Object.entries(financeCatalog.metrics);
  target.innerHTML = `<div class="section-heading"><div><p class="eyebrow">PQ-READY GHANA · FINANCIAL READINESS</p>
    <h2>${esc(draft.institution || "Institution readiness report")}</h2></div>
    <button type="button" class="secondary" id="finance-export">Download report JSON</button></div>
    <p>${esc(draft.type)} · ${esc(brief.status)}</p>
    <div class="finance-overview">
      <div><span aria-hidden="true">▤</span><strong>${draft.services.length}</strong>Services inventoried</div>
      <div><span aria-hidden="true">↗</span><strong>${brief.priorityServices.length}</strong>Priority services</div>
      <div><span aria-hidden="true">◴</span><strong>${brief.planGaps}</strong>Incomplete action plans</div>
    </div>
    <p><strong>Priority services</strong> ${esc(brief.priorityServices.join(", ") || "None identified from the information entered.")}</p>
    <p><strong>Shared providers</strong> ${esc(brief.sharedProviders.map(row => `${row.name} (${row.services.length} services)`).join(", ") || "None recorded across multiple services.")}</p>
    <p><strong>Board review</strong> ${esc(draft.boardStatus)} · ${esc(draft.boardOwner || "Sponsor not recorded")}${draft.boardRef ? ` · ${esc(draft.boardRef)}` : ""}</p>
    <h3>Five readiness checks</h3>
    <div class="finance-dimensions">${Object.entries(financeCatalog.dimensions).map(([key, [label, hint]], index) => {
      const row = brief.dimensions[key];
      return `<article><span class="dimension-icon" aria-hidden="true">${financeDimensionIcons[index]}</span><h4>${esc(label)}</h4><p>${esc(hint)}</p>
        <div class="actions">${financeCatalog.dimensionStates.map(state => badge(`${state} · ${row[state]}`)).join("")}</div></article>`;
    }).join("")}</div>
    <h3>90-day pilot <span class="badge">${esc(brief.pilotResult)}</span></h3>
    ${draft.pilotStart && brief.pilotEnd ? `<p>${esc(draft.pilotStart)} to ${esc(brief.pilotEnd)}${draft.participants ? ` · ${esc(draft.participants)}` : ""}</p>` : ""}
    ${table(["Metric", "Baseline", "Target", "Pilot", "Result"], metrics.map(([key, [name, unit, minimum]]) => {
      const row = draft.metrics[key];
      return [esc(`${name} (${unit})`), esc(row.baseline ?? "—"), esc(row.limit === null ? "—" : `${minimum ? "≥" : "≤"} ${row.limit}`),
        esc(row.pilot ?? "—"), badge(brief.pilotGates[key])];
    }))}
    <div class="finance-phases">${brief.phases.map(step => `<article><strong>Days ${esc(step.days)}</strong><p>${esc(step.action)}</p></article>`).join("")}</div>
    <p class="quiet">This assessment supports a possible Bank of Ghana and GhIPSS pilot. No official submission or live payment test is performed.</p>
    <p class="quiet"><a href="https://www.bog.gov.gh/reg_directives/cyber-and-information-security-directive-2026/" target="_blank" rel="noopener noreferrer">Bank of Ghana directive</a> ·
      <a href="https://ghipss.net/our-services/real-time-payments/" target="_blank" rel="noopener noreferrer">GhIPSS payment rails</a></p>`;
  target.hidden = false;
  el("finance-export").onclick = () => financeExport(brief);
  target.scrollIntoView({block:"start"});
}

function resetFinance() {
  financeState = undefined;
  financeCatalog = undefined;
  financeStep = 0;
  financeBusy = false;
  el("finance-step-body").replaceChildren();
  el("finance-report").replaceChildren();
  el("finance-report").hidden = true;
  el("finance-status").textContent = "";
}

async function loadFinance() {
  if (financeState) return;
  const session = user;
  el("finance-status").textContent = "Loading your draft…";
  try {
    const result = await request("/api/finance");
    if (user !== session) return;
    financeState = result;
    financeCatalog = result.catalog;
    showFinanceStep(0);
    el("finance-status").textContent = result.revision ? "Saved draft loaded." : "";
  } catch (error) {
    el("finance-status").textContent = "";
    throw error;
  }
}

function markFinanceChanged() {
  el("finance-status").textContent = "Unsaved changes";
  el("finance-report").hidden = true;
}

async function saveFinance(next) {
  const form = el("finance-form");
  if (!financeState || financeBusy || !form.reportValidity()) return;
  const session = user;
  collectFinance();
  financeBusy = true;
  form.inert = true;
  el("finance-status").textContent = "Saving draft…";
  try {
    const response = await request("/api/finance", {...financeState.brief.draft, revision: financeState.revision});
    if (user !== session) return;
    Object.assign(financeState, response);
    form.inert = false;
    if (next && financeStep < 2) showFinanceStep(financeStep + 1);
    else if (next) renderFinanceReport(response.brief);
    el("finance-status").textContent = "Draft saved.";
  } catch (error) {
    if (user === session) el("finance-status").textContent = error.message;
  } finally {
    financeBusy = false;
    form.inert = false;
  }
}

function mountFinance() {
  const form = el("finance-form");
  form.onsubmit = event => { event.preventDefault(); saveFinance(true); };
  form.oninput = markFinanceChanged;
  el("finance-save").onclick = () => saveFinance(false);
  function navigate(step) {
    if (!financeState || financeBusy || !form.reportValidity()) return;
    collectFinance();
    showFinanceStep(step);
  }
  el("finance-back").onclick = () => navigate(financeStep - 1);
  el("finance-steps").onclick = event => {
    const button = event.target.closest("[data-finance-step]");
    if (button) navigate(Number(button.dataset.financeStep));
  };
  el("finance-step-body").onclick = event => {
    const button = event.target.closest("#finance-add, [data-finance-remove]");
    if (!button || financeBusy) return;
    const draft = financeState.brief.draft;
    collectFinance();
    if (button.id === "finance-add") {
      draft.services.push({name:"", service:financeCatalog.services[0], critical:true,
        exchange:"Unknown", signature:"Unknown", status:financeCatalog.states[0]});
      showFinanceStep(0, false);
      form.querySelector(".finance-services fieldset:last-child input").focus();
    } else if (button.dataset.financeRemove !== undefined) {
      draft.services.splice(Number(button.dataset.financeRemove), 1);
      showFinanceStep(0);
    } else return;
    markFinanceChanged();
  };
}
