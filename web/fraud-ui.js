"use strict";

let fraudCatalog = null;
let fraudEditing = null;

function resetFraud() {
  fraudCatalog = null;
  endFraudEdit();
  el("fraud-lookup").reset();
  el("fraud-activity").reset();
  el("fraud-activity-result").textContent = "";
  el("fraud-evidence").replaceChildren();
  el("fraud-cases").replaceChildren();
  el("fraud-result").replaceChildren();
  el("fraud-result").hidden = true;
}

function endFraudEdit() {
  fraudEditing = null;
  const form = el("fraud-form");
  form.reset();
  form.elements.reference.disabled = false;
  form.querySelector('[value="create"]').textContent = "Open case";
  el("fraud-edit-cancel").hidden = true;
}

async function loadFraud() {
  const session = user;
  const {catalog, cases} = await request("/api/fraud");
  if (user !== session) return;
  if (!fraudCatalog) {
    fraudCatalog = catalog;
    const form = el("fraud-form");
    form.elements.family.replaceChildren(...Object.entries(catalog.families).map(
      ([key, label]) => new Option(label, key)));
    el("fraud-evidence").innerHTML = Object.entries(catalog.groups).map(([group, title]) => {
      const signals = Object.entries(catalog.signals).filter(([, record]) => record[0] === group);
      return `<fieldset><legend>${esc(title)}</legend>${signals.map(([key, [, label]]) =>
        `<label>${esc(label)}<select name="signal-${esc(key)}"><option value="">Unknown</option>
          <option value="yes">Observed</option><option value="no">Checked and absent</option></select></label>`).join("")}</fieldset>`;
    }).join("");
  }
  el("fraud-cases").innerHTML = table(["Reference", "Category", "Assessment", "Case status", ""],
    cases.map(row => [esc(row.reference), esc(catalog.families[row.family]), esc(row.verdict),
      esc(row.status), `<button type="button" class="secondary" data-fraud-open="${esc(row.id)}">Open</button>`]));
}

function renderFraud(assessment, record) {
  const result = el("fraud-result");
  const {signals, actions, families, transitions, outcomes} = fraudCatalog;
  const models = {classical: "Classical logistic regression", quantum: "Simulated quantum kernel"};
  const observed = Object.entries(assessment.observations).filter(([, value]) => value === true);
  const modelValues = Object.entries(assessment.models);
  const resultTone = {"Urgent review": "high", "Review required": "needs-evidence",
    "Insufficient evidence": "unknown"};
  const canEdit = record && record.status !== "Closed";
  result.innerHTML = `
    <h2>${record ? `Case ${esc(record.reference)}` : "Fraud triage result"}</h2>
    <p>${esc(families[assessment.family])} · <span class="badge ${resultTone[assessment.verdict] || ""}">${esc(assessment.verdict)}</span>
      ${record ? ` · ${esc(record.status)}${record.outcome ? ` · ${esc(record.outcome)}` : ""}` : ""}</p>
    <p>${esc(assessment.checked)} of ${Object.keys(signals).length} checks completed.</p>
    <h3>Observed evidence</h3>
    ${observed.length ? `<ul>${observed.map(([id]) => `<li>${esc(signals[id][1])}</li>`).join("")}</ul>`
      : "<p>No specific indicators were marked observed.</p>"}
    <h3>Model assessment</h3>
    ${modelValues.length ? table(["Model", "Score (0–1)"],
      modelValues.map(([model, value]) => [esc(models[model]), esc(value.toFixed(3))]))
      : "<p>Model scores require all checks. The triage verdict uses available observations.</p>"}
    ${assessment.disagreement ? "<p><strong>The two models disagree at the review threshold. Check the source evidence.</strong></p>" : ""}
    <p class="quiet">Models use synthetic examples. Scores are uncalibrated indicators for review, and the quantum circuit runs on a classical simulator.</p>
    <h3>Response checklist</h3>
    <ul class="fraud-playbook">${assessment.playbook.map(id => {
      const done = record?.actions[id];
      return `<li>${esc(actions[id])}
        ${done ? `<small>Recorded by ${esc(done.actor)} · ${esc(date(done.at))}</small>`
        : canEdit ? `<button type="button" class="secondary" data-fraud-action="${esc(id)}">Mark done</button>` : ""}</li>`;
    }).join("")}</ul>
    ${record ? `
      <form id="fraud-status">
        <label>Update case status<select name="status" required>
          <option value="">Choose a status</option>
          ${transitions[record.status].map(status => `<option>${esc(status)}</option>`).join("")}
        </select></label>
        <label id="fraud-outcome" hidden>Investigation outcome<select name="outcome">
          <option value="">Choose an outcome</option>
          ${outcomes.map(outcome => `<option>${esc(outcome)}</option>`).join("")}
        </select></label>
        <div class="actions">
          <button type="submit" class="secondary">Save status</button>
          ${canEdit ? '<button type="button" id="fraud-edit" class="secondary">Reassess evidence</button><button type="button" id="fraud-payment" class="secondary">Rehearse payment recovery for this case</button>' : ""}
          <a class="quiet" href="/api/fraud/${encodeURIComponent(record.id)}/export">Export case JSON</a>
        </div>
      </form>
      <p class="quiet">Case ID ${esc(record.id)}</p>
      ${paymentCaseSummaries(record)}
      <details><summary>Case history</summary><ol>
        ${record.history.slice().reverse().map(entry =>
          `<li>${esc(entry.event)} · ${esc(entry.actor)} · ${esc(date(entry.at))}</li>`).join("")}
      </ol></details>` : ""}`;
  result.hidden = false;
  if (!record) return;
  const form = el("fraud-status");
  form.elements.status.onchange = () => {
    const closing = form.elements.status.value === "Closed";
    el("fraud-outcome").hidden = !closing;
    form.elements.outcome.required = closing;
  };
  form.onsubmit = event => {
    event.preventDefault();
    saveFraudChange(record, {change: "status", status: form.elements.status.value, outcome: form.elements.outcome.value});
  };
  result.querySelectorAll("[data-fraud-action]").forEach(button => {
    button.onclick = () => saveFraudChange(record, {change: "action", action: button.dataset.fraudAction});
  });
  if (canEdit) {
    el("fraud-edit").onclick = () => editFraud(record);
    el("fraud-payment").onclick = () => selectPaymentCase(record);
  }
}

function writeFraudSignals(values) {
  const form = el("fraud-form");
  Object.keys(fraudCatalog.signals).forEach(key => {
    const value = values[key];
    form.elements[`signal-${key}`].value = value === true ? "yes" : value === false ? "no" : "";
  });
}

function editFraud(record) {
  fraudEditing = record;
  const form = el("fraud-form");
  form.elements.family.value = record.assessment.family;
  form.elements.mode.value = record.assessment.mode;
  form.elements.reference.value = record.reference;
  form.elements.reference.disabled = true;
  writeFraudSignals(record.assessment.observations);
  form.querySelector('[value="create"]').textContent = "Save reassessment";
  el("fraud-edit-cancel").hidden = false;
  form.scrollIntoView({block: "center"});
}

async function openFraud(id) {
  const session = user;
  try {
    alertMessage();
    const record = await request(`/api/fraud/${encodeURIComponent(id)}`);
    if (user === session) {
      endFraudEdit();
      renderFraud(record.assessment, record);
      el("fraud-result").scrollIntoView({block: "start"});
    }
  } catch (error) {
    if (user === session) alertMessage(error.message, true);
  }
}

async function saveFraudChange(record, change) {
  const session = user;
  try {
    alertMessage();
    const saved = await request("/api/fraud", {id: record.id, revision: record.revision, ...change});
    if (user !== session) return;
    renderFraud(saved.assessment, saved);
    await loadFraud();
  } catch (error) {
    if (user === session) alertMessage(error.message, true);
  }
}

function mountFraud() {
  const form = el("fraud-form");
  el("fraud-edit-cancel").onclick = endFraudEdit;
  el("fraud-example").onclick = () => {
    if (!fraudCatalog) return;
    endFraudEdit();
    form.elements.family.value = "vendor";
    const example = Object.fromEntries(Object.keys(fraudCatalog.signals).map(key => [key, false]));
    ["destination", "approvals", "pressure", "callback"].forEach(key => { example[key] = true; });
    writeFraudSignals(example);
  };
  el("fraud-cases").onclick = event => {
    const button = event.target.closest("[data-fraud-open]");
    if (button) openFraud(button.dataset.fraudOpen);
  };
  el("fraud-lookup").onsubmit = event => {
    event.preventDefault();
    openFraud(event.currentTarget.elements.id.value.trim());
  };
  el("fraud-activity").onsubmit = async event => {
    event.preventDefault();
    const session = user;
    const inputs = event.currentTarget.elements;
    const output = el("fraud-activity-result");
    output.textContent = "";
    try {
      alertMessage();
      const result = await request("/api/fraud", {change: "activity", csv: inputs.csv.value,
        threshold: inputs.threshold.valueAsNumber});
      if (user === session) output.textContent = `${result.rows} rows checked. ${result.repeatedReferences} repeated reference(s). ${result.highVelocityEntities} entities exceeded the threshold in a five-minute window.`;
    } catch (error) {
      if (user === session) alertMessage(error.message, true);
    }
  };
  form.onsubmit = async event => {
    event.preventDefault();
    if (!fraudCatalog) return;
    const session = user;
    const commit = event.submitter?.value === "create";
    const button = event.submitter || form.querySelector('[value="preview"]');
    const {family, mode, reference} = form.elements;
    const observations = Object.fromEntries(Object.keys(fraudCatalog.signals).map(key => {
      const value = form.elements[`signal-${key}`].value;
      return [key, value ? value === "yes" : null];
    }));
    const data = {family: family.value, mode: mode.value, reference: reference.value.trim(), observations};
    button.disabled = true;
    try {
      alertMessage();
      const change = commit ? (fraudEditing ? "reassess" : "create") : "preview";
      if (fraudEditing && commit) Object.assign(data, {id: fraudEditing.id, revision: fraudEditing.revision});
      const result = await request("/api/fraud", {change, ...data});
      if (user !== session) return;
      renderFraud(result.assessment || result, commit ? result : null);
      if (commit) {
        endFraudEdit();
        await loadFraud();
      }
      el("fraud-result").scrollIntoView({block: "start"});
    } catch (error) {
      if (user === session) alertMessage(error.message, true);
    } finally {
      button.disabled = false;
    }
  };
}
