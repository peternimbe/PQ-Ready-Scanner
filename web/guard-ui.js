"use strict";

const guardPresets = {
  migration: ["provenance", "tls", "deployment", "inventory", "recovery"],
  release: ["provenance", "signing", "identity", "keys", "recovery"],
  workload: ["provenance", "job", "identity", "recovery"],
  transition: ["provenance", "pq-tls", "standard", "agility", "history", "recovery"],
};

let guardCatalog;

function guardOption(value, label) {
  return `<option value="${esc(value)}">${esc(label)}</option>`;
}

function guardTypes() {
  return { ...guardCatalog.reportGates, ...guardCatalog.documentGates, job: guardCatalog.jobGate };
}

function newGuardGate(kind) {
  const box = document.createElement("fieldset");
  box.className = "guard-gate";
  box.innerHTML = `<legend>Release requirement</legend>
    <div class="context-grid">
      <label>Check<select name="kind">${Object.entries(guardTypes()).map(([k, label]) => guardOption(k, label)).join("")}</select></label>
      <label>Evidence lifetime (days)<input type="number" name="days" min="1" max="365" value="30" required></label>
    </div>
    <div class="guard-inputs"></div>
    <button type="button" class="link-button">Remove requirement</button>`;
  box.querySelector("button").onclick = () => box.remove();
  const select = box.querySelector("select");
  select.value = kind;
  function fields() {
    const selected = select.value;
    const inputs = box.querySelector(".guard-inputs");
    if (selected in guardCatalog.reportGates) {
      const saved = reports.filter(r => r.kind !== "Example"
        && (!["tls", "pq-tls", "monitor", "deployment"].includes(selected) || r.tlsPolicy)
        && (selected !== "deployment" || r.deploymentPolicy?.configured)
        && (selected !== "standard" || r.standardsAssessments?.length));
      inputs.innerHTML = `<label>Saved assessment<select name="reportId" required>
        <option value="">Choose an assessment</option>
        ${saved.map(r => guardOption(r.id, r.asset + " · " + date(r.created))).join("")}
        </select></label><div class="guard-report-fields"></div>`;
      const report = inputs.querySelector("select");
      function updateReport() {
        const savedReport = saved.find(r => r.id === report.value);
        const extra = inputs.querySelector(".guard-report-fields");
        extra.innerHTML = selected === "standard" ? `<label>Standards mapping<select name="standard" required>
          ${(savedReport?.standardsAssessments || []).map(r => guardOption(r.id, r.name)).join("")}</select></label>`
          : selected === "pq-tls" ? `<label>Required measurement profile<select name="profile" required>
          ${(savedReport?.profiles || []).map(r => guardOption(r.name, r.name)).join("")}</select></label>`
          : selected === "monitor" ? '<label>Network used by the monitor<input name="network" required maxlength="180"></label>' : "";
      }
      report.onchange = updateReport;
      updateReport();
    } else {
      inputs.innerHTML = '<label>Asset or component<input name="asset" required maxlength="160"></label>';
      if (selected === "job") {
        inputs.insertAdjacentHTML("beforeend", `<div class="context-grid">
          <label>Candidate circuit SHA-256<input name="candidateSHA256" pattern="[a-fA-F0-9]{64}" required></label>
          <label>Issuer raw public key SHA-256<input name="issuerSHA256" pattern="[a-fA-F0-9]{64}" required></label>
          <label>Approved reference source SHA-256<input name="sourceSHA256" pattern="[a-fA-F0-9]{64}" required></label>
          <label>Reference identifier<input name="reference" required maxlength="48"></label>
        </div>`);
      }
    }
  }
  select.onchange = fields;
  fields();
  el("guard-gates").append(box);
}

function guardPreset() {
  el("guard-gates").replaceChildren();
  guardPresets[el("guard-preset").value].forEach(newGuardGate);
}

async function loadGuard() {
  const catalog = await request("/api/guard");
  if (!user || el("guard").hidden) return;
  guardCatalog = catalog;
  el("guard-cases").innerHTML = catalog.cases.length ? table(["Release", "Environment", "Open"],
    catalog.cases.map(row => [esc(row.title) + " · " + esc(row.release), esc(row.environment),
      `<button type="button" class="secondary" data-guard-case="${esc(row.id)}">View decision</button>`]))
    : '<p class="quiet">No release cases have been recorded.</p>';
  if (!el("guard-gates").children.length) guardPreset();
}

function guardPayload(form, result, action) {
  const fields = Object.fromEntries(new FormData(form));
  return { ...fields, action, id: result.policy.id, evidenceSHA256: result.evidenceSHA256 };
}

async function postGuard(result, form, action, values = {}) {
  try {
    const updated = await request("/api/guard", { ...guardPayload(form, result, action), ...values });
    if (user && !el("guard").hidden) renderGuard(updated);
  } catch (error) {
    alertMessage(error.message, true);
  }
}

function documentGateForm(row) {
  return `<details><summary>Record evidence</summary><form class="guard-proof" data-gate="${esc(row.id)}">
    <label>Result<select name="status"><option>Pass</option><option>Block</option></select></label>
    <label>Observed at<input name="observedAt" type="datetime-local" required></label>
    <label>Evidence reference<input name="reference" required maxlength="500"></label>
    <label>Evidence document SHA-256<input name="documentSHA256" pattern="[a-fA-F0-9]{64}" required></label>
    <label>What the evidence shows<textarea name="summary" required maxlength="1000"></textarea></label>
    <button type="submit" class="secondary">Save evidence</button>
  </form></details>`;
}

function jobGateForm(row) {
  return `<details><summary>Verify a circuit receipt</summary><form class="guard-proof" data-gate="${esc(row.id)}" data-job>
    <label>Quantum Job Guard receipt JSON<input name="receipt" type="file" accept=".json,application/json" required></label>
    <label>Issuer raw public key (64 hex digits)<input name="publicKey" pattern="[a-fA-F0-9]{64}" required></label>
    <button type="submit" class="secondary">Verify receipt</button>
  </form></details>`;
}

function renderGuard(result) {
  const policy = result.policy;
  const review = ["Review required", "Reapproval required"].includes(result.decision);
  el("guard-result").hidden = false;
  el("guard-result").innerHTML = `<div class="section-heading"><h2>${esc(policy.title)} ${badge(result.decision)}</h2>
    <div class="actions"><button type="button" id="guard-refresh" class="secondary">Refresh decision</button>
    <a class="secondary" href="/api/guard/${esc(policy.id)}/export" download>Export decision</a></div></div>
    <p>${esc(policy.release)} · ${esc(policy.environment)}</p>
    <p class="quiet">Release artifact SHA-256 <code>${esc(policy.artifactSHA256)}</code></p>
    ${result.gates.map(row => `<article class="guard-requirement">
      <h3>${esc(row.label)} ${badge(row.status)}</h3>
      <p class="quiet">${esc(row.asset)} · ${esc(row.maxAgeDays)}-day evidence lifetime</p>
      <p>${esc(row.reason)}</p>
      ${row.evidence?.reportId ? `<button type="button" class="secondary" data-report="${esc(row.evidence.reportId)}">Open assessment</button>` : ""}
      ${row.evidence ? `<details><summary>Evidence details</summary><pre>${esc(JSON.stringify(row.evidence, null, 2))}</pre></details>` : ""}
      ${row.kind === "job" ? jobGateForm(row) : row.kind in guardCatalog.documentGates || row.kind === "inventory" ? documentGateForm(row) : ""}
    </article>`).join("")}
    ${result.approval ? `<p>Last review by <strong>${esc(result.approval.approvedBy)}</strong> · ${esc(date(result.approval.approvedAt))}</p>
      <p>${esc(result.approval.note)}</p>` : ""}
    ${review ? user.role === "Administrator" ? `<form id="guard-approve"><label>Independent review rationale
      <textarea name="note" required maxlength="1000"></textarea></label>
      <button class="primary" type="submit">Approve current evidence</button></form>`
      : '<p>An independent administrator must review the current evidence.</p>' : ""}
    <details><summary>Decision history (${result.history.length})</summary>
    ${table(["Time", "Action", "Account"], result.history.map(event => [esc(date(event.at)), esc(event.action), esc(event.actor)]))}
    </details>`;
  el("guard-refresh").onclick = () => showGuard(policy.id).catch(error => alertMessage(error.message, true));
  if (el("guard-approve")) el("guard-approve").onsubmit = async event => {
    event.preventDefault();
    await postGuard(result, event.target, "approve");
  };
  for (const form of el("guard-result").querySelectorAll(".guard-proof")) {
    form.onsubmit = async event => {
      event.preventDefault();
      try {
        const values = { gateId: form.dataset.gate };
        if ("job" in form.dataset) {
          const file = form.elements.receipt.files[0];
          if (!file || file.size > 200000) throw new Error("Choose a receipt JSON file below 200 KB.");
          values.receipt = JSON.parse(await file.text());
        } else {
          values.observedAt = new Date(form.elements.observedAt.value).toISOString();
        }
        await postGuard(result, form, "evidence", values);
      } catch (error) {
        alertMessage(error.message, true);
      }
    };
  }
  el("guard-result").scrollIntoView({block: "start"});
}

async function showGuard(id) {
  const state = await request("/api/guard/" + encodeURIComponent(id));
  if (user && !el("guard").hidden) renderGuard(state);
}

function mountGuard() {
  el("guard-preset").onchange = guardPreset;
  el("guard-add-gate").onclick = () => newGuardGate("signing");
  el("guard-create").onsubmit = async event => {
    event.preventDefault();
    try {
      const form = event.target;
      const fields = new FormData(form);
      const gates = [...el("guard-gates").children].map(box => {
        const gate = Object.fromEntries([...box.querySelectorAll("input,select")].map(input => [input.name, input.value]));
        gate.maxAgeDays = Number(gate.days);
        return gate;
      });
      const result = await request("/api/guard", {
        action: "create", title: fields.get("title"), release: fields.get("release"),
        environment: fields.get("environment"), artifactSHA256: fields.get("artifactSHA256"), gates,
      });
      await loadGuard();
      if (user && !el("guard").hidden) {
        el("guard-builder").open = false;
        renderGuard(result);
      }
    } catch (error) {
      alertMessage(error.message, true);
    }
  };
}
