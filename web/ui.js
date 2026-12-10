"use strict";

const el = id => document.getElementById(id);
const pages = { overview: "Overview", readiness: "Ghana readiness", finance: "Financial readiness", scan: "New assessment",
  inventory: "Inventory & migration", benchmark: "Ghana Readiness Benchmark", manual: "User manual", guard: "Quantum Guard", phishing: "Phishing triage", fraud: "Fraud triage", monitoring: "Monitoring & validation", account: "Account", report: "Assessment report" };
const isTls = record => ["HTTPS", "Service TLS"].includes(record?.kind);
const states = ["Open", "Planned", "In progress", "Blocked", "Exception", "Verified"];
const scanForm = el("scan-form");
const contextTemplate = el("context-fields");
let reports = [];
let user = null;
let setup = false;
let activeAssessment = false;
let hideProgress;

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, char =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[char]);
}

function badge(value) {
  const css = String(value).toLowerCase().replace(/[^a-z0-9]+/g, "-");
  return `<span class="badge ${css}">${esc(value)}</span>`;
}

function date(value) {
  return new Date(value).toLocaleString();
}

function alertMessage(message = "", isError = false) {
  const alert = el("alert");
  alert.hidden = !message;
  alert.textContent = message;
  alert.classList.toggle("error", isError);
}

function show(page) {
  Object.keys(pages).forEach(key => { el(key).hidden = key !== page; });
  el("workspace").dataset.page = page;
  document.querySelectorAll("nav [data-page]").forEach(button => {
    if (button.dataset.page === page) {
      button.setAttribute("aria-current", "page");
      const group = button.closest("details");
      if (group) group.open = true;
    }
    else button.removeAttribute("aria-current");
  });
  el("page-title").textContent = page === "account" && user?.role === "Administrator" ? "Users & activity" : pages[page];
  el("module-icon").textContent = document.querySelector(`nav [data-page="${page}"] span`)?.textContent || "◎";
  el("new-scan").hidden = page === "scan";
  alertMessage();
  window.scrollTo(0, 0);
}

async function request(path, data, signingIn = false) {
  const headers = signingIn ? { "X-QAnanse-Login": "1" } : { "X-QAnanse-Token": user?.csrf || "" };
  const options = data ? { method: "POST",
    headers: { ...headers, "Content-Type": "application/json" }, body: JSON.stringify(data) } : {};
  const response = await fetch(path, options);
  const result = await response.json();
  if (response.status === 401 && !signingIn && user) locked(false, "Your session ended. Sign in again.");
  if (!response.ok) throw new Error(result.error || "The request failed.");
  return result;
}

function table(headers, rows) {
  if (!rows.length) return '<p class="empty">No entries to display.</p>';
  return `<div class="table-wrap"><table><thead><tr>${headers.map(text => `<th scope="col">${esc(text)}</th>`).join("")}</tr></thead><tbody>${rows.map(cells =>
    `<tr>${cells.map(cell => `<td>${cell}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
}

function reportTable(entries) {
  return table(["Asset", "Evidence", "Priority", "State", "Assessed", "Report"], entries.map(record => [
    `<strong>${esc(record.asset)}</strong><br><span class="quiet">${esc(record.context.owner)}</span>`,
    esc(record.kind), badge(record.priority), badge(record.workflow.state), esc(date(record.created)),
    `<button class="secondary" data-report="${esc(record.id)}" type="button">Open</button>`,
  ]));
}

function refreshViews() {
  const keys = new Set();
  const latest = reports.filter(record => {
    const key = JSON.stringify([record.asset, record.kind]);
    if (keys.has(key)) return false;
    keys.add(key);
    return true;
  });
  const live = latest.filter(record => record.kind !== "Example");
  const values = [
    ["Assets assessed", new Set(live.map(record => record.asset)).size, "▤"],
    ["High-priority assessments", live.filter(r => r.priority === "High").length, "↗"],
    ["Assessments needing evidence", live.filter(r => r.priority === "Needs evidence").length, "◴"],
    ["Verified assessments", live.filter(r => r.workflow.state === "Verified").length, "✓"],
  ];
  el("metrics").innerHTML = values.map(([label, value, icon]) =>
    `<div class="metric"><span class="metric-symbol" aria-hidden="true">${icon}</span><strong>${value}</strong><span>${esc(label)}</span></div>`).join("");
  updateOverviewPulse(live);
  el("recent").innerHTML = latest.length ? reportTable(latest.slice(0, 6)) :
    '<p class="empty">Start with a live assessment, source files, or the university portal example.</p>';
  filterInventory();
}

function filterInventory() {
  const search = el("search").value.trim().toLowerCase();
  const kind = el("kind").value;
  const priority = el("priority").value;
  el("inventory-list").innerHTML = reportTable(reports.filter(record =>
    (!kind || kind === record.kind) && (!priority || priority === record.priority) &&
    (!search || [record.asset, record.context.owner, ...record.observations.map(row => row.algorithm)]
      .some(value => value.toLowerCase().includes(search)))));
}

function formContext(fields) {
  const result = {};
  for (const field of contextTemplate.content.querySelectorAll("[name]")) {
    const key = field.name;
    const value = fields.get(key);
    result[key] = key === "years" ? (value === "" ? null : Number(value)) : value;
  }
  return result;
}

function fillContext(form, data) {
  Object.entries(data).forEach(([key, value]) => { form.elements[key].value = value ?? ""; });
}

function toggleMode() {
  const mode = el("mode").value;
  el("tls-fields").hidden = mode !== "tls";
  el("source-fields").hidden = mode !== "source";
  el("evidence-fields").hidden = mode !== "evidence";
  scanForm.elements.authorized.required = mode === "tls";
  const target = el("target-label");
  const https = scanForm.elements.transport.value === "https";
  target.querySelector("span").textContent = mode === "tls" ? (https ? "HTTPS URL or hostname" : "Service host and port") : "Asset name";
  scanForm.elements.asset.placeholder = mode === "tls" ? (https ? "https://records.example.edu" : "service.example.edu:1234") : "e.g. Student records API";
}

function openScan(record) {
  scanForm.reset();
  const selected = record?.standardsSelection?.ids || [];
  scanForm.querySelectorAll('[name="standardsProfiles"]').forEach(input => {
    input.checked = selected.includes(input.value);
  });
  const baseline = el("remediation-baseline-note");
  baseline.hidden = !isTls(record);
  if (!baseline.hidden) {
    scanForm.elements.remediationBaselineId.value = record.id;
    baseline.textContent = `This rescan will verify any authentication upgrade against the TLS assessment from ${date(record.created)}.`;
  }
  if (record) {
    el("mode").value = { HTTPS: "tls", Source: "source", Imported: "evidence" }[record.kind] || "tls";
    scanForm.elements.asset.value = record.asset;
    scanForm.elements.transport.value = record.transport || "https";
    scanForm.elements.extendedProfiles.checked = Boolean(record.extendedProfiles);
    scanForm.elements.requireHybrid.checked = Boolean(record.requireHybrid);
    scanForm.elements.policyScope.value = record.tlsPolicy?.scope || "hybrid-capable";
    fillContext(scanForm, record.context);
  }
  toggleMode();
  show("scan");
  scanForm.elements.asset.focus();
}

function profileCards(profiles) {
  if (!profiles.length) return "";
  return `<div class="profiles">${profiles.map(profile => `<article class="profile">
    <h3>${esc(profile.name)}</h3>${badge(profile.status)}
    <p><strong>Protocol</strong> ${esc(profile.protocol)}</p>
    <p><strong>Group</strong> ${esc(profile.group)}</p>
    <p><strong>Cipher</strong> ${esc(profile.cipher)}</p>
    <p><strong>Peer signature</strong> ${esc(profile.authentication)}</p>
    <p><strong>Certificate verification</strong> ${esc(profile.trust)}</p>
    <p><strong>Client process time</strong> ${esc(profile.elapsedMs)} ms</p>
    ${profile.chain.length ? `<details><summary>Presented certificate chain (${profile.chain.length})</summary>
      ${profile.chain.map(cert => `<div class="certificate"><p><strong>Subject</strong> ${esc(cert.subject)}</p>
      <p><strong>Issuer</strong> ${esc(cert.issuer)}</p><p><strong>Valid from</strong> ${esc(cert.starts)}</p>
      <p><strong>Expires</strong> ${esc(cert.expires)}</p><p><strong>Public key</strong> ${esc(cert.publicKey)} (${esc(cert.bits)} bits if reported)</p>
      <p><strong>Issuer signature</strong> ${esc(cert.signature)}</p><p><strong>SHA-256 fingerprint</strong> ${esc(cert.fingerprint)}</p></div>`).join("")}
      </details>` : ""}
    </article>`).join("")}</div>`;
}

const actionGroups = [
  { urgency: "High", title: "Address first", hint: "Start here when assigning remediation work." },
  { urgency: "Medium", title: "Plan next", hint: "Schedule a fix or confirm the risk with the team that owns the asset." },
  { urgency: "Evidence needed", title: "Check what’s missing", hint: "Gather the missing information before deciding whether a fix is needed." },
];

const guidance = {
  "TLS-001": {
    title: "Fix the certificate trust problem",
    why: "Users with the same trust settings may be unable to connect securely.",
    steps: ["Open the technical evidence and read the certificate error.",
      "Ask the team that manages HTTPS to correct the expired certificate, wrong hostname, missing chain, or trust setting indicated by the error. Keep certificate checks enabled."],
    check: "Run the assessment again using the correct hostname and a representative client. Confirm that certificate verification passes.",
  },
  "TLS-002": {
    title: "Turn off old HTTPS versions",
    why: "The scan connected using an outdated version of TLS, the protocol that protects HTTPS.",
    steps: ["Ask the HTTPS team to set the minimum TLS version to 1.2 and prefer 1.3.",
      "Test the applications and devices that need to connect before rolling out the change."],
    check: "Confirm that required clients can still connect and that the server configuration blocks the old versions.",
  },
  "TLS-003": {
    title: "Remove weak HTTPS encryption settings",
    why: "One tested connection used a setting that can weaken protection.",
    steps: ["Find the exact setting under Technical evidence.",
      "Ask the HTTPS team to remove it from the approved settings and test the replacement with typical clients."],
    check: "Rescan and check that typical clients use an approved setting. Confirm that the weak setting is disabled in the server configuration.",
  },
  "TLS-004": {
    title: "Replace the expired certificate",
    why: "Clients that rely on this certificate may lose access.",
    steps: ["Find the expired certificate in the technical evidence.",
      "Renew or replace it at the service that manages HTTPS and set up renewal monitoring."],
    check: "Rescan. Confirm the new expiry date and check that certificate verification passes.",
  },
  "TLS-005": {
    title: "Renew the certificate before it expires",
    why: "A certificate in the HTTPS chain is due to expire within 30 days of the assessment.",
    steps: ["Check which certificate is expiring and note its expiry date.",
      "Schedule the replacement before that date and check whether renewal alerts are working."],
    check: "Rescan after renewal. Confirm the new expiry date and that the certificate passes verification.",
  },
  "TLS-006": {
    title: "Replace the certificate with a stronger key",
    why: "The detected RSA key is smaller than this assessment’s 2,048-bit baseline.",
    steps: ["Ask the certificate owner to identify the affected certificate.",
      "Replace it with a certificate using a key approved by your security policy. Update the certificate chain if needed."],
    check: "Rescan to confirm the replacement key and that typical clients trust the new certificate.",
  },
  "TLS-009": {
    title: "Repeat the HTTPS check that did not finish",
    why: "The scan could not confirm how this type of client connects.",
    steps: ["Check the service address, network access, and whether OpenSSL supports the requested test.",
      "Retry with an authorized client that meets the service’s connection requirements, or ask the HTTPS owner to review the relevant settings."],
    check: "Save the new result showing how the connection was secured and whether the certificate passed verification.",
  },
  "TLS-010": {
    title: "Confirm whether clients trust the certificate",
    why: "The scan did not capture a certificate verification result.",
    steps: ["Check which certificates the client is configured to trust.", "Repeat the check from a typical client using the intended hostname."],
    check: "Record whether certificate verification passed for that client and hostname.",
  },
  "CRY-001": {
    title: "Replace outdated cryptography where it is active",
    why: "Outdated algorithms can weaken protection when they are used for security.",
    steps: ["Ask the owner what the reported algorithm protects and confirm that it is in active use.",
      "If it is active, agree on an approved replacement and update the services that depend on it."],
    check: "Confirm from the running system or its configuration that the replacement is in use.",
  },
  "CRY-002": {
    title: "Check the code for active use of outdated cryptography",
    why: "A source match could be code that runs, a test, or a comment.",
    steps: ["Open the listed file and line, and ask the owner whether that code runs in production.",
      "If it is used for security, replace the outdated algorithm with an approved alternative."],
    check: "Record whether the code is active. If you changed it, verify the replacement in the running system.",
  },
  "PQC-001": {
    title: "Upgrade how protected connections set up encryption",
    why: "Conventional key exchange can put long-lived confidential traffic at risk from future quantum computers.",
    steps: ["Ask the network team to test an approved hybrid or post-quantum key exchange with typical clients in a test environment.",
      "Review clients that still connect using only conventional methods. Record any policy exception they need."],
    check: "Repeat the assessment with the relevant clients. Confirm that their connections meet your key-exchange policy.",
  },
  "PQC-004": {
    title: "Plan a post-quantum upgrade for connections",
    why: "The assessment found or reported conventional key exchange. How soon to act depends on the data and connection.",
    steps: ["Confirm where the reported method is in active use and how long the data must stay private.",
      "Work with the network team to test an approved hybrid or post-quantum option with typical clients."],
    check: "Retest the relevant clients and record which method each connection uses.",
  },
  "PQC-007": {
    title: "Upgrade protection for stored encryption keys",
    why: "The method used to protect stored keys could put long-lived confidential data at risk from future quantum computers.",
    steps: ["Ask the storage or key-management team which keys are affected and which post-quantum options the platform supports.",
      "Test the replacement and a recovery procedure before touching existing protected keys."],
    check: "Confirm that the new method protects the keys and complete a test restore before retiring the old method.",
  },
  "PQC-008": {
    title: "Plan an upgrade for stored encryption keys",
    why: "The reported method for protecting stored keys may need a post-quantum replacement.",
    steps: ["Confirm where the method is used and which data depends on it.",
      "Ask the storage or key-management team to test a supported replacement and plan for recovery."],
    check: "Verify the replacement and complete a test restore before retiring the old method.",
  },
  "PQC-002": {
    title: "Plan an upgrade for digital signatures",
    why: "The reported certificates or signatures rely on methods that future quantum computers could weaken.",
    steps: ["Identify which services issue or check the affected certificates or signatures.",
      "Ask their owners to test a supported post-quantum signature method with the systems that need to trust it."],
    check: "Confirm that those systems accept and verify the replacement certificate or signature.",
  },
  "PQC-003": {
    title: "Ask what the reported security method protects",
    why: "The scan found a name, but its purpose and actual use are unclear.",
    steps: ["Share the listed location with the asset owner.",
      "Ask which method is used, where it runs, and what it protects."],
    check: "Update the assessment with the verified method and its purpose, then reassess.",
  },
  "EVD-001": {
    title: "Check how the listed service protects its data",
    why: "The assessment lacks enough information about the listed connection or service.",
    steps: ["Ask the owner for the relevant settings or a result from an authorized test.",
      "Record which protection method is in use and what it protects."],
    check: "Update the evidence and rerun the assessment to see whether any action is needed.",
  },
  "EVD-002": {
    title: "Collect enough information to assess this asset",
    why: "This assessment did not find usable evidence about the asset’s cryptography.",
    steps: ["Add relevant settings or source files, or ask the owner for evidence from the running system.",
      "Assess the asset again with the additional information."],
    check: "Make sure the new report lists the methods used and where they apply.",
  },
};

function actionCard(finding) {
  const action = guidance[finding.code] || {
    title: finding.title, why: finding.impact, steps: [finding.action], check: finding.verify,
  };
  const shownEvidence = finding.evidence.slice(0, 5);
  const remainingEvidence = finding.evidence.length - shownEvidence.length;
  const locations = [...new Set(finding.evidence.map(row => row.location).filter(Boolean))];
  const where = locations.slice(0, 2).map(esc).join(" · ");
  const otherLocations = Math.max(0, locations.length - 2);
  return `<li class="action-card">
    <strong class="action-title">${esc(action.title)}</strong>
    <p>${esc(action.why)}</p>
    ${where ? `<p class="action-location"><strong>Where to look</strong> ${where}${otherLocations ? ` · ${otherLocations} more in the full report` : ""}</p>` : ""}
    <ol class="action-steps">${action.steps.map(step => `<li>${esc(step)}</li>`).join("")}</ol>
    <p class="action-check"><strong>How to check</strong> ${esc(action.check)}</p>
    <details class="technical-evidence">
      <summary>Technical evidence</summary>
      <p><strong>${esc(finding.code)}</strong> · ${esc(finding.title)}</p>
      <ul>${shownEvidence.map(row =>
        `<li><strong>${esc(row.location)}</strong> · ${esc(row.confidence)} · ${esc(row.detail)}</li>`).join("")}</ul>
      ${remainingEvidence ? `<p>${remainingEvidence} more evidence entries in the full JSON report.</p>` : ""}
    </details>
  </li>`;
}

function tlsPolicyMarkup(policy) {
  if (!policy) return "";
  const scope = policy.scope === "all-profiles" ? "All three baseline profiles" : "Default and hybrid-only profiles";
  const missing = value => value === "Unknown" ? "" : ` <span class="quiet">${esc(value)}</span>`;
  return `<section class="tls-policy" aria-labelledby="tls-policy-title">
    <h3 id="tls-policy-title">Combined TLS policy ${badge(policy.verdict)}</h3>
    <p>Both hybrid key exchange and post-quantum server authentication are required. Overall scope includes <strong>${esc(scope.toLowerCase())}</strong>.</p>
    ${table(["Profile", "Hybrid key exchange", "Post-quantum server authentication", "Verdict"], policy.profiles.map(row => [
      `${esc(row.name)}${row.countsTowardOverall ? "" : '<br><span class="quiet">Diagnostic only</span>'}`,
      badge(row.hybridKeyExchange) + missing(row.group),
      badge(row.postQuantumAuthentication) + missing(row.signature),
      `${badge(row.verdict)}<br><span class="quiet">${esc(row.reason)}</span>`,
    ]))}
    <p class="quiet">This evaluates verified handshakes and their server signatures. Certificate trust uses the scanner’s configured trust store. The verdict does not attest to the algorithms of every issuer in the chain or to untested clients and internal links.</p>
  </section>`;
}

function authenticationRemediationMarkup(result) {
  if (!result?.profiles.length) return "";
  return `<section class="tls-policy" aria-labelledby="remediation-title">
    <h3 id="remediation-title">Post-quantum authentication remediation</h3>
    ${result.baselineId ? `<p class="quiet">Compared with <button class="link-button" type="button" data-report="${esc(result.baselineId)}">assessment from ${esc(date(result.baselineDate))}</button>.</p>` : ""}
    ${table(["Client profile", "Remediation status", "Handshake evidence and next step"], result.profiles.map(row => [
      esc(row.profile), badge(row.status),
      `<p>${esc(row.detail)}</p>${row.previousSignature ? `<span>Previous signature · ${esc(row.previousSignature)}</span><br>` : ""}
      <span>Current key exchange · ${esc(row.group)}</span><br>
      <span>Current server signature · ${esc(row.signature)}</span><br>
      <span>Certificate verification · ${esc(row.trust)}</span>`,
    ]))}
    <p class="quiet">Upgrade verification applies to the endpoint and named client profile tested. Deployment coverage and certificate-path checks have separate verdicts.</p>
  </section>`;
}

function decisionReport(record) {
  const { context, workflow, findings } = record;
  const groups = actionGroups.map(group => ({ ...group,
    items: findings.filter(finding => finding.urgency === group.urgency),
  })).filter(group => group.items.length);
  const scope = {
    "Service TLS": "This observation covers the chosen service transport, host and port. Client authentication and application operations were outside the probe.",
    HTTPS: "This assessment tested selected HTTPS connections to the listed host. Other services, clients, and internal connections may need their own checks.",
    Source: "This assessment searched the selected files. Ask the asset owner to confirm which matches are in active use.",
    Imported: "The findings depend on the evidence supplied by the assessor.",
    Example: "This report uses sample data. No live assessment was performed.",
  };
  const note = [context.owner ? `Asset owner · ${context.owner}` : "Asset owner unassigned",
    context.due ? `Target date · ${context.due}` : "No target date set", workflow.state];
  return `<section class="card decision-report" id="decision-report" aria-labelledby="decision-title">
    <header class="decision-header">
      <img src="/logo.png" alt="QAnanse Lab logo" width="72" height="72">
      <div><p class="eyebrow">QANANSE LAB</p><h2 id="decision-title">Security action plan</h2>
      <p class="asset-name">${esc(record.asset)}</p></div>
    </header>
    <p class="quiet report-date">Assessed ${esc(date(record.created))}</p>
    ${tlsPolicyMarkup(record.tlsPolicy)}
    ${authenticationRemediationMarkup(record.authenticationRemediation)}
    ${coverageSummary(record)}
    ${standardsSummary(record)}
    ${record.kind === "Example" ? '<p class="alert">Sample assessment for the university portal.</p>' : ""}
    ${groups.length ? groups.map(group => `<section class="action-group" data-urgency="${esc(group.urgency)}">
      <h3>${esc(group.title)} <span class="action-count">${group.items.length}</span></h3>
      <p class="action-hint">${esc(group.hint)}</p>
      <ul class="action-list" role="list">${group.items.map(actionCard).join("")}</ul>
    </section>`).join("") : '<p class="empty-plan">This assessment found no issues that require action within the checks it completed.</p>'}
    <footer class="decision-footer">
      <h3>Follow-up</h3>
      <p>${note.map(esc).join(" · ")}</p>
      ${workflow.note ? `<p><strong>Recorded decision</strong> ${esc(workflow.note)}</p>` : ""}
      <p>${esc(scope[record.kind])}</p>
      <p><a href="https://www.researchgate.net/lab/QAnanse-Lab-Peter-Nimbe">QAnanse Lab</a></p>
    </footer>
  </section>`;
}

function showReport(record) {
  const changes = record.changes;
  const diff = changes ? `<details class="card report-details"><summary>Changes since previous assessment</summary>
    <p class="quiet">Previous assessment on ${esc(date(changes.previousDate))}. A missing observation can also reflect a failed or incomplete connection.</p>
    ${table(["Evidence change", "Location", "Role", "Algorithm"], [
      ...changes.added.map(row => ["Added", esc(row.location), esc(row.role), esc(row.algorithm)]),
      ...changes.removed.map(row => ["No longer observed", esc(row.location), esc(row.role), esc(row.algorithm)]),
    ])}</details>` : "";
  el("report").innerHTML = `
    <div class="actions report-toolbar" aria-label="Report actions">
      <button class="secondary" id="back-inventory" type="button">Back to inventory</button>
      ${record.kind === "Example" ? "" : '<button class="secondary" id="rescan" type="button">Assess again</button>'}
      ${isTls(record) ? '<a class="secondary" href="#coverage-panel">Add coverage evidence</a>' : ""}
      <button class="primary" id="open-claim" type="button">Check a claim</button>
      <button class="secondary" id="print-report" type="button">Print / Save PDF</button>
      <a class="secondary" download href="/api/reports/${esc(record.id)}/cbom">Export CBOM</a><a class="secondary" download href="/api/reports/${esc(record.id)}/export">Export report JSON</a>
      ${record.kind === "Example" ? "" : '<a class="secondary" href="#standards-panel">Assessment profiles</a>'}
      <a class="secondary" href="#follow-up">Record follow-up</a>
    </div>
    ${claimReportPanel()}
    ${decisionReport(record)}
    ${coveragePanel(record)}
    ${record.tlsPolicy?.verdict === "Pass" ? `<section class="card"><h2>Monitor this connection</h2>
      <form id="monitor-config"><label>Network used for this assessment
        <input name="network" required maxlength="180" placeholder="For example, campus wired"></label>
        <button class="secondary" type="submit">Download monitor configuration</button></form>
    </section>` : ""}
    ${standardsPanel(record)}
    <details class="card report-details"><summary>Full technical observations</summary>${profileCards(record.profiles)}
    ${record.client ? `<p class="quiet">${esc(record.client)}</p>` : ""}
    ${table(["Algorithm", "Role", "Assessment", "Confidence", "Evidence"], record.observations.map(row => [
      `<strong>${esc(row.algorithm)}</strong>`, esc(row.role), badge(row.classification), esc(row.confidence),
      `${esc(row.evidence)}<br><span class="quiet">${esc(row.location)}</span>`,
    ]))}
    <ul>${record.notes.filter(Boolean).map(note => `<li>${esc(note)}</li>`).join("")}</ul></details>
    ${diff}
    <section class="card" id="follow-up"><h2>Migration record</h2>
    <form id="workflow"><div class="context-grid" id="workflow-context"></div>
    <label>State<select name="state">${states.map(state => `<option>${esc(state)}</option>`).join("")}</select></label>
    <label>Change note<textarea maxlength="1500" name="note" rows="3" placeholder="Add a decision, exception rationale, or verification evidence"></textarea></label>
    <button type="submit" class="primary">Save migration record</button></form>
    ${record.workflow.history.length ? `<h3>Decision history</h3>${table(["When", "State", "Owner", "Target date", "Note"], [...record.workflow.history].reverse().map(event =>
      [esc(date(event.at)), badge(event.state), esc(event.owner), esc(event.due), esc(event.note)]))}` : ""}</section>`;
  const monitorConfig = el("monitor-config");
  if (monitorConfig) monitorConfig.onsubmit = async event => {
    event.preventDefault();
    try {
      const config = await request("/api/monitor/config", {id: record.id, network: monitorConfig.elements.network.value});
      const link = document.createElement("a");
      link.href = URL.createObjectURL(new Blob([JSON.stringify(config, null, 2)], {type: "application/json"}));
      link.download = "qananse-monitor.json";
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
      alertMessage("Configuration downloaded. See Monitoring & validation for the scheduler command.");
    } catch (error) {
      alertMessage(error.message, true);
    }
  };
  mountClaimChecker(record);
  mountStandards(record);
  if (isTls(record)) mountCoverage(record);
  el("workflow-context").append(contextTemplate.content.cloneNode(true));
  const workflow = el("workflow");
  fillContext(workflow, record.context);
  workflow.elements.state.value = record.workflow.state;
  workflow.elements.note.value = record.workflow.note;
  el("back-inventory").onclick = () => show("inventory");
  el("print-report").onclick = async () => {
    try {
      await request("/api/print", { id: record.id });
      const logo = el("decision-report").querySelector("img");
      await logo.decode().catch(() => {});
      window.print();
    } catch (error) {
      alertMessage(error.message, true);
    }
  };
  if (el("rescan")) el("rescan").onclick = () => openScan(record);
  workflow.onsubmit = async event => {
    event.preventDefault();
    const button = workflow.querySelector("button");
    button.disabled = true;
    try {
      const fields = new FormData(workflow);
      const updated = await request("/api/workflow", {
        ...formContext(fields), id: record.id, state: fields.get("state"), note: fields.get("note"),
      });
      reports = reports.map(row => row.id === updated.id ? updated : row);
      refreshViews();
      showReport(updated);
      alertMessage("Migration record saved.");
    } catch (error) {
      alertMessage(error.message, true);
    } finally {
      button.disabled = false;
    }
  };
  show("report");
}

async function submitAssessment(data) {
  if (activeAssessment) throw new Error("An assessment is already running.");
  activeAssessment = true;
  clearTimeout(hideProgress);
  const panel = el("assessment-progress");
  const bar = el("assessment-progress-bar");
  const label = el("assessment-progress-label");
  panel.hidden = false;
  bar.removeAttribute("value");
  label.textContent = "Preparing assessment";
  const progressId = crypto.randomUUID();
  let polling = true;
  let timer;
  async function poll() {
    try {
      const step = await request(`/api/scan/progress?id=${encodeURIComponent(progressId)}`);
      if (polling && step) {
        if (step.total) {
          bar.max = step.total;
          bar.value = step.completed;
        }
        if (label.textContent !== step.message) label.textContent = step.message;
      }
    } catch {
      // The assessment request supplies any terminal error.
    } finally {
      if (polling) timer = setTimeout(poll, 300);
    }
  }
  timer = setTimeout(poll, 200);
  try {
    const result = await request("/api/scan", { ...data, progressId });
    reports.unshift(result);
    refreshViews();
    showReport(result);
    bar.value = bar.max;
    label.textContent = "Assessment complete";
    hideProgress = setTimeout(() => { panel.hidden = true; }, 1800);
  } catch (error) {
    panel.hidden = true;
    throw error;
  } finally {
    polling = false;
    clearTimeout(timer);
    activeAssessment = false;
  }
}

el("scan-context").append(contextTemplate.content.cloneNode(true));
el("evidence").placeholder = JSON.stringify([{ algorithm: "RSA", role: "Key wrapping",
  location: "Backup service", evidence: "Active key configuration reports RSA wrapping." }], null, 2);
el("mode").addEventListener("change", toggleMode);
scanForm.elements.transport.addEventListener("change", toggleMode);
el("new-scan").onclick = () => openScan();
el("all-inventory").onclick = () => show("inventory");
el("search").addEventListener("input", filterInventory);
["kind", "priority"].forEach(id => el(id).addEventListener("change", filterInventory));
async function loadMonitoring() {
  const rows = await request("/api/monitoring");
  el("monitor-results").innerHTML = rows.length ? table(["Endpoint and network", "Latest result", "Evidence changes"], rows.map(row => {
    const stale = row.intervalSeconds && Date.now() - Date.parse(row.checkedAt) > 2 * row.intervalSeconds * 1000;
    const changes = row.changes.map(item => `<li>${esc(item.profile)} · ${esc(item.field)} · ${esc(item.before)} → ${esc(item.after)}</li>`).join("");
    return [`<strong>${esc(row.asset)}</strong><br>${esc(row.network)}`,
      `${badge(row.status)}<br>${esc(date(row.checkedAt))}${stale ? "<br>Check overdue" : ""}
       ${row.lastAlert ? `<br>Last alert · ${esc(row.lastAlert)}` : ""}`,
      changes ? `<ul>${changes}</ul>` : "No differences from the enrolled baseline."];
  })) : '<p class="quiet">No scheduled results have been recorded.</p>';
}

mountGuard();
mountPhishing();
mountFraud();
mountPayment();
mountReadiness();
mountFinance();

el("refresh-monitor").onclick = () => loadMonitoring().catch(error => alertMessage(error.message, true));

document.addEventListener("click", async event => {
  const button = event.target.closest("button");
  if (!button || !user) return;
  try {
    if (button.dataset.page === "scan") openScan();
    else if (button.dataset.page) {
      show(button.dataset.page);
      if (button.dataset.page === "readiness") await loadReadiness();
      if (button.dataset.page === "finance") await loadFinance();
      if (button.dataset.page === "guard") await loadGuard();
      if (button.dataset.page === "fraud") await loadFraud();
      if (button.dataset.page === "monitoring") await loadMonitoring();
      if (button.dataset.page === "account" && user.role === "Administrator") await loadUsers();
    } else if (button.dataset.guardCase) {
      await showGuard(button.dataset.guardCase);
    } else if (button.dataset.report) {
      showReport(await request(`/api/reports/${encodeURIComponent(button.dataset.report)}`));
    } else if (button.dataset.setEnabled) {
      button.disabled = true;
      await request("/api/users/enabled", {
        username: button.dataset.username, enabled: button.dataset.setEnabled === "yes",
      });
      await loadUsers();
      alertMessage("Account access updated.");
    }
  } catch (error) {
    button.disabled = false;
    alertMessage(error.message, true);
  }
});

el("demo").onclick = async () => {
  el("demo").disabled = true;
  try {
    await submitAssessment({ mode: "example", asset: "Student records portal",
      owner: "University IT", dataType: "Student records", sensitivity: "Restricted",
      exposure: "Internet-facing", years: 15, effort: "Medium",
      dependency: "Gateway, origin transport and older client versions",
      validation: "Confirm hybrid negotiation for supported clients and collect origin transport evidence." });
  } catch (error) {
    alertMessage(error.message, true);
  } finally {
    el("demo").disabled = false;
  }
};

scanForm.onsubmit = async event => {
  event.preventDefault();
  const button = el("submit-scan");
  button.disabled = true;
  alertMessage();
  try {
    const fields = new FormData(scanForm);
    const data = { ...formContext(fields), mode: fields.get("mode"), asset: fields.get("asset"),
      standardsProfiles: fields.getAll("standardsProfiles") };
    if (data.mode === "tls") {
      data.authorized = fields.has("authorized");
      data.transport = fields.get("transport");
      data.extendedProfiles = fields.has("extendedProfiles");
      data.requireHybrid = fields.has("requireHybrid");
      data.policyScope = fields.get("policyScope");
      data.remediationBaselineId = fields.get("remediationBaselineId");
    } else if (data.mode === "source") {
      const files = [...el("files").files];
      if (!files.length || files.length > 60 || files.reduce((bytes, file) => bytes + file.size, 0) > 1_000_000) {
        throw new Error("Select up to 60 text files with a combined size of 1 MB or less.");
      }
      data.files = await Promise.all(files.map(async file => ({ name: file.name, text: await file.text() })));
    } else {
      data.source = fields.get("source");
      data.notes = fields.get("notes");
      try { data.observations = JSON.parse(el("evidence").value); }
      catch { throw new Error("The observations field must contain valid JSON."); }
    }
    await submitAssessment(data);
  } catch (error) {
    alertMessage(error.message, true);
  } finally {
    button.disabled = false;
  }
};

function locked(firstRun, message = "") {
  user = null;
  resetPhishing();
  resetFraud();
  resetPayment();
  resetReadiness();
  resetFinance();
  setup = firstRun;
  reports = [];
  document.body.classList.add("signed-out");
  el("workspace").hidden = true;
  el("sidebar").hidden = true;
  ["guard-cases", "guard-result", "guard-gates", "report", "recent", "inventory-list", "users-list", "activity-list", "monitor-results", "current-user"].forEach(id => el(id).replaceChildren());
  el("guard-create").reset();
  el("guard-result").hidden = true;
  el("activity-user").replaceChildren(new Option("All users", ""));
  el("benchmark-form").reset();
  el("benchmark-result").replaceChildren();
  el("benchmark-message").textContent = "";
  el("add-user").reset();
  el("change-password").reset();
  scanForm.reset();
  el("login-panel").hidden = false;
  const form = el("login-form");
  form.hidden = false;
  form.reset();
  form.elements.code.required = firstRun;
  form.elements.password.minLength = firstRun ? 12 : 1;
  form.elements.password.autocomplete = firstRun ? "new-password" : "current-password";
  el("setup-code").hidden = !firstRun;
  el("login-submit").textContent = firstRun ? "Create administrator" : "Sign in";
  el("login-help").textContent = firstRun ?
    "Enter the setup code printed in the app terminal and choose a password of at least 12 characters." :
    "Sign in with your local workspace account.";
  el("login-error").hidden = !message;
  el("login-error").textContent = message;
  form.elements.username.focus();
}

async function unlock(profile) {
  user = profile;
  [reports] = await Promise.all([request("/api/reports"), loadStandardsCatalog()]);
  document.body.classList.remove("signed-out");
  el("login-form").reset();
  el("login-panel").hidden = true;
  el("workspace").hidden = false;
  el("sidebar").hidden = false;
  el("current-user").textContent = `${user.username} · ${user.role}`;
  el("account-label").textContent = user.role === "Administrator" ? "Users & activity" : "Account";
  el("user-admin").hidden = user.role !== "Administrator";
  refreshViews();
  show("overview");
}

async function loadActivity() {
  const filter = el("activity-user").value;
  const rows = await request(`/api/activity?user=${encodeURIComponent(filter)}`);
  el("activity-list").innerHTML = table(["When", "User", "Activity", "Asset or account"],
    rows.map(row => [esc(date(row.at)), esc(row.actor), esc(row.event), esc(row.target)]));
}

async function loadUsers() {
  const users = await request("/api/users");
  el("users-list").innerHTML = table(["User", "Role", "Access", "Actions"], users.map(row => [
    esc(row.username), esc(row.role), esc(row.enabled ? "Enabled" : "Disabled"),
    row.username === user.username ? "<span class='quiet'>Current account</span>" :
      `<button class="secondary" type="button" data-set-enabled="${row.enabled ? "no" : "yes"}"
        data-username="${esc(row.username)}">${row.enabled ? "Disable" : "Enable"}</button>`,
  ]));
  const filter = el("activity-user");
  const previous = filter.value;
  filter.replaceChildren(new Option("All users", ""),
    ...users.map(row => new Option(row.username, row.username)), new Option("Unidentified", "(unidentified)"));
  if ([...filter.options].some(option => option.value === previous)) filter.value = previous;
  await loadActivity();
}

el("login-form").onsubmit = async event => {
  event.preventDefault();
  const button = el("login-submit");
  button.disabled = true;
  try {
    const fields = Object.fromEntries(new FormData(event.currentTarget));
    const response = await request(setup ? "/api/setup" : "/api/login", fields, true);
    await unlock(response.user);
  } catch (error) {
    el("login-error").hidden = false;
    el("login-error").textContent = error.message;
  } finally {
    button.disabled = false;
  }
};

el("sign-out").onclick = async () => {
  try {
    await request("/api/logout", {});
    locked(false);
  } catch (error) {
    alertMessage(error.message, true);
  }
};

function accountForm(id, action) {
  el(id).onsubmit = async event => {
    event.preventDefault();
    const form = event.currentTarget;
    const button = form.querySelector("button");
    button.disabled = true;
    try {
      await action(Object.fromEntries(new FormData(form)));
      form.reset();
    } catch (error) {
      alertMessage(error.message, true);
    } finally {
      button.disabled = false;
    }
  };
}
accountForm("add-user", async fields => {
  await request("/api/users", fields);
  await loadUsers();
  alertMessage("User added.");
});
accountForm("change-password", async fields => {
  await request("/api/password", fields);
  locked(false, "Password changed. Sign in with your new password.");
});
el("refresh-activity").onclick = () => loadActivity().catch(error => alertMessage(error.message, true));
el("activity-user").onchange = el("refresh-activity").onclick;

async function start() {
  try {
    const session = await request("/api/session");
    if (session.user) await unlock(session.user);
    else locked(!session.initialized);
  } catch (error) {
    el("login-help").textContent = error.message;
  }
}
mountBenchmark();
start();
