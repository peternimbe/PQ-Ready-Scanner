"use strict";

function evidenceMeter(label, counts) {
  const total = counts.pass + counts.fail + counts.unknown;
  return `<div class="pulse-row"><div class="section-heading">
    <strong>${esc(label)}</strong><span>${counts.pass}/${total} passing</span></div>
    <div class="pulse-bar" role="img" aria-label="${counts.pass} passing, ${counts.fail} failing, ${counts.unknown} unverified">
      ${["pass", "fail", "unknown"].map(key =>
        `<span class="meter-${key}" data-width="${total ? 100 * counts[key] / total : 0}"></span>`).join("")}
    </div></div>`;
}

function drawMeters(root) {
  root.querySelectorAll("[data-width]").forEach(node => {
    node.style.width = `${Number(node.dataset.width)}%`;
  });
}

function evidenceLegend() {
  return '<div class="pulse-key"><span>Pass</span><span>Fail</span><span>Unverified</span></div>';
}

function updateOverviewPulse(records) {
  const target = el("overview-pulse");
  const policies = records.filter(record => record.tlsPolicy).map(record => record.tlsPolicy);
  if (!policies.length) {
    target.innerHTML = '<p>No live TLS evidence yet.</p><button type="button" class="secondary" data-page="readiness">Explore readiness <span aria-hidden="true">→</span></button>';
    return;
  }
  const measures = [["Combined policy", null], ["Hybrid key exchange", "hybridKeyExchange"],
    ["Post-quantum authentication", "postQuantumAuthentication"]];
  target.innerHTML = measures.map(([label, key]) => {
    const counts = {pass: 0, fail: 0, unknown: 0};
    for (const policy of policies) {
      const verdicts = key ? policy.profiles.filter(row => row.countsTowardOverall).map(row => row[key]) : [policy.verdict];
      const result = verdicts.includes("Fail") ? "fail" : verdicts.length && verdicts.every(value => value === "Pass") ? "pass" : "unknown";
      counts[result]++;
    }
    return evidenceMeter(label, counts);
  }).join("") + evidenceLegend();
  drawMeters(target);
}

async function loadReadiness() {
  const selector = el("readiness-form").elements.sector;
  if (selector.options.length) return;
  const active = user;
  const {sectors} = await request("/api/readiness");
  if (user === active) selector.replaceChildren(...Object.entries(sectors).map(
    ([id, [name]]) => new Option(name, id)));
}

function renderReadiness(brief) {
  const target = el("readiness-result");
  const {figures, score, sample} = brief;
  const combined = figures.verdict;
  const eligible = combined.pass + combined.fail;
  const observations = figures.coverage;
  target.innerHTML = `<section class="card">
    <div class="section-heading"><div><p class="eyebrow">POST-QUANTUM READINESS ASSESSMENT FOR GHANA</p>
      <h2>${esc(brief.domain)}</h2></div><div class="actions readiness-report-actions">
        <button type="button" id="readiness-print" class="secondary">Print / Save PDF</button>
        <button type="button" id="readiness-export" class="secondary">Export JSON</button></div></div>
    <p>${esc(brief.sector)} · ${esc(brief.focus)} ${sample ? '<strong class="badge unverified">Synthetic illustration</strong>' : ""}</p>
    <p class="readiness-note">Scope: listed services and their recorded client profiles. These results are an organizational evidence brief. They do not establish nationwide readiness or regulatory compliance.</p>
    <div class="ready-grid">
      <article class="card readiness-score"><h3>Readiness on conclusive services</h3>
        <div class="score-orbit" id="readiness-score-orbit"><strong>${score === null ? "—" : `${score}%`}</strong></div>
        <p class="quiet">${eligible ? `${combined.pass} of ${eligible} conclusive verdicts passed` : "No conclusive verdicts"}</p>
        <p><strong>${observations.observed} of ${observations.scope}</strong> listed services have saved TLS evidence</p></article>
      <article class="card"><h3>Evidence breakdown</h3>
        ${evidenceMeter("Combined TLS policy", combined)}
        ${evidenceMeter("Hybrid key exchange", figures.hybrid)}
        ${evidenceMeter("Post-quantum authentication", figures.authentication)}
        ${evidenceLegend()}
        <p class="quiet">Unverified services are excluded from the percentage and included in the coverage count.</p></article>
    </div>
  </section>
  <section class="card"><h2>Five readiness checks</h2>
    <p>Saved assessments cover selected technical checks. Collect separate evidence for change processes, vendors and CDN or origin dependencies.</p>
    <div class="finance-dimensions">${brief.dimensions.map((row, index) =>
      `<article><span class="dimension-icon" aria-hidden="true">${financeDimensionIcons[index]}</span><h4>${esc(row.label)}</h4><p>${esc(row.description)}</p><div class="actions">
      ${Object.entries(row.counts).map(([status, count]) => badge(`${status} · ${count}`)).join("")}
      </div></article>`).join("")}</div>
    <button type="button" class="secondary" data-page="finance">Open financial readiness</button>
  </section>
  <section class="card"><h2>Service evidence</h2>
    ${brief.dns.length ? `<p class="quiet">DNS · ${brief.dns.map(row => `${esc(row.host)} (${esc(row.status)})`).join(" · ")}. Resolution alone provides no cryptographic evidence.</p>` : ""}
    ${table(["Endpoint", "Key exchange", "Authentication", "Combined", "Evidence"], brief.services.map(row => [
      `<strong>${esc(row.asset)}</strong><br><span class="quiet">${esc(row.protocol)}</span>`,
      badge(row.hybrid), badge(row.authentication), badge(row.verdict),
      `${row.observedAt ? `<span class="quiet">${esc(date(row.observedAt))}</span><br>` : ""}
       ${row.policyScope ? `<span class="quiet">${row.policyScope === "all-profiles" ? "All baseline profiles" : "Default and hybrid-only"}</span><br>` : ""}
       ${row.findings.length ? `<ul class="ready-findings">${row.findings.map(finding => `<li>${esc(finding)}</li>`).join("")}</ul>` : ""}
       ${sample ? "Illustrative" : row.reportId ? `<button type="button" class="secondary" data-report="${esc(row.reportId)}">View evidence</button>` :
         row.supported ? `<button type="button" class="secondary" data-readiness-asset="${esc(row.asset)}" data-transport="${esc(row.transport)}">Assess endpoint</button>` :
         `<button type="button" class="secondary" data-readiness-import="${esc(row.asset)}">Import evidence</button><br><span class="quiet">No native handshake check.</span>`}`,
    ]))}
  </section>
  <section class="card"><h2>30 / 90 / 365-day migration plan</h2>
    <div class="timeline-grid">${brief.plan.map(step => `<article><p class="eyebrow">DAY ${esc(step.days)}</p>
      <h3>${esc(step.title)}</h3><p>${esc(step.action)}</p></article>`).join("")}</div>
    <p class="readiness-note">Ghana reference materials · <a href="https://www.csa.gov.gh/cii" target="_blank" rel="noopener noreferrer">CSA Critical Information Infrastructure Directive</a>
      ${brief.sector === "Banking & payments" ? ' · <a href="https://www.bog.gov.gh/reg_directives/cyber-and-information-security-directive-2026/" target="_blank" rel="noopener noreferrer">Bank of Ghana Cyber and Information Security Directive</a>' : ""}
    </p>
  </section>`;
  el("readiness-score-orbit").style.setProperty("--score", `${score ?? 0}%`);
  drawMeters(target);
  el("readiness-print").onclick = () => window.print();
  el("readiness-export").onclick = () => {
    const url = URL.createObjectURL(new Blob([JSON.stringify(brief, null, 2)], {type: "application/json"}));
    const link = document.createElement("a");
    link.href = url;
    link.download = `pq-ready-ghana-${brief.domain}.json`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  target.scrollIntoView({block: "start"});
}

function resetReadiness() {
  el("readiness-form").reset();
  el("readiness-result").replaceChildren();
}

function mountReadiness() {
  const form = el("readiness-form");
  async function run(data, button) {
    const active = user;
    button.disabled = true;
    alertMessage();
    try {
      const brief = await request("/api/readiness", data);
      if (user === active) renderReadiness(brief);
    } catch (error) {
      if (user === active) alertMessage(error.message, true);
    } finally {
      button.disabled = false;
    }
  }
  form.onsubmit = event => {
    event.preventDefault();
    const fields = new FormData(form);
    return run({domain: fields.get("domain"), sector: fields.get("sector"),
      services: fields.get("services"), dns: fields.has("dns")}, event.submitter || form.querySelector("button"));
  };
  const sample = el("readiness-demo");
  sample.onclick = () => run({sample: true}, sample);
  el("readiness-result").onclick = event => {
    const button = event.target.closest("[data-readiness-asset], [data-readiness-import]");
    if (!button) return;
    openScan();
    scanForm.elements.asset.value = button.dataset.readinessAsset || button.dataset.readinessImport;
    if (button.dataset.transport) scanForm.elements.transport.value = button.dataset.transport;
    if (button.dataset.readinessImport) scanForm.elements.mode.value = "evidence";
    toggleMode();
  };
}
