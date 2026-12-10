"use strict";

const claimModes = { rules: "Rule-based", classical_ml: "Classical ML", quantum_ml: "Quantum ML (simulated)" };

function claimReportPanel() {
  return `<section class="card feature-panel" id="claim-panel" hidden aria-labelledby="claim-title">
    <h2 id="claim-title">Quantum-Safe Claim Checker</h2>
    <p>Check a statement about this asset against the selected assessment. Use one short claim per line for the clearest results.</p>
    <form id="claim-form">
      <label for="claim-text">Claim<textarea id="claim-text" rows="4" maxlength="2400" required placeholder="Our student portal is fully quantum-safe."></textarea></label>
      <label for="claim-mode">Verdict mode
        <select id="claim-mode">
          ${Object.entries(claimModes).map(([value, name]) => `<option value="${value}">${esc(name)}</option>`).join("")}
        </select>
      </label>
      <p class="quiet">ML modes also interpret supported paraphrases. The verdict requires verified evidence. Quantum ML runs on a simulator.</p>
      <div class="actions">
        <button class="primary" type="submit" value="check">Check wording</button>
        <button class="secondary" type="submit" value="save">Check and save</button>
        <button class="secondary" type="button" id="claim-example">Use example wording</button>
      </div>
    </form>
    <p id="claim-message" class="quiet" role="status"></p>
    <div id="claim-result" aria-live="polite"></div>
    <details id="saved-claims"><summary>Saved claims for this asset</summary><div id="saved-claims-list"></div></details>
  </section>`;
}

function claimExplanationMarkup(explanation) {
  if (!explanation) return "";
  return `<section class="claim-explanation" aria-labelledby="claim-explanation-title">
    <h4 id="claim-explanation-title">What this means in plain English</h4>
    <p>${esc(explanation.summary)}</p>
    ${explanation.profiles.map(row => `<div class="explanation-profile">
      <strong>${esc(row.profile)}</strong>
      <dl><dt>How the connection set up encryption</dt><dd>${esc(row.key)}</dd>
      <dt>How the server showed its identity</dt><dd>${esc(row.auth)}</dd></dl>
    </div>`).join("")}
    <p class="quiet">${esc(explanation.scope)}</p>
    ${explanation.gptAvailable ? '<p class="quiet" data-gpt-explanation role="status">Preparing a GPT summary…</p>' : ""}
  </section>`;
}

function claimResultMarkup(result) {
  const loss = [...(result.changes || []), ...(result.previousChanges || [])].some(change => change.lostSupport);
  return `<div class="feature-result">
    <h3>Claim verdict ${badge(result.status)}</h3>
    <p class="quiet">Verdict mode · ${esc(claimModes[result.mode] || claimModes.rules)}</p>
    <p class="quiet">${esc(result.asset)} · Assessment ${esc(date(result.assessedAt))} · <button type="button" class="link-button" data-report="${esc(result.reportId)}">Open source assessment</button></p>
    ${result.profileCoverage?.status === "Split evidence" ? '<p class="alert error">The supported clauses rely on different profiles. The observations do not establish the claimed properties together in a single handshake.</p>' : ""}
    ${result.profileCoverage?.commonProfiles.length ? `<p class="quiet">Profiles supporting the clauses together · ${result.profileCoverage.commonProfiles.map(esc).join(", ")}</p>` : ""}
    ${result.sample ? '<p class="alert">Illustrative data. Use these verdicts to explore the checker.</p>' : ""}
    ${result.engineUpdated ? '<p class="quiet">The checker was updated since the last verdict. A change may reflect revised interpretation rules as well as new evidence.</p>' : ""}
    ${loss ? '<p class="alert error"><strong>Previously supported wording lost support.</strong> Review the changed clauses before sharing this claim again.</p>' : ""}
    ${result.changes?.length ? `<h4>Changes since first saved</h4><ul>${result.changes.map(change =>
      `<li>${esc(change.clause)} · ${esc(change.from)} → ${esc(change.to)}</li>`).join("")}</ul>` : ""}
    ${result.previousChanges?.length ? `<h4>Changes since last check</h4><ul>${result.previousChanges.map(change =>
      `<li>${esc(change.clause)} · ${esc(change.from)} → ${esc(change.to)}</li>`).join("")}</ul>` : ""}
    <div class="claim-grid">${result.clauses.map((item, i) => `<article class="claim-card">
      <p>${badge(item.status)} <span class="quiet">${esc(item.interpretation || "Rules")}</span></p><h4>${i + 1}. ${esc(item.clause)}</h4><p>${esc(item.detail)}</p>
      ${item.supportingProfiles?.length ? `<p class="quiet">Supporting profiles · ${item.supportingProfiles.map(esc).join(", ")}</p>` : ""}
      <p><strong>Next step</strong> ${esc(item.nextStep)}</p>
      ${item.evidence.length ? `<details><summary>Evidence for this clause (${item.evidence.length})</summary>
        ${table(["Test profile", "Key exchange", "Server authentication", "Verification"], item.evidence.map(row =>
          [esc(row.profile), esc(row.group), esc(row.signature), esc(row.verification)]))}</details>` : ""}
    </article>`).join("")}</div>
    ${result.statement ? `<section class="statement-box"><h4>${result.sample ? "Example of scoped wording" : "Wording supported by this assessment"}</h4>
      <textarea id="supported-statement" rows="5" readonly aria-label="Wording supported by this assessment">${esc(result.statement)}</textarea>
      <button class="secondary" type="button" id="copy-statement">Copy wording</button>
      ${claimExplanationMarkup(result.explanation)}
    </section>` : '<p class="quiet">No verified connection wording is available from this assessment.</p>'}
  </div>`;
}

function mountClaimChecker(record) {
  const panel = el("claim-panel");
  const form = el("claim-form");
  const message = el("claim-message");
  const resultBox = el("claim-result");
  const saved = el("saved-claims");
  const savedList = el("saved-claims-list");
  const input = el("claim-text");
  const active = () => panel.isConnected && Boolean(user);
  async function loadClaims() {
    const claims = await request(`/api/claims?report=${encodeURIComponent(record.id)}`);
    if (!active()) return;
    savedList.innerHTML = table(["Saved statement", "Mode", "Last verdict", "Assessment", "Action"], claims.map(claim => [
      esc(claim.text), esc(claimModes[claim.mode] || claimModes.rules), badge(claim.status), esc(claim.hasNewAssessment ? "New assessment available" : "Up to date"),
      `<button class="secondary" type="button" data-claim-id="${esc(claim.id)}">Recheck latest</button>`,
    ]));
  }
  function showResult(result) {
    if (!active()) return;
    resultBox.innerHTML = claimResultMarkup(result);
    const gpt = resultBox.querySelector("[data-gpt-explanation]");
    if (gpt) {
      request("/api/claims/explain", { reportId: result.reportId }).then(response => {
        if (!active() || !gpt.isConnected) return;
        if (!response.explanation) {
          gpt.remove();
          return;
        }
        const label = document.createElement("strong");
        label.textContent = "GPT summary";
        gpt.replaceChildren(label, " · ", response.explanation);
      }).catch(() => gpt.remove());
    }
    const copy = el("copy-statement");
    if (copy) copy.onclick = async () => {
      const statement = el("supported-statement");
      try {
        await navigator.clipboard.writeText(statement.value);
        message.textContent = "Wording copied.";
      } catch {
        statement.focus();
        statement.select();
        message.textContent = "Wording selected. Use your browser’s copy command.";
      }
    };
  }
  el("open-claim").onclick = () => {
    panel.hidden = false;
    panel.scrollIntoView({ block: "start" });
    input.focus();
  };
  el("claim-example").onclick = () => {
    input.value = "The public portal uses hybrid post-quantum key exchange.\nThe portal uses post-quantum server authentication.\nAll clients connect with post-quantum protection.\nInternal traffic is protected with post-quantum cryptography.";
    input.focus();
  };
  saved.ontoggle = () => {
    if (saved.open) loadClaims().catch(error => { message.textContent = error.message; });
  };
  form.onsubmit = async event => {
    event.preventDefault();
    const button = event.submitter || form.querySelector("button");
    button.disabled = true;
    message.textContent = "Checking the selected assessment…";
    try {
      const result = await request("/api/claims/check", {
        reportId: record.id, text: input.value, mode: el("claim-mode").value, save: button.value === "save",
      });
      showResult(result);
      message.textContent = result.claimId ? "Claim saved. Recheck it here after a new assessment." : "Claim check complete.";
      if (result.claimId && saved.open) await loadClaims();
    } catch (error) {
      message.textContent = error.message;
    } finally {
      button.disabled = false;
    }
  };
  savedList.onclick = async event => {
    const button = event.target.closest("[data-claim-id]");
    if (!button) return;
    button.disabled = true;
    try {
      showResult(await request("/api/claims/recheck", { id: button.dataset.claimId }));
      message.textContent = "Rechecked against the latest assessment of this asset and type.";
      await loadClaims();
    } catch (error) {
      message.textContent = error.message;
    } finally {
      button.disabled = false;
    }
  };
}
