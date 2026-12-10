"use strict";

let standardsCatalog = [];

function standardsCheckbox(profile, selected) {
  return `<label class="check"><input type="checkbox" name="standardsProfiles" value="${esc(profile.id)}"${selected ? " checked" : ""}>
    <span><strong>${esc(profile.name)}</strong> · ${esc(profile.edition)}</span></label>`;
}

async function loadStandardsCatalog() {
  standardsCatalog = await request("/api/standards");
  el("scan-standards-options").innerHTML = standardsCatalog.map(profile => standardsCheckbox(profile, false)).join("");
}

function standardsSummary(record) {
  if (!record.standardsAssessments?.length) return "";
  return `<section class="standards-results" aria-labelledby="standards-title">
    <h3 id="standards-title">Standards and guidance assessment</h3>
    <p class="quiet">Verdicts apply to the mapped checks and evidence shown. Certification requires a separate review.</p>
    ${record.standardsAssessments.map(result => `<section class="standards-result">
      <h4>${esc(result.name)} ${badge(result.verdict)}</h4>
      <p><a href="${esc(result.source)}">${esc(result.edition)}</a> · QAnanse mapping ${esc(result.mappingVersion)}</p>
      <p>${esc(result.scope)}</p>
      ${table(["Mapped check", "Status", "Evidence and follow-up"], result.checks.map(row => [
        `<strong>${esc(row.title)}</strong>${row.targetYear ? ` · ${esc(row.targetYear)}` : ""}
          <br><span class="quiet">${esc(row.clause)}</span>`,
        `${badge(row.status)}<br><span class="quiet">${esc(row.method)}</span>`,
        `${row.profile ? `<strong>${esc(row.profile)}</strong><br>` : ""}
          ${esc(row.evidence || "No evidence reference recorded.")}
          ${row.trust ? `<br>Trust · ${esc(row.trust)}` : ""}
          ${row.reviewedAt ? `<br>Recorded by ${esc(row.reviewedBy)} · ${esc(date(row.reviewedAt))}` : ""}
          ${row.status === "Pass" ? "" : `<p class="quiet">${esc(row.request)}</p>`}`,
      ]))}
      ${result.diagnostics?.length ? `<details><summary>Optional TLS probe observations</summary>
        <p class="quiet">These probe results do not change the framework verdict for the selected baseline scope.</p>
        ${table(["Profile", "Check", "Result"], result.diagnostics.map(row => [
          esc(row.profile), esc(row.title), badge(row.status) + " " + esc(row.evidence),
        ]))}</details>` : ""}
    </section>`).join("")}
  </section>`;
}

function standardsPanel(record) {
  if (record.kind === "Example") return "";
  const selection = record.standardsSelection || { ids: [], reviews: {} };
  return `<section class="card" id="standards-panel">
    <h2>Assessment profiles</h2>
    <p>Select the editions that apply to this assessment. Cite a document, ticket, or test result when recording an operator review.</p>
    <form id="standards-form">
      ${standardsCatalog.map(profile => {
        const selected = selection.ids.includes(profile.id);
        return `<div class="fieldset" data-standards-profile>
          ${standardsCheckbox(profile, selected)}
          <div class="standards-docs" ${selected ? "" : "hidden"}>
            ${profile.manual.map(row => {
              const review = selection.reviews[row.code];
              return `<fieldset>
                <legend>${esc(row.title)}</legend>
                <p>${esc(row.request)}</p>
                <label>Review result<select name="${esc(row.code)}">
                  ${["Unverified", "Pass", "Fail"].map(status => `<option${status === review?.status ? " selected" : ""}>${status}</option>`).join("")}
                </select></label>
                <label>Evidence reference<textarea name="${esc(row.code)}-reference" maxlength="1000" rows="2">${esc(review?.reference)}</textarea></label>
              </fieldset>`;
            }).join("")}
          </div>
        </div>`;
      }).join("")}
      <button type="submit" class="primary">Save assessment profiles</button>
    </form>
  </section>`;
}

function mountStandards(record) {
  const form = el("standards-form");
  if (!form) return;
  form.onchange = event => {
    if (event.target.name === "standardsProfiles") {
      event.target.closest("[data-standards-profile]").querySelector(".standards-docs").hidden = !event.target.checked;
    }
  };
  form.onsubmit = async event => {
    event.preventDefault();
    const button = form.querySelector("button");
    button.disabled = true;
    try {
      const fields = new FormData(form);
      const profiles = fields.getAll("standardsProfiles");
      const selectedChecks = standardsCatalog.filter(profile => profiles.includes(profile.id)).flatMap(profile => profile.manual);
      const reviews = Object.fromEntries(selectedChecks.map(({ code }) => [
        code, { status: fields.get(code), reference: fields.get(`${code}-reference`) },
      ]));
      const updated = await request("/api/standards", {
        id: record.id, revision: record.standardsSelection?.revision ?? 0, profiles, reviews,
      });
      reports = reports.map(row => row.id === updated.id ? updated : row);
      showReport(updated);
      alertMessage("Assessment profiles saved.");
    } catch (error) {
      alertMessage(error.message, true);
    } finally {
      button.disabled = false;
    }
  };
}
