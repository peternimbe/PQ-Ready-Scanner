"use strict";

function evidenceAge(timestamp, days) {
  const age = (Date.now() - new Date(timestamp).getTime()) / 86400000;
  return timestamp && age > days ? `<br><span class="quiet">Older than ${days} days. Review before relying on it.</span>` : "";
}

function coverageSummary(record) {
  if (!isTls(record)) return "";
  const paths = record.verifiedPaths || {};
  const deployment = record.deploymentPolicy;
  const days = deployment?.maxAgeDays || 30;
  const { links = [], clients = [] } = record.deploymentEvidence || {};
  const fallback = record.fallbackEvidence;
  const random = record.tlsPolicy.profiles.find(row => row.clientHelloRandom)?.clientHelloRandom;
  return `<section class="tls-policy coverage-summary">
    ${record.kind === "HTTPS" ? `<h3>Deployment policy ${badge(deployment?.verdict || "Unverified")}</h3>
    ${deployment?.configured ? `
      <p>Scope follows this report’s declared links, client combinations, trust anchors, and fallback policy. Evidence older than ${days} days cannot satisfy the deployment policy.</p>
      ${table(["Check", "Scope", "Verdict", "Reason"], deployment.checks.map(row => [
        esc(row.kind), esc(row.label), badge(row.verdict), esc(row.reason),
      ]))}
    ` : '<p>Declare a deployment policy under Add coverage evidence to evaluate the required checks together.</p>'}
    ` : ""}
    <h3>Certificate path and revocation</h3>
    <p class="quiet">These checks are separate from the handshake verdict above.</p>
    ${table(["TLS profile", "Certificate path verdict", "Evidence"], record.tlsPolicy.profiles.map(row => {
      const path = paths[row.name];
      const listed = path?.path?.map(cert => `<li>${esc(cert.subject)} · ${esc(cert.signature)} · ${esc(cert.fingerprint)}</li>`).join("");
      return [esc(row.name), badge(path?.verdict || "Unverified"),
        `<p class="quiet">Revocation ${badge(path?.revocation?.verdict || "Unverified")} ${esc(path?.revocation?.reason || "Supply current signed CRLs or OCSP responses.")}</p>` +
        esc(path?.reason || "No path verified against an explicit trust anchor.") +
        (listed ? `<ul>${listed}</ul>` : "") +
        (path?.anchor ? `<p class="quiet">Explicit trust anchor · ${esc(path.anchor.subject)} · ${esc(path.anchor.fingerprint)}</p>` : "")];
    }))}
    ${fallback ? `<p><strong>Classical fallback</strong> ${badge(fallback.status)}</p>
    ${random ?
      `<p class="quiet">Classical probe ClientHello random · <code>${esc(random)}</code></p>` : ""}
    ${fallback.configuredControl.decisionEvidence?.collectorProof ?
      `<p class="quiet">Rejection record signed by ${esc(fallback.configuredControl.decisionEvidence.collectorProof.collectorId)}.</p>` : ""}
    ${fallback.configuredControl.source ? `<p class="quiet">Operator-reported configuration · ${esc(fallback.configuredControl.source)}</p>` : ""}
    ${fallback.conflict ? '<p class="alert error">The observed classical connection conflicts with the reported hybrid requirement.</p>' : ""}
    <h4>Deployment links</h4>
    ${links.length ? table(["Required link", "Endpoint and date", "Handshake policy"], links.map(row => [
      esc(row.name),
      esc(row.asset) + (row.assessedAt ? `<br>${esc(date(row.assessedAt))}${evidenceAge(row.assessedAt, days)}` : ""),
      badge(row.verdict) + (row.scope ? `<br><span class="quiet">${row.scope === "all-profiles" ? "All three baseline profiles" : "Default and hybrid-only profiles"}</span>` : "") +
      (row.reportId ? ` <button type="button" class="link-button" data-report="${esc(row.reportId)}">Open assessment</button>` : ""),
    ])) : '<p class="quiet">No additional links have been mapped to this assessment.</p>'}
    <h4>Browser and device observations</h4>
    ${clients.length ? table(["Client and network", "Observed endpoint", "Reported result"], clients.map(row => [
      `${esc(row.client)} ${esc(row.version)}<br>${esc(row.network)}`,
      `${esc(row.asset)}<br>${esc(date(row.observedAt))}${evidenceAge(row.observedAt, days)}`,
      `${badge(row.verdict)}<br>${esc(row.group || "Unknown group")} · ${esc(row.signature || "Unknown signature")}<br>Trust ${esc(row.verification)} · ${esc(row.source)}
      ${row.collectorProof ? `<br>Signed by ${esc(row.collectorProof.collectorId)}` : "<br>Unsigned observation"}`,
    ])) : '<p class="quiet">No browser or device evidence has been imported.</p>'}
    <p class="quiet">Reported client and configuration evidence comes from the operator. An unverified compatibility probe does not establish which server policy caused its outcome.</p>` : ""}
  </section>`;
}

function coveragePanel(record) {
  if (!isTls(record)) return "";
  return `<section id="coverage-panel" class="card">
    <h2>Add coverage evidence</h2>
    <details><summary>Verify a certificate path</summary>
      <p class="quiet">Supply one trusted public certificate and optional public intermediates. The scanner validates the captured leaf against that anchor at the assessment time, then checks the issuer signature on each non-anchor certificate. Use an anchor you trust. Keep private keys out of this form.</p>
      <form id="path-form">
        <label>TLS profile<select name="profile">${record.tlsPolicy.profiles.map(row => `<option>${esc(row.name)}</option>`).join("")}</select></label>
        <label>Trust anchor PEM<textarea name="anchor" rows="4" maxlength="220000" required></textarea></label>
        <label>Extra intermediate PEM certificates<textarea name="intermediates" rows="3" maxlength="220000"></textarea></label>
        <label>Certificate revocation lists (PEM)<textarea name="crls" rows="3" maxlength="220000"></textarea></label>
        <label>Signed OCSP responses<textarea name="ocsp" rows="3" maxlength="220000" spellcheck="false"
          placeholder="One base64-encoded DER response per line, in leaf-to-root order"></textarea></label>
        <button class="secondary" type="submit">Verify certificate path</button>
      </form>
    </details>
    ${record.kind === "HTTPS" ? `<details><summary>Import deployment, browser, and fallback evidence</summary>
      <p class="quiet">Link each required hop to a saved HTTPS assessment ID. Leave its ID empty if it is untested. Browser and device rows are operator-reported. This import does not connect to other endpoints.</p>
      <form id="deployment-form">
        <label>Deployment evidence JSON<textarea name="evidence" rows="12" maxlength="140000" spellcheck="false" required></textarea></label>
        <div class="actions"><button class="secondary" type="submit">Save deployment evidence</button>
        <button class="secondary" type="button" id="deployment-template">Use JSON template</button></div>
      </form>
    </details>
    ` : ""}
    <p id="coverage-message" class="quiet" role="status"></p>
  </section>`;
}

function mountCoverage(record) {
  const message = el("coverage-message");
  const stored = record.deploymentEvidence;
  const sample = {links: [{name: "CDN to origin", asset: "https://origin.example.org:443", reportId: ""}],
    clients: [{client: "Browser", version: "Recorded version", network: "Managed campus network", asset: record.asset,
      observedAt: record.created, group: "", signature: "", verified: "unknown", source: "Operator observation"}],
    fallback: {control: "unknown", source: ""},
    policy: {maxAgeDays: 30, fallback: "observe", acceptReportedClients: false,
      trustStores: [{name: "Managed client trust anchor", anchorSHA256: "REPLACE_WITH_CERTIFICATE_SHA256"}],
      requiredClients: [{client: "Browser", version: "Recorded version", network: "Managed campus network", asset: record.asset}]}};

  const manifest = stored ? {
    links: stored.links.map(({name, asset, reportId}) => ({name, asset, reportId})),
    clients: stored.clients.map(({verdict, verification, collectorProof, ...row}) => ({...row, verified: verification})),
    fallback: stored.fallback,
    policy: stored.policy,
  } : sample;
  const deployment = el("deployment-form");
  if (deployment) {
    deployment.elements.evidence.placeholder = JSON.stringify(sample, null, 2);
    if (stored) deployment.elements.evidence.value = JSON.stringify(manifest, null, 2);
    el("deployment-template").onclick = () => {
      const text = deployment.elements.evidence;
      if (text.value.trim()) {
        message.textContent = "Clear the current draft before inserting the template.";
        return;
      }
      text.value = JSON.stringify(sample, null, 2);
      text.focus();
    };
  }
  for (const [form, action] of [[el("path-form"), "path"], [deployment, "deployment"]].filter(([form]) => form)) {
    form.onsubmit = async event => {
      event.preventDefault();
      const button = form.querySelector("button");
      button.disabled = true;
      try {
        const fields = Object.fromEntries(new FormData(form));
        if (action === "deployment") fields.evidence = JSON.parse(fields.evidence);
        const updated = await request("/api/coverage", {id: record.id, action, ...fields});
        if (!form.isConnected) return;
        reports = reports.map(row => row.id === record.id ? updated : row);
        showReport(updated);
        alertMessage(action === "path" ? "Certificate path assessment recorded." : "Deployment evidence saved.");
      } catch (error) {
        message.textContent = error instanceof SyntaxError ? "Enter valid JSON using the deployment template." : error.message;
      } finally {
        button.disabled = false;
      }
    };
  }
}
