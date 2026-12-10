"use strict";

const paymentProfiles = {classical: "Ed25519", dual: "Dual signature", pqc: "ML-DSA-65"};
const paymentStates = ["Open", "Limited", "Review", "Pause"];
let paymentCase = null;
let paymentRun = null;

function resetPayment() {
  paymentCase = null;
  paymentRun = null;
  el("payment-form").reset();
  el("payment-lab-controls").open = false;
  for (const id of ["payment-sign-result", "payment-replay-result"]) {
    el(id).hidden = true;
    el(id).replaceChildren();
  }
}

function selectPaymentCase(record) {
  paymentCase = record;
  paymentRun = null;
  const result = el("payment-replay-result");
  result.hidden = false;
  result.innerHTML = `<p>Run a rehearsal to record a summary in case <strong>${esc(record.reference)}</strong>.</p>`;
  el("payment-lab-controls").open = true;
  el("payment-lab").scrollIntoView({block: "start"});
}

function paymentProfileTable(profiles) {
  return table(["Evidence profile", "Eligible roles", ...paymentStates.map(state => `${state} min`), "Expired in queue"], Object.entries(profiles).map(([key, row]) =>
    [esc(paymentProfiles[key]), esc(row.eligibleRoles.join(", ") || "None"), ...paymentStates.map(state => esc(row.minutes[state] || 0)), esc(row.expiredInQueue)]));
}

function paymentCaseSummaries(record) {
  const runs = record.paymentRehearsals || [];
  if (!runs.length) return "";
  return `<h3>Payment resilience rehearsals</h3>${runs.slice().reverse().map(run => `
    <details class="payment-saved"><summary>${esc(run.settings.scenario)} · ${esc(run.settings.route)} · ${esc(date(run.at))}</summary>
      <p>Synthetic rehearsal recorded by ${esc(run.actor)}. Seed ${esc(run.settings.seed)}.</p>
      ${paymentProfileTable(run.profiles)}
    </details>`).join("")}`;
}

function renderPayment(run) {
  const result = el("payment-replay-result");
  const length = Object.values(run.profiles)[0].timeline.length;
  result.hidden = false;
  result.innerHTML = `<h3>${esc(run.settings.scenario)} · ${esc(run.settings.route)}</h3>
    <p>Synthetic, ${esc(length)}-minute replay. The simulator varies report eligibility and delivery across the three signature policies.</p>
    ${paymentProfileTable(run.profiles)}
    <div class="context-grid">
      <label>Inspect evidence profile<select id="payment-profile">
        ${Object.entries(paymentProfiles).map(([key, title]) => `<option value="${esc(key)}">${esc(title)}</option>`).join("")}
      </select></label>
      <label>Replay minute<input id="payment-minute" type="number" min="0" max="${length - 1}" value="0"></label>
    </div>
    <div id="payment-frame"></div>
    ${paymentCase ? `<p>Linked case <strong>${esc(paymentCase.reference)}</strong> · ${esc(paymentCase.assessment.verdict)}.
      ${Object.entries(paymentCase.assessment.models).map(([model, score]) =>
        `${model === "classical" ? "Classical fraud score" : "Simulated quantum fraud score"} ${esc(score.toFixed(3))}.`).join(" ")}
      Case model scores are for investigation. The rehearsal uses simulated provider evidence for its route decisions.</p>
      <div class="actions"><button type="button" id="payment-attach" class="secondary">Record summary in ${esc(paymentCase.reference)}</button></div>` : ""}`;
  const frame = () => {
    const profile = run.profiles[el("payment-profile").value];
    const minute = Math.max(0, Math.min(length - 1, Number(el("payment-minute").value) || 0));
    const row = profile.timeline[Math.floor(minute)];
    const color = {Open: "verified", Limited: "unknown", Review: "needs-evidence", Pause: "high"}[row.state];
    el("payment-frame").innerHTML = `<div class="report-head"><strong>Minute ${esc(row.minute)}</strong>
      <span class="badge ${color}">${esc(row.state)}</span></div><p>${esc(row.reason)}</p>
      <p>${esc(row.recovery)} of ${esc(run.settings.recovery)} recovery windows credited. ${esc(row.queued)} reports awaiting delivery. Estimated frame size ${esc(profile.frameBytes)} bytes.</p>
      ${table(["Fresh role", "Age (min)", "Service health (%)", "Fraud risk (%)", "Ledger"], row.reports.map(report =>
        [esc(report.role), esc(row.minute - report.captured), esc((report.healthBP / 100).toFixed(2)),
         esc((report.fraudBP / 100).toFixed(2)), report.ledgerClear ? "Clear" : "Disputed"]))}`;
  };
  el("payment-profile").onchange = frame;
  el("payment-minute").oninput = frame;
  frame();
  if (paymentCase) el("payment-attach").onclick = attachPayment;
}

async function attachPayment() {
  const session = user;
  const record = paymentCase;
  const run = paymentRun;
  const button = el("payment-attach");
  button.disabled = true;
  try {
    const saved = await request("/api/fraud", {change: "payment-attach", id: record.id,
      revision: record.revision, ...run.settings});
    if (session !== user || paymentCase !== record) return;
    paymentCase = null;
    renderPayment(run);
    renderFraud(saved.assessment, saved);
    alertMessage("Rehearsal recorded in the fraud case.");
  } catch (error) {
    if (session === user) alertMessage(error.message, true);
  } finally {
    button.disabled = false;
  }
}

async function runPaymentSignatures() {
  const session = user;
  const button = el("payment-sign");
  button.disabled = true;
  try {
    alertMessage();
    const result = await request("/api/fraud", {change: "payment-signatures"});
    if (session !== user) return;
    const view = el("payment-sign-result");
    view.hidden = false;
    view.innerHTML = `<h3>Local signature check</h3>
      ${table(["Evidence policy", "Synthetic report verification"], Object.entries(result.profiles).map(([key, entry]) =>
        [esc(paymentProfiles[key]), esc(entry.status)]))}
      ${table(["Algorithm", "Signature (bytes)", "Sign (ms)", "Verify (ms)", "Modified report"], result.measurements.map(row =>
        [esc(row.algorithm), esc(row.signatureBytes ?? "—"), esc(row.signMs ?? "—"), esc(row.verifyMs ?? "—"),
         esc(row.modifiedRejected ? "Rejected" : row.status)]))}
      <p>Temporary keys sign one synthetic report. Timing includes the local OpenSSL process and file operations.</p>`;
  } catch (error) {
    if (session === user) alertMessage(error.message, true);
  } finally {
    button.disabled = false;
  }
}

function mountPayment() {
  el("payment-sign").onclick = runPaymentSignatures;
  el("payment-form").onsubmit = async event => {
    event.preventDefault();
    const form = event.currentTarget;
    const session = user;
    const record = paymentCase;
    const buttons = form.querySelector('button[type="submit"]');
    const fields = new FormData(form);
    const config = {route: fields.get("route"), scenario: fields.get("scenario"),
      pqReady: fields.getAll("pqReady"), retireClassical: fields.has("retireClassical")};
    for (const field of ["seed", "delay", "dropout", "bandwidth", "quorum", "recovery"]) config[field] = Number(fields.get(field));
    buttons.disabled = true;
    try {
      alertMessage();
      const run = await request("/api/fraud", {change: "payment-replay", ...config});
      if (session === user && record === paymentCase) {
        paymentRun = run;
        renderPayment(run);
      }
    } catch (error) {
      if (session === user) alertMessage(error.message, true);
    } finally {
      buttons.disabled = false;
    }
  };
}
