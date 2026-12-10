"use strict";

const clientLabels = {
  "campus-desktop": "Campus desktop", "older-android": "Older Android",
  "branch-gateway": "Branch gateway", "modern-mobile": "Modern mobile", other: "Other client",
};
const networkLabels = {
  "campus-wired": "Campus wired", "mobile-constrained": "Constrained mobile",
  "branch-wan": "Branch WAN", other: "Other network",
};

const benchmarkTargets = {
  "hybrid-key-exchange": "Hybrid key exchange",
  "post-quantum-key-exchange": "Post-quantum key exchange",
  "post-quantum-server-authentication": "Post-quantum server authentication",
};

function benchmarkResultMarkup(result) {
  const percent = value => (value * 100).toFixed(1) + "%";
  const rate = metric => `<strong>${percent(metric.rate)}</strong> <span class="quiet">${metric.count}/${metric.total} · 95% interval ${percent(metric.low)}–${percent(metric.high)}</span>`;
  const ms = value => value === null ? "Unavailable" : `${value} ms`;
  return `<section class="card feature-panel">
    <h2>${esc(result.decision)}</h2>
    <p>${badge(result.source)} ${result.synthetic ? "Illustrative data. This is not a measured result about Ghana or a partner institution." : "Results apply to the submitted profiles and policy."}</p>
    <p class="quiet">Policy · ${esc(benchmarkTargets[result.target])} · At least ${result.policy.minPairs} pairs · ${result.policy.minSuccessPct}% verified connections · ${result.policy.minProtectedPct}% verified protected connections · ${result.policy.maxP95Ms} ms proposed p95 limit</p>
    <div class="benchmark-profiles">${result.profiles.map(row => `<article class="claim-card">
      <h3>${esc(clientLabels[row.client])} · ${esc(networkLabels[row.network])}</h3>
      <p>${badge(row.status)} · ${row.pairs} paired trials</p>
      <p class="quiet">Round-trip time ${row.rttMs} ms · Packet loss ${row.lossPct}% · Bandwidth ${row.bandwidthMbps} Mbps</p>
      ${table(["Measure", "Current configuration", "Proposed configuration"], [
        ["Verified connection success", rate(row.baseline), rate(row.proposed)],
        ["Verified connections with target protection", "Outside baseline comparison", rate(row.protected)],
        ["p95 connection time for successes", ms(row.baselineP95), ms(row.proposedP95)],
      ])}
      <p><strong>${row.baselineSuccessProposedFailure}</strong> pairs succeeded on the current configuration and failed on the proposed one.</p>
      <p><strong>Why this decision</strong> ${esc(row.reasons.join(" "))}</p>
    </article>`).join("")}</div>
    <details><summary>Benchmark methodology</summary><ul>${Object.values(result.method).map(note => `<li>${esc(note)}</li>`).join("")}</ul></details>
    <button class="secondary" id="benchmark-export" type="button">Download anonymous aggregates</button>
  </section>`;
}

function downloadBenchmark(data, filename) {
  const href = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2) + "\n"], { type: "application/json" }));
  const link = document.createElement("a");
  link.href = href;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(href), 1000);
}

function mountBenchmark() {
  const form = el("benchmark-form");
  const message = el("benchmark-message");
  const resultBox = el("benchmark-result");
  el("benchmark-template").onclick = () => downloadBenchmark({ profiles: [{
    client: "campus-desktop", network: "campus-wired", rttMs: 12, lossPct: 0, bandwidthMbps: 100,
    trials: [
      { baseline: {ok: true, ms: 24}, proposed: {ok: true, ms: 26, pqc: true} },
      { baseline: {ok: true, ms: 27}, proposed: {ok: false, ms: null, pqc: false} },
    ],
  }] }, "QAnanse-benchmark-input-template.json");
  form.onsubmit = async event => {
    event.preventDefault();
    const button = event.submitter;
    const sample = button?.value === "sample";
    if (button) button.disabled = true;
    const actor = user;
    message.textContent = "Evaluating paired trials…";
    try {
      const inputs = new FormData(form);
      const policy = Object.fromEntries(["minPairs", "minSuccessPct", "minProtectedPct", "maxP95Ms"].map(key =>
        [key, Number(inputs.get(key))]));
      let profiles;
      if (!sample) {
        const file = form.elements.datasetFile.files[0];
        if (!file || file.size > 2800000) throw new Error("Select a benchmark JSON file smaller than 2.8 MB.");
        try { profiles = JSON.parse(await file.text()).profiles; }
        catch { throw new Error("The benchmark file must contain valid JSON with a profiles array."); }
      }
      const result = await request("/api/benchmark", { sample, profiles, policy, target: inputs.get("target") });
      if (!user || user !== actor) return;
      resultBox.innerHTML = benchmarkResultMarkup(result);
      message.textContent = "Benchmark complete.";
      el("benchmark-export").onclick = () => {
        const profiles = result.profiles.filter(row => row.pairs >= 20);
        const omitted = result.profiles.length - profiles.length;
        downloadBenchmark({ ...result, profiles, suppressedProfiles: omitted,
          decision: omitted ? "Partial export. Small profiles were suppressed." : result.decision,
        }, "QAnanse-Ghana-readiness-aggregates.json");
      };
    } catch (error) {
      if (user === actor) message.textContent = error.message;
    } finally {
      if (button) button.disabled = false;
    }
  };
}
