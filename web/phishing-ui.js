"use strict";

function phishingMode() {
  const channel = el("phishing-form").elements.channel.value;
  el("phishing-email").hidden = channel !== "email";
  el("phishing-qr").hidden = channel !== "qr";
  el("phishing-text-label").textContent = {
    url: "URL", batch: "URLs, one per line (up to 50)",
    email: "Paste the email source or select a file above",
    sms: "SMS text", chat: "Message text", voice: "Call transcript",
    qr: "Paste a decoded payload or select an image above",
  }[channel];
}

function resetPhishing() {
  el("phishing-form").reset();
  phishingMode();
  el("phishing-result").hidden = true;
  el("phishing-result").replaceChildren();
}

async function qrPayload(file) {
  if (file.size > 2_000_000) throw new Error("Choose a PNG or JPEG under 2 MB.");
  const prefix = new Uint8Array(await file.slice(0, 8).arrayBuffer());
  const png = [137, 80, 78, 71, 13, 10, 26, 10].every((value, index) => prefix[index] === value);
  const jpeg = prefix[0] === 255 && prefix[1] === 216 && prefix[2] === 255;
  if (!png && !jpeg) throw new Error("Choose a PNG or JPEG image.");
  const bitmap = await createImageBitmap(new Blob([file], {type: png ? "image/png" : "image/jpeg"}));
  try {
    const canvas = document.createElement("canvas");
    const scale = Math.min(1, 1200 / Math.max(bitmap.width, bitmap.height));
    canvas.width = Math.max(1, Math.round(bitmap.width * scale));
    canvas.height = Math.max(1, Math.round(bitmap.height * scale));
    const context = canvas.getContext("2d");
    context.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
    const pixels = context.getImageData(0, 0, canvas.width, canvas.height);
    const decoded = jsQR(pixels.data, pixels.width, pixels.height);
    if (!decoded?.data) throw new Error("No QR code was decoded. Try a sharp crop or paste the decoded content.");
    return decoded.data;
  } finally {
    bitmap.close();
  }
}

function renderPhishing(results) {
  const section = el("phishing-result");
  const titles = { "High suspicion": "priority", "Needs review": "review",
    "Few observed indicators": "monitor", "Insufficient evidence": "unknown" };
  section.innerHTML = `<section class="card">
    <h2>Phishing triage results</h2>
    <p>These verdicts reflect the indicators available in the submitted input. A label of “Few observed indicators” is not a clearance decision.</p>
    <p>A post-quantum TLS connection can still belong to an impersonator. Confirm the identity independently.</p>
    <div class="actions"><button type="button" class="secondary" id="phishing-export">Download results (JSON)</button></div>
    ${results.map(row => `<details ${results.length === 1 ? "open" : ""}>
      <summary>${row.row ? `Line ${esc(row.row)} · ` : ""}<span class="badge ${titles[row.verdict] || ""}">${esc(row.verdict)}</span>${row.hosts[0] ? ` · ${esc(row.hosts[0])}` : ""}</summary>
      <p><strong>What to do</strong> ${esc(row.action)}</p>
      ${row.hosts.length ? `<p><strong>Observed hostnames</strong> ${row.hosts.map(esc).join(", ")}</p>` : ""}
      <h3>Observed indicators</h3>
      ${row.indicators.length ? `<ul>${row.indicators.map(indicator => `<li>${esc(indicator.explanation)}${indicator.hosts.length ? ` <strong>${indicator.hosts.map(esc).join(", ")}</strong>` : ""}</li>`).join("")}</ul>` : "<p>No indicators were found in the submitted material.</p>"}
      <h3>Unverified evidence</h3>
      <ul>${row.coverageGaps.map(gap => `<li>${esc(gap)}</li>`).join("")}</ul>
    </details>`).join("")}
  </section>`;
  el("phishing-export").onclick = () => {
    const url = URL.createObjectURL(new Blob([JSON.stringify({results}, null, 2)], {type: "application/json"}));
    const link = document.createElement("a");
    link.href = url;
    link.download = "qananse-phishing-triage.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  section.hidden = false;
}

function mountPhishing() {
  const form = el("phishing-form");
  form.elements.channel.onchange = phishingMode;
  el("phishing-example").onclick = () => {
    resetPhishing();
    form.elements.channel.value = "sms";
    form.elements.trusted.value = "campus.example";
    form.elements.text.value = "Urgent. Verify your password immediately at https://campus.example.account-check.invalid/";
    phishingMode();
  };
  form.onsubmit = async event => {
    event.preventDefault();
    const activeUser = user;
    const button = form.querySelector("[type=submit]");
    const {channel, text: content, trusted, watch, eml, qr} = form.elements;
    const data = {channel: channel.value, text: content.value, trusted: trusted.value, watch: watch.value};
    el("phishing-result").hidden = true;
    el("phishing-result").replaceChildren();
    button.disabled = true;
    alertMessage();
    try {
      if (data.channel === "qr" && qr.files[0]) data.text = await qrPayload(qr.files[0]);
      if (data.channel === "email" && eml.files[0]) {
        const file = eml.files[0];
        if (file.size > 700_000) throw new Error("Choose an .eml file under 700 KB.");
        const reader = new FileReader();
        data.eml = await new Promise((resolve, reject) => {
          reader.onload = () => resolve(reader.result.split(",")[1]);
          reader.onerror = () => reject(new Error("The email file could not be read."));
          reader.readAsDataURL(file);
        });
      }
      if (activeUser !== user) return;
      const result = await request("/api/phishing", data);
      if (activeUser === user) renderPhishing(result.results);
    } catch (error) {
      if (activeUser === user) alertMessage(error.message || "Could not analyse the input.", true);
    } finally {
      button.disabled = false;
    }
  };
}
