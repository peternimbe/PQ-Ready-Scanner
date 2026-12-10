# QAnanse Lab Post-Quantum Scanner

A local assessment and migration workspace for defensive cryptographic inventory. The dashboard includes the supplied QAnanse Lab logo and links to the [QAnanse Lab research group](https://www.researchgate.net/lab/QAnanse-Lab-Peter-Nimbe).

## Start the application

1. Extract the ZIP into a writable folder.
2. Install Python 3.10 or later. For live TLS checks, install OpenSSL 3.5 or later and check that `openssl version` works in the same terminal. On Windows, make sure the OpenSSL executable directory is on PATH.
3. Open a terminal inside the extracted `QAnanse_PQ_Scanner` folder. Run `py app.py` on Windows or `python3 app.py` on macOS/Linux. Open [the local dashboard](http://127.0.0.1:8765) if your browser does not open automatically.

The software uses the Python standard library and has no package installation step. Use `--port 8766` to choose another port, `--database /path/to/workspace.sqlite3` to choose a database file, or `--no-browser` to skip opening the browser. Assessment and migration records persist in `qananse.sqlite3` by default. Stop the service with Ctrl+C. The service runs on the local computer and supports multiple named accounts in one shared workspace.

## Create the first account and sign in

On the first launch, the terminal prints a **First-run setup code**. Enter that code in the browser, choose a username, and create a password of at least 12 characters. On subsequent launches, sign in with the account you created. The app stores password hashes and ends sessions when you sign out, change your password, or restart the service. Sessions also expire after eight hours.

Administrators can open **Users & activity** to add an Analyst or Administrator, disable or re-enable accounts, and filter the activity log by user. Analysts use the shared assessment workspace and can change their own password in **Account**. The log records account actions, sign-ins, completed assessments, report requests and exports, and migration changes. It shows the latest 300 matching events. The app runs on the local computer at 127.0.0.1. Accounts share the assessment inventory and the activity log is stored in the local workspace database.

If the first enabled administrator forgets the password, stop the app and run `py app.py --reset-password` on Windows or `python3 app.py --reset-password` on macOS/Linux. If you use a custom database, include the same `--database` argument when resetting the password. Restart the app after the reset.

The **User manual** in the sidebar explains how to run assessments, interpret findings, manage users, rescan, and export reports.

## Run an assessment

| Input | What is collected |
| --- | --- |
| **Live TLS host and port** | HTTPS, direct TLS, SMTP STARTTLS, IMAP STARTTLS, and PostgreSQL TLS upgrade. Three baseline handshakes and three optional diagnostic probes. Profiles use the local default, hybrid-only TLS 1.3, and classical-only TLS 1.3. Evidence includes the negotiated group, protocol, cipher, server authentication signature, certificate trust result, presented certificate chain, and client process elapsed time. |
| **Source and configuration files** | Text heuristics for cryptographic algorithms and libraries in selected source files, dependencies, configuration, and text-based image inventories. Results retain filename and line number. The application does not store the uploaded source text. |
| **Imported internal evidence** | Structured observations from SSH, VPNs, internal gateways, databases, KMS/HSM inventories, code signing, certificate authorities, or vendor systems. Record rollout and compatibility notes alongside the observations. |
| **University portal example** | A labeled sample showing hybrid key establishment, classical negotiation, RSA authentication, and an origin link that needs evidence. |

An HTTPS URL identifies a TLS endpoint. Paths and query parameters are discarded. A gateway, CDN, and origin need separate endpoint or configuration evidence. Failed or unavailable profiles remain unverified. Process timing includes client startup, network work, and output handling, so use representative staging tests and application telemetry for performance conclusions. Trust follows the local OpenSSL trust configuration. For a private PKI, configure the applicable CA trust before running the app.

### Example internal evidence

In **New assessment → Import internal evidence**, enter an asset and evidence source. Supply a JSON array like this, replacing the sample descriptions with your own evidence. Keep private keys, credentials, and confidential data values out of the records.

```json
[
  {
    "algorithm": "RSA",
    "role": "Key wrapping",
    "location": "Backup service / active wrapping key",
    "evidence": "Inventory lists RSA wrapping for this key reference."
  },
  {
    "algorithm": "ECDSA",
    "role": "Signing",
    "location": "Firmware update pipeline",
    "evidence": "Release manifest specifies ECDSA. Installed devices depend on its verifier."
  },
  {
    "algorithm": "Unknown",
    "role": "Key establishment",
    "location": "Gateway-to-origin connection",
    "evidence": "Collect separate TLS evidence from the origin.",
    "confidence": "Unverified"
  }
]
```

Use **Notes** to record compatibility evidence such as client versions, handshake success rates, signature sizes, and latency from a separate staging exercise. **Dependencies or blockers** and **Validation plan** capture what must change and how to verify it.

## Prioritize, track, and verify

- Record the owner, protected data, sensitivity, exposure, protection lifetime, implementation effort, and target date. The built-in triage gives high priority to legacy algorithm findings, restricted systems with vulnerable cryptography, and confidential key establishment or wrapping when data is Internet-exposed or needs confidentiality for at least five years. Effort is tracked separately to inform scheduling.
- Use **Inventory & migration** to filter by evidence type or priority and search by asset, owner, or algorithm. Keep a decision history and document verification evidence or exception rationale when changing state.
- Use **Assess again** to prefill a follow-up assessment. Reports compare cryptographic observations against the previous assessment of the same asset and type. A disappearing observation can result from an incomplete assessment and should be interpreted alongside profile status and confidence. Each follow-up has an independent migration record.
- Export a full assessment or history as JSON. The CycloneDX 1.6 CBOM export covers identified algorithm observations and carries role and evidence fields. Use the full JSON report for TLS details, certificate metadata, context, and migration history.

## Security action plan

After an assessment, start with **Address first**, schedule **Plan next**, and collect the information listed under **Check what’s missing**. Each action explains where to look, gives numbered steps to follow, and explains how to check the result. Use **Record follow-up** to assign ownership, set a target date, and record what was done.

Expand **Technical evidence** for the supporting observations and confidence labels. Select **Print / Save PDF** to print the branded action plan and any finding evidence you opened. The full assessment JSON includes all supporting evidence. Findings cover observed TLS and certificate issues, legacy cryptography, post-quantum migration gaps, and missing evidence.

## Quantum-Safe Claim Checker

From an assessment, select **Check a claim**. Use short, plain English statements about the selected asset. For example:

- The public portal uses hybrid post-quantum key exchange.
- The portal uses post-quantum server authentication.
- All clients connect with post-quantum protection.
- Internal traffic is protected with post-quantum cryptography.

The **Verdict mode** menu offers **Rule-based**, **Classical ML**, and **Quantum ML (simulated)**. The two offline ML modes use labeled examples to recognize paraphrases outside the explicit rules. Classical ML compares TF-IDF text features. Quantum ML uses fidelity between statevectors from a six-qubit feature map computed on the local CPU. The models abstain when their suggested interpretation is weak or conflicts with the scope checks. Neither model can substitute for TLS evidence. Each result shows how the clause was interpreted. Saved claims recheck with their original mode, and existing saved claims default to rules.

See [evaluation/MODE_RESULTS.md](evaluation/MODE_RESULTS.md) for mode comparisons, including false endorsements and supported-claim coverage. Run `python3 evaluation/compare_modes.py` to reproduce the table without opening TLS connections.

The rule-based checker splits the text into clauses and shows the verdict, supporting observations, and next step for each one. Statements outside the supported wording patterns are marked **Needs clarification**. A live observation requires a negotiated connection with successful certificate verification. Source matches and imported notes do not verify live TLS claims. A certificate public key is kept separate from the actual handshake signature. A public connection scan does not establish what the internal gateway-to-application link uses. Example results are explicitly illustrative.

Copy the scoped wording for an assessment or use **Check and save** to track a statement. Saved claims are shared within the authenticated workspace and grouped by the same asset and assessment type. When a new matching assessment exists, use **Recheck latest** to compare the new verdicts with the original saved result. The exact claim and copied statement stay in the local app. A plain-English explanation appears automatically below the supported wording. If the scanner process has an `OPENAI_API_KEY` configured, live HTTPS assessments also request a GPT summary. Only generic key-exchange and authentication categories by test number are sent to OpenAI. Hostnames, assessment identifiers, URLs, raw signatures, and claim text are kept local. If the request fails or GPT is unconfigured, the local explanation remains available.

## Ghana Post-Quantum Readiness Benchmark

Select **Ghana Benchmark**. Run the **synthetic example** to see the same proposed configuration pass for the campus-desktop profile and fall short for constrained older Android clients. The demonstration is generated data and does not measure adoption or service performance in Ghana.

Use **Download input template** to collect partner measurements from authorized test environments. The input contains a `profiles` array. Each entry specifies an approved `client` and `network` category, `rttMs`, `lossPct`, `bandwidthMbps`, and `trials`. Each trial contains a `baseline` and `proposed` attempt from the same profile. Set `ok` only if the TLS connection completed and certificate and hostname validation succeeded. Record time in `ms` for successful attempts and `null` for failures. Set proposed `pqc` to true only for a verified connection using the selected protection target.

The benchmark calculates paired success and regression counts, protected-connection rates, Wilson confidence intervals, and p95 latency among successful attempts. Set the thresholds before collecting measurements and use the same timing definition for both configurations. Treat the confidence intervals as valid only when trial pairs are independent within a profile. Download aggregate JSON for partner review. The public-facing export excludes raw trial rows and suppresses profiles with fewer than 20 pairs. Use anonymous profile labels, exclude identifiers from inputs, and review exports with the participating institutions before publication. The tool evaluates submitted measurements locally. Partner data collection and publication are separate activities.

## Focused claim-checker evaluation

See [evaluation/RESULTS.md](evaluation/RESULTS.md) for the measured comparison with a detector that endorses claims when a trusted hybrid handshake is present. The [case set](evaluation/cases.json) contains the reference labels, their rationale, the controlled TLS evidence, and before/after transitions. [Machine-readable results](evaluation/results.json) include per-claim predictions, drift alerts, raw loopback profile observations, and checksums for the dataset and checker code.

Run `python3 evaluation/run.py` from the scanner folder, or `py evaluation/run.py` on Windows. The full run starts ephemeral OpenSSL TLS servers on loopback and requires OpenSSL 3.5 or later. Add `--fixtures-only` for replay without network connections and `--output path/to/results` to keep a separate result directory.

Reference labels were authored from the stated case facts and remain pending independent expert review. Reviewers should label the raw claim against the TLS evidence before reading the existing labels or the model outputs. Record whether the complete wording is supported, unsupported, or requires clarification. For transitions, record whether any supported assertion loses support. Resolve disagreements before locking an independently reviewed copy. The primary false endorsement denominator includes unsupported and ambiguous claims, with clarification and supported-claim coverage reported separately.

## Combined TLS policy verdict

Every live TLS report evaluates hybrid key exchange and post-quantum server authentication automatically. Both checks must pass in a completed, trusted handshake for a profile to pass. A verified classical handshake or another known exchange that does not meet the hybrid requirement can produce **Fail**, even when the other check is unverified. Missing algorithms, an incomplete handshake, or a trust failure produce **Unverified** where evidence is insufficient.

Start with **Default and hybrid-only profiles**, which leaves the intentionally classical-only compatibility probe visible as a diagnostic. Choose **All three profiles** to count that probe in the overall result. In that scope, an accepted trusted classical-only handshake fails the policy, and an unsuccessful probe remains unverified because it does not establish which server policy caused the outcome. Any required-profile failure yields an overall failure. A pass requires every included profile to pass.

The verdict uses the actual server handshake signature and the configured trust store. It does not certify that each certificate-chain issuer uses post-quantum signatures or cover other endpoints, clients, or network links. Existing HTTPS reports use stored evidence with the default scope. The result appears in the browser report, printable view, and JSON export.

### Verify a post-quantum authentication upgrade

The **Post-quantum authentication remediation** section shows **Action required** when a trusted handshake negotiated hybrid key exchange and authenticated with a classical server signature. Keep hybrid key exchange enabled and have the operator deploy a compatible post-quantum server signature.

Open the original HTTPS assessment and choose **Assess again** to compare the rescan with that report. An ordinary new assessment uses the prior saved assessment for the same endpoint when available. **Upgrade verified** requires the original gap on the same named client profile and both hybrid key exchange and a post-quantum server signature on one trusted handshake in the rescan. The report displays the before-and-after signature, current key exchange, and certificate verification. If the rescan lacks either requirement or a trusted handshake, it cannot establish the upgrade. Scope remains the endpoint and client profile tested. The browser report, print view and JSON export include the result.

## Certificate and deployment coverage

Open a live HTTPS report and select **Add coverage evidence**. Under **Verify a certificate path**, choose one TLS profile and paste the public PEM for a trust anchor you already trust. Add public intermediate certificates when the server omitted them. The scanner revalidates the captured leaf certificate for the assessed hostname and time with the supplied anchor, then classifies every non-anchor certificate signature on that verified path. Ambiguous path matches or missing certificate bytes remain **Unverified**. Reassess reports created before this feature. The path result is scoped to the supplied anchor and does not replace the recorded peer signature or reproduce a browser’s trust policy.

Under **Import deployment, browser, and fallback evidence**, enter JSON based on the template displayed in the form. Each deployment link has a name, an HTTPS asset, and optionally the ID of a saved HTTPS assessment for that exact asset. To measure an internal link, run an authorized assessment from a location that can reach it, then link the result. An unmeasured link remains **Unverified**. Links and client observations older than the deployment-policy window are visibly marked for review. The default window is 30 days. Linked reports are time-stamped snapshots. A newer failure for the same endpoint and handshake policy scope blocks the old passing snapshot until an operator confirms the link and updates it.

Browser and device entries capture client and version, network, endpoint, observation timestamp, key-exchange group, actual server handshake signature, trust outcome, and source. They are reported measurements from external logs or an operator’s own testing. If a browser export omits the signature or trust result, record it as unknown. QAnanse does not run browser fleets or invent unavailable observations.

For classical fallback, choose `hybrid-required`, `classical-allowed`, or `unknown`, and cite the relevant configuration source. An observed successful classical connection takes precedence and flags a conflict with a reported hybrid requirement. A failed probe alone leaves fallback enforcement unverified. The configuration source is an operator declaration.

For independent evaluation, run `python3 evaluation/review_pack.py reviewer-a.json --seed reviewer-a` and make a separate copy for a second reviewer. The files include evidence and editable judgment fields while omitting reference labels and verdicts. Collect independent ratings before adjudication. Existing research results remain controlled, and the Ghana benchmark still requires partner measurements for field conclusions.

## Deployment verdict and evidence freshness

The deployment verdict starts as **Unverified** until you declare a policy in the coverage JSON. Select **Use JSON template** to begin. Declare all required links in the `links` array, including untested links with an empty report ID. Add a policy block with:

- `maxAgeDays` from 1 through 365. The default is 30 days.
- `trustStores` with at least one display name and explicit `anchorSHA256` for the trusted public certificate. Enter the true fingerprint from your trust inventory. Run the path check per required profile and anchor. The same declared anchors are required for linked endpoints.
- `requiredClients` listing the exact `client`, `version`, `network`, and `asset` combinations that must be observed. Set `acceptReportedClients` to true only when a success signed by a registered collector is acceptable under your policy. A reported failure can still block readiness.
- `fallback` as `observe` or `deny-classical`. For a strict deployment, record a matching server-side decision for each required endpoint. In the coverage form’s fallback evidence, use `control: hybrid-required`, a configuration `source`, and a `decisionEvidence` object with `decision: hybrid-required-rejection`, `observedAt` as a timezone-aware ISO timestamp, and `source` as the operator’s log reference. The decision must be within 15 minutes of the associated assessment, include the exact hexadecimal `clientHelloRandom` shown for its unsuccessful classical probe, and be signed by a registered collector. It authenticates the source of the record. The scanner does not reproduce an arbitrary device’s trust store.

The live handshake and each required path, link, client, and fallback check have their own status. A current failure takes precedence. Missing and expired evidence counts as **Unverified**. A deployment pass applies only to the items you declare. Freshness is recalculated on report load or export. The certificate verification date is the handshake date, even if its trust check was added later. Expired paths and older path records without a recorded expiry require new verification. Refresh linked snapshots after adding path or fallback evidence to their underlying reports. A newer failure for the same endpoint and scope triggers Unverified until an operator correlates and updates the link. QAnanse does not silently substitute a scan from a potentially different vantage point.

### Revocation evidence for the declared trust paths

In **Verify a certificate path**, supply current, issuer-signed PEM CRLs for the full non-anchor path. The check uses OpenSSL, the named trust anchor and the captured certificate. The scanner reports **Fail** if OpenSSL finds a revoked certificate. Absent, incomplete, unverifiable or expired CRL coverage is **Unverified**. A path signature **Pass** does not by itself satisfy a deployment policy. Provide signed OCSP responses as local evidence when available. The field accepts one base64-encoded DER response per non-anchor certificate, in leaf-to-root order. The scanner checks the responder signature, trust, certificate ID, status and response validity against the validated certificate path. Partial, stale or unverifiable OCSP evidence remains Unverified. Verified revocation takes precedence if supplied CRL and OCSP evidence disagree. QAnanse does not contact responders or infer status from an absent response.

### Import authorized collector output

An authorized local process with access to the workspace database can submit browser and device observations or link newly available internal HTTPS assessment IDs through a file:

```text
python evidence_ingest.py --database qananse.sqlite3 --report EXISTING_HTTPS_REPORT_ID collector.json
```

Use the same evidence fields as the coverage form, excluding `policy`. This passive import makes no connections to target systems. It merges observations without overwriting newer evidence and preserves the declared scope. Unsigned inputs are visible but cannot satisfy a required client pass. Existing browser diagnostics or a separately managed collection job must produce the file. Run the importer after collection or from your organization’s approved local scheduler. The package does not configure a scheduler or control real browser fleets.

### Signed collection

Point `QANANSE_COLLECTOR_KEYS` at an administrator-managed JSON object mapping collector IDs to Ed25519 public-key PEM strings. Configure the same trusted registry for the scanner and the importer. Keep private signing keys on the authorized collector.

```text
python evidence_envelope.py --collector managed-browser --report EXISTING_HTTPS_REPORT_ID --key collector-private.pem collector.json signed.json
python evidence_ingest.py --database qananse.sqlite3 --report EXISTING_HTTPS_REPORT_ID signed.json
```

The signature binds the purpose, collector ID, target assessment ID, and full evidence. For fallback, include a server-side rejection record with the exact ClientHello random displayed by QAnanse. Older assessments without that identifier require a new scan. Removing a public key from the registry removes its ability to satisfy required positive checks. Signatures authenticate the collector and the submitted bytes. The collector still depends on trustworthy instrumentation and access to the relevant server log.

For independent adjudication and the Ghana partner study, see [evaluation/FIELD_PROTOCOL.md](evaluation/FIELD_PROTOCOL.md). The comparison tool validates two completed reviewer dossiers against the frozen case hashes and exposes disagreements. Independent ratings and field measurements still have to be obtained.

## Coverage boundaries

Live checks cover HTTPS and selected other TLS transports. SSH, VPN, other database protocols, KMS, HSM, vendor attestations, and signing systems use evidence import or source scan workflows. There are no built-in authenticated connectors, agents, repository crawlers, browser-fleet monitoring, or automated production changes. Asset priority is a starting point for migration planning. Review inferred findings with the asset owner before approving changes.

## Technical references

- [NIST NCCoE Migration to Post-Quantum Cryptography](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc)
- [NIST IR 8547, Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
- [RFC 8996, Deprecating TLS 1.0 and TLS 1.1](https://www.rfc-editor.org/rfc/rfc8996.html)
- [RFC 10024, Hybrid Key Agreement Mechanisms for TLS 1.3](https://datatracker.ietf.org/doc/html/rfc10024)
- [OpenSSL 3.5 s_client manual](https://docs.openssl.org/3.5/man1/openssl-s_client/)
- [CycloneDX 1.6 JSON reference](https://cyclonedx.org/docs/1.6/json/)

## Standards and guidance profiles

Select one or more pinned editions in **New assessment → Standards and guidance profiles**. Existing reports also have an **Assessment profiles** panel for changing the selection and adding documentary evidence. The edition and QAnanse mapping version are saved with the assessment. **Assess again** carries over the profile selections and starts a fresh evidence review.

| Edition | Scope of the bundled mapping |
| --- | --- |
| NIST FIPS 203, 204 and 205, August 2024 | Identify recognized ML-KEM components and ML-DSA or SLH-DSA server signatures. Implementation validation is reviewed separately. |
| NSA CNSA 2.0 FAQ v2.1, December 2024 | Check ML-KEM-1024, ML-DSA-87 and the TLS 1.3 cipher/hash parameters. Product, transition and protocol approvals are reviewed separately. A hybrid ML-KEM-1024 component alone does not establish authorization. |
| ETSI TS 103 744 V1.2.2, February 2026 | Record observed hybrid capability and cite separate implementation evidence for the construction. |
| ENISA PQC Integration Study, October 2022 | Review protocol integration, hybrid design and representative test evidence. |
| BSI TR-02102-2 version 2025-01 | Compare observed TLS versions, negotiated TLS 1.3 suites, and RSA authentication key lengths with selected clauses. Document the remaining recommendations separately. |
| UK NCSC PQC Migration Timeline Guidance, March 2025 | Record review evidence for the 2028 discovery and planning, 2031 priority migration, and 2035 estate completion milestones. |

Checks sourced from a completed, trusted HTTPS handshake use the same configured client profile scope as the combined TLS policy. A source match cannot verify a TLS check. Mark every documentary check as **Unverified** until evidence is available. To record an operator-reviewed **Pass** or **Fail**, cite an evidence reference. The report identifies the reviewer and review date. **Fail** takes precedence across the mapped checks, and **Pass** requires that they all pass. Verdicts cover the selected mapping and assessed scope. Formal certification is a separate process.

The printable report and JSON export include the official source, edition, mapping version, observed and reviewed checks, and evidence still needed. The progress bar reports completed steps while scanning, and identifies each live TLS client profile as it runs.

## Cross-profile claims and extended testing

A combination of supported key-exchange and authentication clauses must share a trusted profile for an overall Supported verdict. The claim report lists supporting profiles for each clause. If the evidence is split, the overall claim displays Mixed evidence with the reason. An explicit claim such as “The portal negotiates hybrid key exchange and uses post-quantum server authentication in the same handshake” requires both observations in one handshake. A recheck can report loss of support when the overall result changes even if individual clause verdicts stay the same.

The **Service protocol** field can target HTTPS, a direct TLS service with an explicit port, SMTP STARTTLS, IMAP STARTTLS, or PostgreSQL’s TLS upgrade. Use a single host and port you are authorized to assess. The probes negotiate TLS and verify server identity using the scanner trust configuration. Application authentication and operations are outside these checks. Coverage of declared multi-hop deployment policy remains HTTPS-specific.

Enable **Also test** to request P-256 / ML-KEM-768, P-384 / ML-KEM-1024, and standalone ML-KEM-1024. These observations are diagnostics alongside the three baseline checks. Unsupported client or server combinations remain unverified. Diagnostic probes may contribute evidence to an appropriately scoped claim; they do not change the selected baseline policy or standards verdict. Standards exports provide optional probe results separately.

The independent field review pipeline is under [evaluation/FIELD_PROTOCOL.md](evaluation/FIELD_PROTOCOL.md). It supports importing distinct deployment evidence, masking the endpoint names, preparing two blinded dossiers, resolving disagreements and reporting performance against the adjudicated judgments. Actual reviewer judgments and independently collected partner data are required to make independent-validation claims.

## Independent validation and observations from real clients

Open **Monitoring & validation** for the workflow. Begin with `py evaluation/field_review.py template field-manifest.json` on Windows or `python3 evaluation/field_review.py template field-manifest.json` on macOS/Linux. Recruit two independent reviewers, gather evidence from approved endpoints and representative client/network combinations, and follow [the field protocol](evaluation/FIELD_PROTOCOL.md). The new freeze format binds the evaluation to the exact shipped claim engine and records the reviewer file hashes before scoring. The bundled benchmark demonstration uses synthetic input.

Run the collector on the actual device or workstation attached to the network you intend to verify. For each distinct path, use a distinct network label, and measure the internal HTTPS listener separately when it is reachable from the appropriate vantage. For example:

```
py client_observe.py https://portal.example client-campus.json --network "Campus wired" --authorized
py client_observe.py https://origin.example origin.json --network "Gateway segment" --authorized --assessment-export origin-assessment.json
```

The default collector performs the local OpenSSL handshake using that machine’s trust settings. The optional assessment export includes baseline profile observations and can feed the field-review pipeline or establish a monitor baseline when its required profiles pass. A collector record describes the measured connection from its named vantage. It does not enumerate intermediary network hops.

For a Chromium-family client, install Playwright (`py -m pip install playwright` and `py -m playwright install chromium`), then add `--client chromium`. Use `--client chrome` or `--client msedge` to use a supported installed browser channel. The collector uses an isolated browser context for a single authorized origin, blocks redirects and subresources, and reports only browser security observations. A missing server signature or unknown TLS group stays unverified. It does not bypass the browser’s certificate checks. No page content or browser session data is included in the export.

Add `--collector COLLECTOR_ID --report DEPLOYMENT_REPORT_ID --key local-ed25519.pem` to export a signed observation. Register the public key in the workspace’s collector key registry and import with `evidence_ingest.py`. A named network is an operator declaration. For a browser or OpenSSL observation to count toward the deployment verdict, declare the exact client, version, network and endpoint in the deployment policy and allow signed evidence. See **Signed browser or device evidence** above. Browser automation currently covers Chromium-family clients. Collect other clients using their own diagnostic tools and the import workflow.

## Scheduled regression checks

On a passing TLS assessment, enter the baseline’s network and choose **Download monitor configuration**, or enroll an exported assessment from the command line:

```
py regression_watch.py enroll baseline.json qananse-monitor.json --network "Campus wired"
py regression_watch.py run qananse-monitor.json --authorized --interval 900
```

Use `python3` in place of `py` on macOS/Linux. Run from the same network vantage with equivalent OpenSSL trust settings. The worker runs only against the enrolled endpoint and required baseline profiles. If you use a task scheduler, omit the interval so each invocation runs once. The optional interval starts at five minutes. Stop a repeating worker with Ctrl+C.

**Monitoring & validation** shows the latest recorded result and changed evidence. **Regression** means a previously passing TLS requirement failed. **Evidence unavailable** covers incomplete handshakes, verification problems, or missing observations. **Evidence changed** records changes such as a different certificate or algorithm even when the connection passes. The worker writes local alerts on a new or changed problem and on recovery. The terminal emits one JSON line per check and the monitor database retains up to 200 runs per enrolled baseline. Scheduled checks are local and require a running worker. They do not repeat browser navigation or validate OCSP or organizational compliance. Use `--database` on the worker and `--monitor-database` on `app.py` to select the same alternative monitor store.

## Quantum Guard for release decisions

Open **Quantum Guard** in the existing workspace and create a release case. Enter the release identifier, environment and SHA-256 of the artifact. Start with the TLS migration, software release, quantum workload, or standalone post-quantum TLS preset. Remove requirements outside the scope and add those that apply. Every case needs a release identity gate plus at least one additional gate.

- **Scanner evidence** uses saved TLS, deployment, standards, inventory or monitor observations. Most gates re-evaluate the latest assessment of the same asset and evidence type. A changed TLS or deployment scope requires review. Inventory checks block recorded high-priority findings and require a coverage explanation before passing. Monitor checks are bound to the exact enrolled baseline and network. A positive monitor run can renew freshness without reapproval when the evidence is unchanged.
- **Documentary requirements** cover software supply-chain signing, workload and agent identity, key rotation, rollback, historical signatures, compatibility, and algorithm replacement. Record a reference, document SHA-256, observed time and explanation for the reviewer. The reference and digest are declarations for review. The workspace does not fetch the document or verify its substantive contents.
- **Quantum workload receipts** use a real signed export from the separate QAnanse Quantum Job Guard. Pin the SHA-256 of its raw public key through a trusted channel, the candidate artifact hash, the reference identifier, and its approved source hash. The scanner checks the Ed25519 signature and the receipt’s declared bounded verifier and simulator policy. Demo references are excluded. This verifies the receipt, not a live quantum processor. The receipt issuer remains the trust boundary.
- **Post-quantum-only TLS** is a separate requirement from hybrid TLS. Select the measured profile for the transition gate, such as **ML-KEM-1024 only**. The gate checks that standalone PQ key exchange and a PQ server signature occurred together in one trusted handshake.

An administrator other than the case author and evidence contributors must approve the exact evidence shown before the case becomes **Ready for release**. Blocked, missing, expired or changed evidence withholds readiness. No external system is changed by a release verdict. Export includes a short-lived decision snapshot and a hash-linked history. Retain a trusted external copy when you need a checkpoint independent of the workspace database.

### Verify a release export

An optional ML-DSA signer protects exported release decisions. Use OpenSSL 3.5+ to generate a new release signing key and distribute its public key through a trusted channel. Keep the private key outside the workspace with filesystem permissions limited to the operator running the server.

```text
openssl genpkey -algorithm ML-DSA-65 -out guard-private.pem
openssl pkey -in guard-private.pem -pubout -out guard-public.pem
py app.py --guard-sign-key path/to/guard-private.pem
py release_guard.py QAnanse-release-decision.json --issuer-public-key guard-public.pem --artifact-sha256 ARTIFACT_SHA256 --environment Staging
```

Without a signer, verify an export with an independently trusted `--receipt-sha256` instead. A digest copied only from the same file cannot establish trust. The verifier exits nonzero for a withheld release, incorrect artifact/environment, bad signature or expired decision. Re-evaluate the live workspace immediately before acting when new evidence could have arrived. The exported snapshot cannot see later changes. Use `python3` instead of `py` on macOS/Linux.

## Phishing triage

Open **Phishing triage** to inspect one URL, a batch of up to 50 URLs, email
source or an `.eml` file, SMS, chat, a PNG/JPEG QR image or decoded payload,
or a call transcript. Supply official and analyst watchlist hostnames as
needed. Hostnames and their subdomains are matched on label boundaries.

The versioned rules report observed indicators, unverified evidence, and
recommended actions. They cover misleading links and lookalike hostnames,
sender and reply-to discrepancies, claimed authentication failures, risky
attachment types, and selected social-engineering lures. The English text
rules and small confusable-character mapping have limited coverage.
A benign-looking result does not establish that a message is safe. Sender
authentication requires trusted mail gateway logs. Attachment filenames
are inspected without opening files. QR images are decoded in the browser
with jsQR 1.4.0 (license in `web/jsQR-LICENSE.txt`). Submit one readable
QR image at a time. Phone audio, speaker identity, live destinations and
reputation, and attachment contents are outside this assessment's scope.
The scanner does not send material to the linked demonstration or follow
embedded links. The activity log records who ran triage and how many
inputs they ran. The browser can export findings as JSON without the raw
message, URLs, or attachments. Exported findings include hostnames.

URL analysis and bulk review are adapted from the
[QAnanse Lab phishing detector demonstration](https://qml-phishing-detector-9roj.onrender.com/).
The scanner uses its own passive rules and does not inherit that demo's
classical SVM or QML models or its reported metrics. See the joint
[CISA/NSA/FBI/MS-ISAC guidance](https://www.ic3.gov/CSA/2023/231018.pdf)
and the [FTC's QR phishing guidance](https://consumer.ftc.gov/consumer-alerts/2023/12/scammers-hide-harmful-links-qr-codes-steal-your-information).

## Fraud triage and incident response

Open **Fraud triage** from the signed-in workspace. Choose the closest
category and mark each check as observed, checked and absent, or unknown.
The rules report what was observed and prompt for review even when evidence
is incomplete. A disputed executed transfer or an independently disputed
request triggers urgent review. The same workflow handles payment and
mobile-money concerns, vendor and procurement abuse, identity theft, refunds
and chargebacks, investment scams, claims, payroll, and other concerns. These
are category labels for investigators. They do not imply broad detection coverage.

**Check an activity export** accepts up to 500 rows using
`reference,entity,timestamp`, with opaque identifiers and offset-aware ISO
8601 timestamps. Set the maximum expected events per entity in a rolling
five-minute window. The checker reports repeated references and entities
above that threshold. Confirm whether each is abnormal in your source system
before marking the evidence observed. Retries and normal bursts can explain
both observations. The checker returns counts and does not save submitted CSV.

The classical option is L2-regularized logistic regression. The quantum
option simulates an exact seven-qubit state vector using RY angle encoding
and a ring of feature-dependent ZZ phases. It compares squared state
overlaps with labeled reference cases and reports the relative similarity
of the top three references in each class. Both options use the same 24
handcrafted synthetic training vectors and seven evidence features. They
produce separate uncalibrated scores. Scores are withheld when any check
is unknown; side-by-side results flag disagreement at the 0.5 review
threshold. The testable simulator fits in Python's standard library. There
are no claims of hardware execution, quantum advantage or field accuracy.
The quantum kernel construction follows the fidelity-kernel idea described
by [Havlíček et al.](https://doi.org/10.1038/s41586-019-0980-2).

For tracking, enter an opaque internal reference and open a case. Record
checklist actions after your team performs them. Escalate to the appropriate
team, reassess if the facts change, and record the outcome on closure.
Reassessment retains the previous evidence and checklist record. Access
requires workspace login; cases are shared with all workspace users. Keep
raw records, personal identifiers and confidential financial data in your
approved source system. Case JSON exports contain recorded observations,
workflow history, model version and scores where available. This workflow
does not send reports or change transactions or accounts.

The payments playbook draws on the [FBI's business email compromise
guidance](https://www.ic3.gov/CrimeInfo/BEC). For Ghanaian cyber incident
reporting, see [CSA Ghana / CERT-GH](https://www.csa.gov.gh/report).

### Payment Resilience Lab

From **Fraud triage → Payment Resilience Lab**, configure a 40-minute
synthetic incident and compare **Ed25519**, **ML-DSA-65**, and a
**dual-signature** profile that requires both algorithms. The route label
identifies the exercise. The same synthetic provider reports and policy
thresholds are used across signature profiles. The rehearsal varies provider
readiness, classical-only retirement, quorum, freshness, simulated report
loss and delay, and modeled bytes available per minute. The queue model
accounts for signature sizes and a fixed 220-byte report overhead.

Inspect each minute to see whether the route is Open, Limited, in Review,
or Paused, and which fresh reports drove that result. The recovery gate
requires healthy service, low risk, clear ledgers, and a configurable
number of recovery windows with newly advanced evidence from a quorum of
independent roles. Classical and quantum fraud scores on the linked case
are displayed as investigation context. They do not authorize a route change.

Choose **Test local signatures** to verify one synthetic report with temporary
keys, check that changing its ledger field invalidates the signatures, and
view signature sizes and one-shot local timings. This step uses OpenSSL
3.5 or later on PATH for ML-DSA-65, a post-quantum signature standardized
in [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).
The replay models which reports would be eligible and how they would be
queued. It does not individually sign the replay records or ingest
production telemetry.

Use **Rehearse payment recovery for this case** inside an open fraud
case to link a rehearsal. After a run, record its summary and settings
in the case history. The server recomputes the summary and the case
export includes it. The workspace makes no changes to payment systems.

## PQ-READY Ghana

**Post-Quantum Readiness Assessment for Ghana** is the Ghana-facing workflow
in the QAnanse Lab console. Enter an organization domain, choose its sector
context, and declare up to 20 service endpoints. A brief can also resolve
the apex and www hostnames through local DNS when requested. It does not
start TLS sessions automatically. Select **Assess endpoint** to open the
existing assessment form for an explicitly selected and authorized TLS
service. HTTPS, SMTP STARTTLS, IMAP STARTTLS, direct TLS and PostgreSQL TLS
can use saved observations. SSH and VPN entries remain unverified in the
TLS score. Separately collected evidence can be imported under the exact
endpoint and linked from the brief for review. DNS resolution does not prove
a service exists or indicate its cryptographic posture.

The console compares the latest saved reports for the listed endpoints,
separates hybrid exchange from server authentication, and shows the evidence
timestamp and policy scope for each report. The percentage is the share of
conclusive combined-policy verdicts that pass. Coverage is reported
separately against the complete declared scope. Use **Export JSON** for the
evidence summary and the 30/90/365-day plan, or **Print / Save PDF**
for a human-readable brief. For demonstrations,
**View sample brief** uses four synthetic entries, without creating cases or
probing any endpoint. Organization-level briefs do not measure nationwide
readiness or certify compliance.

### Financial readiness for Ghana

The signed-in **Financial readiness** workflow provides a common, versioned
institution reporting format for a proposed sector exercise. Start with
**Inventory**, record a sponsor and each service’s next action under **Board
plan**, then compare baseline, target and pilot results under **Pilot &
report**. Save drafts in the app and download the completed institution
report as JSON. Each account has one draft. Enter internal references rather
than keys, credentials, customer records, or live transaction data.

Priorities highlight critical services and data requiring at least five
years of confidentiality when classical or unknown public-key cryptography
is reported. Shared provider names are grouped within the institution. Use
consistent names across submissions for a future cross-institution review.
The workflow treats the institution’s inventory, board status and pilot
measurements as self-reported. It does not run payments, submit forms to
authorities, designate pilot participants, or certify compliance. Authorised
technical assessments and the synthetic Payment Resilience Lab remain
available separately.

Both readiness reports cover five dimensions: current crypto hygiene,
harvest-now, decrypt-later exposure, trust-anchor readiness, crypto agility,
and third-party/CDN dependencies. The Ghana brief uses scoped scanner
observations and leaves unsupported dimensions unverified. In the financial
workflow, expand **Five readiness checks** under a service to record
institution-reported evidence, including governance or supplier information.
The sector template is a QAnanse Lab format. The Bank of Ghana directive
and GhIPSS resources are provided as context.
