"""Evaluate a release against an explicit, versioned evidence policy."""
import argparse
import base64
import binascii
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory
import uuid

from claims import auth_kind, key_kind, observations
from collector_proof import ED25519_SPKI, canonical
from deployment_policy import timestamp
from scanner import TLS_KINDS

VERSION = 1
REPORT_GATES = {
    "tls": "Hybrid TLS and post-quantum authentication",
    "pq-tls": "Post-quantum-only key exchange and authentication",
    "deployment": "Deployment policy and client paths",
    "standard": "Selected standards mapping",
    "monitor": "Scheduled TLS baseline",
    "inventory": "Cryptographic inventory findings",
}
ATTESTATIONS = {
    "provenance": "Release identity and deployment binding",
    "signing": "Artifact and software supply-chain signatures",
    "identity": "Service, workload and agent identity",
    "keys": "Key lifecycle, custody and rotation",
    "recovery": "Rollback and post-quantum recovery",
    "history": "Historical signature and archive verification",
    "interop": "Client compatibility and performance",
    "agility": "Algorithm deprecation and replacement readiness",
}
JOB = "Quantum Job Guard receipt"
PASS, BLOCK, PENDING = "Pass", "Block", "Awaiting evidence"
KINDS = {**REPORT_GATES, **ATTESTATIONS, "job": JOB}


def utc():
    return datetime.now(timezone.utc).isoformat()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def clean(value, limit, label):
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= limit:
        raise ValueError(f"Enter {label} using at most {limit} characters.")
    return value.strip()


def sha(value, label):
    value = clean(value, 64, label).lower()
    if not re.fullmatch(r"[a-f0-9]{64}", value):
        raise ValueError(f"Enter a SHA-256 digest for {label}.")
    return value


def create(data, actor, get_view):
    items = data.get("gates")
    if not isinstance(items, list) or not 1 <= len(items) <= 24:
        raise ValueError("Declare 1–24 gates for the release.")
    policy = {
        "id": str(uuid.uuid4()),
        "version": VERSION,
        "title": clean(data.get("title"), 120, "a release name"),
        "release": clean(data.get("release"), 120, "a release identifier"),
        "environment": clean(data.get("environment"), 120, "an environment"),
        "artifactSHA256": sha(data.get("artifactSHA256"), "the release artifact"),
        "createdAt": utc(),
        "createdBy": actor,
        "gates": [],
    }
    seen = set()
    for item in items:
        if not isinstance(item, dict) or item.get("kind") not in KINDS:
            raise ValueError("Select a supported gate type.")
        kind = item["kind"]
        days = item.get("maxAgeDays")
        if type(days) is not int or not 1 <= days <= 365:
            raise ValueError("Use a maximum evidence age from 1 to 365 days.")
        gate = {"id": str(uuid.uuid4()), "kind": kind, "maxAgeDays": days}
        if kind in REPORT_GATES:
            report = get_view(clean(item.get("reportId"), 64, "an assessment ID"))
            if not report or report["kind"] == "Example":
                raise ValueError("Choose a saved non-example assessment.")
            if kind in ("tls", "pq-tls", "monitor") and report["kind"] not in TLS_KINDS:
                raise ValueError("Use a live TLS assessment for this gate.")
            if kind == "deployment" and not report.get("deploymentPolicy", {}).get("configured"):
                raise ValueError("Declare the deployment scope before enrolling the assessment.")
            gate.update(asset=report["asset"], reportKind=report["kind"], reportId=report["id"])
            if kind in ("tls", "deployment", "standard", "monitor"):
                gate["scope"] = report.get("tlsPolicy", {}).get("scope")
            if kind == "pq-tls":
                gate["profile"] = clean(item.get("profile"), 180, "a measured TLS profile")
                if not any(row["name"] == gate["profile"] for row in report["profiles"]):
                    raise ValueError("Choose a measured profile on the assessment.")
            if kind == "deployment":
                evidence = report["deploymentEvidence"]
                links = sorted((row["name"], row["asset"]) for row in evidence.get("links", []))
                gate["deploymentScope"] = digest({"policy": evidence["policy"], "links": links})
            if kind == "standard":
                selected = item.get("standard")
                if selected not in {row["id"] for row in report["standardsAssessments"]}:
                    raise ValueError("Choose a versioned mapping already selected on the assessment.")
                gate["standard"] = selected
            if kind == "monitor":
                gate["network"] = clean(item.get("network"), 180, "the monitor network used by the worker")
        else:
            gate["asset"] = clean(item.get("asset"), 160, "the asset covered by this gate")
        if kind == "job":
            gate["candidateSHA256"] = sha(item.get("candidateSHA256"), "the candidate circuit")
            gate["issuerSHA256"] = sha(item.get("issuerSHA256"), "the raw issuer public key")
            gate["sourceSHA256"] = sha(item.get("sourceSHA256"), "the approved reference source")
            gate["reference"] = clean(item.get("reference"), 48, "the approved reference identifier")
            if gate["reference"] == "bell-demo":
                raise ValueError("Use an approved reference outside the demonstration.")
        key = (kind, gate["asset"], gate.get("standard"), gate.get("network"), gate.get("profile"))
        if key in seen:
            raise ValueError("Declare each gate and scope once.")
        seen.add(key)
        policy["gates"].append(gate)
    if not any(g["kind"] == "provenance" for g in policy["gates"]):
        raise ValueError("Add a release identity gate to bind the evidence to this artifact and environment.")
    if not any(g["kind"] != "provenance" for g in policy["gates"]):
        raise ValueError("Add a requirement beyond release identity.")
    return policy


def verdict(value):
    return {"Pass": PASS, "Fail": BLOCK}.get(value, PENDING)


def row_for(gate, status, reason, evidence=None):
    return {**gate, "label": KINDS[gate["kind"]], "status": status, "reason": reason, "evidence": evidence}


def fresh(value, gate, now):
    observed = timestamp(value)
    return bool(observed and now - timedelta(days=gate["maxAgeDays"]) <= observed <= now)


def verified_job(data, gate):
    receipt = data.get("receipt")
    if not isinstance(receipt, dict) or set(receipt) != {"payload", "signature"} or not isinstance(receipt["payload"], dict):
        raise ValueError("Supply a Quantum Job Guard receipt JSON object.")
    payload = receipt["payload"]
    try:
        key = bytes.fromhex(data.get("publicKey", ""))
        signature = bytes.fromhex(receipt["signature"])
    except (ValueError, TypeError) as exc:
        raise ValueError("Use the issuer's raw 32-byte public key as hex and a signed receipt.") from exc
    if len(key) != 32 or len(signature) != 64:
        raise ValueError("The issuer key and receipt signature have invalid lengths.")
    key_hash = hashlib.sha256(key).hexdigest()
    if key_hash != gate["issuerSHA256"]:
        raise ValueError("The issuer key does not match the pinned full fingerprint.")
    if (payload.get("schema") != "qjg-receipt-1" or payload.get("issuer") != key_hash[:24]
            or payload.get("demo_reference") is not False
            or payload.get("candidate_sha256") != gate["candidateSHA256"]
            or payload.get("reference_id") != gate["reference"]
            or payload.get("source_sha256") != gate["sourceSHA256"]
            or payload.get("policy") != "qjg-static-1"
            or payload.get("backend") != "local-simulator"):
        raise ValueError("The receipt does not match this approved circuit, reference and verifier scope.")
    status = {"PASS": PASS, "BLOCK": BLOCK, "REVIEW": PENDING}.get(payload.get("verdict"))
    if status is None:
        raise ValueError("The receipt has an unknown verdict.")
    openssl = shutil.which("openssl")
    if not openssl:
        raise ValueError("Install OpenSSL to check Quantum Job Guard receipts.")
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        public, message, sig = (folder / name for name in ("issuer.pem", "message", "signature"))
        der = ED25519_SPKI + key
        public.write_bytes(b"-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(der) + b"\n-----END PUBLIC KEY-----\n")
        message.write_bytes(canonical(payload))
        sig.write_bytes(signature)
        result = subprocess.run([openssl, "pkeyutl", "-verify", "-pubin", "-inkey", str(public),
                                 "-rawin", "-in", str(message), "-sigfile", str(sig)],
                                capture_output=True, timeout=5)
    if result.returncode:
        raise ValueError("The Quantum Job Guard signature failed verification.")
    return {"status": status, "observedAt": payload.get("created_at"), "receiptSHA256": digest(receipt),
            "jobId": clean(payload.get("job_id"), 64, "a receipt job identifier"), "issuerSHA256": key_hash,
            "candidateSHA256": gate["candidateSHA256"], "reference": gate["reference"],
            "sourceSHA256": gate["sourceSHA256"]}


def record(data, policy, actor):
    gate = next((item for item in policy["gates"] if item["id"] == data.get("gateId")), None)
    if not gate or (gate["kind"] in REPORT_GATES and gate["kind"] != "inventory"):
        raise ValueError("Choose a declared documentary or circuit gate.")
    if gate["kind"] == "job":
        evidence = verified_job(data, gate)
    else:
        status = data.get("status")
        if status not in (PASS, BLOCK):
            raise ValueError("Record a supported or failed check.")
        evidence = {
            "status": status, "observedAt": clean(data.get("observedAt"), 64, "an evidence date"),
            "reference": clean(data.get("reference"), 500, "an evidence reference"),
            "documentSHA256": sha(data.get("documentSHA256"), "the evidence document"),
            "summary": clean(data.get("summary"), 1000, "what the document shows"),
        }
    when = timestamp(evidence.get("observedAt"))
    if not when or when > datetime.now(timezone.utc):
        raise ValueError("Use an observation timestamp with a timezone and no future date.")
    return {**evidence, "gateId": gate["id"], "recordedBy": actor, "recordedAt": utc()}


def certificate_expiry(report, names):
    expiries = []
    for profile in report["profiles"]:
        chain = profile.get("chain")
        if profile["name"] not in names or not chain:
            continue
        raw = chain[0].get("expires", "")
        try:
            value = datetime.strptime(" ".join(raw.split()), "%b %d %H:%M:%S %Y GMT")
        except ValueError:
            continue
        expiries.append(value.replace(tzinfo=timezone.utc))
    return min(expiries).isoformat() if expiries else None


def report_result(gate, report, monitor):
    kind = gate["kind"]
    evidence = {"reportId": report["id"], "observedAt": report["created"]}
    if kind == "tls":
        policy = report.get("tlsPolicy", {})
        evidence["profiles"] = policy.get("profiles", [])
        evidence["certificateExpiresAt"] = certificate_expiry(
            report, {row["name"] for row in evidence["profiles"] if row["countsTowardOverall"]})
        return verdict(policy.get("verdict")), "Combined handshake and server authentication policy.", evidence
    if kind == "pq-tls":
        handshake = next((row for row in observations(report) if row["profile"] == gate["profile"]), None)
        evidence["handshake"] = handshake
        evidence["certificateExpiresAt"] = certificate_expiry(report, {gate["profile"]})
        if not handshake or not handshake["usable"]:
            return PENDING, "A trusted handshake for the enrolled profile is unavailable.", evidence
        key, auth = key_kind(handshake["group"]), auth_kind(handshake["signature"])
        status = (BLOCK if key not in ("pq", "unknown") or auth not in ("pq", "unknown") else
                  PASS if key == auth == "pq" else PENDING)
        return status, "A standalone post-quantum group and post-quantum signature must appear in one trusted handshake.", evidence
    if kind == "deployment":
        policy = report.get("deploymentPolicy", {})
        raw = report.get("deploymentEvidence", {})
        links = sorted((row["name"], row["asset"]) for row in raw.get("links", []))
        if gate["deploymentScope"] != digest({"policy": raw.get("policy"), "links": links}):
            return PENDING, "The deployment requirements changed. Review the declared scope.", evidence
        evidence["checks"] = policy.get("checks", [])
        return verdict(policy.get("verdict")), "Declared links, trust paths, client combinations and fallback checks.", evidence
    if kind == "standard":
        result = next((row for row in report["standardsAssessments"] if row["id"] == gate["standard"]), {})
        evidence["checks"] = result.get("checks", [])
        return verdict(result.get("verdict")), "Mapped technical requirements and recorded documentary reviews.", evidence
    if kind == "inventory":
        observed = report.get("observations", [])
        evidence["observations"] = observed
        findings = [x["code"] for x in report.get("findings", []) if x["urgency"] == "High"]
        evidence["highPriorityCodes"] = findings
        if findings:
            return BLOCK, "The supplied assessment contains high-priority findings.", evidence
        return PENDING, "An inventory scan alone does not demonstrate release assurance. Review coverage and findings.", evidence
    matches = [row for row in monitor if row["baselineAssessment"] == gate["reportId"]
               and row["network"] == gate["network"] and row["asset"] == gate["asset"]
               and row["scope"] == gate["scope"]]
    if not matches:
        return PENDING, "No check for this exact enrolled baseline and network.", evidence
    run = max(matches, key=lambda row: row["checkedAt"])
    evidence.update(observedAt=run["checkedAt"], changes=run["changes"], status=run["status"], lastAlertAt=run.get("lastAlertAt"),
                    intervalSeconds=run.get("intervalSeconds"))
    status = {"Verified": PASS, "Regression": BLOCK}.get(run["status"], PENDING)
    return status, "Latest local check against the enrolled TLS baseline.", evidence


def evaluate(policy, submitted, approval, get_view, latest_view, monitor, now=None):
    now = now or datetime.now(timezone.utc)
    rows = []
    for gate in policy["gates"]:
        kind = gate["kind"]
        if kind in REPORT_GATES:
            report = get_view(gate["reportId"]) if kind == "monitor" else latest_view(gate)
            if not report:
                rows.append(row_for(gate, PENDING, "No usable assessment in the declared scope."))
                continue
            if kind in ("tls", "deployment", "standard") and report.get("tlsPolicy", {}).get("scope") != gate["scope"]:
                rows.append(row_for(gate, PENDING, "The latest assessment uses a different TLS policy scope."))
                continue
            status, reason, evidence = report_result(gate, report, monitor)
            if kind == "inventory" and status != BLOCK:
                review = submitted.get(gate["id"])
                if review and review.get("assessmentSHA256") == digest(evidence) and fresh(review["observedAt"], gate, now):
                    status, reason = review["status"], "Review of inventory coverage and findings for this assessment."
                    evidence["review"] = review
        else:
            evidence = submitted.get(gate["id"])
            if not evidence:
                rows.append(row_for(gate, PENDING, "Record evidence for this requirement."))
                continue
            status = evidence["status"]
            reason = "Verified issuer signature and pinned circuit receipt." if kind == "job" else "Operator-supplied evidence for reviewer inspection."
        if kind == "monitor" and evidence.get("intervalSeconds") and timestamp(evidence["observedAt"]) and (
                now - timestamp(evidence["observedAt"]) > timedelta(seconds=2 * evidence["intervalSeconds"])):
            status, reason = PENDING, "The scheduled check is overdue."
        cert_expiry = timestamp(evidence.get("certificateExpiresAt"))
        if status == PASS and cert_expiry and cert_expiry <= now:
            status, reason = PENDING, "A server certificate from the assessment has expired. Collect a fresh handshake."
        if not fresh(evidence["observedAt"], gate, now):
            status, reason = PENDING, "Evidence is outside the allowed freshness window."
        rows.append(row_for(gate, status, reason, evidence))

    # Identical successful monitor runs renew freshness without changing the review binding.
    stable_rows = []
    for row in rows:
        evidence = row["evidence"]
        if row["kind"] == "monitor" and evidence and row["status"] == PASS:
            evidence = {k: v for k, v in evidence.items() if k != "observedAt"}
        stable_rows.append({**row, "evidence": evidence})
    evidence_hash = digest({"policy": policy, "gates": stable_rows})
    statuses = {row["status"] for row in rows}
    if BLOCK in statuses:
        decision = "Blocked"
    elif PENDING in statuses:
        decision = "Hold"
    elif not approval:
        decision = "Review required"
    elif approval["evidenceSHA256"] != evidence_hash or not fresh(
            approval["approvedAt"], {"maxAgeDays": min(gate["maxAgeDays"] for gate in policy["gates"])}, now):
        decision = "Reapproval required"
    else:
        decision = "Ready for release"
    return {"policy": policy, "gates": rows, "decision": decision, "evidenceSHA256": evidence_hash, "approval": approval}


def openssl_bytes(*args, data=None):
    try:
        result = subprocess.run(["openssl", *args], input=data, capture_output=True, timeout=8)
    except subprocess.TimeoutExpired as exc:
        raise ValueError("OpenSSL receipt verification or signing timed out.") from exc
    if result.returncode:
        raise ValueError("OpenSSL could not complete the receipt signing or verification operation.")
    return result.stdout


def issuer(key, public):
    flags = ["-pubin"] if public else ["-passin", "pass:"]
    der = openssl_bytes("pkey", *flags, "-in", str(key), "-pubout", "-outform", "DER")
    description = openssl_bytes("pkey", "-pubin", "-inform", "DER", "-text", "-noout", data=der)
    match = re.match(rb"ML-DSA-(44|65|87) Public-Key:", description)
    if not match:
        raise ValueError("Select an ML-DSA key to sign or verify a Quantum Guard decision.")
    return {"algorithm": f"ML-DSA-{match[1].decode()}", "publicKeySHA256": hashlib.sha256(der).hexdigest()}


def receipt_signature(receipt, key):
    with TemporaryDirectory() as directory:
        path = Path(directory) / "snapshot"
        path.write_bytes(canonical(receipt))
        raw = openssl_bytes("pkeyutl", "-sign", "-rawin", "-passin", "pass:",
                            "-inkey", str(key), "-in", str(path))
    return base64.b64encode(raw).decode("ascii")


def verify_signature(receipt, key):
    if receipt.get("issuer") != issuer(key, public=True):
        raise ValueError("The receipt issuer does not match the pinned ML-DSA public key.")
    try:
        signature = base64.b64decode(receipt.get("signature", ""), validate=True)
    except (binascii.Error, TypeError) as exc:
        raise ValueError("The receipt signature is malformed.") from exc
    with TemporaryDirectory() as directory:
        data, sig = (Path(directory) / name for name in ("snapshot", "signature"))
        data.write_bytes(canonical({k: v for k, v in receipt.items() if k != "signature"}))
        sig.write_bytes(signature)
        openssl_bytes("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(key),
                      "-in", str(data), "-sigfile", str(sig))


def export_receipt(state, now=None, signing_key=None):
    """Create a short-lived decision snapshot for a pinned offline check."""
    now = now or datetime.now(timezone.utc)
    expires = now + timedelta(minutes=10)
    if state["decision"] == "Ready for release":
        for gate in state["gates"]:
            observed = timestamp(gate["evidence"]["observedAt"])
            expires = min(expires, observed + timedelta(days=gate["maxAgeDays"]))
            cert_expiry = timestamp(gate["evidence"].get("certificateExpiresAt"))
            if cert_expiry:
                expires = min(expires, cert_expiry)
            if gate["kind"] == "monitor" and gate["evidence"].get("intervalSeconds"):
                expires = min(expires, observed + timedelta(seconds=2 * gate["evidence"]["intervalSeconds"]))
        approval = timestamp(state["approval"]["approvedAt"])
        expires = min(expires, approval + timedelta(days=min(gate["maxAgeDays"] for gate in state["gates"])))
    receipt = {**state, "evaluatedAt": now.isoformat(), "expiresAt": expires.isoformat()}
    if signing_key:
        receipt["issuer"] = issuer(signing_key, public=False)
    receipt["receiptSHA256"] = digest(receipt)
    if signing_key:
        receipt["signature"] = receipt_signature(receipt, signing_key)
    return receipt


def verify_export(receipt, expected_digest, artifact, environment, now=None, public_key=None):
    now = now or datetime.now(timezone.utc)
    value = {k: v for k, v in receipt.items() if k not in ("receiptSHA256", "signature")}
    fingerprint = digest(value)
    if receipt.get("receiptSHA256") != fingerprint or (expected_digest and expected_digest != fingerprint):
        raise ValueError("The decision snapshot digest does not match.")
    if public_key:
        verify_signature(receipt, public_key)
    elif not expected_digest:
        raise ValueError("Supply an independently trusted receipt digest or an ML-DSA public key.")
    if receipt["policy"]["artifactSHA256"] != artifact or receipt["policy"]["environment"] != environment:
        raise ValueError("The snapshot belongs to a different artifact or environment.")
    start, end = timestamp(receipt.get("evaluatedAt")), timestamp(receipt.get("expiresAt"))
    if not start or not end or not start <= now < end:
        raise ValueError("The decision snapshot expired or has an invalid timestamp.")
    if receipt["decision"] != "Ready for release":
        raise ValueError("The snapshot does not authorize the declared release.")


def main():
    parser = argparse.ArgumentParser(description="Check an exported Quantum Guard decision against a trusted digest.")
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--receipt-sha256")
    parser.add_argument("--issuer-public-key", type=Path)
    parser.add_argument("--artifact-sha256", required=True)
    parser.add_argument("--environment", required=True)
    args = parser.parse_args()
    try:
        if args.receipt.stat().st_size > 16_000_000:
            raise ValueError("Use a release decision file below 16 MB.")
        verify_export(json.loads(args.receipt.read_text(encoding="utf-8")),
                      sha(args.receipt_sha256, "the approved receipt") if args.receipt_sha256 else None,
                      sha(args.artifact_sha256, "the release artifact"), args.environment,
                      public_key=args.issuer_public_key)
    except (OSError, KeyError, TypeError, AttributeError, ValueError) as exc:
        parser.exit(1, f"Quantum Guard held the release. {exc}\n")
    print("Verified the pinned release decision snapshot.")


if __name__ == "__main__":
    main()
