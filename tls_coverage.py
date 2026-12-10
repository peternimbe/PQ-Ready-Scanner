"""Validate explicit TLS certificate paths and organize defensive deployment evidence."""
import base64
import binascii
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from claims import auth_kind, key_kind
from deployment_policy import path_index, timestamp, validate_policy
from scanner import EXTENDED_PROFILES, command, endpoint
from tls_policy import PROFILE_NAMES, classical_probe, evaluate_tls_policy

PEM = re.compile(r"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----")

def certificates(text, minimum, maximum):
    if not isinstance(text, str) or len(text) > 220_000:
        raise ValueError("Limit certificate input to 220 KB per field.")
    blocks = PEM.findall(text)
    if PEM.sub("", text).strip() or not minimum <= len(blocks) <= maximum:
        raise ValueError(f"Supply {minimum} to {maximum} public PEM certificates only.")
    return blocks

def crl_blocks(text):
    if not isinstance(text, str) or len(text) > 220_000:
        raise ValueError("Limit CRL evidence to 220 KB.")
    pattern = re.compile(r"-----BEGIN X509 CRL-----\s+[A-Za-z0-9+/=\s]+?-----END X509 CRL-----")
    blocks = pattern.findall(text)
    if pattern.sub("", text).strip() or len(blocks) > 16:
        raise ValueError("Supply up to 16 public PEM CRLs.")
    return blocks


def metadata(openssl, pem):
    result = command(openssl, ["x509", "-noout", "-nameopt", "RFC2253", "-subject", "-sha256",
                               "-fingerprint", "-enddate", "-dateopt", "iso_8601", "-text"], pem, 4)
    subject = re.search(r"^subject=\s*(.+)$", result.stdout, re.M)
    signature = re.search(r"^\s*Signature Algorithm:\s*(.+)$", result.stdout, re.M)
    fingerprint = re.search(r"Fingerprint=([A-Fa-f0-9:]+)", result.stdout)
    expiry = re.search(r"^notAfter=(.+)$", result.stdout, re.M)
    valid_until = timestamp(expiry[1].strip().replace(" UTC", "+00:00")) if expiry else None
    if result.returncode or not all((subject, signature, fingerprint, valid_until)):
        raise ValueError("A public certificate could not be parsed.")
    return {"subject": subject[1].strip(), "signature": signature[1].strip(),
            "fingerprint": fingerprint[1].upper(), "validUntil": valid_until.isoformat()}

def signature_category(name):
    value = name.casefold().removeprefix("id-")
    category = auth_kind(value)
    if category != "unknown":
        return category
    if re.fullmatch(r"(?:(?:sha[0-9-]+|md5)withrsaencryption|rsassapss|ecdsa-with-sha[0-9-]+|dsa_with_sha[0-9-]+)", value):
        return "classical"
    return "unknown"

def ocsp_blocks(text):
    if not isinstance(text, str) or len(text) > 220_000:
        raise ValueError("Limit OCSP evidence to 220 KB.")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) > 16:
        raise ValueError("Supply at most 16 OCSP responses in leaf-to-root order.")
    try:
        return [base64.b64decode(line, validate=True) for line in lines]
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Use one base64-encoded DER OCSP response per line.") from exc


def verify_path(report, profile, anchor_text, intermediates_text, crl_text="", ocsp_text=""):
    if profile not in (*PROFILE_NAMES, *EXTENDED_PROFILES):
        raise ValueError("Choose a supported TLS profile.")
    anchors = certificates(anchor_text, 1, 1)
    supplementary = certificates(intermediates_text, 0, 16)
    crls = crl_blocks(crl_text)
    ocsp = ocsp_blocks(ocsp_text)
    input_chain = report.get("pathInputs", {}).get(profile, [])
    if not input_chain:
        return dict(profile=profile, verdict="Unverified", reason="This assessment has no captured certificate bytes for the profile. Assess again.", path=[])
    openssl = shutil.which("openssl")
    if not openssl:
        raise ValueError("Install OpenSSL to verify the certificate path.")
    try:
        return build_path(openssl, report, profile, input_chain, supplementary, anchors[0], crls, ocsp)
    except subprocess.TimeoutExpired:
        return dict(profile=profile, verdict="Unverified", reason="Local certificate verification timed out.", path=[])

def build_path(openssl, report, profile, captured, supplementary, anchor, crls, ocsp=()):
    _, host, _, is_ip = endpoint(report["asset"], report.get("transport", "https"))
    anchor_info = metadata(openssl, anchor)
    indexed = {}
    pem_by_fingerprint = {}
    for pem in [*captured, *supplementary, anchor]:
        item = metadata(openssl, pem)
        indexed.setdefault(item["subject"], {})[item["fingerprint"]] = item
        pem_by_fingerprint[item["fingerprint"]] = pem
    def unknown(reason):
        return dict(profile=profile, verdict="Unverified", reason=reason, path=[], anchor=anchor_info)
    with TemporaryDirectory() as folder:
        path = Path(folder)
        leaf, store, extra = (path / name for name in ("leaf.pem", "anchor.pem", "intermediates.pem"))
        leaf.write_text(captured[0] + "\n", encoding="ascii")
        store.write_text(anchor + "\n", encoding="ascii")
        intermediates = [*captured[1:], *supplementary]
        args = ["verify", "-trusted", str(store), "-partial_chain", "-show_chain",
                "-nameopt", "RFC2253", "-purpose", "sslserver",
                "-verify_ip" if is_ip else "-verify_hostname", host]
        if intermediates:
            extra.write_text("\n".join(intermediates) + "\n", encoding="ascii")
            args.extend(["-untrusted", str(extra)])
        result = command(openssl, [*args, "-attime", str(int(datetime.fromisoformat(report["created"]).timestamp())),
                                   str(leaf)], timeout=5)
        revocation = check_crls(openssl, args, leaf, path / "revocation.pem", crls, result)
        if result.returncode:
            return unknown("OpenSSL did not validate the captured leaf for this hostname and supplied trust anchor at the assessment time.")
        subjects = path_subjects(result.stdout)
        if len(subjects) < 2 or any(len(indexed.get(name, {})) != 1 for name in subjects):
            return unknown("The verified path could not be mapped unambiguously to the supplied certificates, or the leaf itself is the trust anchor.")
        chosen = [next(iter(indexed[name].values())) for name in subjects]
        if chosen[-1]["fingerprint"] != anchor_info["fingerprint"]:
            return unknown("The selected path could not be matched to the supplied anchor.")
        if ocsp:
            current = command(openssl, [*args, str(leaf)], timeout=5)
            ocsp_result = (check_ocsp(openssl, path, store, extra, chosen, pem_by_fingerprint, ocsp)
                           if not current.returncode and path_subjects(current.stdout) == subjects else
                           {"verdict": "Unverified", "reason": "The original path could not be validated at the current time.",
                            "method": "Signed OCSP"})
            revocation = combine_revocation(revocation, ocsp_result)
    entries = [{**item, "category": signature_category(item["signature"])} for item in chosen[:-1]]
    kinds = {item["category"] for item in entries}
    if kinds & {"rsa", "classical"}:
        verdict, reason = "Fail", "At least one non-anchor certificate in the validated path has a classical issuer signature."
    elif kinds == {"pq"}:
        verdict, reason = "Pass", "All non-anchor certificates in this validated path have recognized post-quantum issuer signatures."
    else:
        verdict, reason = "Unverified", "One or more issuer signature algorithms could not be classified."
    expiry = min(timestamp(item["validUntil"]) for item in chosen)
    return dict(profile=profile, verdict=verdict, reason=reason, path=entries, anchor=anchor_info,
                validUntil=expiry.isoformat(), revocation=revocation)

def path_subjects(output):
    return re.findall(r"^depth=[0-9]+:\s*(.*?)\s*(?:\(untrusted\))?\s*$", output, re.M)

def check_crls(openssl, args, leaf, crlfile, crls, historical):
    now = datetime.now(timezone.utc)
    if not crls or historical.returncode:
        return {"verdict": "Unverified", "reason": "No CRLs were supplied for a validated certificate path."}
    crlfile.write_text("\n".join(crls) + "\n", encoding="ascii")
    result = command(openssl, [*args, "-crl_check_all", "-CRLfile", str(crlfile), str(leaf)], timeout=5)
    if result.returncode:
        if re.search(r"error 23 at \d+ depth lookup: certificate revoked", result.stdout + result.stderr, re.I):
            return {"verdict": "Fail", "checkedAt": now.isoformat(), "reason": "OpenSSL found a revoked certificate."}
        return {"verdict": "Unverified", "reason": "OpenSSL could not verify current CRL coverage for the full path."}
    if path_subjects(result.stdout) != path_subjects(historical.stdout):
        return {"verdict": "Unverified", "reason": "The current path differs from the path captured at assessment time."}
    expiries = []
    for crl in crls:
        dates = command(openssl, ["crl", "-noout", "-nextupdate", "-dateopt", "iso_8601"], crl, 4)
        value = re.search(r"^nextUpdate=(.+)$", dates.stdout, re.M)
        expiry = timestamp(value[1].strip().replace(" UTC", "+00:00")) if value else None
        if dates.returncode or expiry is None or expiry <= now:
            return {"verdict": "Unverified", "reason": "A supplied CRL has no current nextUpdate value."}
        expiries.append(expiry)
    return {"verdict": "Pass", "checkedAt": now.isoformat(), "validUntil": min(expiries).isoformat(),
            "reason": "Current signed CRLs covered the verified non-anchor certificates."}


def combine_revocation(crl, ocsp):
    checks = [dict(crl, method="Signed CRLs"), ocsp]
    selected = next((row for outcome in ("Fail", "Pass") for row in checks if row["verdict"] == outcome), ocsp)
    return dict(selected, checks=checks)


def ocsp_time(value):
    parts = value.strip().split()
    if len(parts) != 5 or parts[-1] != "GMT":
        return None
    months = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
    try:
        return datetime.fromisoformat(f"{int(parts[3]):04}-{months.index(parts[0])+1:02}-{int(parts[1]):02}T{parts[2]}+00:00")
    except ValueError:
        return None


def check_ocsp(openssl, folder, anchor, intermediates, path, pems, responses):
    now = datetime.now(timezone.utc)
    checks = []
    response_file = folder / "response.der"
    issuer_file, cert_file = folder / "issuer.pem", folder / "subject.pem"
    for index, (subject, issuer) in enumerate(zip(path, path[1:])):
        result = {"fingerprint": subject["fingerprint"], "verdict": "Unverified"}
        checks.append(result)
        if index >= len(responses):
            continue
        response_file.write_bytes(responses[index])
        issuer_file.write_text(pems[issuer["fingerprint"]] + "\n", encoding="ascii")
        cert_file.write_text(pems[subject["fingerprint"]] + "\n", encoding="ascii")
        extra = ["-verify_other", str(intermediates)] if intermediates.exists() else []
        for digest in ("sha1", "sha256", "sha384", "sha512"):
            proc = command(openssl, ["ocsp", "-respin", str(response_file), f"-{digest}",
                                     "-issuer", str(issuer_file), "-cert", str(cert_file), "-CAfile", str(anchor),
                                     "-no-CApath", "-no-CAstore", "-partial_chain", "-no_explicit",
                                     "-no_nonce", "-validity_period", "0", *extra], timeout=5)
            output = proc.stdout + proc.stderr
            status = re.search(rf"^{re.escape(str(cert_file))}: (good|revoked|unknown)\s*$", proc.stdout, re.M)
            if proc.returncode or "Response verify OK" not in output or "WARNING" in output or not status:
                continue
            this = re.search(r"^\s*This Update:\s*(.+)$", proc.stdout, re.M)
            expiry = re.search(r"^\s*Next Update:\s*(.+)$", proc.stdout, re.M)
            start = ocsp_time(this[1]) if this else None
            end = ocsp_time(expiry[1]) if expiry else None
            if start is None or end is None or not start <= now < end:
                continue
            outcome = {"good": "Pass", "revoked": "Fail", "unknown": "Unverified"}[status[1]]
            if outcome == "Fail" or result["verdict"] == "Unverified":
                result.update(verdict=outcome, validUntil=end.isoformat(), thisUpdate=start.isoformat())
            if outcome == "Fail":
                break
    verdicts = [check["verdict"] for check in checks]
    verdict = ("Fail" if "Fail" in verdicts else "Pass" if verdicts and all(x == "Pass" for x in verdicts)
               and len(responses) == len(checks) else "Unverified")
    result = {"verdict": verdict, "method": "Signed OCSP", "checkedAt": now.isoformat(), "certificates": checks,
              "reason": {"Fail": "A verified OCSP response identified a revoked certificate.",
                         "Pass": "Current verified OCSP responses covered every non-anchor certificate.",
                         "Unverified": "Current verified OCSP responses did not cover the full path. Check the issuer, status, expiry and leaf-to-root order."}[verdict]}
    if verdict == "Pass":
        result["validUntil"] = min(check["validUntil"] for check in checks)
    return result


def read_string(row, name, limit, required=True):
    value = row.get(name, "")
    if not isinstance(value, str) or len(value) > limit or (required and not value.strip()):
        raise ValueError(f"Provide {name} as text, up to {limit} characters.")
    return value.strip()

def deployment_evidence(data, linked_report, proof=None):
    if not isinstance(data, dict) or set(data) - {"links", "clients", "fallback", "policy"}:
        raise ValueError("Use the deployment template with links, clients, fallback, and policy fields.")
    links, clients = data.get("links", []), data.get("clients", [])
    if not isinstance(links, list) or not isinstance(clients, list) or len(links) > 30 or len(clients) > 100:
        raise ValueError("Use up to 30 link entries and 100 client entries.")
    entries = []
    for row in links:
        if not isinstance(row, dict):
            raise ValueError("Each link must contain a name, HTTPS asset, and optional assessment ID.")
        label = read_string(row, "name", 160)
        asset = endpoint(read_string(row, "asset", 2048))[0]
        report_id = read_string(row, "reportId", 64, False)
        evidence = linked_report(report_id) if report_id else None
        if report_id and (not evidence or evidence["kind"] != "HTTPS" or evidence["asset"] != asset):
            raise ValueError(f"Assessment for {label} must be an HTTPS scan of its specified endpoint.")
        policy = evaluate_tls_policy(evidence) if evidence else None
        probe = classical_probe(policy) if policy else {}
        entries.append(dict(name=label, asset=asset, reportId=report_id,
                            assessedAt=evidence["created"] if evidence else None,
                            scope=policy["scope"] if policy else None, verdict=policy["verdict"] if policy else "Unverified",
                            requiredProfiles=[row["name"] for row in policy["profiles"] if row["countsTowardOverall"]] if policy else [],
                            paths=path_index(evidence) if evidence else {},
                            fallbackEvidence=fallback_evidence(policy, evidence.get("deploymentEvidence", {})) if policy else {},
                            classicalProbe=probe.get("trust"),
                            classicalRandom=probe.get("clientHelloRandom")))
    client_rows = []
    for row in clients:
        if not isinstance(row, dict):
            raise ValueError("Each client entry must be an object.")
        item = {field: read_string(row, field, 180)
                for field in ("client", "version", "network", "observedAt", "source")}
        item["asset"] = endpoint(read_string(row, "asset", 2048))[0]
        try:
            when = datetime.fromisoformat(item["observedAt"])
            if when.tzinfo is None or when > datetime.now(timezone.utc):
                raise ValueError()
        except ValueError:
            raise ValueError("Use an observedAt timestamp with a time zone. The date cannot be in the future.") from None
        item["group"] = read_string(row, "group", 120, False)
        item["signature"] = read_string(row, "signature", 120, False)
        if row.get("verified") not in ("verified", "failed", "unknown"):
            raise ValueError("Client verified must be verified, failed, or unknown.")
        item["verification"] = row["verified"]
        k, a = key_kind(item["group"]), auth_kind(item["signature"])
        if item["verification"] != "verified" or k == "unknown" or a == "unknown":
            item["verdict"] = "Unverified"
        else:
            item["verdict"] = "Reported pass" if k == "hybrid" and a == "pq" else "Reported fail"
        if proof:
            item["collectorProof"] = proof
        client_rows.append(item)
    fallback = data.get("fallback", {})
    if not isinstance(fallback, dict):
        raise ValueError("Fallback evidence must be an object.")
    control = fallback.get("control", "unknown")
    if control not in ("unknown", "hybrid-required", "classical-allowed"):
        raise ValueError("Invalid fallback configuration control.")
    config = dict(control=control, source=read_string(fallback, "source", 800, control != "unknown"))
    decision = fallback.get("decisionEvidence")
    if decision is not None:
        if not isinstance(decision, dict) or decision.get("decision") != "hybrid-required-rejection":
            raise ValueError("Fallback decision evidence requires the hybrid-required-rejection decision.")
        observed = read_string(decision, "observedAt", 64)
        when = timestamp(observed)
        if when is None or when > datetime.now(timezone.utc):
            raise ValueError("Fallback decision evidence requires a past observation time with a time zone.")
        random = read_string(decision, "clientHelloRandom", 64, False).lower()
        if random and not re.fullmatch(r"[0-9a-f]{64}", random):
            raise ValueError("The ClientHello random must be a 64-digit hexadecimal value.")
        config["decisionEvidence"] = dict(decision="hybrid-required-rejection", observedAt=observed,
                                          source=read_string(decision, "source", 800), clientHelloRandom=random)
        if proof:
            config["decisionEvidence"]["collectorProof"] = proof
    result = {"links": entries, "clients": client_rows, "fallback": config}
    if "policy" in data:
        result["policy"] = validate_policy(data["policy"])
    return result

def fallback_evidence(policy, deployment):
    classical = classical_probe(policy)
    control = deployment.get("fallback", {"control": "unknown", "source": ""})
    if classical["hybridKeyExchange"] == "Fail" and key_kind(classical["group"]) == "classical":
        return {"status": "Classical connection observed", "configuredControl": control,
                "conflict": control["control"] == "hybrid-required"}
    if control["control"] == "hybrid-required":
        return {"status": "Required by reported configuration", "configuredControl": control, "conflict": False}
    if control["control"] == "classical-allowed":
        return {"status": "Allowed by reported configuration", "configuredControl": control, "conflict": False}
    return {"status": "Unverified", "configuredControl": control, "conflict": False}
