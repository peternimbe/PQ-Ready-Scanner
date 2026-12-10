"""Evidence-based triage for cryptographic and TLS security assessments."""
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone

ORDER = {"High": 0, "Medium": 1, "Evidence needed": 2}
LEGACY_CIPHER = re.compile(r"3DES|DES-CBC|RC4|RC2|EXPORT|(?:^|[-_])(?:NULL|ADH|AECDH|ANON)(?:[-_]|$)", re.I)

def security_findings(report):
    groups = defaultdict(list)
    definitions = {}
    ctx = report["context"]

    def add(code, urgency, title, impact, action, verify, evidence):
        definitions[code] = (urgency, title, impact, action, verify)
        if evidence not in groups[code]:
            groups[code].append(evidence)

    def profile_evidence(profile, value):
        return dict(location=profile["name"], confidence="Observed", detail=value)

    assessed_at = datetime.fromisoformat(report["created"])
    for profile in report["profiles"]:
        if profile["status"] != "Negotiated":
            add("TLS-009", "Evidence needed", "TLS profile could not be verified",
                "Coverage is incomplete for the listed client profile.",
                "Check reachability, local OpenSSL support and endpoint client requirements. Repeat from an authorized client or inspect the TLS terminator configuration.",
                "Retest each required profile and retain the negotiated group and certificate verification result.",
                dict(location=profile["name"], confidence="Unverified", detail=profile["status"]))
            continue
        trust = profile["trust"]
        if trust != "Unknown" and not re.match(r"^0(?:\s|$)", trust):
            add("TLS-001", "High", "Certificate verification failed",
                "A client using this trust configuration may reject the connection. Skipping verification would remove an important server identity check.",
                "Use the reported error to correct certificate validity, hostname coverage, the served intermediate chain or the client trust store. Keep certificate verification enabled.",
                "Retest with the correct hostname and a representative client trust store. The certificate verification result should be successful.",
                profile_evidence(profile, trust))
        if trust == "Unknown":
            add("TLS-010", "Evidence needed", "Certificate verification result unavailable",
                "The available output does not establish whether the tested client trusted the certificate.",
                "Check the local trust configuration and repeat the handshake from a representative client.",
                "Record the certificate verification result for the tested client and hostname.",
                dict(location=profile["name"], confidence="Unverified", detail="Certificate verification result unavailable."))
        if profile["protocol"] in ("SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"):
            add("TLS-002", "High", "Deprecated TLS version negotiated",
                "The tested connection used an obsolete TLS protocol.",
                "Set the minimum version to TLS 1.2 on the TLS terminator and prefer TLS 1.3. Validate required clients before rollout.",
                "Confirm that approved clients still connect and that the terminator policy disables deprecated versions.",
                profile_evidence(profile, profile["protocol"]))
        if LEGACY_CIPHER.search(profile["cipher"]):
            add("TLS-003", "High", "Legacy or unauthenticated cipher negotiated",
                "The observed cipher suite can provide inadequate confidentiality or authentication.",
                "Remove legacy and anonymous suites from the TLS terminator policy and use approved authenticated-encryption suites.",
                "Check the updated suite policy and verify that representative clients negotiate approved suites.",
                profile_evidence(profile, profile["cipher"]))
        for index, cert in enumerate(profile["chain"], 1):
            try:
                expires = datetime.strptime(cert["expires"], "%b %d %H:%M:%S %Y GMT").replace(tzinfo=timezone.utc)
            except ValueError:
                expires = None
            if expires is not None and expires <= assessed_at + timedelta(days=30):
                expired = expires <= assessed_at
                add("TLS-004" if expired else "TLS-005", "High" if expired else "Medium",
                    "Presented certificate expired" if expired else "Presented certificate expires within 30 days",
                    "Certificate expiry can interrupt access for clients that depend on the affected certificate.",
                    "Renew or replace the affected certificate or intermediate at the TLS terminator and verify that renewal is monitored.",
                    "Retest with a representative client and confirm that the presented chain has the expected replacement and passes verification.",
                    profile_evidence(profile, f"Chain entry {index} ({cert['subject']}) expires {cert['expires']}"))
            if cert["bits"].isdigit() and "rsa" in cert["publicKey"].lower() and int(cert["bits"]) < 2048:
                add("TLS-006", "High", "RSA certificate key below 2048 bits",
                    "The observed key falls below the 2048-bit RSA baseline used by this assessment.",
                    "Replace the affected certificate with an approved key and update the issuing chain if needed. Track post-quantum authentication as a separate migration.",
                    "Verify the replacement key and successful chain validation on representative clients.",
                    profile_evidence(profile, f"Chain entry {index} ({cert['subject']}) uses a {cert['bits']}-bit RSA key"))

    for row in report["observations"]:
        category, role = row["classification"], row["role"]
        evidence = dict(location=row["location"] or report["asset"], confidence=row["confidence"],
                        detail=f"{row['algorithm']} · {role} · {row['evidence']}")
        if category == "Unknown" or row["confidence"] == "Unverified":
            add("EVD-001", "Evidence needed", "Cryptographic control remains unverified",
                "The available evidence is insufficient to close this coverage gap.",
                "Collect evidence for the listed location from an authorized configuration review, runtime observation or endpoint assessment.",
                "Record the observed algorithm, its role, and its evidence source.", evidence)
        elif category == "Legacy":
            severity = "High" if row["confidence"] in ("Observed", "Imported") else "Medium"
            code = "CRY-001" if severity == "High" else "CRY-002"
            add(code, severity, "Legacy cryptography reported" if severity == "High" else "Potential legacy cryptography in source",
                "If used in a security-sensitive flow, legacy algorithms can weaken the protection that flow relies on.",
                "Confirm the algorithm’s purpose and active use. Replace it with a policy-approved primitive suited to that purpose and update dependent services.",
                "Verify the replacement with configuration or runtime evidence. For source matches, first resolve whether the code is active.", evidence)
        elif category == "Quantum-vulnerable" and role in ("Key establishment", "Key wrapping"):
            weak_path = ctx["sensitivity"] in ("Confidential", "Restricted") and (
                (ctx["years"] or 0) >= 5 or ctx["exposure"] == "Internet-facing")
            required = report.get("requireHybrid") and role == "Key establishment" and row["confidence"] == "Observed"
            severity = "High" if required or (weak_path and row["confidence"] != "Inferred") else "Medium"
            code = ("PQC-001" if severity == "High" else "PQC-004") if role == "Key establishment" else (
                "PQC-007" if severity == "High" else "PQC-008")
            action, verify = (
                ("Test an approved hybrid or post-quantum group in staging with representative clients. Review any classical-only compatibility path against policy and document required exceptions.",
                 "Repeat the relevant client profiles and check the negotiated group against policy.")
                if role == "Key establishment" else
                ("Plan a platform-supported post-quantum key protection migration with the KMS or storage owner. Confirm compatibility and recovery requirements before changing existing wrapped keys.",
                 "Confirm the new wrapping scheme and validate a representative recovery or restore before retiring the old method.")
            )
            add(code, severity, f"Classical {role.lower()} {'requires action' if severity == 'High' else 'needs review'}",
                "Sensitive data protected by classical public-key cryptography may remain exposed to future quantum decryption over its confidentiality lifetime.",
                action, verify, evidence)
        elif category == "Quantum-vulnerable" and role in ("Authentication", "Certificate signature", "Signing"):
            add("PQC-002", "Medium", "Classical authentication or digital signatures",
                "Trust still depends on a classical public-key algorithm that a sufficiently capable quantum computer could undermine.",
                "Identify affected signers, validators and trust-chain dependencies. Plan migration to supported post-quantum signatures and test compatibility before rollout.",
                "Verify the replacement signature and chain or artifact validation on the systems that rely on them.", evidence)
        elif category in ("Review", "Quantum-vulnerable") and role != "Library":
            add("PQC-003", "Evidence needed", "Cryptographic use needs classification",
                "The observed name alone cannot establish the purpose or risk of this use.",
                "Confirm the exact primitive, role and active use with the asset owner.",
                "Record the verified algorithm, parameters and usage context, then reassess.", evidence)

    if not report["observations"]:
        add("EVD-002", "Evidence needed", "No cryptographic observations collected",
            "The assessment has insufficient coverage to judge the asset’s security.",
            "Expand source or configuration coverage and obtain runtime or owner evidence.",
            "Record representative cryptographic uses and reassess the asset.",
            dict(location=report["asset"], confidence="Unverified", detail="No algorithm observations."))
    findings = []
    for code, (urgency, title, impact, action, verify) in definitions.items():
        findings.append(dict(code=code, urgency=urgency, title=title, impact=impact, action=action,
                             verify=verify, evidence=groups[code]))
    return sorted(findings, key=lambda finding: (ORDER[finding["urgency"]], not finding["code"].startswith("TLS-"), finding["code"]))
