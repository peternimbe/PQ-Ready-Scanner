"""Evaluate hybrid key exchange and post-quantum handshake authentication."""

from claims import auth_kind, key_kind, observations
from scanner import CLASSICAL_PROFILE, EXTENDED_PROFILES, PROFILES, TLS_KINDS

PASS = "Pass"
FAIL = "Fail"
UNVERIFIED = "Unverified"
DEFAULT_SCOPE = "hybrid-capable"
PROFILE_NAMES = tuple(PROFILES)
SCOPES = {
    DEFAULT_SCOPE: PROFILE_NAMES[:2],
    "all-profiles": PROFILE_NAMES,
}

def combine(statuses):
    if FAIL in statuses:
        return FAIL
    return PASS if statuses and all(status == PASS for status in statuses) else UNVERIFIED

def profile_verdict(row):
    if not row["usable"]:
        return UNVERIFIED, UNVERIFIED, f"No completed, trusted handshake confirmed. Recorded result: {row['verification']}."

    key = key_kind(row["group"])
    signature = auth_kind(row["signature"])
    key_result = PASS if key == "hybrid" else UNVERIFIED if key == "unknown" else FAIL
    auth_result = PASS if signature == "pq" else UNVERIFIED if signature == "unknown" else FAIL

    reasons = []
    if key_result == FAIL:
        reasons.append("Enable hybrid key exchange for this profile and retest.")
    elif key_result == UNVERIFIED:
        reasons.append("Collect evidence of the negotiated key exchange group.")
    if auth_result == FAIL:
        reasons.append("Pilot a supported post-quantum server handshake signature and retest.")
    elif auth_result == UNVERIFIED:
        reasons.append("Collect the actual server handshake signature.")
    return key_result, auth_result, " ".join(reasons) or "Both requirements were observed in a trusted handshake."

def evaluate_tls_policy(report):
    scope = report.get("policyScope", DEFAULT_SCOPE)
    required = SCOPES[scope]
    evidence = {row["profile"]: row for row in observations(report)}
    randoms = {profile["name"]: profile.get("clientHelloRandom") for profile in report["profiles"]}
    rows = []
    available = (*PROFILE_NAMES, *(name for name in EXTENDED_PROFILES if name in evidence))
    for name in available:
        proof = evidence.get(name)
        if proof is None:
            key, auth, reason = UNVERIFIED, UNVERIFIED, "No evidence was recorded for this profile."
        else:
            key, auth, reason = profile_verdict(proof)
        rows.append({
            "name": name,
            "countsTowardOverall": name in required,
            "verdict": combine([key, auth]),
            "hybridKeyExchange": key,
            "postQuantumAuthentication": auth,
            "group": proof["group"] if proof else "Unknown",
            "signature": proof["signature"] if proof else "Unknown",
            "trust": proof["verification"] if proof else "Not recorded",
            "clientHelloRandom": randoms.get(name),
            "reason": reason,
        })
    overall = combine([row["verdict"] for row in rows if row["countsTowardOverall"]])
    return {"version": 1, "scope": scope, "verdict": overall, "profiles": rows}


def classical_probe(policy):
    return next(row for row in policy["profiles"] if row["name"] == CLASSICAL_PROFILE)


def authentication_remediation(report, policy, baseline=None):
    """Describe current gaps and verify upgrades against a matching prior profile."""
    comparable = baseline and baseline["kind"] in TLS_KINDS and baseline["asset"] == report["asset"]
    before = {row["name"]: row for row in evaluate_tls_policy(baseline)["profiles"]} if comparable else {}
    results = []
    for row in policy["profiles"]:
        previous = before.get(row["name"])
        before_gap = previous and previous["hybridKeyExchange"] == PASS and previous["postQuantumAuthentication"] == FAIL
        current_gap = row["hybridKeyExchange"] == PASS and row["postQuantumAuthentication"] == FAIL
        if before_gap and row["verdict"] == PASS:
            status = "Upgrade verified"
            detail = "The rescan observed hybrid key exchange and a post-quantum server signature in the same trusted handshake."
        elif current_gap:
            status = "Action required"
            detail = "Hybrid key exchange is working. Keep it enabled, deploy a compatible post-quantum server signature, then reassess this endpoint."
        elif before_gap:
            status = UNVERIFIED
            detail = "The rescan has not confirmed both requirements in the same trusted handshake."
        else:
            continue
        results.append({"profile": row["name"], "status": status, "detail": detail,
                        "previousSignature": previous["signature"] if before_gap else None,
                        "group": row["group"], "signature": row["signature"], "trust": row["trust"]})
    return {"baselineId": baseline["id"] if before else None,
            "baselineDate": baseline["created"] if before else None, "profiles": results}
