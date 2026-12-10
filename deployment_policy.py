"""Summarize an explicitly declared HTTPS deployment scope at the current time."""
import re
from datetime import datetime, timedelta, timezone

from collector_proof import registry, trusted_proof
from scanner import endpoint
from tls_policy import classical_probe, combine


def timestamp(value):
    try:
        d = datetime.fromisoformat(value)
        if d.tzinfo is not None:
            return d
    except (TypeError, ValueError):
        pass
    return None


def client_identity(row):
    return tuple(row.get(field, "") for field in ("client", "version", "network", "asset"))


def fingerprint(value):
    if not isinstance(value, str) or not re.fullmatch(r"(?:[0-9a-fA-F]{64}|(?:[0-9a-fA-F]{2}:){31}[0-9a-fA-F]{2})", value):
        raise ValueError("Trust anchors require a SHA-256 certificate fingerprint.")
    return value.replace(":", "").upper()


def validate_policy(raw):
    if not isinstance(raw, dict) or set(raw) - {"maxAgeDays", "trustStores", "requiredClients", "fallback", "acceptReportedClients"}:
        raise ValueError("Use the documented deployment policy fields.")
    window = raw.get("maxAgeDays", 30)
    if type(window) is not int or not 1 <= window <= 365:
        raise ValueError("Set maxAgeDays to a whole number from 1 through 365.")
    stores = raw.get("trustStores", [])
    if not isinstance(stores, list) or not 1 <= len(stores) <= 12:
        raise ValueError("Set one to twelve required trust stores in the deployment policy.")
    clean_stores, seen = [], set()
    for item in stores:
        if not isinstance(item, dict):
            raise ValueError("Each trust store requires name and anchorSHA256.")
        name = item.get("name")
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= 120:
            raise ValueError("Provide a name for each required trust store.")
        anchor = fingerprint(item.get("anchorSHA256"))
        if name.strip() in seen:
            raise ValueError("Trust store names must be distinct.")
        seen.add(name.strip())
        clean_stores.append(dict(name=name.strip(), anchorSHA256=anchor))
    clients = raw.get("requiredClients", [])
    if not isinstance(clients, list) or len(clients) > 100:
        raise ValueError("Provide up to 100 required client combinations.")
    specs, seen = [], set()
    for row in clients:
        if not isinstance(row, dict) or set(row) != {"client", "version", "network", "asset"}:
            raise ValueError("Each required client needs client, version, network, and asset fields.")
        if any(not isinstance(v, str) or not 1 <= len(v.strip()) <= (2048 if k == "asset" else 180) for k, v in row.items()):
            raise ValueError("Invalid required client field.")
        item = {key: value.strip() for key, value in row.items()}
        item["asset"] = endpoint(item["asset"])[0]
        key = client_identity(item)
        if key in seen:
            raise ValueError("Required client combinations must be distinct.")
        seen.add(key)
        specs.append(item)
    fallback = raw.get("fallback", "observe")
    accept = raw.get("acceptReportedClients", False)
    if fallback not in ("observe", "deny-classical") or type(accept) is not bool:
        raise ValueError("Choose a supported fallback policy and a Boolean acceptReportedClients.")
    return dict(maxAgeDays=window, trustStores=clean_stores, requiredClients=specs,
                fallback=fallback, acceptReportedClients=accept)


def path_index(report):
    indexed = {profile: dict(anchors) for profile, anchors in report.get("verifiedPathsByAnchor", {}).items()}
    for profile, result in report.get("verifiedPaths", {}).items():
        if result.get("anchor", {}).get("fingerprint"):
            anchor = fingerprint(result["anchor"]["fingerprint"])
            indexed.setdefault(profile, {}).setdefault(anchor, result)
    return indexed


def evaluate_deployment(report, now=None, link_conflict=None):
    evidence = report.get("deploymentEvidence", {})
    spec = evidence.get("policy")
    if not spec:
        return {"verdict": "Unverified", "configured": False, "checks": []}
    now = now or datetime.now(timezone.utc)
    duration = timedelta(days=spec["maxAgeDays"])
    checks = []
    collectors = registry()

    def add(kind, label, status, observed, reason):
        d = timestamp(observed)
        if d is None or d > now:
            status = "Unverified"
        elif now - d > duration:
            status, reason = "Unverified", f"Evidence is older than {spec['maxAgeDays']} days."
        checks.append(dict(kind=kind, label=label, verdict=status, observedAt=observed, reason=reason))

    def check_paths(label, assessed, profiles, paths):
        for store in spec["trustStores"]:
            anchor = store["anchorSHA256"]
            for profile in profiles:
                result = paths.get(profile, {}).get(anchor, {})
                state = result.get("verdict", "Unverified")
                reason = result.get("reason", "No validated path for this profile and trust anchor.")
                expiry = timestamp(result.get("validUntil"))
                if state in ("Pass", "Fail") and (expiry is None or expiry <= now):
                    state, reason = "Unverified", "Path validity has expired or was not recorded. Verify the current path."
                scope = f"{label} · {store['name']} · {profile}"
                add("Certificate path", scope, state, assessed if result else None, reason)
                record = result.get("revocation", {})
                r_status = record.get("verdict", "Unverified")
                r_reason = record.get("reason", "Current revocation evidence is missing.")
                if r_status == "Pass" and (timestamp(record.get("validUntil")) or now) <= now:
                    r_status, r_reason = "Unverified", "The revocation evidence expired. Supply current CRLs or verified OCSP responses."
                add("Certificate revocation", scope, r_status, record.get("checkedAt"), r_reason)

    def check_fallback(label, assessed, observation, classical_probe, random):
        if spec["fallback"] != "deny-classical":
            return
        if observation.get("status") == "Classical connection observed":
            add("Fallback", label, "Fail", assessed, "A trusted classical connection completed.")
            return
        control = observation.get("configuredControl", {})
        record = control.get("decisionEvidence", {})
        when, captured = timestamp(record.get("observedAt")), timestamp(assessed)
        tied = when is not None and captured is not None and abs(when - captured) <= timedelta(minutes=15)
        if (record.get("decision") == "hybrid-required-rejection" and tied and random and
                record.get("clientHelloRandom") == random and trusted_proof(record.get("collectorProof", {}), collectors) and
                classical_probe == "Handshake unverified" and control.get("control") == "hybrid-required"):
            add("Fallback", label, "Pass", record["observedAt"],
                "A registered collector signed a matching server rejection record for this ClientHello.")
        else:
            add("Fallback", label, "Unverified", None,
                "Provide a registered collector signature and the exact ClientHello random from the server rejection record.")

    name = report["asset"]
    assessed = report["created"]
    policy = report["tlsPolicy"]
    add("Handshake", name, policy["verdict"], assessed, "Combined TLS handshake policy for the assessed endpoint.")
    default_profiles = [row["name"] for row in policy["profiles"] if row["countsTowardOverall"]]
    check_paths(name, assessed, default_profiles, path_index(report))
    probe = classical_probe(policy)
    check_fallback(name, assessed, report["fallbackEvidence"], probe["trust"], probe.get("clientHelloRandom"))
    for row in evidence.get("links", []):
        label = f"{row['name']} · {row['asset']}"
        conflict = link_conflict(row, {store["anchorSHA256"] for store in spec["trustStores"]}) if link_conflict and row.get("reportId") else None
        if conflict:
            add("Required link", label, "Unverified", conflict["created"],
                f"A newer assessment of the same endpoint and policy scope failed ({conflict['id']}). Confirm the link and replace the snapshot.")
        else:
            add("Required link", label, row["verdict"], row["assessedAt"], "Linked HTTPS assessment snapshot.")
        check_paths(label, row["assessedAt"], row.get("requiredProfiles") or default_profiles, row.get("paths", {}))
        check_fallback(label, row["assessedAt"], row.get("fallbackEvidence", {}), row.get("classicalProbe"), row.get("classicalRandom"))

    imported = evidence.get("clients", [])
    for requirement in spec["requiredClients"]:
        key = client_identity(requirement)
        matches = [row for row in imported if client_identity(row) == key and timestamp(row.get("observedAt"))]
        row = max(matches, key=lambda item: timestamp(item["observedAt"]), default=None)
        status, reason = "Unverified", "No matching client observation."
        if row:
            if row["verdict"] == "Reported fail":
                status, reason = "Fail", "The imported observation reports that a requirement was unmet."
            elif (row["verdict"] == "Reported pass" and spec["acceptReportedClients"] and
                  trusted_proof(row.get("collectorProof", {}), collectors)):
                status, reason = "Pass", "A registered collector signed the client observation and the declared policy accepts it."
            else:
                reason = "A passing client observation must be signed by a registered collector and accepted by policy."
        add("Required client", " · ".join(key), status, row["observedAt"] if row else None, reason)

    return {"verdict": combine([row["verdict"] for row in checks]), "configured": True,
            "maxAgeDays": spec["maxAgeDays"], "checkedAt": now.isoformat(), "checks": checks}
