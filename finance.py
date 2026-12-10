"""Versioned financial-sector readiness questionnaire and pilot comparison."""
from datetime import date, timedelta
from math import isfinite

SCHEMA = "pq-ready-ghana-finance-v1"
INSTITUTIONS = ("Bank", "Specialised deposit-taking institution", "Mobile money operator",
                "Payment service provider", "Other financial institution")
SERVICES = ("Interbank settlement", "Mobile money", "Digital banking", "Cross-border payments", "Other")
CRYPTO = ("Unknown", "Classical", "Hybrid", "Post-quantum", "Not applicable")
STATES = ("Not started", "In progress", "Verified")
BOARD = ("Not submitted", "Under review", "Approved internally")
DIMENSION_STATES = ("Evidence needed", "Needs action", "Reported ready", "Not applicable")
DIMENSIONS = {
    "hygiene": ("Current crypto hygiene", "Review outdated protocols, weak algorithms and expiring certificates."),
    "hndl": ("Harvest-now, decrypt-later exposure", "Review vulnerable key exchange or wrapping for data that must stay confidential."),
    "trust": ("Trust-anchor readiness", "Check issuing CAs, trust stores and validator compatibility."),
    "agility": ("Crypto agility", "Check whether algorithms and keys can be changed, tested and rolled back."),
    "providers": ("Third-party & CDN", "Check vendor and CDN dependencies, origin coverage and migration evidence."),
}
METRICS = {
    "latency": ("95th-percentile transaction latency", "ms", False),
    "failed": ("Failed transfers", "%", False),
    "interop": ("Interoperability tests passed", "%", True),
    "recovery": ("Recovery after a failed upgrade", "minutes", False),
}


def text(data, key, limit=160):
    value = data.get(key, "")
    if not isinstance(value, str) or len(value) > limit:
        raise ValueError(f"Enter at most {limit} characters for {key}.")
    return value.strip()


def choice(data, key, options, default):
    value = data.get(key, default)
    if value not in options:
        raise ValueError(f"Select a valid {key}.")
    return value


def number(data, key, maximum):
    value = data.get(key)
    if value is None:
        return None
    if type(value) not in (int, float) or not 0 <= value <= maximum or not isfinite(value):
        raise ValueError(f"Use a value from 0 to {maximum:,} for {key}.")
    return float(value)


def day(data, key):
    value = text(data, key, 10)
    if value:
        try:
            if date.fromisoformat(value).isoformat() != value:
                raise ValueError
        except ValueError:
            raise ValueError(f"Choose a valid calendar date for {key}.") from None
    return value


def clean(data):
    institution = text(data, "institution")
    items = data.get("services", [])
    if not isinstance(items, list) or len(items) > 24 or any(not isinstance(row, dict) for row in items):
        raise ValueError("Add up to 24 services.")
    services = []
    for row in items:
        name = text(row, "name")
        if not name:
            raise ValueError("Give each added service a name, or remove the empty entry.")
        checks = row.get("dimensions", {})
        if not isinstance(checks, dict):
            raise ValueError("Use the five readiness checks on each service.")
        dimensions = {key: choice(checks, key, DIMENSION_STATES, DIMENSION_STATES[0]) for key in DIMENSIONS}
        service_evidence = text(row, "serviceEvidence", 300)
        if "Reported ready" in dimensions.values() and not service_evidence:
            raise ValueError(f"Add an assessment reference for {name} before reporting a readiness check as ready.")
        services.append({
            "name": name,
            "service": choice(row, "service", SERVICES, SERVICES[0]),
            "critical": row.get("critical") is True,
            "years": number(row, "years", 100),
            "exchange": choice(row, "exchange", CRYPTO, CRYPTO[0]),
            "signature": choice(row, "signature", CRYPTO, CRYPTO[0]),
            "keyDetails": text(row, "keyDetails", 300),
            "provider": text(row, "provider"),
            "vendorDate": day(row, "vendorDate"),
            "vendorEvidence": text(row, "vendorEvidence", 300),
            "serviceEvidence": service_evidence,
            "dimensions": dimensions,
            "owner": text(row, "owner"),
            "action": text(row, "action", 300),
            "due": day(row, "due"),
            "status": choice(row, "status", STATES, STATES[0]),
        })
        if services[-1]["status"] == "Verified" and not services[-1]["serviceEvidence"]:
            raise ValueError(f"Add a verification reference for {name} before marking it verified.")
    raw = data.get("metrics", {})
    if not isinstance(raw, dict):
        raise ValueError("Enter the pilot measurements in the table.")
    metrics = {}
    for key, (_, unit, _) in METRICS.items():
        values = raw.get(key, {})
        if not isinstance(values, dict):
            raise ValueError("Enter the pilot measurements in the table.")
        metrics[key] = {field: number(values, field, 100 if unit == "%" else 1_000_000)
                        for field in ("baseline", "limit", "pilot")}
    sponsor, reference = text(data, "boardOwner"), text(data, "boardRef")
    board = choice(data, "boardStatus", BOARD, BOARD[0])
    if board == "Approved internally" and not (sponsor and reference):
        raise ValueError("Add the board sponsor and decision reference to record internal approval.")
    start = day(data, "pilotStart")
    if start > "9999-10-03":
        raise ValueError("The pilot start date must allow a full 90-day window.")
    return {
        "institution": institution,
        "type": choice(data, "type", INSTITUTIONS, INSTITUTIONS[0]),
        "services": services,
        "boardOwner": sponsor,
        "boardStatus": board,
        "boardRef": reference,
        "pilotStart": start,
        "participants": text(data, "participants", 300),
        "pilotEvidence": text(data, "pilotEvidence", 300),
        "metrics": metrics,
    }


def review(draft):
    providers, priorities = {}, []
    dimensions = {key: dict.fromkeys(DIMENSION_STATES, 0) for key in DIMENSIONS}
    for row in draft["services"]:
        provider = row["provider"]
        if provider:
            providers.setdefault(provider.casefold(), {"name": provider, "services": []})["services"].append(row["name"])
        if (row["critical"] or (row["years"] or 0) >= 5) and (
            row["exchange"] in {"Classical", "Unknown"} or row["signature"] in {"Classical", "Unknown"}
        ):
            priorities.append(row["name"])
        for key in DIMENSIONS:
            status = row.get("dimensions", {}).get(key, DIMENSION_STATES[0])
            if key == "hndl" and (row["years"] or 0) >= 5 and row["exchange"] == "Classical":
                status = "Needs action"
            dimensions[key][status] += 1
    gates = {}
    for key, (_, _, minimum) in METRICS.items():
        measure = draft["metrics"][key]
        limit, pilot = measure["limit"], measure["pilot"]
        if limit is None or pilot is None or measure["baseline"] is None:
            gates[key] = "Evidence needed"
        else:
            passes = pilot >= limit if minimum else pilot <= limit
            gates[key] = "Meets target" if passes else "Outside target"
    pilot_outcome = ("Outside target" if "Outside target" in gates.values() else
                     "All recorded targets met" if all(value == "Meets target" for value in gates.values())
                     and draft["pilotEvidence"] and draft["pilotStart"] and draft["participants"] else "Evidence needed")
    return {
        "schema": SCHEMA,
        "status": "Institution-reported planning brief",
        "draft": draft,
        "priorityServices": priorities,
        "dimensions": dimensions,
        "sharedProviders": [row for row in providers.values() if len(row["services"]) > 1],
        "planGaps": sum(not (row["owner"] and row["action"] and row["due"]) for row in draft["services"]),
        "pilotGates": gates,
        "pilotResult": pilot_outcome,
        "pilotEnd": (date.fromisoformat(draft["pilotStart"]) + timedelta(days=89)).isoformat() if draft["pilotStart"] else "",
        "phases": [
            {"days": "1–30", "action": "Confirm scope, record current performance and agree targets before testing."},
            {"days": "31–60", "action": "Test representative partners and payment journeys in an isolated environment."},
            {"days": "61–90", "action": "Rehearse rollback, review exceptions and recommend the next rollout phase."},
        ],
    }
