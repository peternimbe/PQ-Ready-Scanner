"""Evidence-based fraud triage with synthetic classical and quantum baselines."""
from collections import Counter, defaultdict, deque
import csv
from datetime import datetime, timedelta, timezone
from functools import lru_cache
import cmath
from io import StringIO
import math
import re
import uuid

VERSION = "1.0"
GROUPS = {
    "payment": "Payment and payout",
    "identity": "Identity and account access",
    "behavior": "Activity and transaction patterns",
    "records": "Documents, approvals and ledger records",
    "relationship": "Relationships and coordination",
    "channel": "Communications and independent verification",
    "integrity": "Signature and evidence integrity",
}
FAMILIES = {
    "payment": "Payments, cards, mobile money or wallet fraud",
    "vendor": "Invoice, vendor or procurement fraud",
    "identity": "Identity theft or account takeover",
    "marketplace": "Marketplace, refund or chargeback abuse",
    "investment": "Investment, impersonation or advance-fee scam",
    "claims": "Claims, benefits, expense or document fraud",
    "insider": "Insider, payroll or collusion concern",
    "other": "Emerging or other fraud pattern",
}
# IDs persist in assessed cases. An affirmative observation is a cue for review.
SIGNALS = {
    "destination": ("payment", "Recipient or payout details changed unexpectedly"),
    "transfer": ("payment", "Transfer already executed and disputed or reported unauthorized"),
    "recovery": ("identity", "Unexpected credential, MFA or recovery change"),
    "identity": ("identity", "Identity evidence conflicts with an independent source"),
    "velocity": ("behavior", "Activity exceeds a documented normal threshold"),
    "reuse": ("behavior", "Repeated transaction, claim or refund identifiers"),
    "records": ("records", "Documents or ledger entries do not reconcile"),
    "approvals": ("records", "Required approval is missing or disputed"),
    "coordination": ("relationship", "Independent records suggest coordinated accounts or activity"),
    "conflict": ("relationship", "Undisclosed relationship or conflict was observed"),
    "pressure": ("channel", "Unusual instruction, deadline or secrecy in communications"),
    "callback": ("channel", "Known contact disputed the request or approved destination"),
    "signature": ("integrity", "An artifact failed an applicable signature or hash check"),
    "trust": ("integrity", "Authority, signing key status or verification evidence is disputed"),
}
ACTIONS = {
    "preserve": "Preserve source records and timestamps in the approved evidence store.",
    "owner": "Notify the internal fraud, security or compliance owner.",
    "verify": "Confirm the instruction using an independently sourced contact or internal record.",
    "payments": "Send the case to authorized payment operations and contact the payment provider promptly if a disputed transfer went through.",
    "identity": "Ask the identity team to review access, sessions and recovery changes.",
    "records": "Reconcile the underlying records and ask a second reviewer to check the approvals.",
    "integrity": "Validate the artifact, signature, key status and verification scope with the system owner.",
}
STATES = {
    "Open": ("In review", "Escalated"),
    "In review": ("Escalated", "Closed"),
    "Escalated": ("In review", "Closed"),
    "Closed": ("In review",),
}
OUTCOMES = ("Referred", "Explained", "Evidence inconclusive", "Confirmed by authorized investigation")
# Reviewed by construction. Values represent group-level observations (0, .5 or 1).
# Both models see the same synthetic training patterns and labels.
TRAINING = (
    ("1101111", 1), ("1110010", 1), ("1011110", 1), ("1001010", 1),
    ("0100110", 1), ("0110011", 1), ("0111010", 1), ("1011000", 1),
    ("1010110", 1), ("0011101", 1), ("0001111", 1), ("0111100", 1),
    ("0000000", 0), ("1000000", 0), ("0100000", 0), ("0010000", 0),
    ("0001000", 0), ("0000100", 0), ("0000010", 0), ("0000001", 0),
    ("2020000", 0), ("0002020", 0), ("0200020", 0), ("0000202", 0),
)
X = tuple((tuple(.5 if digit == "2" else float(digit) for digit in features), label)
          for features, label in TRAINING)


def logistic(value):
    return 1 / (1 + math.exp(-value))


@lru_cache(maxsize=1)
def fit_classical():
    """Fit an L2-regularized logistic baseline by full-batch gradient descent."""
    weights = [0.0] * (len(GROUPS) + 1)
    rows = [(features + (1,), label) for features, label in X]
    for _ in range(300):
        gradient = [0.0] * len(weights)
        for features, label in rows:
            residual = logistic(sum(a * b for a, b in zip(features, weights))) - label
            for i, feature in enumerate(features):
                gradient[i] += residual * feature
        weights = [w - .8 * (g / len(rows) + (.012 * w if i < len(GROUPS) else 0))
                   for i, (w, g) in enumerate(zip(weights, gradient))]
    return tuple(weights)


@lru_cache(maxsize=64)
def quantum_state(features):
    """Exact state vector after RY angle encoding and a ring of ZZ phase gates."""
    angles = tuple(math.pi * (.1 + .8 * value) for value in features)
    amplitudes = [(math.cos(angle / 2), math.sin(angle / 2)) for angle in angles]
    qubits = len(features)
    strength = tuple(.9 * a * b for a, b in zip(angles, angles[1:] + angles[:1]))
    state = []
    for basis in range(1 << qubits):
        bits = tuple((basis >> i) & 1 for i in range(qubits))
        magnitude = math.prod(amplitudes[i][bit] for i, bit in enumerate(bits))
        phase = sum(weight * (1 if a == b else -1)
                    for weight, a, b in zip(strength, bits, bits[1:] + bits[:1]))
        state.append(magnitude * cmath.exp(-.5j * phase))
    return tuple(state)


@lru_cache(maxsize=128)
def model_scores(features):
    classical = logistic(sum(a * b for a, b in zip(features + (1,), fit_classical())))
    state = quantum_state(features)
    neighbors = {0: [], 1: []}
    for example, label in X:
        fidelity = abs(sum(a.conjugate() * b for a, b in zip(state, quantum_state(example)))) ** 2
        neighbors[label].append(fidelity)
    negative, positive = (sum(sorted(neighbors[label], reverse=True)[:3]) for label in (0, 1))
    quantum = positive / (positive + negative)
    return {"classical": round(classical, 3), "quantum": round(quantum, 3)}


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def assess(data):
    family, mode, observations = (data.get(key) for key in ("family", "mode", "observations"))
    if not isinstance(family, str) or family not in FAMILIES:
        raise ValueError("Choose a fraud category.")
    if mode not in ("classical", "quantum", "compare"):
        raise ValueError("Choose an analysis mode.")
    if not isinstance(observations, dict) or any(
        key not in SIGNALS or type(value) not in (bool, type(None)) for key, value in observations.items()
    ):
        raise ValueError("Supply observations as observed, checked and absent, or unknown.")
    full = {key: observations.get(key) for key in SIGNALS}
    observed = {key for key, value in full.items() if value is True}
    checked = sum(value is not None for value in full.values())
    affected = {SIGNALS[key][0] for key in observed}
    features = []
    for group in GROUPS:
        values = [full[key] for key, (kind, _) in SIGNALS.items() if kind == group]
        if all(value is not None for value in values):
            features.append(sum(values) / len(values))
    # Model inference requires a complete vector. Unknown checks remain unknown.
    scores = model_scores(tuple(features)) if len(features) == len(GROUPS) else {}
    selected = ("classical", "quantum") if mode == "compare" else (mode,)
    models = {key: scores[key] for key in selected if key in scores}
    disagreement = len(models) == 2 and (scores["quantum"] >= .5) != (scores["classical"] >= .5)

    if observed & {"transfer", "callback"} or len(affected) >= 3:
        verdict = "Urgent review"
    elif observed or any(value >= .5 for value in models.values()):
        verdict = "Review required"
    elif checked < len(SIGNALS):
        verdict = "Insufficient evidence"
    else:
        verdict = "Few observed indicators"
    actions = ["preserve", "verify"]
    if verdict in ("Urgent review", "Review required"):
        actions.insert(1, "owner")
    if family in {"payment", "vendor", "marketplace", "investment"} or "payment" in affected:
        actions.append("payments")
    if family == "identity" or "identity" in affected:
        actions.append("identity")
    if family in {"vendor", "claims", "insider"} or "records" in affected:
        actions.append("records")
    if "integrity" in affected:
        actions.append("integrity")
    return {"version": VERSION, "at": now(), "family": family, "mode": mode,
            "observations": full, "checked": checked, "verdict": verdict, "models": models,
            "disagreement": disagreement, "playbook": actions}


def case_from(data, actor):
    reference = data.get("reference", "")
    if not isinstance(reference, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}", reference):
        raise ValueError("Use an internal case reference with up to 48 letters, numbers, hyphens or underscores.")
    result = assess(data)
    return {"id": str(uuid.uuid4()), "reference": reference, "assessment": result, "revision": 1,
            "status": "Open", "outcome": "", "actions": {},
            "history": [{"at": result["at"], "actor": actor, "event": "Case opened"}],
            "previousAssessments": []}


def revise(case, data, actor):
    change = data.get("change")
    if change == "action":
        action = data.get("action")
        if action not in case["assessment"]["playbook"] or case["status"] == "Closed":
            raise ValueError("The response step is unavailable for this case.")
        if action in case["actions"]:
            raise ValueError("That response step is already completed.")
        event = f"Completed {action}"
        case["actions"][action] = {"at": now(), "actor": actor}
    elif change == "status":
        state = data.get("status")
        outcome = data.get("outcome", "")
        if state not in STATES[case["status"]]:
            raise ValueError("Choose an available case status.")
        if state == "Closed" and outcome not in OUTCOMES:
            raise ValueError("Select the investigation outcome before closing.")
        case["status"], case["outcome"] = state, outcome if state == "Closed" else ""
        event = f"Status changed to {state}"
        if case["outcome"]:
            event += f" ({case['outcome']})"
    elif change == "reassess":
        if case["status"] == "Closed":
            raise ValueError("Reopen the case before changing its assessment.")
        result = assess(data)
        case["previousAssessments"].append({"assessment": case["assessment"], "actions": case["actions"]})
        case["assessment"], case["actions"] = result, {}
        event = "Case reassessed"
    else:
        raise ValueError("Choose a supported case change.")
    case["revision"] += 1
    case["history"].append({"at": now(), "actor": actor, "event": event})
    return case


def catalog():
    return {"families": FAMILIES, "signals": SIGNALS, "groups": GROUPS,
            "actions": ACTIONS, "transitions": STATES, "outcomes": OUTCOMES}


def inspect_activity(data):
    """Find repeated references and high five-minute velocity in one export."""
    content, threshold = data.get("csv"), data.get("threshold")
    if not isinstance(content, str) or not 1 <= len(content) <= 64_000:
        raise ValueError("Paste a CSV export of at most 64,000 characters.")
    if type(threshold) is not int or not 2 <= threshold <= 300:
        raise ValueError("Enter your documented limit of 2–300 events in five minutes.")
    counts, traffic = Counter(), defaultdict(list)
    expected = {"reference", "entity", "timestamp"}
    rows = csv.DictReader(StringIO(content.lstrip("\ufeff")), strict=True)
    try:
        if len(rows.fieldnames or []) != len(expected) or set(rows.fieldnames or []) != expected:
            raise ValueError("Use exactly these CSV columns: reference, entity, timestamp.")
        for index, row in enumerate(rows, 1):
            if index > 500:
                raise ValueError("Use at most 500 activity rows.")
            reference, entity = row["reference"], row["entity"]
            if None in row or any(not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,48}", value)
                                  for value in (reference, entity)):
                raise ValueError(f"Use opaque references and entity IDs in data row {index}.")
            try:
                submitted = row["timestamp"] or ""
                timestamp = datetime.fromisoformat(submitted[:-1] + "+00:00" if submitted.endswith("Z") else submitted)
                if timestamp.utcoffset() is None:
                    raise ValueError
                timestamp = timestamp.astimezone(timezone.utc)
            except (ValueError, OverflowError):
                raise ValueError(f"Use an ISO 8601 timestamp with UTC offset in data row {index}.") from None
            counts[reference] += 1
            traffic[entity].append(timestamp)
    except csv.Error:
        raise ValueError("The CSV structure could not be read.") from None
    if not counts:
        raise ValueError("Include at least one activity row.")
    high = 0
    for times in traffic.values():
        window = deque()
        for timestamp in sorted(times):
            while window and timestamp - window[0] > timedelta(minutes=5):
                window.popleft()
            window.append(timestamp)
            if len(window) > threshold:
                high += 1
                break
    return {"rows": sum(counts.values()), "repeatedReferences": sum(count > 1 for count in counts.values()),
            "highVelocityEntities": high, "threshold": threshold}
