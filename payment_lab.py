"""Rehearse payment containment and recovery with synthetic provider evidence."""
from collections import Counter, deque
from pathlib import Path
from random import Random
from statistics import median
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter

from collector_proof import canonical
from release_guard import openssl_bytes

VERSION = "1.0"
ROLES = ("Sender", "Receiver", "Switch")
PROFILES = {
    "classical": ("Ed25519",),
    "dual": ("Ed25519", "ML-DSA-65"),
    "pqc": ("ML-DSA-65",),
}
SCENARIOS = ("Normal", "Fraud surge", "Provider outage", "Ledger disagreement", "Compound")
ROUTES = ("Bank to wallet", "Wallet to bank", "Instant interbank", "Wallet to wallet")
FRESH = 4
HORIZON = 40
SIGNATURE_BYTES = {"Ed25519": 64, "ML-DSA-65": 3309}
RANK = {"Open": 0, "Limited": 1, "Review": 2, "Pause": 3}


def settings(data):
    scenario, route, pq_ready = (data.get(key) for key in ("scenario", "route", "pqReady"))
    if scenario not in SCENARIOS or route not in ROUTES:
        raise ValueError("Choose a supported incident scenario and payment route.")
    if not isinstance(pq_ready, list) or len(pq_ready) > len(ROLES) or any(role not in ROLES for role in pq_ready):
        raise ValueError("Select valid post-quantum-ready provider roles.")
    clean = {"scenario": scenario, "route": route, "pqReady": [role for role in ROLES if role in pq_ready]}
    for name, limits in {"seed": (0, 999999), "delay": (0, 8), "dropout": (0, 100),
                         "quorum": (2, 3), "recovery": (2, 5), "bandwidth": (256, 50000)}.items():
        value = data.get(name)
        if type(value) is not int or not limits[0] <= value <= limits[1]:
            raise ValueError(f"{name} must be a whole number from {limits[0]} to {limits[1]}.")
        clean[name] = value
    if type(data.get("retireClassical")) is not bool:
        raise ValueError("Choose whether classical-only evidence has been retired.")
    clean["retireClassical"] = data["retireClassical"]
    return clean


def observations(config):
    rng = Random(config["seed"])
    scenario = config["scenario"]
    arrivals = [[] for _ in range(HORIZON)]
    for minute in range(HORIZON):
        outage = scenario in ("Provider outage", "Compound") and 7 <= minute <= 13
        fraud = scenario in ("Fraud surge", "Compound") and 10 <= minute <= 18
        disputed = scenario in ("Ledger disagreement", "Compound") and 12 <= minute <= 23
        for role in ROLES:
            if rng.randrange(100) < config["dropout"]:
                continue
            delay = rng.randint(0, config["delay"])
            health = rng.randint(2800, 4400) if outage else rng.randint(9300, 9950)
            risk = rng.randint(1200, 1750) if fraud else rng.randint(5, 85)
            clear = not disputed or role == "Sender"
            if minute + delay < HORIZON:
                arrivals[minute + delay].append((role, minute, health, risk, clear))
    return arrivals


def classify(fresh, quorum):
    if sum(not row[4] for row in fresh.values()) >= quorum:
        return "Pause", "Independent reports show a ledger disagreement."
    if len(fresh) < quorum:
        return "Limited", "Too few eligible fresh provider reports."
    health = median(row[2] for row in fresh.values())
    if health < 5200:
        return "Pause", "Provider reports show a serious service disruption."
    if any(row[3] >= 680 for row in fresh.values()):
        return "Review", "At least one eligible provider reports elevated fraud risk."
    if health < 8200 or any(not row[4] for row in fresh.values()):
        return "Limited", "Service or ledger status needs confirmation."
    return "Open", "Fresh provider quorum, low risk and clear ledgers."


def profile_replay(config, arrivals, profile):
    eligible = set(ROLES if profile == "classical" else config["pqReady"])
    if profile == "classical" and config["retireClassical"]:
        eligible.clear()
    latest, credited, timeline = {}, {}, []
    pending = deque()
    frame_bytes = 220 + sum(SIGNATURE_BYTES[algorithm] for algorithm in PROFILES[profile])
    remaining, expired = 0, 0
    state, streak = "Limited", 0
    for minute, batch in enumerate(arrivals):
        pending.extend(row for row in batch if row[0] in eligible)
        spend = config["bandwidth"]
        while pending and spend:
            role, captured = pending[0][:2]
            if minute - captured > FRESH:
                pending.popleft()
                remaining = 0
                expired += 1
                continue
            remaining = remaining or frame_bytes
            delivered = min(remaining, spend)
            remaining -= delivered
            spend -= delivered
            if remaining == 0:
                row = pending.popleft()
                if role not in latest or captured > latest[role][1]:
                    latest[role] = row
        fresh = {role: row for role, row in latest.items() if minute - row[1] <= FRESH}
        target, reason = classify(fresh, config["quorum"])
        recovery_count = 0
        safe = len(fresh) >= config["quorum"] and all(
            health >= 8900 and risk < 680 and clear for _, _, health, risk, clear in fresh.values()
        )
        if RANK[target] < RANK[state]:
            if not safe:
                credited, streak = {}, 0
            else:
                advanced = sum(row[1] > credited.get(role, -1) for role, row in fresh.items())
                if advanced >= config["quorum"]:
                    streak += 1
                    credited.update({role: row[1] for role, row in fresh.items()})
            recovery_count = streak
            if streak >= config["recovery"]:
                state, credited, streak = target, {}, 0
                reason = "Required independent recovery windows passed."
            else:
                reason = "Holding the current state until independent recovery evidence is sufficient. " + reason
        else:
            state, credited, streak = target, {}, 0
        timeline.append({"minute": minute, "state": state, "reason": reason, "recovery": recovery_count,
                         "queued": len(pending),
                         "reports": [{"role": row[0], "captured": row[1], "healthBP": row[2],
                                      "fraudBP": row[3], "ledgerClear": row[4]} for row in fresh.values()]})
    return {"algorithms": PROFILES[profile], "eligibleRoles": [role for role in ROLES if role in eligible],
            "frameBytes": frame_bytes, "expiredInQueue": expired,
            "minutes": dict(Counter(row["state"] for row in timeline)), "timeline": timeline}


def replay(data):
    config = settings(data)
    arrivals = observations(config)
    return {"version": VERSION, "synthetic": True, "settings": config,
            "profiles": {key: profile_replay(config, arrivals, key) for key in PROFILES}}


def signature_lab():
    """Measure real local signatures over one versioned synthetic report."""
    fields = {"incident": "lab-demo", "route": "demo-route", "role": "Sender",
              "observedMinute": 10, "expiresMinute": 14, "ledgerClear": True}
    message = b"QANANSE-PAYMENT-LAB-v1\x00" + canonical(fields)
    with TemporaryDirectory(prefix="qananse-payment-") as folder:
        root = Path(folder)
        record, modified, signature = (root / name for name in ("report", "modified", "signature"))
        record.write_bytes(message)
        modified.write_bytes(b"QANANSE-PAYMENT-LAB-v1\x00" + canonical(dict(fields, ledgerClear=False)))
        metrics = {}
        for algorithm in ("Ed25519", "ML-DSA-65"):
            row = {"algorithm": algorithm}
            key, public = root / "key.pem", root / "public.pem"
            try:
                key.write_bytes(openssl_bytes("genpkey", "-algorithm", algorithm))
                public.write_bytes(openssl_bytes("pkey", "-in", str(key), "-pubout"))
                started = perf_counter()
                raw = openssl_bytes("pkeyutl", "-sign", "-rawin", "-inkey", str(key), "-in", str(record))
                sign_ms = 1000 * (perf_counter() - started)
                signature.write_bytes(raw)
                args = ("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(public), "-sigfile", str(signature), "-in")
                started = perf_counter()
                openssl_bytes(*args, str(record))
                verify_ms = 1000 * (perf_counter() - started)
                result = subprocess.run(["openssl", *args, str(modified)], capture_output=True, timeout=8)
                if result.returncode == 1 and b"signature verification failure" in (result.stdout + result.stderr).lower():
                    row.update(status="Verified", signatureBytes=len(raw), signMs=round(sign_ms, 2),
                               verifyMs=round(verify_ms, 2), modifiedRejected=True)
                elif result.returncode:
                    row.update(status="Modified report check could not be completed")
                else:
                    row.update(status="Unexpectedly accepted modified evidence")
            except (ValueError, OSError, subprocess.TimeoutExpired):
                row.update(status="Unavailable or verification failed")
            metrics[algorithm] = row
    return {"synthetic": True, "sample": fields, "profiles": {
        profile: {"status": "Verified" if all(metrics[algorithm]["status"] == "Verified" for algorithm in algorithms)
                  else "Unverified", "algorithms": algorithms} for profile, algorithms in PROFILES.items()
    }, "measurements": list(metrics.values())}
