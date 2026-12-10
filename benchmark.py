"""Paired, input-only rollout benchmarking with anonymous aggregate output."""
import math

CLIENTS = {"campus-desktop", "older-android", "branch-gateway", "modern-mobile", "other"}
NETWORKS = {"campus-wired", "mobile-constrained", "branch-wan", "other"}
TARGETS = {"hybrid-key-exchange", "post-quantum-key-exchange", "post-quantum-server-authentication"}
METHOD = {
    "design": "Each trial pairs an authenticated baseline attempt with an authenticated proposed-configuration attempt in the same client and network profile.",
    "success": "A success requires a completed TLS connection, valid certificate and hostname; failures and timeouts remain in the denominator.",
    "protection": "A protected success completes that verified connection and negotiates the intended post-quantum or hybrid method. Its rate is over all proposed attempts.",
    "latency": "Nearest-rank p95 in milliseconds among successful connections only; failed attempts are reflected separately in the success rate.",
    "uncertainty": "Two-sided 95% Wilson score intervals for baseline success, proposed success, and protected success; the interpretation assumes independent trial pairs within a profile.",
    "decision": "Below the minimum pair count, the result is insufficient. Otherwise hold when a rate interval lies below target or measured proposed p95 exceeds its limit, pass when both proposed lower bounds and p95 meet policy, and collect more evidence when a rate interval crosses target.",
    "publication": "Export contains cohort labels, declared network conditions, aggregate metrics and policy. It omits trial rows and identifying fields. Suppress small cells before any public sharing.",
}

def number(value, lower, upper, name):
    if type(value) not in (int, float) or not math.isfinite(value) or not lower <= value <= upper:
        raise ValueError(f"{name} must be a number from {lower} to {upper}.")
    return float(value)

def fields(value, allowed, label):
    if not isinstance(value, dict) or not set(value) <= set(allowed):
        raise ValueError(f"{label} has invalid or extra fields. Use the documented anonymous schema.")
    return value

def sample_profiles():
    profiles = []
    cases = [
        ("campus-desktop", "campus-wired", 12, 0.0, 100, 0, 0),
        ("older-android", "mobile-constrained", 180, 2.0, 3, 32, 310),
        ("branch-gateway", "branch-wan", 78, 0.5, 12, 3, 50),
    ]
    for client, network, rtt, loss, speed, failures, overhead in cases:
        trials = []
        for index in range(120):
            latency = rtt * 1.8 + index % 19
            ok = index >= failures
            trials.append({"baseline": {"ok": True, "ms": latency},
                           "proposed": {"ok": ok, "ms": latency + overhead + (index % 11) if ok else None,
                                        "pqc": ok and (client != "branch-gateway" or index % 17 != 0)}})
        profiles.append(dict(client=client, network=network, rttMs=rtt, lossPct=loss, bandwidthMbps=speed, trials=trials))
    return profiles

def validate_attempt(value, proposed):
    attempt = fields(value, ("ok", "ms", "pqc") if proposed else ("ok", "ms"), "Attempt")
    ok = attempt.get("ok")
    if type(ok) is not bool:
        raise ValueError("An attempt requires a Boolean ok field.")
    ms = number(attempt.get("ms"), 0, 120000, "Successful connection latency") if ok else None
    if not ok and attempt.get("ms") is not None:
        raise ValueError("Use null latency for a failed attempt.")
    pqc = attempt.get("pqc", False)
    if proposed and (type(attempt.get("pqc")) is not bool or (pqc and not ok)):
        raise ValueError("Each proposed attempt requires a Boolean pqc field; failed connections are false.")
    return ok, ms, pqc

def rate(count, total):
    z = 1.959963984540054
    p = count / total
    denominator = 1 + z * z / total
    middle = (p + z * z / (2 * total)) / denominator
    width = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denominator
    return dict(count=count, total=total, rate=p, low=max(0.0, middle - width), high=min(1.0, middle + width))

def p95(values):
    return round(sorted(values)[math.ceil(0.95 * len(values)) - 1], 2) if values else None

def benchmark_result(data):
    sample = data.get("sample") is True
    target = data.get("target", "hybrid-key-exchange")
    if not isinstance(target, str) or target not in TARGETS:
        raise ValueError("Select the protection method this benchmark is intended to verify.")
    if sample and target != "hybrid-key-exchange":
        raise ValueError("The synthetic example uses hybrid key exchange. Select that target to run it.")
    policy = fields(data.get("policy", {}), ("minPairs", "minSuccessPct", "minProtectedPct", "maxP95Ms"), "Policy")
    min_pairs = number(policy.get("minPairs", 60), 20, 5000, "Minimum pairs")
    if not min_pairs.is_integer():
        raise ValueError("Minimum pairs must be a whole number.")
    policy = dict(minPairs=int(min_pairs),
                  minSuccessPct=number(policy.get("minSuccessPct", 95), 50, 99.99, "Connection success target"),
                  minProtectedPct=number(policy.get("minProtectedPct", 90), 50, 99.99, "Protected connections target"),
                  maxP95Ms=number(policy.get("maxP95Ms", 450), 1, 120000, "Latency limit"))
    profiles = sample_profiles() if sample else data.get("profiles")
    if not isinstance(profiles, list) or not 1 <= len(profiles) <= 24:
        raise ValueError("Provide 1–24 client and network profiles.")
    result, seen, total = [], set(), 0
    for entry in profiles:
        profile = fields(entry, ("client", "network", "rttMs", "lossPct", "bandwidthMbps", "trials"), "Profile")
        client, network = profile.get("client"), profile.get("network")
        if not isinstance(client, str) or not isinstance(network, str) or client not in CLIENTS or network not in NETWORKS:
            raise ValueError("Choose a client and network label from the published profile lists.")
        settings = (number(profile.get("rttMs"), 0, 10000, "Round-trip time"),
                    number(profile.get("lossPct"), 0, 100, "Packet loss"),
                    number(profile.get("bandwidthMbps"), 0.001, 1000000, "Bandwidth"))
        key = (client, network, *settings)
        if key in seen:
            raise ValueError("Combine duplicate profiles into one list of paired trials.")
        seen.add(key)
        trials = profile.get("trials")
        if not isinstance(trials, list) or not 1 <= len(trials) <= 5000:
            raise ValueError("Provide 1–5000 paired trials per profile.")
        total += len(trials)
        if total > 10000:
            raise ValueError("A benchmark supports up to 10,000 trial pairs.")
        baseline_ms, proposed_ms, protected, regressions = [], [], 0, 0
        for entry in trials:
            trial = fields(entry, ("baseline", "proposed"), "Trial")
            b_ok, b_ms, _ = validate_attempt(trial.get("baseline"), False)
            p_ok, p_ms, p_pqc = validate_attempt(trial.get("proposed"), True)
            if b_ok:
                baseline_ms.append(b_ms)
            if p_ok:
                proposed_ms.append(p_ms)
            protected += int(p_pqc)
            regressions += int(b_ok and not p_ok)
        baseline = rate(len(baseline_ms), len(trials))
        proposed = rate(len(proposed_ms), len(trials))
        pq = rate(protected, len(trials))
        b_p95, p_p95 = p95(baseline_ms), p95(proposed_ms)
        limits = [(proposed, policy["minSuccessPct"] / 100, "verified connection success"),
                  (pq, policy["minProtectedPct"] / 100, "post-quantum or hybrid connections")]
        failures = [f"The interval for {label} is below target." for metric, threshold, label in limits if metric["high"] < threshold]
        uncertain = [f"The interval for {label} overlaps the target." for metric, threshold, label in limits if metric["low"] < threshold <= metric["high"]]
        if p_p95 is not None and p_p95 > policy["maxP95Ms"]:
            failures.append("Proposed p95 latency exceeds the limit.")
        if len(trials) < policy["minPairs"]:
            status, reasons = "Insufficient evidence", ["The profile has fewer pairs than the policy requires."]
        elif failures:
            status, reasons = "Hold", failures
        elif uncertain or p_p95 is None:
            status, reasons = "Insufficient evidence", uncertain or ["No proposed attempt succeeded, so latency could not be measured."]
        else:
            status, reasons = "Ready on tested profile", ["Both lower rate bounds and the proposed p95 meet the configured targets."]
        result.append(dict(client=client, network=network, rttMs=settings[0], lossPct=settings[1],
                           bandwidthMbps=settings[2], pairs=len(trials), baseline=baseline, proposed=proposed,
                           protected=pq, baselineP95=b_p95, proposedP95=p_p95,
                           baselineSuccessProposedFailure=regressions, status=status, reasons=reasons))
    ready = sum(row["status"] == "Ready on tested profile" for row in result)
    decision = ("Ready on tested profiles" if ready == len(result) else "Pilot only on passing profiles" if ready else
                "Hold rollout" if any(row["status"] == "Hold" for row in result) else "Collect more evidence")
    return dict(schemaVersion=1, source="Synthetic demonstration" if sample else "User-supplied measurements",
                synthetic=sample, target=target, decision=decision, policy=policy, method=METHOD, profiles=result)
