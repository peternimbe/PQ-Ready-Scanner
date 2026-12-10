"""Periodically check explicitly enrolled TLS endpoints against frozen evidence."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import time

from scanner import TLS_KINDS, endpoint, scan_tls
from tls_policy import DEFAULT_SCOPE, PASS, SCOPES, UNVERIFIED, evaluate_tls_policy

MIN_INTERVAL = 300
MAX_TARGETS = 8


def clock():
    return datetime.now(timezone.utc).isoformat()


def read(path):
    if path.stat().st_size > 16_000_000:
        raise ValueError("Use a scanner export or monitor configuration under 16 MB.")
    return json.loads(path.read_text(encoding="utf-8"))


def write_new(path, obj):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(obj, stream, indent=2)
        stream.write("\n")


def compact(report):
    policy = evaluate_tls_policy(report)
    profiles = {row["name"]: row for row in report["profiles"]}
    result = {}
    for evaluated in policy["profiles"]:
        if not evaluated["countsTowardOverall"]:
            continue
        name = evaluated["name"]
        raw = profiles.get(name, {})
        certs = raw.get("chain") or [{}]
        result[name] = dict(status=evaluated["verdict"], group=evaluated["group"],
                            signature=evaluated["signature"], trust=evaluated["trust"], handshake=raw.get("status"),
                            protocol=raw.get("protocol"),
                            cipher=raw.get("cipher"), certificate=certs[0].get("fingerprint"))
    return result


def enrollment(report, network):
    if report.get("kind") not in TLS_KINDS:
        raise ValueError("Use a saved live TLS export.")
    scope = report.get("policyScope", DEFAULT_SCOPE)
    if scope not in SCOPES:
        raise ValueError("The assessment has an unknown baseline policy scope.")
    baseline = compact(report)
    if not baseline or any(row["status"] != PASS for row in baseline.values()):
        raise ValueError("Enroll a baseline where all required TLS profiles pass.")
    transport = report.get("transport", "https")
    asset = endpoint(report["asset"], transport)[0]
    label = network.strip()
    if not 1 <= len(label) <= 180:
        raise ValueError("Name the network vantage, using at most 180 characters.")
    return {"version": 1, "targets": [{
        "asset": asset, "transport": transport, "network": label, "scope": scope,
        "baseline": baseline, "baselineAssessment": report["id"], "baselineObservedAt": report["created"],
    }]}


def checked_targets(config):
    if config.get("version") != 1 or not isinstance(config.get("targets"), list) or not 1 <= len(config["targets"]) <= MAX_TARGETS:
        raise ValueError("Use an enrolled monitor configuration with one to eight targets.")
    result = []
    ids = set()
    for item in config["targets"]:
        asset = endpoint(item["asset"], item["transport"])[0]
        network, scope, baseline = item["network"], item["scope"], item["baseline"]
        if (asset != item["asset"] or not isinstance(network, str) or not 1 <= len(network.strip()) <= 180
                or scope not in SCOPES or set(baseline) != set(SCOPES[scope])
                or any(row.get("status") != PASS for row in baseline.values())):
            raise ValueError("Invalid enrolled endpoint, vantage or baseline policy.")
        identity = json.dumps([asset, network, scope], ensure_ascii=True)
        if identity in ids:
            raise ValueError("Each endpoint, network and baseline scope may be enrolled once.")
        ids.add(identity)
        pin = hashlib.sha256(json.dumps(item, sort_keys=True).encode()).hexdigest()
        result.append((pin, item))
    return result


def compare(baseline, current):
    changes = []
    for profile, original in baseline.items():
        observed = current.get(profile, {"status": UNVERIFIED})
        if observed["status"] == UNVERIFIED:
            detail = observed.get("handshake") or "No observation"
            trust = observed.get("trust")
            if trust and trust != detail:
                detail = f"{detail}, trust: {trust}"
            changes.append({"profile": profile, "field": "verification", "before": PASS,
                            "after": f"{UNVERIFIED} ({detail})", "severity": "Evidence unavailable"})
            continue
        if observed["status"] != PASS:
            changes.append({"profile": profile, "field": "verification", "before": PASS,
                            "after": observed["status"], "severity": "Regression"})
        for field in ("group", "signature", "protocol", "cipher", "certificate"):
            value = observed.get(field)
            if original.get(field) and value and value != "Unknown" and original[field] != value:
                changes.append({"profile": profile, "field": field, "before": original[field],
                                "after": value, "severity": "Evidence changed"})
    severities = {row["severity"] for row in changes}
    status = next((level for level in ("Regression", "Evidence unavailable", "Evidence changed") if level in severities),
                  "Verified")
    return status, changes


def open_store(path):
    db = sqlite3.connect(path, timeout=5)
    db.execute("""CREATE TABLE IF NOT EXISTS monitor_runs (
        id INTEGER PRIMARY KEY, target TEXT NOT NULL, payload TEXT NOT NULL)""")
    db.execute("CREATE INDEX IF NOT EXISTS monitor_target ON monitor_runs(target, id)")
    return db


def latest_runs(path):
    if not path.is_file():
        return []
    with sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=3) as db:
        rows = db.execute("""SELECT payload FROM monitor_runs WHERE id IN (
            SELECT MAX(id) FROM monitor_runs GROUP BY target) ORDER BY id DESC LIMIT 20""").fetchall()
    return [json.loads(row[0]) for row in rows]


def save_run(db, pin, item, current, failure=None, interval=None):
    status, changes = compare(item["baseline"], current)
    with db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT payload FROM monitor_runs WHERE target=? ORDER BY id DESC LIMIT 1", (pin,)).fetchone()
        prior = json.loads(row[0]) if row else None
        changed = not prior or (prior["status"], prior["changes"]) != (status, changes)
        alert = (("Restored" if prior and prior["status"] != "Verified" else None) if status == "Verified"
                 else status) if changed else None
        event = dict(asset=item["asset"], network=item["network"], scope=item["scope"], checkedAt=clock(),
                     baselineAssessment=item.get("baselineAssessment"), status=status, alert=alert,
                     lastAlertAt=(clock() if alert else prior.get("lastAlertAt") if prior else None),
                     lastAlert=(alert or (prior.get("lastAlert") if prior else None)),
                     changes=changes, observations=current, error=failure, intervalSeconds=interval)
        db.execute("INSERT INTO monitor_runs(target,payload) VALUES (?,?)", (pin, json.dumps(event)))
        db.execute("""DELETE FROM monitor_runs WHERE target=? AND id NOT IN
            (SELECT id FROM monitor_runs WHERE target=? ORDER BY id DESC LIMIT 200)""", (pin, pin))
    return event


def tick(db, targets, interval=None):
    for pin, item in targets:
        current, error = {}, None
        try:
            result = scan_tls(item["asset"], False, transport=item["transport"],
                              profiles=SCOPES[item["scope"]])
            result["policyScope"] = item["scope"]
            current = compact(result)
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            error = str(exc)
        print(json.dumps(save_run(db, pin, item, current, error, interval), ensure_ascii=True), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    init = sub.add_parser("enroll", help="Freeze a passing baseline exported by the scanner.")
    init.add_argument("baseline", type=Path)
    init.add_argument("output", type=Path)
    init.add_argument("--network", required=True)
    poll = sub.add_parser("run", help="Check enrolled hosts once, or repeat with --interval.")
    poll.add_argument("config", type=Path)
    poll.add_argument("--database", type=Path, default=Path(__file__).resolve().parent / "qananse.monitor.sqlite3")
    poll.add_argument("--authorized", required=True, action="store_true")
    poll.add_argument("--interval", type=int, help="Seconds between cycles. Omit for a single check.")
    args = parser.parse_args()
    try:
        if args.action == "enroll":
            write_new(args.output, enrollment(read(args.baseline), args.network))
            return
        if args.interval is not None and not MIN_INTERVAL <= args.interval <= 604800:
            raise ValueError("Choose an interval between 300 and 604800 seconds.")
        targets = checked_targets(read(args.config))
        with open_store(args.database) as db:
            tick(db, targets, args.interval)
            while args.interval is not None:
                time.sleep(args.interval)
                tick(db, targets, args.interval)
    except KeyboardInterrupt:
        return
    except (OSError, KeyError, TypeError, ValueError, sqlite3.Error) as exc:
        parser.exit(1, f"Monitoring stopped. {exc}\n")


if __name__ == "__main__":
    main()
