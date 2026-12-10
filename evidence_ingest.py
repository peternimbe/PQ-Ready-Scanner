"""Import authorized collector snapshots into a local QAnanse workspace."""
import argparse
import json
import sqlite3
import subprocess
from pathlib import Path

from auth import audit
from collector_proof import verified_collector
from deployment_policy import client_identity, timestamp
from tls_coverage import deployment_evidence

LIMIT = 1_000_000

def get_report(db, report_id):
    row = db.execute("SELECT payload FROM reports WHERE id = ?", (report_id,)).fetchone()
    return json.loads(row[0]) if row else None

def ingest(db, report_id, data):
    proof = None
    if isinstance(data, dict) and "purpose" in data:
        data, proof = verified_collector(data, report_id)
    if not isinstance(data, dict) or set(data) - {"links", "clients", "fallback"}:
        raise ValueError("Collector input may contain links, clients, and fallback evidence.")
    db.execute("BEGIN IMMEDIATE")
    report = get_report(db, report_id)
    if not report or report["kind"] != "HTTPS":
        raise ValueError("Choose a saved HTTPS assessment ID.")
    old = report.get("deploymentEvidence", {})
    pending = deployment_evidence(data, lambda value: get_report(db, value), proof)

    links = {(row["name"], row["asset"]): row for row in old.get("links", [])}
    for row in pending["links"]:
        key = (row["name"], row["asset"])
        if old.get("policy") and key not in links:
            raise ValueError("Declare the new link in the deployment scope before importing its evidence.")
        previous = links.get(key)
        newer, earlier = timestamp(row["assessedAt"]), timestamp(previous["assessedAt"]) if previous else None
        if not earlier or (newer and newer >= earlier):
            links[key] = row
    clients = {}
    for row in [*old.get("clients", []), *pending["clients"]]:
        key = client_identity(row)
        earlier = clients.get(key)
        current = timestamp(row["observedAt"])
        previous = timestamp(earlier["observedAt"]) if earlier else None
        if (previous is None or current > previous or
                (current == previous and (row.get("collectorProof") or not earlier.get("collectorProof")))):
            clients[key] = row
    if len(links) > 30 or len(clients) > 100:
        raise ValueError("The merged deployment exceeds 30 links or 100 client combinations.")
    merged = {**old, "links": list(links.values()), "clients": list(clients.values())}
    if "fallback" in data:
        old_decision = timestamp(old.get("fallback", {}).get("decisionEvidence", {}).get("observedAt"))
        new_decision = timestamp(pending["fallback"].get("decisionEvidence", {}).get("observedAt"))
        if not old_decision or (new_decision and new_decision >= old_decision):
            merged["fallback"] = pending["fallback"]
    report["deploymentEvidence"] = merged
    db.execute("UPDATE reports SET payload=? WHERE id=?", (json.dumps(report), report_id))
    audit(db, proof["collectorId"] if proof else "Local collector", "Imported deployment evidence", report["asset"])
    return {"reportId": report_id, "linkedEntries": len(links), "clientCombinations": len(clients)}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--report", required=True, help="existing HTTPS assessment ID")
    parser.add_argument("file", type=Path, help="local JSON produced by an authorized collector")
    args = parser.parse_args()
    try:
        if not args.database.is_file() or args.file.stat().st_size > LIMIT:
            raise ValueError("Use an existing workspace database and an evidence file no larger than 1 MB.")
        data = json.loads(args.file.read_text(encoding="utf-8"))
        with sqlite3.connect(args.database) as db:
            summary = ingest(db, args.report, data)
    except (OSError, ValueError, sqlite3.Error, subprocess.TimeoutExpired) as exc:
        parser.exit(1, f"Import failed. {exc}\n")
    print(json.dumps(summary))

if __name__ == "__main__":
    main()
