"""Score the shipped claim checker on authored cases and optional loopback measurements."""
import argparse
import hashlib
import json
import platform
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from claims import CLARIFY, SUPPORTED, changes_since, evaluate
from loopback import loopback_reports

HYBRID_GROUPS = {"x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024"}

def baseline_ready(report):
    return any(row["status"] == "Negotiated"
               and row.get("trust", "").split(maxsplit=1)[:1] == ["0"]
               and row.get("group", "").split(",", 1)[0].strip().casefold() in HYBRID_GROUPS
               for row in report["profiles"])

def rates(predictions, field):
    eligible = sum(row["label"] != SUPPORTED for row in predictions)
    endorsed = sum(row[field] for row in predictions)
    positives = len(predictions) - eligible
    false = sum(row[field] and row["label"] != SUPPORTED for row in predictions)
    return {"false_endorsements": false, "not_endorsable": eligible, "endorsements": endorsed,
            "supported_reference": positives, "supported_endorsed": endorsed - false}

def alert_metrics(rows, field):
    return {"true_alerts": sum(row[field] and row["lostSupport"] for row in rows),
            "false_alerts": sum(row[field] and not row["lostSupport"] for row in rows),
            "missed_losses": sum(not row[field] and row["lostSupport"] for row in rows),
            "correct_nonalerts": sum(not row[field] and not row["lostSupport"] for row in rows)}

def score(data, mode="rules"):
    reports = {case["id"]: case["report"] for case in data["reports"]}
    predictions = []
    for case in data["claims"]:
        result = evaluate(case["claim"], reports[case["report"]], mode)
        predictions.append({**case, "verdict": result["status"],
                            "checkerEndorsed": result["status"] == SUPPORTED,
                            "interpretations": [c["interpretation"] for c in result["clauses"]],
                            "baselineEndorsed": baseline_ready(reports[case["report"]]),
                            "requestedClarification": any(c["status"] == CLARIFY for c in result["clauses"])})
    transitions = []
    for case in data["transitions"]:
        before, after = reports[case["before"]], reports[case["after"]]
        first, second = evaluate(case["claim"], before, mode), evaluate(case["claim"], after, mode)
        transitions.append({**case, "beforeVerdict": first["status"], "afterVerdict": second["status"],
                            "checkerAlert": any(c["lostSupport"] for c in changes_since(first, second)),
                            "baselineAlert": baseline_ready(before) and not baseline_ready(after)})
    return {"claim_count": len(predictions), "transition_count": len(transitions),
            "reference_counts": dict(Counter(row["label"] for row in predictions)),
            "checker": rates(predictions, "checkerEndorsed"), "baseline": rates(predictions, "baselineEndorsed"),
            "clarification_count": sum(row["requestedClarification"] for row in predictions),
            "baseline_clarification_count": 0,
            "clarification_supported": sum(row["requestedClarification"] and row["label"] == SUPPORTED for row in predictions),
            "clarification_reference": sum(row["requestedClarification"] and row["label"] == "Clarification needed" for row in predictions),
            "checker_alerts": alert_metrics(transitions, "checkerAlert"),
            "baseline_alerts": alert_metrics(transitions, "baselineAlert"),
            "predictions": predictions, "transitions": transitions}

def profile_signature(profile):
    if profile.get("status") != "Negotiated":
        # OpenSSL can print a zero verification code even if no handshake completed.
        return (profile.get("name"), False)
    trust = profile.get("trust", "").split(maxsplit=1)[:1] == ["0"]
    return (profile.get("name"), True, trust,
            profile.get("group", "").split(",", 1)[0].strip().casefold(),
            profile.get("authentication", "Unknown").strip().casefold())

def fraction(numerator, denominator):
    return f"{numerator}/{denominator} ({100 * numerator / denominator:.1f}%)" if denominator else "N/A"

def summary(report):
    c, b = report["checker"], report["baseline"]
    def metrics(values):
        return [fraction(values["false_endorsements"], values["not_endorsable"]),
                fraction(values["false_endorsements"], values["endorsements"]),
                fraction(values["supported_endorsed"], values["supported_reference"])]
    cm, bm = metrics(c), metrics(b)
    out = [
        "# QAnanse Claim Checker evaluation", "",
        f"**Scope** · {report['claim_count']} claims and {report['transition_count']} transitions across {report['report_count']} controlled TLS evidence cases.",
        "A transition models two assessments of the same service before and after a configuration or evidence change.", "",
        f"**Label provenance** · {report['label_provenance']}", "",
        "| Claim-level metric | QAnanse | Hybrid-only baseline |",
        "|---|---:|---:|",
        f"| False endorsement rate among non-endorsable claims (primary) | {cm[0]} | {bm[0]} |",
        f"| Fraction of endorsements that were wrong | {cm[1]} | {bm[1]} |",
        f"| Supported reference claims endorsed | {cm[2]} | {bm[2]} |",
        f"| Claims for which clarification was requested | {fraction(report['clarification_count'], report['claim_count'])} | {fraction(0, report['claim_count'])} |",
        "",
        f"QAnanse requested clarification on {report['clarification_reference']} of {report['reference_counts'].get('Clarification needed', 0)} ambiguous reference claims and on {report['clarification_supported']} supported reference claims.",
        "A non-endorsable claim includes both unsupported and ambiguous reference labels. An endorsement requires the checker’s overall verdict to be Supported.",
        "The baseline endorses any claim for a report with a verified hybrid handshake. It does not inspect the wording.", "",
        "| Lost-support detection | QAnanse | Hybrid-only baseline |", "|---|---:|---:|",
    ]
    for key,label in (("true_alerts","Correct alerts"),("false_alerts","False alerts"),
                      ("missed_losses","Missed losses"),("correct_nonalerts","Correct non-alerts")):
        out.append(f"| {label} | {report['checker_alerts'][key]} | {report['baseline_alerts'][key]} |")
    out += ["", "A QAnanse alert fires if any previously supported clause changes to a different verdict. The baseline alerts when its endpoint-level ready flag changes to false.", "",
            "## Failure analysis", ""]
    for row in report["predictions"]:
        if row["checkerEndorsed"] and row["label"] != SUPPORTED:
            out.append(f"- **False endorsement {row['id']}** · {row['claim']} {row['rationale']}")
    for row in report["transitions"]:
        if row["checkerAlert"] != row["lostSupport"]:
            out.append(f"- **{'Missed loss' if row['lostSupport'] else 'False alert'} {row['id']}** · {row['claim']} {row['rationale']}")
    out += ["", "## Live loopback cross-check", ""]
    if report["loopback"]:
        out += [f"Runtime · {report['loopback']['version']}", "",
                "| Controlled configuration | Profiles matching fixture |", "|---|---:|"]
        for row in report["loopback"]["cases"]:
            out.append(f"| {row['id']} | {row['matched']}/{row['profile_count']} |")
        subset = report["loopback"]["scored_subset"]
        live_c, live_b = subset["checker"], subset["baseline"]
        out += ["", "Matches compare profile names and handshake completion, plus the group, signature, and binary trust result for completed handshakes.",
                f"The raw loopback observations were also scored on the matching subset of {subset['claim_count']} claims and {subset['transition_count']} transitions. False endorsements were {fraction(live_c['false_endorsements'], live_c['not_endorsable'])} for QAnanse and {fraction(live_b['false_endorsements'], live_b['not_endorsable'])} for the baseline.",
                "The primary scoring uses fixed fixtures for replayability and includes configurations outside the live matrix."]
    else:
        out.append("Skipped for this replay. The primary results were scored from the bundled fixtures.")
    out += ["", "## Interpretation", "",
            "This is a focused engineering evaluation. The cases are purposively selected, some share an evidence fixture, and the scores do not estimate real-world error rates. Independent expert review and a separately authored claim set are needed for research validation.",
            "The Ghana benchmark remains a synthetic demonstration. The optional GPT explainer was excluded from scoring and its live API behavior remains unverified.", ""]
    return "\n".join(out)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixtures-only", action="store_true", help="Replay the fixed dataset without opening TLS connections")
    parser.add_argument("--output", type=Path, default=HERE, help="Directory for results.json and RESULTS.md")
    args = parser.parse_args()
    dataset = (HERE / "cases.json").read_bytes()
    data = json.loads(dataset)
    report = score(data)
    report.update(report_count=len(data["reports"]), label_provenance=data["labelProvenance"],
                  dataset_sha256=hashlib.sha256(dataset).hexdigest(),
                  checker_sha256=hashlib.sha256((HERE.parent / "claims.py").read_bytes()).hexdigest(),
                  python=platform.python_version(), loopback=None)
    if not args.fixtures_only:
        version, profiles = loopback_reports()
        live = []
        for case in data["reports"]:
            if case["loopbackCase"]:
                measured = profiles[case["loopbackCase"]]
                expected = case["report"]["profiles"]
                matches = [i < len(measured) and profile_signature(profile) == profile_signature(measured[i])
                           for i, profile in enumerate(expected)]
                live.append({"id": case["id"], "matched": sum(matches), "profile_count": len(expected),
                             "profile_matches": matches, "observed": [
                                 {key: p.get(key) for key in ("name", "group", "authentication", "trust", "status")}
                                 for p in measured]})
        measured_reports = [case for case in data["reports"] if case["loopbackCase"]]
        measured_ids = {case["id"] for case in measured_reports}
        measured_data = {
            "reports": [{**case, "report": {**case["report"], "profiles": profiles[case["loopbackCase"]]}}
                        for case in measured_reports],
            "claims": [case for case in data["claims"] if case["report"] in measured_ids],
            "transitions": [case for case in data["transitions"]
                            if case["before"] in measured_ids and case["after"] in measured_ids],
        }
        report["loopback"] = {"version": version, "cases": live, "scored_subset": score(measured_data)}
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "results.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    text = summary(report)
    (args.output / "RESULTS.md").write_text(text, encoding="utf-8")
    print(text)

if __name__ == "__main__":
    main()
