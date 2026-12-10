"""Check two completed blinded dossiers, then list disagreements for adjudication."""
import argparse
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ALLOWED_CLAIMS = {"Supported", "Unsupported", "Clarification needed"}

def signatures():
    return {key: hashlib.sha256((HERE / file).read_bytes()).hexdigest()
            for key, file in (("caseSetSHA256", "cases.json"), ("wordingSetSHA256", "paraphrase_cases.json"))}

def load(path, expected, cases):
    dossier = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(dossier, dict) or any(dossier.get(k) != v for k, v in expected.items()):
        raise ValueError("Reviewer reports must match the frozen evaluation sets.")
    reviewer = dossier.get("reviewer", "")
    if not isinstance(reviewer, str) or not reviewer.strip():
        raise ValueError("Enter a reviewer identifier in each dossier.")
    output = {}
    for panel, items in cases.items():
        rows = dossier.get(panel)
        if not isinstance(rows, list) or len(rows) != len(items):
            raise ValueError(f"Complete every {panel} entry.")
        output[panel] = {}
        field = "referenceVerdict" if panel == "claims" else "lostSupport"
        for row in rows:
            if not isinstance(row, dict) or row.get("id") not in items or row["id"] in output[panel]:
                raise ValueError("A reviewer entry has a missing, invalid or duplicate ID.")
            original = items[row["id"]]
            if any(row.get(key) != value for key, value in original.items()):
                raise ValueError(f"Original wording or evidence was changed for {row['id']}.")
            value, reason = row.get(field), row.get("rationale")
            valid = isinstance(value, str) and value in ALLOWED_CLAIMS if panel == "claims" else type(value) is bool
            if not valid or not isinstance(reason, str) or not reason.strip():
                raise ValueError(f"Missing label or rationale for {row['id']}.")
            output[panel][row["id"]] = {"decision": value, "rationale": reason.strip()}
    return reviewer.strip(), output

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    frozen = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
    wording = json.loads((HERE / "paraphrase_cases.json").read_text(encoding="utf-8"))
    reports = {row["id"]: row["report"] for row in frozen["reports"]}
    ids = {
        "claims": {row["id"]: {"text": row["claim"], "evidence": reports[row["report"]]}
                   for row in frozen["claims"] + wording},
        "transitions": {row["id"]: {"text": row["claim"], "before": reports[row["before"]],
                                     "after": reports[row["after"]]}
                        for row in frozen["transitions"]},
    }
    try:
        expected = signatures()
        a_name, first = load(args.first, expected, ids)
        b_name, second = load(args.second, expected, ids)
        if a_name.casefold() == b_name.casefold():
            raise ValueError("Use distinct independent reviewer identifiers.")
        report = {**expected, "reviewers": [a_name, b_name], "adjudicationStatus": "Pending", "panels": {}}
        for panel, cases in ids.items():
            conflicts = [
                {"id": uid, "first": first[panel][uid], "second": second[panel][uid], "finalDecision": None}
                for uid in sorted(cases) if first[panel][uid]["decision"] != second[panel][uid]["decision"]
            ]
            report["panels"][panel] = {"total": len(cases), "agreements": len(cases) - len(conflicts),
                                      "disagreements": conflicts}
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
    except (OSError, TypeError, ValueError) as exc:
        parser.exit(1, f"Review comparison failed. {exc}\n")

if __name__ == "__main__":
    main()
