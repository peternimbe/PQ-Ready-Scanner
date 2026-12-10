"""Export unlabeled QAnanse evaluation cases for independent review."""
import argparse
import hashlib
import json
import random
from pathlib import Path

HERE = Path(__file__).resolve().parent

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new blinded JSON dossier for one reviewer")
    parser.add_argument("--seed", default="qananse", help="use a different string to vary presentation order")
    args = parser.parse_args()
    data_file = HERE / "cases.json"
    variants_file = HERE / "paraphrase_cases.json"
    source = data_file.read_bytes()
    variants = variants_file.read_bytes()
    data = json.loads(source)
    reports = {row["id"]: row["report"] for row in data["reports"]}
    claims = [{"id": row["id"], "text": row["claim"], "evidence": reports[row["report"]],
               "referenceVerdict": "", "rationale": ""}
              for row in [*data["claims"], *json.loads(variants)]]
    changes = [{"id": row["id"], "text": row["claim"], "before": reports[row["before"]],
                "after": reports[row["after"]], "lostSupport": None, "rationale": ""}
               for row in data["transitions"]]
    order = random.Random(args.seed)
    order.shuffle(claims)
    order.shuffle(changes)
    dossier = {
        "reviewer": "",
        "caseSetSHA256": hashlib.sha256(source).hexdigest(),
        "wordingSetSHA256": hashlib.sha256(variants).hexdigest(),
        "instructions": [
            "Assign each claim Supported, Unsupported or Clarification needed from the supplied evidence.",
            "For each paired assessment, record true if a supported clause loses support, false otherwise.",
            "Explain each decision and return the file to the coordinator for independent adjudication.",
        ],
        "claims": claims,
        "transitions": changes,
    }
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(dossier, stream, ensure_ascii=False, indent=2)
        stream.write("\n")

if __name__ == "__main__":
    main()
