"""Compare claim verdict modes on fixed development and additional wording cases."""
import json
from pathlib import Path

from run import HERE, fraction, score
from claim_models import MODES

def main():
    data = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
    paraphrases = json.loads((HERE / "paraphrase_cases.json").read_text(encoding="utf-8"))
    addition = {**data, "claims": paraphrases, "transitions": []}
    runs = {name: {mode: score(panel, mode) for mode in MODES}
            for name, panel in (("Prior evaluation cases", data), ("Additional wording cases", addition))}
    results = ["# Claim verdict mode comparison", "",
               "Binary accuracy is the fraction of claims correctly endorsed or withheld. A withheld supported claim counts as an error. Unsupported and ambiguous claims both need withholding.",
               "False endorsement is the fraction of non-endorsable claims wrongly marked Supported.",
               "The cases have scenario-based reference labels. They have not been independently reviewed and do not establish field accuracy.",
               "The classifier training examples are in claim_models.py. The prior panel was used during development. The additional wording panel uses separate phrases but shares the same TLS fixtures.", ""]
    for name, panel in runs.items():
        results += [f"## {name}", "",
                    "| Verdict mode | Binary accuracy | False endorsements | Supported claims endorsed | Clarification requested | Lost-support cases caught |",
                    "|---|---:|---:|---:|---:|---:|"]
        for mode, result in panel.items():
            c = result["checker"]
            valid = c["supported_endorsed"] + c["not_endorsable"] - c["false_endorsements"]
            drift = result["checker_alerts"]
            cells = [MODES[mode], fraction(valid, result["claim_count"]),
                     fraction(c["false_endorsements"], c["not_endorsable"]),
                     fraction(c["supported_endorsed"], c["supported_reference"]),
                     fraction(result["clarification_count"], result["claim_count"]),
                     fraction(drift["true_alerts"], drift["true_alerts"] + drift["missed_losses"])]
            results.append("| " + " | ".join(cells) + " |")
        results.append("")
    results += ["Classical ML uses nearest-example matching on TF-IDF word features. Quantum ML uses maximum state fidelity with labeled examples after an exact six-qubit simulation. Both run offline and apply semantic checks before the TLS evidence verdict. Quantum mode uses a simulator and no quantum hardware.",
                "These samples do not establish a quantum performance advantage. The deterministic checker remains the default.", ""]
    contents = "\n".join(results)
    (HERE / "MODE_RESULTS.md").write_text(contents, encoding="utf-8")
    (HERE / "mode_results.json").write_text(json.dumps(runs, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(contents)

if __name__ == "__main__":
    main()
