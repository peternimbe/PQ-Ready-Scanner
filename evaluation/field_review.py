"""Freeze field evidence, blind reviewers, and score only after adjudication."""
import argparse
import hashlib
import json
import random
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from claims import MODES, SUPPORTED, CLARIFY, VERDICT_VERSION, changes_since, evaluate, key_kind, observations
from compare_reviews import ALLOWED_CLAIMS, load
from scanner import TLS_KINDS


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def save(path, data):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, ensure_ascii=False, indent=2, allow_nan=False)
        stream.write("\n")


def known_text(value, limit):
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError(f"Enter nonempty text of at most {limit} characters.")
    return value.strip()


def examiner_report(report, alias):
    if not isinstance(report, dict) or report.get("kind") not in TLS_KINDS:
        raise ValueError("Supply a saved live TLS assessment for each case.")
    source_rows = report["profiles"]
    if not 1 <= len(source_rows) <= 20:
        raise ValueError("The assessment must contain 1–20 TLS observations.")
    profiles = []
    for row in source_rows:
        profiles.append({key: known_text(row.get(key, "Unknown"), 250)
                         for key in ("name", "status", "trust", "group", "authentication")})
    if len({row["name"] for row in profiles}) != len(profiles):
        raise ValueError("TLS observation names must be distinct.")
    when = datetime.fromisoformat(report["created"])
    if when.tzinfo is None:
        raise ValueError("Evidence times must include a time zone.")
    return dict(id="blinded", asset=alias, kind=report["kind"], created=when.isoformat(), profiles=profiles)


def engine_digest():
    root = Path(__file__).resolve().parents[1]
    digest = hashlib.sha256()
    for file in ("claims.py", "claim_models.py", "evaluation/field_review.py"):
        digest.update((root / file).read_bytes())
    return digest.hexdigest()


def template(output):
    save(output, {
        "claims": [{"id": "F01", "claim": "The portal uses post-quantum server authentication.",
                    "report": "new-assessment-export.json"}],
        "transitions": [{"id": "T01", "claim": "The portal uses hybrid key exchange.",
                         "before": "before-export.json", "after": "after-export.json"}],
    })


def freeze(source, output):
    original = read(source)
    cases = {"claims": {}, "transitions": {}}
    files = {}
    aliases = {}

    def report(name):
        path = (source.parent / known_text(name, 400)).resolve()
        if path not in files:
            raw = read(path)
            identity = (raw["kind"], raw["asset"])
            alias = aliases.setdefault(identity, f"Endpoint {len(aliases) + 1}")
            files[path] = examiner_report(raw, alias)
        return files[path]

    for panel in cases:
        entries = original.get(panel, [])
        if not isinstance(entries, list) or len(entries) > 2000:
            raise ValueError("Limit each panel to 2000 cases.")
        for row in entries:
            uid = known_text(row["id"], 100)
            if uid in cases[panel]:
                raise ValueError("Case IDs must be unique within each panel.")
            text = known_text(row["claim"], 2400)
            if panel == "claims":
                cases[panel][uid] = {"text": text, "evidence": report(row["report"])}
            else:
                before, after = report(row["before"]), report(row["after"])
                if before["asset"] != after["asset"] or datetime.fromisoformat(before["created"]) >= datetime.fromisoformat(after["created"]):
                    raise ValueError("Transitions need ordered observations of the same endpoint and transport.")
                cases[panel][uid] = {"text": text, "before": before, "after": after}
    if not cases["claims"]:
        raise ValueError("Freeze at least one claim.")
    save(output, {"version": 2, "engineSHA256": engine_digest(), "panels": cases})


def frozen(path):
    data = read(path)
    if data.get("version") not in (1, 2):
        raise ValueError("Use a field evidence set created by the freeze command.")
    return {"fieldSetSHA256": hashlib.sha256(path.read_bytes()).hexdigest()}, data["panels"]


def review(path, output, seed):
    digest, panels = frozen(path)
    dossier = dict(digest, reviewer="", instructions=[
        "Assign Supported, Unsupported, or Clarification needed to each complete claim.",
        "For transitions, mark true if previously supported wording lost support.",
        "Use only the supplied evidence. Explain each decision independently.",
    ])
    rng = random.Random(seed)
    for panel, cases in panels.items():
        field = {"referenceVerdict": ""} if panel == "claims" else {"lostSupport": None}
        dossier[panel] = [dict(item, id=uid, rationale="", **field) for uid, item in cases.items()]
        rng.shuffle(dossier[panel])
    save(output, dossier)


def compare(path, first_path, second_path, output):
    reference, _, reviewers, first, second = reviews(path, first_path, second_path)
    report = dict(reference, reviewers=reviewers, adjudicator="", claims=[], transitions=[])
    for panel in ("claims", "transitions"):
        for uid, label in first[panel].items():
            other = second[panel][uid]
            if label["decision"] != other["decision"]:
                report[panel].append(dict(id=uid, first=label, second=other, decision=None, rationale=""))
    save(output, report)


def reviews(path, a_path, b_path):
    digest, cases = frozen(path)
    a, first = load(a_path, digest, cases)
    b, second = load(b_path, digest, cases)
    if a.casefold() == b.casefold():
        raise ValueError("Use distinct reviewer identifiers.")
    digest["firstReviewSHA256"] = hashlib.sha256(a_path.read_bytes()).hexdigest()
    digest["secondReviewSHA256"] = hashlib.sha256(b_path.read_bytes()).hexdigest()
    return digest, cases, [a, b], first, second


def finalized(digest, reviewers, first, second, adjudication):
    if (any(adjudication.get(key) != value for key, value in digest.items())
            or adjudication.get("reviewers") != reviewers):
        raise ValueError("Use the adjudication file for this frozen set and reviewer pair.")
    output = {}
    agreement = {}
    for panel in ("claims", "transitions"):
        conflicting = {uid for uid, value in first[panel].items() if value["decision"] != second[panel][uid]["decision"]}
        rows = adjudication.get(panel, [])
        by_id = {row["id"]: row for row in rows}
        if set(by_id) != conflicting or len(rows) != len(by_id):
            raise ValueError("Adjudicate every disagreement exactly once.")
        if conflicting:
            reviewer = known_text(adjudication.get("adjudicator"), 120)
            if reviewer.casefold() in {person.casefold() for person in reviewers}:
                raise ValueError("Use a distinct adjudicator to resolve disagreements.")
        labels = {uid: item["decision"] for uid, item in first[panel].items()}
        for uid, row in by_id.items():
            decision = row.get("decision")
            valid = ((isinstance(decision, str) and decision in ALLOWED_CLAIMS) if panel == "claims"
                     else type(decision) is bool)
            if not valid:
                raise ValueError(f"Enter a valid final decision for {uid}.")
            known_text(row.get("rationale"), 4000)
            labels[uid] = decision
        output[panel] = labels
        agreement[panel] = {"agreed": len(labels) - len(conflicting), "total": len(labels)}
    return output, agreement


def metrics(expected, endorsed, clarifications):
    tp = sum(a and b for a, b in zip(expected, endorsed))
    fp = sum(not a and b for a, b in zip(expected, endorsed))
    return {"falseEndorsement": [fp, len(expected) - sum(expected)],
            "precision": [tp, tp + fp], "recall": [tp, sum(expected)],
            "clarification": [clarifications, len(expected)]}


def baseline(report):
    return any(row["usable"] and key_kind(row["group"]) == "hybrid" for row in observations(report))


def score(path, a, b, judgement, output):
    digest, cases, reviewers, first, second = reviews(path, a, b)
    pinned = read(path).get("engineSHA256")
    if pinned is not None and pinned != engine_digest():
        raise ValueError("Score with the same QAnanse release that froze the evaluation engine.")
    final, agreement = finalized(digest, reviewers, first, second, read(judgement))
    result = dict(digest, reviewers=reviewers, verdictVersion=VERDICT_VERSION, engineSHA256=engine_digest(), agreement=agreement,
                  method="Frozen field evidence scored against supplied reviewer judgments", modes={})
    expected = [label == SUPPORTED for label in final["claims"].values()]
    for mode in (*MODES, "hybrid-baseline"):
        endorsed, clarifications, losses = [], 0, []
        for uid in final["claims"]:
            row = cases["claims"][uid]
            if mode == "hybrid-baseline":
                endorsed.append(baseline(row["evidence"]))
                continue
            verdict = evaluate(row["text"], row["evidence"], mode)
            endorsed.append(verdict["status"] == SUPPORTED)
            clarifications += any(clause["status"] == CLARIFY for clause in verdict["clauses"])
        for uid in final["transitions"]:
            row = cases["transitions"][uid]
            if mode == "hybrid-baseline":
                loses = baseline(row["before"]) and not baseline(row["after"])
            else:
                before = evaluate(row["text"], row["before"], mode)
                after = evaluate(row["text"], row["after"], mode)
                loses = any(change["lostSupport"] for change in changes_since(before, after))
            losses.append(loses)
        missed = list(final["transitions"].values())
        result["modes"][mode] = {
            **metrics(expected, endorsed, clarifications),
            "lossDetection": [sum(a and b for a, b in zip(missed, losses)), sum(missed)],
            "falseLossAlerts": [sum(not a and b for a, b in zip(missed, losses)), len(missed) - sum(missed)],
        }
    save(output, result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="phase", required=True)
    for name, args in {"template": ("output",), "freeze": ("manifest", "output"), "review": ("frozen", "output"),
                       "compare": ("frozen", "first", "second", "output"),
                       "score": ("frozen", "first", "second", "adjudication", "output")}.items():
        phase = sub.add_parser(name)
        for arg in args:
            phase.add_argument(arg, type=Path)
        if name == "review":
            phase.add_argument("--seed", required=True)
    args = parser.parse_args()
    stages = {"template": template, "freeze": freeze, "review": review, "compare": compare, "score": score}
    values = vars(args)
    try:
        stages[values.pop("phase")](*values.values())
    except (OSError, KeyError, TypeError, ValueError, AttributeError) as exc:
        parser.exit(1, f"Field review failed: {exc}\n")


if __name__ == "__main__":
    main()
