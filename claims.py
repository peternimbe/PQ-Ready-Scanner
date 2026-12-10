"""Evaluate a limited vocabulary of post-quantum claims against saved observations."""
import re
from datetime import datetime, timezone

from claim_models import MODES, predict

VERDICT_VERSION = 3
SUPPORTED = "Supported"
CONTRADICTED = "Contradicted"
UNTESTED = "Not tested"
CLARIFY = "Needs clarification"
MIXED = "Mixed evidence"

PQ = r"(?:post[- ]quantum|pqc)"
SAFE = rf"(?:quantum[- ]safe|quantum[- ]resistant|quantum[- ]proof|{PQ}[- ]protected)"
SUBJECT = r"(?:(?:our |the |this )?(?:(?:public |student |university |web )*(?:portal|endpoint|service|site|website|server))|we)"
ACT = r"(?:uses?|supports?|negotiates?|negotiated|has|offers?)"
INTERNAL = r"(?:internal (?:traffic|connections?|links?)|(?:the )?(?:gateway|edge|cdn)[- ]to[- ](?:application|app|origin)(?: (?:link|connection|traffic))?|(?:the )?link between the gateway and (?:the )?(?:application|origin))"
CLIENTS = r"(?:all|every) (?:tested |supported )?clients?(?: connections?)?"
KEY = r"(?:tls )?(?:key exchange|key establishment|key agreement)"
AUTH = r"(?:server (?:authentication|signatures?)|tls (?:server )?authentication)"
POST_KEY = rf"(?:hybrid(?: {PQ})?|{PQ}) {KEY}"
JOINT = rf"(?:{SUBJECT} )?{ACT} (?:both )?hybrid(?: {PQ})? {KEY} and (?:(?:{ACT}) )?{PQ} {AUTH} (?:in|on) (?:the |one |a )?(?:same |single )?(?:trusted )?(?:tls )?handshake"

def parse_claim(text):
    # Require a full-clause match. Unfamiliar wording must never become a positive verdict.
    value = re.sub(r"\s+", " ", text.casefold()).strip().rstrip(".")
    value = value.replace("‑", "-").replace("–", "-").replace("’", "'")
    patterns = [
        (JOINT, "joint"),
        (rf"{SUBJECT} (?:is|are) (?:(?:fully|completely) )?{SAFE}", "whole"),
        (rf"(?:{SUBJECT} )?{ACT} (?:{POST_KEY}|x25519mlkem768)(?: for (?:https|tls))?", "key"),
        (rf"{POST_KEY} (?:is|was) (?:in use|enabled|negotiated|supported)", "key"),
        (rf"(?:{SUBJECT} )?{ACT} (?:rsa|rsa[- ]pss) for {AUTH}", "rsa"),
        (rf"{AUTH} (?:uses?|used) (?:rsa|rsa[- ]pss)", "rsa"),
        (rf"(?:{SUBJECT} )?{ACT} {PQ} {AUTH}", "auth"),
        (rf"{AUTH} (?:uses?|is|was) (?:{PQ}|{SAFE})(?: (?:signatures?|cryptography))?", "auth"),
        (rf"{CLIENTS}(?: (?:use|uses|negotiate|negotiates) {POST_KEY}| (?:is|are) {SAFE}| connect(?:s)? with {PQ} protection)?", "clients"),
        (rf"{INTERNAL}(?: (?:use|uses|negotiate|negotiates) {POST_KEY}| (?:is|are) {SAFE}| (?:is|are) protected with {PQ} cryptography)?", "origin"),
        (rf"{SUBJECT} (?:uses|has) (?:only|exclusively) {POST_KEY}", "clients"),
    ]
    for pattern, topic in patterns:
        if re.fullmatch(pattern, value):
            if topic == "rsa" and re.search(r"\brsa[- ]pss\b", value):
                return "rsa_pss"
            if topic == "key":
                if "x25519mlkem768" in value:
                    return "exact"
                if "hybrid" in value:
                    return "hybrid"
            if topic == "clients" and re.search(rf" (?:is|are) {SAFE}$", value):
                return "whole"
            if topic == "clients" and "tested" in value and re.search(POST_KEY, value):
                return "tested_hybrid" if "hybrid" in value else "tested"
            if topic == "clients" and "hybrid" in value:
                return "clients_hybrid"
            return topic
    return "unrecognized"

def clauses(text):
    cleaned = []
    for sentence in re.split(r"[;\n]+|(?<=[.!?])\s+", text):
        if parse_claim(sentence) == "joint":
            cleaned.append(sentence.strip(" \t\r.!?–•"))
        else:
            cleaned.extend(part.strip(" \t\r.!?–•") for part in re.split(
                r",\s*(?:including\s+)?|\s+and\s+(?=(?:all|every|internal|both|our|the |server |tls |uses? |supports? ))",
                sentence, flags=re.I) if part.strip(" \t\r.!?–•"))
    return cleaned

def key_kind(group):
    group = group.split(",", 1)[0].strip().casefold()
    if re.fullmatch(r"x25519mlkem768|secp256r1mlkem768|secp384r1mlkem1024", group):
        return "hybrid"
    if re.fullmatch(r"ml[-_]?kem[-_]?(?:512|768|1024)", group):
        return "pq"
    if re.fullmatch(r"x25519|x448|(?:sec)?p-?(?:256|384|521)(?:r1)?|prime256v1|ffdhe\d+|(?:ec)?dh[e]?(?:,.*)?", group):
        return "classical"
    return "unknown"

def auth_kind(signature):
    name = signature.strip().casefold()
    if re.fullmatch(r"ml[-_]?dsa[-_]?(?:44|65|87)|slh[-_]?dsa(?:[-_][a-z0-9]+)+", name):
        return "pq"
    if re.fullmatch(r"rsa(?:[-_ ][a-z0-9]+)*", name):
        return "rsa"
    if re.fullmatch(r"ecdsa(?:[-_ ][a-z0-9]+)*|ed25519|ed448|dsa(?:[-_ ][a-z0-9]+)*", name):
        return "classical"
    return "unknown"

def observations(report):
    if report["kind"] == "Example":
        rows = report["observations"]
        group = next((row["algorithm"] for row in rows if row["role"] == "Key establishment" and key_kind(row["algorithm"]) == "hybrid"), "Unknown")
        classical = next((row["algorithm"] for row in rows if row["role"] == "Key establishment" and key_kind(row["algorithm"]) == "classical"), "Unknown")
        sig = next((row["algorithm"] for row in rows if row["role"] == "Authentication"), "Unknown")
        return [
            {"profile": "Illustrative modern client", "group": group, "signature": sig, "usable": True, "verification": "Illustrative"},
            {"profile": "Illustrative legacy client", "group": classical, "signature": "Unknown", "usable": True, "verification": "Illustrative"},
        ]
    return [
        {"profile": profile["name"], "group": profile.get("group", "Unknown"),
         "signature": profile.get("authentication", "Unknown"),
         "usable": profile["status"] == "Negotiated" and bool(re.match(r"^0(?:\s|$)", profile.get("trust", ""))),
         "verification": profile.get("trust", "Unknown") if profile["status"] == "Negotiated" else profile["status"]}
        for profile in report["profiles"]
    ]

def evaluate(text, report, mode="rules"):
    if mode not in MODES:
        raise ValueError("Choose a supported claim verdict mode.")
    parts = clauses(text)
    if not parts:
        raise ValueError("Enter a claim to check.")
    if len(parts) > 20:
        raise ValueError("Check up to 20 clauses at a time.")
    proof = observations(report)
    verified = [row for row in proof if row["usable"]]
    rows = [{**row, "keyType": key_kind(row["group"]), "authType": auth_kind(row["signature"])} for row in verified]
    def verdict(part):
        topic = parse_claim(part)
        source = "Rules"
        if mode != "rules" and topic == "unrecognized":
            prediction = predict(part, mode)
            if prediction:
                topic = prediction
                source = MODES[mode]
            else:
                source = "Abstained"
        status, detail, next_step, evidence = UNTESTED, "", "", []
        positives = []
        if topic == "unrecognized":
            status = CLARIFY
            detail = "This wording is outside the checker’s supported claim patterns."
            next_step = "Use a suggested claim and state the capability you want to check for the selected asset."
        elif topic == "origin":
            detail = "The selected assessment has no verified evidence for the gateway-to-application or other internal link."
            next_step = "Assess that link separately from an authorized vantage point. Record the link, client, and negotiated protection."
        elif topic == "joint":
            positives = [row for row in rows if row["keyType"] == "hybrid" and row["authType"] == "pq"]
            incomplete = not proof or len(rows) != len(proof) or any(
                "unknown" in (row["keyType"], row["authType"]) for row in rows)
            status = SUPPORTED if positives else UNTESTED if incomplete else CONTRADICTED
            detail = ("Both properties were observed in a single trusted handshake." if positives else
                      "No tested trusted handshake established both required properties.")
            evidence = positives or proof
            next_step = "Check the negotiated group and actual server handshake signature on the same connection."
        elif topic in ("whole", "clients", "clients_hybrid", "tested", "tested_hybrid"):
            all_tested = topic in ("tested", "tested_hybrid")
            hybrid_only = topic in ("clients_hybrid", "tested_hybrid")
            expected = {"hybrid"} if hybrid_only else {"hybrid", "pq"}
            negatives = [row for row in rows if row["keyType"] in ({"classical", "pq"} if hybrid_only else {"classical"})
                         or (topic == "whole" and row["authType"] in ("classical", "rsa"))]
            positives = [row for row in rows if row["keyType"] in expected]
            if negatives:
                status, detail, evidence = CONTRADICTED, "At least one tested profile produced a result that conflicts with this claim.", negatives
            elif all_tested and proof and len(positives) == len(proof):
                status, detail, evidence = SUPPORTED, "Every profile in this assessment completed the check with the required key exchange.", positives
            else:
                detail, evidence = "This assessment does not establish the full scope of the claim.", proof
            next_step = ("Check every required client group, server authentication, and any internal links included in the claim."
                         if topic == "whole" else "Test the remaining client groups or repeat any profile whose result was inconclusive.")
        else:
            key = topic in ("key", "hybrid", "exact", "classical_x25519")
            field = "keyType" if key else "authType"
            expected = {"key": {"hybrid", "pq"}, "hybrid": {"hybrid"}, "exact": {"hybrid"},
                        "classical_x25519": {"classical"}, "auth": {"pq"}, "rsa": {"rsa"}, "rsa_pss": {"rsa"}}[topic]
            known = [row for row in rows if row[field] != "unknown"]
            if topic == "rsa_pss":
                known = [row for row in known if row["authType"] != "rsa" or
                         re.match(r"^rsa[-_ ](?:pss|pkcs1)(?:$|[-_ ])", row["signature"], re.I)]

            def matches(row):
                if row[field] not in expected:
                    return False
                group = row["group"].split(",", 1)[0].strip().casefold()
                if topic == "exact":
                    return group == "x25519mlkem768"
                if topic == "classical_x25519":
                    return group == "x25519"
                if topic == "rsa_pss":
                    return bool(re.match(r"^rsa[-_ ]pss(?:$|[-_ ])", row["signature"], re.I))
                return True

            positives = [row for row in known if matches(row)]
            negatives = [row for row in known if row not in positives]
            if positives and negatives:
                existential = source != "Rules" and bool(re.match(r"^at least one tested client\b", part, re.I))
                status = SUPPORTED if key or existential else MIXED
                detail = ("The requested method was observed on at least one tested profile. Results vary by profile."
                          if key or existential else "Different tested profiles used different server authentication methods.")
                evidence = positives + negatives
            elif positives:
                status, detail, evidence = SUPPORTED, "The claim matches the evidence for the listed tested profiles.", positives
            elif negatives and (not key or (len(known) == len(proof) and topic == "key")):
                status, detail, evidence = CONTRADICTED, "The listed tested profiles used a different method.", negatives
            else:
                detail, evidence = "The claimed method was not positively verified for this assessment.", proof
            next_step = ("Check the negotiated key exchange using a client that offers the required method." if key else
                         "Capture the actual server handshake signature with representative clients. A certificate key alone does not establish it.")
        if status == SUPPORTED:
            next_step = "Keep the assessment date and tested profiles attached when sharing this statement."
        return {"clause": part, "topic": topic, "status": status, "detail": detail, "nextStep": next_step, "evidence": evidence, "interpretation": source,
                "supportingProfiles": sorted({row["profile"] for row in positives}) if status == SUPPORTED else []}

    results = [verdict(part) for part in parts]
    summary = next(status for status in (CONTRADICTED, MIXED, CLARIFY, UNTESTED, SUPPORTED)
                   if any(row["status"] == status for row in results))
    key_topics = {"key", "hybrid", "exact", "classical_x25519", "tested", "tested_hybrid"}
    auth_topics = {"auth", "rsa", "rsa_pss"}
    supports = [clause for clause in results if clause["status"] == SUPPORTED]
    joint_scope = [set(clause["supportingProfiles"]) for clause in supports if clause["topic"] in key_topics | auth_topics]
    coverage = None
    if any(clause["topic"] in key_topics for clause in supports) and any(clause["topic"] in auth_topics for clause in supports):
        common = sorted(set.intersection(*joint_scope))
        coverage = {"commonProfiles": common, "status": "Shared handshake" if common else "Split evidence"}
        if not common and summary == SUPPORTED:
            summary = MIXED
    statement = supported_statement(report, rows)
    return {"status": summary, "mode": mode, "verdictVersion": VERDICT_VERSION, "clauses": results, "statement": statement, "sample": report["kind"] == "Example",
            "reportId": report["id"], "asset": report["asset"], "assessedAt": report["created"], "profileCoverage": coverage}

def supported_statement(report, rows):
    assessed = datetime.fromisoformat(report["created"]).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    scope = (f"In this illustrative example for {report['asset']}" if report["kind"] == "Example" else
             f"In the {'HTTPS' if report['kind'] == 'HTTPS' else 'TLS'} assessment of {report['asset']} on {assessed}")
    sentences = []
    for row in rows:
        known = []
        if row["keyType"] != "unknown":
            known.append(f"key exchange {row['group']}")
        if row["authType"] != "unknown":
            known.append(f"server authentication signature {row['signature']}")
        if known:
            sentences.append(f"The {row['profile']} profile used {' and '.join(known)}.")
    if not sentences:
        return ""
    return f"{scope}, the following were recorded for the listed profiles only. " + " ".join(sentences)

def changes_since(baseline, latest):
    # Version changes can merge clauses that previously had separate verdicts.
    previous = {row["clause"].casefold(): row for row in baseline["clauses"]}
    changes = []
    for after in latest["clauses"]:
        before = previous.get(after["clause"].casefold())
        if before and before["status"] != after["status"]:
            changes.append({"clause": before["clause"], "from": before["status"], "to": after["status"],
                            "lostSupport": before["status"] == SUPPORTED and after["status"] != SUPPORTED})
    if baseline.get("status") == SUPPORTED and latest.get("status") != SUPPORTED and not any(row["lostSupport"] for row in changes):
        changes.append({"clause": "Overall claim", "from": SUPPORTED, "to": latest["status"], "lostSupport": True})
    return changes
