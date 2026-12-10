"""Explain claim wording locally and optionally request a grounded GPT rewrite."""
import functools
import json
import os
import re
import threading
import urllib.request
from urllib.error import URLError

from claims import auth_kind, key_kind, observations

ENDPOINT = "https://api.openai.com/v1/responses"
MODEL = "gpt-5-mini"
GPT_REQUEST = threading.BoundedSemaphore(1)
SCOPE = "The statement covers only the tested connection profiles and assessment time. Other clients and internal links need their own evidence."

def explainer_facts(report):
    profiles = []
    for row in observations(report):
        if not row["usable"]:
            continue
        key = key_kind(row["group"])
        auth = auth_kind(row["signature"])
        if key != "unknown" or auth != "unknown":
            profiles.append({**row, "keyType": key, "authType": auth})
    return profiles

def local_explanation(report):
    rows = explainer_facts(report)
    if not rows:
        return None
    profiles = []
    for row in rows:
        key = {
            "hybrid": "The connection combined conventional and post-quantum methods to set up its encryption keys.",
            "pq": "The connection used a post-quantum method to set up its encryption keys.",
            "classical": "The connection used a conventional method to set up its encryption keys. A sufficiently capable future quantum computer could threaten the confidentiality of recorded traffic.",
            "unknown": "The assessment could not identify how the encryption keys were set up.",
        }[row["keyType"]]
        if row["keyType"] == "classical" and re.search(r"prime256v1|secp256r1|\bp-256\b", row["group"], re.I):
            key = "The connection used an elliptic curve called P-256 to set up its encryption keys. A sufficiently capable future quantum computer could threaten the confidentiality of recorded traffic."
        auth = {
            "rsa": "The server used an RSA signature to show its identity. RSA authentication remains a separate post-quantum migration concern.",
            "classical": "The server used a conventional digital signature to show its identity.",
            "pq": "The server used a post-quantum digital signature to show its identity.",
            "unknown": "The assessment could not identify which signature the server used to show its identity.",
        }[row["authType"]]
        profiles.append({"profile": row["profile"], "key": key, "auth": auth})
    return {
        "summary": "Key exchange sets up encryption for the connection. Server authentication helps the client verify which server it reached.",
        "profiles": profiles, "scope": SCOPE, "gptAvailable": bool(os.getenv("OPENAI_API_KEY")) and report["kind"] != "Example",
    }

@functools.lru_cache(maxsize=64)
def request_gpt(facts_json):
    """Send only fixed evidence categories, without report identifiers or user text."""
    key = os.getenv("OPENAI_API_KEY")
    if not key:
        raise ValueError("GPT is unavailable.")
    payload = {
        "model": MODEL,
        "store": False,
        "reasoning": {"effort": "minimal"},
        "instructions": (
            "Explain the supplied HTTPS assessment categories in two or three short plain-English sentences. "
            "Key exchange sets up encryption and authentication verifies server identity. Explain them separately. "
            "When profiles differ, preserve that distinction, and describe only the tested profiles. "
            "A future threat to classical cryptography does not imply present compromise. "
            "Do not infer a hostname, certificate details, internal traffic, attack, or recommendation. "
            "Do not use headings, markup, or an overall verdict. Unknown means unverified."
        ),
        "input": facts_json,
        "max_output_tokens": 350,
        "text": {"format": {"type": "json_schema", "name": "assessment_explanation", "strict": True,
                            "schema": {"type": "object", "properties": {"explanation": {"type": "string"}},
                                       "required": ["explanation"], "additionalProperties": False}}},
    }
    request = urllib.request.Request(ENDPOINT, json.dumps(payload).encode(),
                                     {"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=12) as response:
        data = json.load(response)
    if data.get("status") != "completed":
        raise ValueError("Incomplete GPT response.")
    for item in data.get("output", []):
        if item.get("type") != "message":
            continue
        for content in item.get("content", []):
            if content.get("type") != "output_text":
                continue
            text = json.loads(content["text"]).get("explanation")
            if isinstance(text, str) and 1 <= len(text.strip()) <= 1000:
                return text.strip()
    raise ValueError("No usable GPT explanation.")

def gpt_explanation(report):
    if report["kind"] != "HTTPS" or not os.getenv("OPENAI_API_KEY"):
        return None
    evidence = explainer_facts(report)
    if not evidence or not GPT_REQUEST.acquire(blocking=False):
        return None
    try:
        facts = [{"test": i, "key_exchange": row["keyType"], "server_authentication": row["authType"]}
                 for i, row in enumerate(evidence, 1)]
        return request_gpt(json.dumps(facts, sort_keys=True))
    except (URLError, TimeoutError, OSError, ValueError, TypeError, KeyError, AttributeError):
        return None
    finally:
        GPT_REQUEST.release()
