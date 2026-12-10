"""Verify deployment records signed by registered local Ed25519 collectors."""
import base64
import binascii
import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

ID = re.compile(r"[A-Za-z0-9_.-]{1,80}")
ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def registry():
    location = os.environ.get("QANANSE_COLLECTOR_KEYS")
    if not location:
        return {}
    try:
        path = Path(location)
        if path.stat().st_size > 64_000:
            return {}
        keys = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(keys, dict):
            return {}
        output = {}
        for name, pem in keys.items():
            if not ID.fullmatch(name) or not isinstance(pem, str):
                return {}
            match = re.fullmatch(r"-----BEGIN PUBLIC KEY-----\s+([A-Za-z0-9+/=\s]+?)-----END PUBLIC KEY-----\s*", pem)
            if not match:
                return {}
            der = base64.b64decode("".join(match[1].split()), validate=True)
            if not der.startswith(ED25519_SPKI) or len(der) != len(ED25519_SPKI) + 32:
                return {}
            output[name] = (pem, hashlib.sha256(der).hexdigest())
        return output
    except (OSError, ValueError, TypeError, binascii.Error):
        return {}


def verified_collector(envelope, report_id):
    if not isinstance(envelope, dict) or set(envelope) != {"purpose", "reportId", "collectorId", "evidence", "signature"}:
        raise ValueError("Invalid signed collector envelope.")
    collector = envelope.get("collectorId")
    if envelope["purpose"] != "qananse-deployment-v1" or envelope["reportId"] != report_id or not isinstance(collector, str):
        raise ValueError("The signed evidence must name this HTTPS report.")
    configured = registry().get(collector)
    if not configured:
        raise ValueError("The collector key is not registered.")
    try:
        signature = base64.b64decode(envelope["signature"], validate=True)
    except (ValueError, TypeError, binascii.Error):
        raise ValueError("Invalid collector signature encoding.") from None
    if len(signature) != 64:
        raise ValueError("Invalid Ed25519 signature length.")
    openssl = shutil.which("openssl")
    if not openssl:
        raise ValueError("OpenSSL is required to verify collector signatures.")
    with TemporaryDirectory() as folder:
        path = Path(folder)
        public, message, sig = (path / name for name in ("public.pem", "message", "signature"))
        public.write_text(configured[0] + "\n", encoding="ascii")
        message.write_bytes(canonical({k: v for k, v in envelope.items() if k != "signature"}))
        sig.write_bytes(signature)
        result = subprocess.run([openssl, "pkeyutl", "-verify", "-pubin", "-inkey", str(public), "-rawin",
                                 "-in", str(message), "-sigfile", str(sig)],
                                capture_output=True, timeout=5)
    if result.returncode:
        raise ValueError("Collector signature verification failed.")
    return envelope["evidence"], {"collectorId": collector, "keySHA256": configured[1]}


def trusted_proof(proof, keys):
    configured = keys.get(proof.get("collectorId"))
    return bool(configured and configured[1] == proof.get("keySHA256"))
