"""Sign an operator-controlled local evidence file for QAnanse."""
import argparse
import base64
import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from collector_proof import ID, canonical

def sign_evidence(evidence, collector, report_id, key):
    if not ID.fullmatch(collector) or not 1 <= len(report_id) <= 64:
        raise ValueError("Supply a collector ID and an assessment ID.")
    if not isinstance(evidence, dict) or set(evidence) - {"links", "clients", "fallback"}:
        raise ValueError("Use the collector evidence JSON fields.")
    envelope = dict(purpose="qananse-deployment-v1", reportId=report_id,
                    collectorId=collector, evidence=evidence)
    with TemporaryDirectory() as folder:
        payload = Path(folder) / "payload"
        payload.write_bytes(canonical(envelope))
        result = subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(key.resolve()),
                                 "-in", str(payload)], capture_output=True, timeout=10)
    if result.returncode or len(result.stdout) != 64:
        raise ValueError("Signing failed. Check that the local key is usable by OpenSSL as an Ed25519 key.")
    envelope["signature"] = base64.b64encode(result.stdout).decode("ascii")
    return envelope


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collector", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--key", type=Path, required=True, help="Existing Ed25519 private key on the collector")
    parser.add_argument("evidence", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        if args.evidence.stat().st_size > 900_000:
            raise ValueError("Use an evidence file smaller than 900 KB.")
        evidence = json.loads(args.evidence.read_text(encoding="utf-8"))
        envelope = sign_evidence(evidence, args.collector, args.report, args.key)
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(envelope, stream, ensure_ascii=False)
            stream.write("\n")
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        parser.exit(1, f"Could not create signed evidence. {exc}\n")

if __name__ == "__main__":
    main()
