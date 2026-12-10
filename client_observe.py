"""Observe one authorized HTTPS connection and export a scoped client evidence record."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import uuid
from urllib.parse import urlsplit

from evidence_envelope import sign_evidence
from scanner import endpoint, scan_tls
from tls_policy import evaluate_tls_policy

SIGNATURES = {
    0x0401: "rsa_pkcs1_sha256", 0x0501: "rsa_pkcs1_sha384", 0x0601: "rsa_pkcs1_sha512",
    0x0403: "ecdsa_secp256r1_sha256", 0x0503: "ecdsa_secp384r1_sha384", 0x0603: "ecdsa_secp521r1_sha512",
    0x0804: "rsa_pss_rsae_sha256", 0x0805: "rsa_pss_rsae_sha384", 0x0806: "rsa_pss_rsae_sha512",
    0x0807: "ed25519", 0x0808: "ed448", 0x0809: "rsa_pss_pss_sha256",
    0x080A: "rsa_pss_pss_sha384", 0x080B: "rsa_pss_pss_sha512",
    0x0904: "mldsa44", 0x0905: "mldsa65", 0x0906: "mldsa87",
}


def navigation(url):
    parsed = urlsplit(url)
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("Use an authorized HTTPS origin without a path, query or fragment.")
    return endpoint(url)[0]


def browser_values(response, asset):
    try:
        match = navigation(response["url"]) == asset
    except (KeyError, ValueError):
        match = False
    if not match or any(response.get(flag) for flag in ("fromDiskCache", "fromServiceWorker", "fromPrefetchCache")):
        return "", "", "unknown"
    data = response.get("securityDetails") or {}
    group = data.get("keyExchangeGroup") or ""
    if not isinstance(group, str) or len(group) > 120:
        group = ""
    scheme = data.get("serverSignatureAlgorithm")
    signature = SIGNATURES.get(scheme, "") if type(scheme) is int else ""
    state = response.get("securityState")
    verified = "verified" if state == "secure" and data.get("protocol") in ("TLS 1.2", "TLS 1.3") else (
        "failed" if state in ("insecure", "broken") else "unknown")
    return group, signature, verified


def browser_probe(asset, engine, executable):
    try:
        from playwright.sync_api import Error, sync_playwright
    except ImportError as exc:
        raise ValueError("Browser collection requires Playwright and a Chromium-family browser.") from exc
    with sync_playwright() as api:
        options = {"headless": True}
        if executable:
            options["executable_path"] = str(executable)
        elif engine != "chromium":
            options["channel"] = engine
        try:
            browser = api.chromium.launch(**options)
        except Error as exc:
            raise ValueError("Could not start the selected browser. Install it or use the OpenSSL collector.") from exc
        with browser:
            context = browser.new_context(ignore_https_errors=False, service_workers="block")
            page = context.new_page()
            cdp = context.new_cdp_session(page)
            responses = []
            cdp.on("Network.responseReceived", lambda event: responses.append(event) if event.get("type") == "Document" else None)
            cdp.send("Network.enable")
            allowed = False

            def intercept(event):
                nonlocal allowed
                request_id = event["requestId"]
                code = event.get("responseStatusCode")
                response_stage = code is not None or "responseErrorReason" in event
                if response_stage:
                    block = code is not None and 300 <= code < 400
                else:
                    request = event["request"]
                    try:
                        matches = navigation(request["url"]) == asset
                    except ValueError:
                        matches = False
                    block = allowed or not matches or event.get("resourceType") != "Document" or request.get("method") != "GET"
                    if not block:
                        allowed = True
                if block:
                    cdp.send("Fetch.failRequest", {"requestId": request_id, "errorReason": "BlockedByClient"})
                else:
                    cdp.send("Fetch.continueRequest", {"requestId": request_id})

            cdp.on("Fetch.requestPaused", intercept)
            cdp.send("Fetch.enable", {"patterns": [
                {"urlPattern": "*", "requestStage": "Request"},
                {"urlPattern": "*", "resourceType": "Document", "requestStage": "Response"},
            ]})
            failure = "unknown"
            try:
                page.goto(asset + "/", timeout=15000, wait_until="commit")
            except Error as exc:
                if "ERR_CERT_" in str(exc):
                    failure = "failed"
            matches = [browser_values(event["response"], asset) for event in responses]
            if len(matches) != 1:
                return browser.version, ("", "", failure)
            return browser.version, matches[0]


def collect(asset, engine, network, executable=None, assessment=None):
    asset = navigation(asset)
    if engine == "openssl":
        report = scan_tls(asset, False, profiles=None if assessment else ("Default",))
        row = report["profiles"][0]
        values = (row["group"], row["authentication"],
                  "verified" if row["status"] == "Negotiated" and row["trust"].startswith("0 ") else
                  "failed" if row["status"] == "Negotiated" and row["trust"] != "Unknown" else "unknown")
        version = report["client"]
        if assessment:
            report.pop("pathInputs", None)
            report.update(id=str(uuid.uuid4()), created=datetime.now(timezone.utc).isoformat(), networkVantage=network)
            report["tlsPolicy"] = evaluate_tls_policy(report)
            with assessment.open("x", encoding="utf-8") as stream:
                json.dump(report, stream, indent=2)
                stream.write("\n")
    else:
        version, values = browser_probe(asset, engine, executable)
    group, signature, verification = values
    return {"clients": [{"client": engine, "version": version.strip()[:180] or "Unknown", "network": network,
                         "asset": asset, "observedAt": datetime.now(timezone.utc).isoformat(), "group": group,
                         "signature": signature, "verified": verification,
                         "source": ("Local OpenSSL handshake" if engine == "openssl" else "Fresh Chromium-family browser connection")}]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("endpoint")
    parser.add_argument("output", type=Path)
    parser.add_argument("--authorized", required=True, action="store_true")
    parser.add_argument("--network", required=True, help="Name of the network vantage running this command")
    parser.add_argument("--client", default="openssl", choices=("openssl", "chromium", "chrome", "msedge"))
    parser.add_argument("--executable", type=Path, help="Optional local Chromium-family browser executable")
    parser.add_argument("--collector")
    parser.add_argument("--report")
    parser.add_argument("--assessment-export", type=Path, help="Save a full OpenSSL path assessment for review.")
    parser.add_argument("--key", type=Path)
    args = parser.parse_args()
    try:
        network = args.network.strip()
        if not network or len(network) > 180:
            raise ValueError("Name the network vantage, using at most 180 characters.")
        if any((args.collector, args.report, args.key)) and not all((args.collector, args.report, args.key)):
            raise ValueError("Provide --collector, --report and --key together for a signed observation.")
        if args.output.exists():
            raise ValueError("Choose a new output file.")
        if args.assessment_export and (args.client != "openssl" or args.assessment_export.exists()
                                       or args.assessment_export.resolve() == args.output.resolve()):
            raise ValueError("Use a new, separate assessment export path with the OpenSSL client.")
        data = collect(args.endpoint, args.client, network, args.executable, args.assessment_export)
        if args.key:
            data = sign_evidence(data, args.collector, args.report, args.key)
        with args.output.open("x", encoding="utf-8") as output:
            json.dump(data, output, ensure_ascii=False, indent=2)
            output.write("\n")
    except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
        parser.exit(1, f"Observation failed. {exc}\n")


if __name__ == "__main__":
    main()
