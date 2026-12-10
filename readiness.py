"""Scoped Ghana readiness briefs from saved scanner evidence."""
from datetime import datetime, timezone
import ipaddress
import json
import re
import subprocess
import sys
from urllib.parse import urlsplit

from scanner import TLS_TRANSPORTS, endpoint
from claims import key_kind
from finance import DIMENSIONS

VERSION = 1
SECTORS = {
    "education": ("Education & research", "Student portals, identity services and research data"),
    "finance": ("Banking & payments", "Payment APIs, mobile money gateways and service identities"),
    "government": ("Government & public services", "Citizen portals, records and inter-agency integrations"),
    "health": ("Health", "Health records, referrals and diagnostic integrations"),
    "telecom": ("ICT & telecommunications", "Shared gateways, customer identity and partner interfaces"),
    "infrastructure": ("Energy & critical infrastructure", "Operational gateways, vendor access and long-lived records"),
    "general": ("Other Ghana organization", "Critical services, sensitive records and third-party dependencies"),
}
PROTOCOLS = {"https": "Web / HTTPS", "smtp": "Mail / SMTP", "imap": "Mail / IMAP",
             "tls": "Direct TLS", "postgres": "PostgreSQL", "ssh": "SSH", "vpn": "VPN"}
SUPPORTED = set(TLS_TRANSPORTS)


def scanned_dimensions(report, profiles):
    report = report or {}
    result = dict.fromkeys(DIMENSIONS, "Evidence needed")
    codes = {finding.get("code") for finding in report.get("findings", [])}
    hygiene = {"TLS-001", "TLS-002", "TLS-003", "TLS-004", "TLS-005", "TLS-006", "CRY-001"}
    negotiated = {row.get("name") for row in report.get("profiles", []) if row.get("status") == "Negotiated"}
    trusted = [row for row in profiles if row.get("name") in negotiated
               and str(row.get("trust", "")).split()[:1] == ["0"]]
    if hygiene & codes:
        result["hygiene"] = "Needs action"
    elif profiles and len(trusted) == len(profiles):
        result["hygiene"] = "Evidence recorded"
    context = report.get("context", {})
    years = context.get("years")
    groups = [key_kind(row.get("group", "Unknown")) for row in trusted]
    if years is not None and context.get("sensitivity") in {"Confidential", "Restricted"}:
        if years >= 5 and "classical" in groups:
            result["hndl"] = "Needs action"
        elif groups and len(groups) == len(profiles) and all(kind in {"hybrid", "pq"} for kind in groups):
            result["hndl"] = "Evidence recorded"
    paths = report.get("verifiedPaths", {})
    path_verdicts = [paths.get(row.get("name"), {}).get("verdict") for row in profiles]
    if "Fail" in path_verdicts:
        result["trust"] = "Needs action"
    elif path_verdicts and all(verdict == "Pass" for verdict in path_verdicts):
        result["trust"] = "Evidence recorded"
    return result


def domain_name(value):
    if not isinstance(value, str) or len(value) > 254:
        raise ValueError("Enter the organization’s DNS domain.")
    domain = endpoint(value.strip().rstrip("."))[1]
    if not re.fullmatch(r"[^:/?#@\s]+", value.strip()) or "." not in domain:
        raise ValueError("Enter a DNS domain such as example.edu.gh.")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        return domain.lower()
    raise ValueError("Use a DNS domain instead of an IP address.")


def scope(data):
    domain = domain_name(data.get("domain"))
    sector = data.get("sector")
    if not isinstance(sector, str) or sector not in SECTORS:
        raise ValueError("Choose a Ghana sector context.")
    raw = data.get("services", "")
    if not isinstance(raw, str) or len(raw) > 3000:
        raise ValueError("Enter up to 20 service endpoints.")
    services = {}
    for text in raw.splitlines():
        text = text.strip().lower()
        if not text:
            continue
        url = urlsplit(text if "://" in text else "https://" + text)
        transport = url.scheme
        if transport not in PROTOCOLS or not url.hostname or url.username is not None or url.path not in ("", "/") or url.query or url.fragment:
            raise ValueError("Use service endpoints such as smtp://mail.example.edu.gh:25.")
        host = domain_name(url.hostname)
        if host != domain and not host.endswith("." + domain):
            raise ValueError("Each service must be within the selected domain.")
        if transport in SUPPORTED:
            asset, _, _, _ = endpoint(text, transport)
        else:
            port = url.port or {"ssh": 22, "vpn": 500}[transport]
            if url.port == 0:
                raise ValueError("Use a nonzero service port.")
            asset = f"{transport}://{host}:{port}"
        services[asset] = transport
    if len(services) > 20:
        raise ValueError("Enter up to 20 service endpoints.")
    return domain, sector, services


def dns_snapshot(domain):
    # Resolve two fixed hostnames through the OS. The subprocess keeps the wall-time bounded.
    program = """import json,socket,sys
for host in sys.argv[1:]:
    try:
        value = "Resolved" if socket.getaddrinfo(host, None, type=socket.SOCK_STREAM) else "Unverified"
    except OSError:
        value = "Unverified"
    print(json.dumps([host,value]), flush=True)
"""
    hosts = (domain, "www." + domain)
    try:
        run = subprocess.run([sys.executable, "-c", program, *hosts], capture_output=True, timeout=4)
        raw = run.stdout
    except subprocess.TimeoutExpired as exc:
        raw = exc.stdout or b""
    values = dict(json.loads(line) for line in raw.decode("utf-8").splitlines() if line.endswith("]"))
    return [{"host": host, "status": values.get(host, "Unverified")} for host in hosts]


def summarize(domain, sector, services, lookup, dns=(), sample=False):
    added = {f"https://{row['host']}:443": "https" for row in dns if row["status"] == "Resolved"}
    if not services and not added:
        added[f"https://{domain}:443"] = "https"
    rows = []
    for asset, transport in (added | services).items():
        report = lookup(asset, transport)
        profiles = [row for row in (report or {}).get("tlsPolicy", {}).get("profiles", [])
                    if row.get("countsTowardOverall")]
        counts = {}
        for key in ("hybridKeyExchange", "postQuantumAuthentication"):
            statuses = [row.get(key, "Unverified") for row in profiles]
            counts[key] = "Fail" if "Fail" in statuses else "Pass" if statuses and all(
                status == "Pass" for status in statuses) else "Unverified"
        verdict = (report or {}).get("tlsPolicy", {}).get("verdict", "Unverified")
        rows.append({"asset": asset, "protocol": PROTOCOLS[transport], "transport": transport,
                     "reportId": (report or {}).get("id"), "observedAt": (report or {}).get("created"),
                     "policyScope": (report or {}).get("tlsPolicy", {}).get("scope"),
                     "verdict": verdict, "hybrid": counts["hybridKeyExchange"],
                     "authentication": counts["postQuantumAuthentication"],
                     "supported": transport in SUPPORTED, "priority": (report or {}).get("priority"),
                     "findings": [row["title"] for row in (report or {}).get("findings", [])[:4]],
                     "dimensions": scanned_dimensions(report, profiles)})
    figures = {}
    for name in ("verdict", "hybrid", "authentication"):
        passed = sum(row[name] == "Pass" for row in rows)
        failed = sum(row[name] == "Fail" for row in rows)
        figures[name] = {"pass": passed, "fail": failed, "unknown": len(rows) - passed - failed}
    technical = sum(row["supported"] and row["reportId"] is not None for row in rows)
    figures["coverage"] = {"observed": technical, "scope": len(rows)}
    combined = figures["verdict"]
    scored = combined["pass"] + combined["fail"]
    score = round(100 * combined["pass"] / scored) if scored else None
    label, focus = SECTORS[sector]
    missing = figures["verdict"]["unknown"]
    hybrid_gaps, auth_gaps = figures["hybrid"]["fail"], figures["authentication"]["fail"]
    pilot = (f"Check replacement groups for {hybrid_gaps} observed key exchange gaps and replacement server signatures for {auth_gaps} authentication gaps. "
             if hybrid_gaps or auth_gaps else "Confirm hybrid key exchange and server authentication in staging. ")
    return {"version": VERSION, "title": "Post-Quantum Readiness Assessment for Ghana",
            "initiative": "PQ-READY Ghana | A QAnanse Lab Initiative",
            "domain": domain, "sector": label, "focus": focus, "sample": sample,
            "assembledAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "score": score, "figures": figures, "services": rows, "dns": list(dns),
            "dimensions": [{"label": label, "description": hint, "counts": {
                status: sum(row["dimensions"][key] == status for row in rows)
                for status in ("Evidence recorded", "Needs action", "Evidence needed")
            }} for key, (label, hint) in DIMENSIONS.items()],
            "plan": [
                {"days": 30, "title": "Inventory and contain",
                 "action": f"Name owners for {focus.lower()}. Review {missing} unverified services and document data lifetimes and high-priority findings."},
                {"days": 90, "title": "Pilot with representative clients",
                 "action": pilot + "Test rollback and include local office, mobile and constrained network profiles where relevant."},
                {"days": 365, "title": "Verify migration and monitor",
                 "action": "Agree vendor and trust-chain milestones, monitor regressions, and retain evidence against your approved roadmap."},
            ]}


def sample_brief():
    domain = "campus.example"
    assets = {"https://campus.example:443": "https", "https://records.campus.example:443": "https",
              "smtp://mail.campus.example:25": "smtp", "vpn://access.campus.example:500": "vpn"}
    def lookup(asset, transport):
        if transport != "https":
            return None
        result = "Fail" if "records." in asset else "Pass"
        return {"id": "synthetic", "priority": "Review" if result == "Fail" else "Monitor",
                "tlsPolicy": {"verdict": result, "profiles": [{"countsTowardOverall": True,
                              "hybridKeyExchange": "Pass", "postQuantumAuthentication": result}]},
                "findings": [{"title": "Classical authentication or digital signatures"}] if result == "Fail" else []}
    return summarize(domain, "education", assets, lookup, sample=True)
