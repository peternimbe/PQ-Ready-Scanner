"""Local QAnanse Lab dashboard and JSON API."""
import os
import argparse
import base64
import binascii
import hmac
import json
import sqlite3
import threading
import uuid
import webbrowser
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from auth import Auth, COOKIE_NAME, SESSION_SECONDS, audit
from claims import changes_since, evaluate
from benchmark import benchmark_result
from deployment_policy import evaluate_deployment, fingerprint, path_index
from tls_coverage import deployment_evidence, fallback_evidence, verify_path
from explainer import gpt_explanation, local_explanation
from findings import security_findings
import fraud
import payment_lab
import readiness
import finance
from phishing import MAX_EML, classify as classify_phishing
from regression_watch import enrollment, latest_runs
import release_guard as guard
from scanner import EXTENDED_PROFILES, ROLES, TLS_KINDS, endpoint, item, scan_source, scan_tls
import standards
from tls_policy import DEFAULT_SCOPE, SCOPES, authentication_remediation, evaluate_tls_policy

ROOT = Path(__file__).resolve().parent
STATES = ("Open", "Planned", "In progress", "Blocked", "Exception", "Verified")
STATIC = {"/": ("index.html", "text/html; charset=utf-8"), "/style.css": ("style.css", "text/css"),
          "/console.css": ("console.css", "text/css"), "/readiness-ui.js": ("readiness-ui.js", "text/javascript"),
          "/finance-ui.js": ("finance-ui.js", "text/javascript"), "/finance.css": ("finance.css", "text/css"),
          "/finance-hero.webp": ("finance-hero.webp", "image/webp"),
          "/ui.js": ("ui.js", "text/javascript"),
          "/guard-ui.js": ("guard-ui.js", "text/javascript"),
          "/phishing-ui.js": ("phishing-ui.js", "text/javascript"),
          "/fraud-ui.js": ("fraud-ui.js", "text/javascript"),
          "/payment-ui.js": ("payment-ui.js", "text/javascript"),
          "/jsQR.js": ("jsQR.js", "text/javascript"),
          "/claim-ui.js": ("claim-ui.js", "text/javascript"),
          "/benchmark-ui.js": ("benchmark-ui.js", "text/javascript"),
          "/standards-ui.js": ("standards-ui.js", "text/javascript"),
          "/coverage-ui.js": ("coverage-ui.js", "text/javascript"), "/logo.png": ("logo.png", "image/png")}
STATIC["/quantum-hero.webp"] = ("quantum-hero.webp", "image/webp")
MAX_BODY = 3_000_000
LIVE_SCAN = threading.BoundedSemaphore(1)
PAYMENT_SIGNATURE_LAB = threading.BoundedSemaphore(1)
READINESS_DNS = threading.BoundedSemaphore(2)
ASSESSMENT_PROGRESS = {}
PROGRESS_LOCK = threading.Lock()

def utc():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def string(data, key, limit=240, default=""):
    value = data.get(key, default)
    if not isinstance(value, str) or len(value) > limit:
        raise ValueError(f"{key} must be text of at most {limit} characters.")
    return value.strip()

def context(data):
    result = {key: string(data, key, limit) for key, limit in {
        "owner": 160, "dataType": 160, "dependency": 500, "validation": 500, "due": 20}.items()}
    for key, options in {"sensitivity": ("Unknown", "Public", "Internal", "Confidential", "Restricted"),
                         "effort": ("Unknown", "Low", "Medium", "High"),
                         "exposure": ("Unknown", "Internal", "Internet-facing")}.items():
        result[key] = string(data, key, default="Unknown")
        if result[key] not in options:
            raise ValueError(f"Invalid option for {key}.")
    years = data.get("years")
    if years is not None and (type(years) is not int or not 0 <= years <= 100):
        raise ValueError("Protection lifetime must be a whole number from 0 to 100.")
    result["years"] = years
    return result

def priority(result):
    vulnerable = [row for row in result["observations"] if row["classification"] in ("Quantum-vulnerable", "Legacy")]
    if not vulnerable:
        if not result["observations"] or any(row["classification"] in ("Review", "Unknown") for row in result["observations"]):
            return "Needs evidence"
        return "Monitor"
    ctx = result["context"]
    at_risk_data = ctx["sensitivity"] in ("Confidential", "Restricted")
    confidential_path = any(row["role"] in ("Key establishment", "Key wrapping") for row in vulnerable)
    if at_risk_data and confidential_path and ((ctx["years"] or 0) >= 5 or ctx["exposure"] == "Internet-facing"):
        return "High"
    if ctx["sensitivity"] == "Restricted" or any(row["classification"] == "Legacy" for row in vulnerable):
        return "High"
    return "Review"

def decision_data(report, link_conflict=None):
    report = {key: value for key, value in report.items() if key != "pathInputs"}
    findings = security_findings(report)
    severity = {finding["urgency"] for finding in findings}
    report["findings"] = findings
    if report["kind"] in TLS_KINDS:
        report["tlsPolicy"] = evaluate_tls_policy(report)
    if report["kind"] == "HTTPS":
        report["fallbackEvidence"] = fallback_evidence(report["tlsPolicy"], report.get("deploymentEvidence", {}))
        report["deploymentPolicy"] = evaluate_deployment(report, link_conflict=link_conflict)
    report["standardsAssessments"] = standards.assess(report)
    report["priority"] = ("High" if "High" in severity else "Review" if "Medium" in severity else
                          "Needs evidence" if findings else priority(report))
    return report

def import_evidence(data):
    source = string(data, "source", 160)
    if not source:
        raise ValueError("Name the evidence source.")
    records = data.get("observations")
    if not isinstance(records, list) or not 1 <= len(records) <= 300:
        raise ValueError("Provide 1 to 300 observations.")
    rows = []
    for row in records:
        if not isinstance(row, dict):
            raise ValueError("Each observation must be an object.")
        algorithm, role = string(row, "algorithm"), string(row, "role")
        confidence = string(row, "confidence", default="Imported")
        if not algorithm or role not in ROLES or confidence not in ("Imported", "Inferred", "Unverified"):
            raise ValueError("Each observation needs an algorithm and supported role and confidence.")
        rows.append(item(algorithm, role, string(row, "evidence", 1000),
                         confidence, string(row, "location")))
    return dict(kind="Imported", profiles=[], observations=rows,
                notes=[f"Evidence source: {source}.", string(data, "notes", 1000)])

def demo(asset):
    return dict(asset=asset, kind="Example", profiles=[], observations=[
        item("X25519MLKEM768", "Key establishment", "Illustrative modern-client gateway observation.", "Sample", "Public gateway"),
        item("X25519", "Key establishment", "Illustrative legacy-client gateway observation.", "Sample", "Public gateway"),
        item("RSA", "Authentication", "Illustrative gateway certificate public key.", "Sample", "Public gateway"),
        item("Unknown", "Key establishment", "Gateway-to-origin transport requires a separate observation.", "Unverified", "Origin"),
    ], notes=["Illustrative results. No network connection was made."])

def compare(previous, current):
    def signatures(report):
        return {(row["location"], row["role"], row["algorithm"]) for row in report["observations"]}
    before, after = signatures(previous), signatures(current)
    def entries(rows):
        return [dict(location=a, role=b, algorithm=c) for a, b, c in sorted(rows)]
    return dict(previousId=previous["id"], previousDate=previous["created"],
                added=entries(after - before), removed=entries(before - after))

def cbom(report):
    components = []
    for index, row in enumerate(report["observations"], 1):
        if row["algorithm"] == "Unknown" or row["role"] in ("Library", "Unclassified"):
            continue
        components.append({
            "type": "cryptographic-asset", "bom-ref": str(index), "name": row["algorithm"],
            "cryptoProperties": {"assetType": "algorithm"},
            "properties": [
                {"name": "qananselab:role", "value": row["role"]},
                {"name": "qananselab:location", "value": row["location"]},
                {"name": "qananselab:evidence", "value": row["evidence"]},
                {"name": "qananselab:confidence", "value": row["confidence"]},
            ],
        })
    return {"bomFormat": "CycloneDX", "specVersion": "1.6",
            "serialNumber": "urn:uuid:" + str(uuid.uuid4()), "version": 1,
            "metadata": {"timestamp": utc(), "component": {"type": "application", "name": report["asset"]}},
            "components": components}

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        # Keep target and evidence URLs out of access logs.
        pass

    def write(self, status, mime, body, filename=None, cookie=None):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def json(self, status, data, filename=None, cookie=None):
        self.write(status, "application/json; charset=utf-8", json.dumps(data, ensure_ascii=True).encode(), filename, cookie)

    def cookie(self, value, duration):
        return f"{COOKIE_NAME}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={duration}"

    def session(self):
        return self.server.auth.session(self.headers.get("Cookie", ""))

    def valid_host(self):
        return self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"

    def db(self):
        return sqlite3.connect(self.server.database)

    def get_report(self, report_id):
        with self.db() as db:
            record = db.execute("SELECT payload FROM reports WHERE id = ?", (report_id,)).fetchone()
        return json.loads(record[0]) if record else None

    def report_view(self, report):
        view = decision_data(report, self.newer_link_failure)
        if report["kind"] in TLS_KINDS:
            baseline_id = report.get("remediationBaselineId") or report.get("changes", {}).get("previousId")
            baseline = self.get_report(baseline_id) if baseline_id else None
            view["authenticationRemediation"] = authentication_remediation(report, view["tlsPolicy"], baseline)
        return view

    def newer_link_failure(self, link, anchors):
        with self.db() as db:
            rows = db.execute("""SELECT payload FROM reports
                                 WHERE asset=? AND kind='HTTPS' AND
                                   rowid > COALESCE((SELECT rowid FROM reports WHERE id=?), 0)
                                 ORDER BY rowid DESC""", (link["asset"], link["reportId"]))
            for row in rows:
                candidate = json.loads(row[0])
                if candidate.get("policyScope", DEFAULT_SCOPE) != link.get("scope"):
                    continue
                policy = evaluate_tls_policy(candidate)
                if policy["verdict"] == "Fail":
                    return candidate
                paths = path_index(candidate)
                for profile in policy["profiles"]:
                    if not profile["countsTowardOverall"]:
                        continue
                    for anchor, result in paths.get(profile["name"], {}).items():
                        if anchor in anchors and (result.get("verdict") == "Fail" or
                                                  result.get("revocation", {}).get("verdict") == "Fail"):
                            return candidate
        return None

    def guard_state(self, db, entry):
        def view(report_id):
            stored = db.execute("SELECT payload FROM reports WHERE id=?", (report_id,)).fetchone()
            return decision_data(json.loads(stored[0]), self.newer_link_failure) if stored else None

        def latest(gate):
            stored = db.execute("""SELECT payload FROM reports WHERE asset=? AND kind=?
                                  ORDER BY rowid DESC LIMIT 1""", (gate["asset"], gate["reportKind"])).fetchone()
            return decision_data(json.loads(stored[0]), self.newer_link_failure) if stored else None

        try:
            monitor = latest_runs(self.server.monitor_database) if any(
                g["kind"] == "monitor" for g in entry["policy"]["gates"]) else []
        except (OSError, ValueError, sqlite3.Error):
            monitor = []
        return guard.evaluate(entry["policy"], entry["submitted"], entry.get("approval"), view, latest, monitor)

    def guard_get(self, parts):
        with self.db() as db:
            if len(parts) == 3:
                cases = [json.loads(row[0])["policy"] for row in db.execute(
                    "SELECT payload FROM guard_cases ORDER BY rowid DESC LIMIT 100")]
                return self.json(200, {"cases": cases, "reportGates": guard.REPORT_GATES,
                                       "documentGates": guard.ATTESTATIONS, "jobGate": guard.JOB})
            if len(parts) not in (4, 5) or (len(parts) == 5 and parts[4] != "export"):
                return self.json(404, {"error": "Guard action unavailable."})
            row = db.execute("SELECT payload FROM guard_cases WHERE id=?", (parts[3],)).fetchone()
            if not row:
                return self.json(404, {"error": "Release case unavailable."})
            entry = json.loads(row[0])
            state = self.guard_state(db, entry)
            state["history"] = entry["history"]
        if len(parts) == 5:
            try:
                receipt = guard.export_receipt(state, signing_key=self.server.guard_sign_key)
            except (OSError, ValueError):
                return self.json(503, {"error": "The Quantum Guard signing key is unavailable or invalid."})
            return self.json(200, receipt, "QAnanse-release-decision.json")
        return self.json(200, state)

    def guard_change(self, data, session):
        actor = session["username"]
        action = data.get("action")
        if action not in ("create", "evidence", "approve"):
            raise ValueError("Choose a release action.")
        if action == "approve" and session["role"] != "Administrator":
            return self.json(403, {"error": "An administrator must perform the independent review."})
        if action == "create":
            def view(report_id):
                report = self.get_report(report_id)
                return self.report_view(report) if report else None
            policy = guard.create(data, actor, view)
            entry = {"policy": policy, "submitted": {}, "history": []}
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            if action != "create":
                provided = db.execute("SELECT payload FROM guard_cases WHERE id=?",
                                      (string(data, "id", 64),)).fetchone()
                if not provided:
                    return self.json(404, {"error": "Release case unavailable."})
                entry = json.loads(provided[0])
                policy = entry["policy"]
            state = self.guard_state(db, entry)
            if action != "create" and data.get("evidenceSHA256") != state["evidenceSHA256"]:
                return self.json(409, {"error": "Evidence changed. Reload the case and review the current result."})
            if action == "evidence":
                observation = guard.record(data, policy, actor)
                gate = next(row for row in state["gates"] if row["id"] == observation["gateId"])
                if gate["kind"] == "inventory":
                    signal = gate["evidence"]
                    if not signal:
                        raise ValueError("Review a current inventory assessment first.")
                    observation["assessmentSHA256"] = guard.digest({k: v for k, v in signal.items() if k != "review"})
                entry["submitted"][observation["gateId"]] = observation
                detail = {"evidence": observation}
            elif action == "approve":
                contributors = {event["actor"].casefold() for event in entry["history"] if event["action"] == "evidence"}
                if actor.casefold() in contributors | {policy["createdBy"].casefold()}:
                    return self.json(403, {"error": "The reviewer must be separate from the case author and evidence contributors."})
                if state["decision"] not in ("Review required", "Reapproval required"):
                    return self.json(409, {"error": "Current gates must pass and await review before approval."})
                entry["approval"] = {"approvedBy": actor, "approvedAt": guard.utc(),
                                     "evidenceSHA256": state["evidenceSHA256"],
                                     "note": guard.clean(data.get("note"), 1000, "review rationale")}
                detail = {"approval": entry["approval"]}
            else:
                detail = {"policySHA256": guard.digest(policy)}
            if len(entry["history"]) >= 250:
                raise ValueError("This case has reached its history limit. Create a new release case for the next revision.")
            previous = entry["history"][-1]["sha256"] if entry["history"] else None
            event = {"action": action, "at": guard.utc(), "actor": actor, "previousSHA256": previous, **detail}
            entry["history"].append({**event, "sha256": guard.digest(event)})
            db.execute("INSERT INTO guard_cases VALUES (?,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload",
                       (policy["id"], json.dumps(entry)))
            audit(db, actor, "Quantum Guard " + action, policy["title"])
            state = self.guard_state(db, entry)
        state["history"] = entry["history"]
        return self.json(201 if action == "create" else 200, state)

    def fraud_get(self, url, actor):
        if url.path == "/api/fraud":
            with self.db() as db:
                rows = db.execute("SELECT payload FROM fraud_cases ORDER BY rowid DESC LIMIT 100").fetchall()
            cases = []
            for (payload,) in rows:
                case = json.loads(payload)
                cases.append({key: case[key] for key in ("id", "reference", "status")}
                             | {key: case["assessment"][key] for key in ("family", "verdict", "at")})
            return self.json(200, {"catalog": fraud.catalog(), "cases": cases})
        parts = url.path.split("/")
        export = len(parts) == 5 and parts[-1] == "export"
        if len(parts) != 4 and not export:
            return self.json(404, {"error": "Fraud case unavailable."})
        with self.db() as db:
            row = db.execute("SELECT payload FROM fraud_cases WHERE id = ?", (parts[3],)).fetchone()
            if row and export:
                audit(db, actor, "Exported fraud case", parts[3])
        if not row:
            return self.json(404, {"error": "Fraud case unavailable."})
        filename = f"QAnanse-fraud-{parts[3]}.json" if export else None
        return self.json(200, json.loads(row[0]), filename)

    def fraud_change(self, data, actor):
        change = data.get("change")
        if change == "payment-replay":
            return self.json(200, payment_lab.replay(data))
        if change == "payment-signatures":
            if not PAYMENT_SIGNATURE_LAB.acquire(blocking=False):
                return self.json(429, {"error": "A signature comparison is already running. Try again shortly."})
            try:
                return self.json(200, payment_lab.signature_lab())
            finally:
                PAYMENT_SIGNATURE_LAB.release()
        if change == "activity":
            return self.json(200, fraud.inspect_activity(data))
        if change == "preview":
            return self.json(200, fraud.assess(data))
        if change == "create":
            case = fraud.case_from(data, actor)
            with self.db() as db:
                db.execute("INSERT INTO fraud_cases(id, payload) VALUES (?, ?)", (case["id"], json.dumps(case)))
                audit(db, actor, "Opened fraud case", case["id"])
            return self.json(201, case)
        case_id = string(data, "id", 64)
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT payload FROM fraud_cases WHERE id = ?", (case_id,)).fetchone()
            if not row:
                return self.json(404, {"error": "Fraud case unavailable."})
            case = json.loads(row[0])
            revision = data.get("revision")
            if type(revision) is not int or revision != case["revision"]:
                return self.json(409, {"error": "The case changed. Reopen it before saving your update."})
            if change == "payment-attach":
                if case["status"] == "Closed":
                    raise ValueError("Reopen the case before recording a payment rehearsal.")
                if len(case.get("paymentRehearsals", [])) >= 30:
                    raise ValueError("This case already has 30 saved payment rehearsals.")
                run = payment_lab.replay(data)
                summary = {key: {**{k: v for k, v in row.items() if k != "timeline"},
                                  "final": row["timeline"][-1]["state"]}
                           for key, row in run["profiles"].items()}
                case.setdefault("paymentRehearsals", []).append({
                    "version": run["version"], "synthetic": True, "settings": run["settings"],
                    "profiles": summary, "at": utc(), "actor": actor})
                case["revision"] += 1
                case["history"].append({"at": utc(), "actor": actor, "event": "Recorded synthetic payment rehearsal"})
                revised = case
            else:
                revised = fraud.revise(case, data, actor)
            db.execute("UPDATE fraud_cases SET payload = ? WHERE id = ?", (json.dumps(revised), case_id))
            audit(db, actor, "Updated fraud case", case_id)
        return self.json(200, revised)

    def do_GET(self):
        if not self.valid_host():
            return self.json(403, {"error": "Use the local dashboard URL."})
        if self.path in STATIC:
            name, mime = STATIC[self.path]
            return self.write(200, mime, (ROOT / "web" / name).read_bytes())
        session = self.session()
        if self.path == "/api/session":
            return self.json(200, {"initialized": self.server.auth.setup_code is None,
                                   "user": session})
        if not session:
            return self.json(401, {"error": "Sign in to access the workspace."})
        actor = session["username"]
        url = urlsplit(self.path)
        if url.path == "/api/guard" or url.path.startswith("/api/guard/"):
            return self.guard_get(url.path.split("/"))
        if url.path == "/api/fraud" or url.path.startswith("/api/fraud/"):
            return self.fraud_get(url, actor)
        if url.path == "/api/scan/progress":
            scan_id = parse_qs(url.query).get("id", [""])[0]
            with PROGRESS_LOCK:
                data = ASSESSMENT_PROGRESS.get((session["csrf"], scan_id))
            return self.json(200, data)
        if url.path == "/api/monitoring":
            try:
                return self.json(200, latest_runs(self.server.monitor_database))
            except (OSError, ValueError, sqlite3.Error):
                return self.json(503, {"error": "The monitor log is unavailable."})
        if url.path == "/api/standards":
            return self.json(200, standards.catalog())
        if url.path == "/api/readiness":
            return self.json(200, {"sectors": readiness.SECTORS})
        if url.path == "/api/finance":
            with self.db() as db:
                row = db.execute("SELECT revision, payload FROM finance_drafts WHERE actor = ?", (actor,)).fetchone()
            draft = json.loads(row[1]) if row else finance.clean({})
            return self.json(200, {"revision": row[0] if row else 0, "brief": finance.review(draft),
                                   "catalog": {"types": finance.INSTITUTIONS, "services": finance.SERVICES,
                                               "crypto": finance.CRYPTO, "states": finance.STATES,
                                               "board": finance.BOARD, "metrics": finance.METRICS,
                                               "dimensions": finance.DIMENSIONS, "dimensionStates": finance.DIMENSION_STATES}})
        if url.path in ("/api/users", "/api/activity"):
            if session["role"] != "Administrator":
                return self.json(403, {"error": "Administrator access required."})
            with self.server.auth.db() as db:
                if url.path == "/api/users":
                    rows = db.execute("SELECT username, role, enabled FROM users ORDER BY username").fetchall()
                else:
                    user = parse_qs(url.query).get("user", [""])[0]
                    rows = db.execute(
                        """SELECT at, actor, event, target FROM activity
                           WHERE ? = '' OR actor = ?
                           ORDER BY id DESC LIMIT 300""", (user, user)).fetchall()
            return self.json(200, [dict(row) for row in rows])
        if url.path in ("/api/reports", "/api/reports/export"):
            with self.db() as db:
                reports = db.execute("SELECT payload FROM reports ORDER BY rowid DESC").fetchall()
                if url.path.endswith("/export"):
                    audit(db, actor, "Exported assessment history")
            return self.json(200, [self.report_view(json.loads(row[0])) for row in reports],
                             "QAnanse-assessment-history.json" if url.path.endswith("/export") else None)
        if url.path == "/api/claims":
            report = self.get_report(parse_qs(url.query).get("report", [""])[0])
            if not report:
                return self.json(404, {"error": "Assessment unavailable."})
            with self.db() as db:
                latest = self.latest_for_asset(db, report)
                saved = db.execute("""SELECT id, text, actor, created, checked_report, latest
                                      FROM saved_claims WHERE asset = ? AND kind = ?
                                      ORDER BY rowid DESC LIMIT 100""", (report["asset"], report["kind"])).fetchall()
            return self.json(200, [dict(id=row[0], text=row[1], actor=row[2], created=row[3],
                                        checkedReport=row[4], status=json.loads(row[5])["status"],
                                        mode=json.loads(row[5]).get("mode", "rules"), hasNewAssessment=latest["id"] != row[4]) for row in saved])
        parts = url.path.split("/")
        if len(parts) in (4, 5) and parts[1:3] == ["api", "reports"]:
            report = self.get_report(parts[3])
            action = parts[4] if len(parts) == 5 else "view"
            events = {"view": "Opened report", "cbom": "Exported CBOM", "export": "Exported assessment report"}
            if report and action in events:
                with self.db() as db:
                    audit(db, actor, events[action], report["asset"])
                if action == "cbom":
                    return self.json(200, cbom(report), "QAnanse-CBOM.json")
                return self.json(200, self.report_view(report), "QAnanse-assessment.json" if action == "export" else None)
        self.json(404, {"error": "Page or report unavailable."})

    def do_POST(self):
        origin = self.headers.get("Origin")
        if not self.valid_host() or (origin and origin != f"http://127.0.0.1:{self.server.server_port}"):
            return self.json(403, {"error": "Use the local dashboard URL."})
        signing_in = self.path in ("/api/login", "/api/setup")
        if signing_in:
            if self.headers.get("X-QAnanse-Login") != "1":
                return self.json(403, {"error": "Use the sign-in form."})
        else:
            session = self.session()
            if not session:
                return self.json(401, {"error": "Your session ended. Sign in again."})
            token = self.headers.get("X-QAnanse-Token", "")
            if not hmac.compare_digest(token.encode(), session["csrf"].encode()):
                return self.json(403, {"error": "Reload the dashboard and try again."})
        progress_key = None
        try:
            size = int(self.headers.get("Content-Length", 0))
            if not 0 < size <= MAX_BODY:
                raise ValueError("Request must be under 3 MB.")
            data = json.loads(self.rfile.read(size))
            if not isinstance(data, dict):
                raise ValueError("Expected a JSON object.")
            if signing_in:
                username = string(data, "username", 64)
                password = data.get("password")
                if not isinstance(password, str) or not 1 <= len(password) <= 128:
                    raise ValueError("Enter a valid password.")
                code = string(data, "code", 100) if self.path == "/api/setup" else None
                auth = self.server.auth
                key, user = auth.login(username, password, code)
                return self.json(200, {"user": user}, cookie=self.cookie(key, SESSION_SECONDS))
            if self.path == "/api/logout":
                self.server.auth.logout(self.headers.get("Cookie", ""))
                return self.json(200, {"signedOut": True}, cookie=self.cookie("", 0))
            actor = session["username"]
            if self.path in ("/api/users", "/api/users/enabled"):
                if session["role"] != "Administrator":
                    return self.json(403, {"error": "Administrator access required."})
                username = string(data, "username", 64)
                if self.path == "/api/users":
                    self.server.auth.add_user(actor, username, self.password(data, "password"), string(data, "role", 20))
                    return self.json(201, {"saved": True})
                if type(data.get("enabled")) is not bool:
                    raise ValueError("Choose whether the account should be enabled.")
                self.server.auth.set_enabled(actor, username, data["enabled"])
                return self.json(200, {"saved": True})
            if self.path == "/api/password":
                self.server.auth.change_password(actor, self.password(data, "current"), self.password(data, "password"))
                return self.json(200, {"saved": True}, cookie=self.cookie("", 0))
            if self.path == "/api/print":
                report = self.get_report(string(data, "id", 64))
                if not report:
                    return self.json(404, {"error": "Report unavailable."})
                with self.db() as db:
                    audit(db, actor, "Requested printable report", report["asset"])
                return self.json(200, {"ready": True})
            if self.path == "/api/claims/explain":
                report = self.get_report(string(data, "reportId", 64))
                if not report:
                    return self.json(404, {"error": "Assessment unavailable."})
                return self.json(200, {"explanation": gpt_explanation(report)})
            if self.path == "/api/claims/check":
                return self.check_claim(data, actor)
            if self.path == "/api/claims/recheck":
                return self.recheck_claim(data, actor)
            if self.path == "/api/guard":
                return self.guard_change(data, session)
            if self.path == "/api/fraud":
                return self.fraud_change(data, actor)
            if self.path == "/api/finance":
                draft = finance.clean(data)
                revision = data.get("revision")
                with self.db() as db:
                    db.execute("BEGIN IMMEDIATE")
                    row = db.execute("SELECT revision FROM finance_drafts WHERE actor = ?", (actor,)).fetchone()
                    if type(revision) is not int or revision != (row[0] if row else 0):
                        return self.json(409, {"error": "A newer draft was saved. Reload this page before editing it again."})
                    db.execute("INSERT INTO finance_drafts VALUES (?, ?, ?) ON CONFLICT(actor) DO UPDATE "
                               "SET revision=excluded.revision, payload=excluded.payload",
                               (actor, revision + 1, json.dumps(draft)))
                    audit(db, actor, "Saved financial readiness draft")
                return self.json(200, {"revision": revision + 1, "brief": finance.review(draft)})
            if self.path == "/api/readiness":
                if data.get("sample") is True:
                    return self.json(200, readiness.sample_brief())
                domain, sector, services = readiness.scope(data)
                snapshot = []
                if data.get("dns") is True:
                    if not READINESS_DNS.acquire(blocking=False):
                        return self.json(429, {"error": "DNS lookups are busy. Try again in a moment."})
                    try:
                        snapshot = readiness.dns_snapshot(domain)
                    finally:
                        READINESS_DNS.release()
                def latest(asset, transport):
                    kinds = TLS_KINDS if transport in readiness.SUPPORTED else ("Imported", "Imported")
                    row = db.execute("SELECT payload FROM reports WHERE asset = ? AND kind IN (?, ?) ORDER BY rowid DESC LIMIT 1",
                                     (asset, *kinds)).fetchone()
                    return self.report_view(json.loads(row[0])) if row else None
                with self.db() as db:
                    brief = readiness.summarize(domain, sector, services, latest, snapshot)
                    audit(db, actor, "Built Ghana readiness brief", domain)
                return self.json(200, brief)
            if self.path == "/api/phishing":
                encoded = data.get("eml")
                raw = None
                if encoded is not None:
                    if data.get("channel") != "email" or not isinstance(encoded, str) or not 1 <= len(encoded) <= (MAX_EML + 2) // 3 * 4:
                        raise ValueError("Select an email file under 700 KB in Email mode.")
                    try:
                        raw = base64.b64decode(encoded, validate=True)
                    except (ValueError, binascii.Error):
                        raise ValueError("The email file could not be read.") from None
                if data.get("channel") == "batch":
                    content = data.get("text")
                    if not isinstance(content, str) or len(content) > 120_000:
                        raise ValueError("Paste at most 120,000 characters.")
                    lines = content.splitlines()
                    entries = [(index, line.strip()) for index, line in enumerate(lines, 1) if line.strip()]
                    if not 1 <= len(entries) <= 50 or any(len(line) > 4096 for _, line in entries):
                        raise ValueError("Enter up to 50 URLs, one per line, each at most 4,096 characters.")
                    results = [dict(classify_phishing({**data, "channel": "url", "text": line}), row=index)
                               for index, line in entries]
                else:
                    results = [classify_phishing(data, raw)]
                with self.db() as db:
                    audit(db, actor, "Ran phishing triage", f"{len(results)} input(s)")
                return self.json(200, {"results": results})
            if self.path == "/api/benchmark":
                return self.json(200, benchmark_result(data))
            if self.path == "/api/coverage":
                return self.update_coverage(data, actor)
            if self.path == "/api/monitor/config":
                report = self.get_report(string(data, "id", 64))
                if not report:
                    return self.json(404, {"error": "Assessment unavailable."})
                return self.json(200, enrollment(report, string(data, "network", 180)))
            if self.path == "/api/standards":
                return self.update_standards(data, actor)
            if self.path == "/api/workflow":
                return self.update_workflow(data, actor)
            if self.path != "/api/scan":
                return self.json(404, {"error": "Action unavailable."})
            scan_id = string(data, "progressId", 36)
            if scan_id:
                parsed = uuid.UUID(scan_id)
                if parsed.version != 4 or str(parsed) != scan_id:
                    raise ValueError("Use a valid assessment progress identifier.")
                key = (session["csrf"], scan_id)
                with PROGRESS_LOCK:
                    if key in ASSESSMENT_PROGRESS or len(ASSESSMENT_PROGRESS) >= 64:
                        return self.json(409, {"error": "Assessment progress is busy. Try again."})
                    ASSESSMENT_PROGRESS[key] = dict(message="Validating assessment options")
                    progress_key = key

            total_steps = 3

            def progress(completed, total, message):
                nonlocal total_steps
                total_steps = total
                if progress_key:
                    with PROGRESS_LOCK:
                        ASSESSMENT_PROGRESS[progress_key] = dict(completed=completed, total=total, message=message)

            ctx = context(data)
            mode = data.get("mode")
            selection = standards.configured(data.get("standardsProfiles", []), {})
            if mode == "example" and selection["ids"]:
                raise ValueError("Choose a real assessment to apply standards profiles.")
            asset = string(data, "asset", 2048)
            if not asset:
                raise ValueError("Enter an asset name or URL.")
            if mode == "tls":
                transport = string(data, "transport", 16, default="https")
                normalized_asset = endpoint(asset, transport)[0]
                extended = data.get("extendedProfiles", False)
                if type(extended) is not bool:
                    raise ValueError("Choose whether to run the expanded TLS probes.")
                policy_scope = string(data, "policyScope", 24, default=DEFAULT_SCOPE)
                if policy_scope not in SCOPES:
                    raise ValueError("Choose a supported TLS policy scope.")
                if data.get("authorized") is not True:
                    raise ValueError("Confirm that you are authorized to check the endpoint.")
                baseline_id = string(data, "remediationBaselineId", 64)
                if baseline_id:
                    baseline = self.get_report(baseline_id)
                    if not baseline or baseline["kind"] not in TLS_KINDS or baseline["asset"] != normalized_asset:
                        raise ValueError("The remediation baseline must be a saved TLS assessment of this endpoint and transport.")
                if not LIVE_SCAN.acquire(blocking=False):
                    return self.json(409, {"error": "Another endpoint check is running."})
                try:
                    progress(1, len(SCOPES["all-profiles"]) + (len(EXTENDED_PROFILES) if extended else 0) + 2,
                             "Preparing TLS client")
                    result = scan_tls(asset, data.get("requireHybrid") is True, progress,
                                      transport=transport, extended=extended)
                    result["policyScope"] = policy_scope
                    if baseline_id:
                        result["remediationBaselineId"] = baseline_id
                finally:
                    LIVE_SCAN.release()
            elif mode == "source":
                result = scan_source(asset, data.get("files"), progress)
            elif mode == "evidence":
                progress(1, total_steps, "Validating imported observations")
                result = import_evidence(data)
            elif mode == "example":
                progress(1, total_steps, "Preparing the sample assessment")
                result = demo(asset)
            else:
                raise ValueError("Choose a scan or evidence source.")
            result.setdefault("asset", asset)
            result.update(created=utc(), id=str(uuid.uuid4()), context=ctx,
                          requireHybrid=data.get("requireHybrid") is True,
                          workflow={"state": "Open", "note": "", "history": []})
            if selection["ids"]:
                result["standardsSelection"] = dict(selection, revision=1)
            progress(total_steps - 1, total_steps, "Saving evidence and preparing the decision report")
            with self.db() as db:
                db.execute("BEGIN IMMEDIATE")
                record = db.execute("SELECT payload FROM reports WHERE asset = ? AND kind = ? ORDER BY rowid DESC LIMIT 1",
                                    (result["asset"], result["kind"])).fetchone()
                if record and mode != "example":
                    result["changes"] = compare(json.loads(record[0]), result)
                db.execute("INSERT INTO reports VALUES (?, ?, ?, ?)",
                           (result["id"], result["asset"], result["kind"], json.dumps({key: value for key, value in result.items() if key not in {"findings", "tlsPolicy"}})))
                audit(db, actor, f"Completed {result['kind']} assessment", result["asset"])
            self.json(201, self.report_view(result))
        except PermissionError as exc:
            self.json(401, {"error": str(exc)})
        except (ValueError, TypeError) as exc:
            self.json(400, {"error": str(exc)})
        except Exception as exc:
            print(f"Request failed: {type(exc).__name__}", flush=True)
            self.json(500, {"error": "The request could not be completed."})
        finally:
            if progress_key:
                with PROGRESS_LOCK:
                    ASSESSMENT_PROGRESS.pop(progress_key, None)

    @staticmethod
    def latest_for_asset(db, report):
        row = db.execute("""SELECT payload FROM reports WHERE asset = ? AND kind = ?
                            ORDER BY rowid DESC LIMIT 1""", (report["asset"], report["kind"])).fetchone()
        return json.loads(row[0])

    def check_claim(self, data, actor):
        report = self.get_report(string(data, "reportId", 64))
        if not report:
            return self.json(404, {"error": "Assessment unavailable."})
        text = string(data, "text", 2400)
        result = evaluate(text, report, string(data, "mode", 24, default="rules"))
        if data.get("save") is True:
            claim_id = str(uuid.uuid4())
            with self.db() as db:
                db.execute("""INSERT INTO saved_claims
                              (id, asset, kind, text, actor, created, checked_report, baseline, latest)
                              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                           (claim_id, report["asset"], report["kind"], text, actor, utc(),
                            report["id"], json.dumps(result), json.dumps(result)))
                audit(db, actor, "Saved readiness claim", report["asset"])
            result["claimId"] = claim_id
        result["explanation"] = local_explanation(report)
        return self.json(200, result)

    def recheck_claim(self, data, actor):
        claim_id = string(data, "id", 64)
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""SELECT asset, kind, text, baseline, latest
                                FROM saved_claims WHERE id = ?""", (claim_id,)).fetchone()
            if not row:
                return self.json(404, {"error": "Saved claim unavailable."})
            latest = self.latest_for_asset(db, {"asset": row[0], "kind": row[1]})
            baseline, previous = json.loads(row[3]), json.loads(row[4])
            result = evaluate(row[2], latest, baseline.get("mode", "rules"))
            result["engineUpdated"] = previous.get("verdictVersion", 1) != result["verdictVersion"]
            result["changes"] = changes_since(baseline, result)
            result["previousChanges"] = changes_since(previous, result)
            result["claimId"] = claim_id
            db.execute("UPDATE saved_claims SET checked_report = ?, latest = ? WHERE id = ?",
                       (latest["id"], json.dumps(result), claim_id))
            audit(db, actor, "Rechecked readiness claim", latest["asset"])
        result["explanation"] = local_explanation(latest)
        return self.json(200, result)

    @staticmethod
    def password(data, field):
        value = data.get(field)
        if not isinstance(value, str) or not 1 <= len(value) <= 128:
            raise ValueError("Enter a valid password.")
        return value

    def update_standards(self, data, actor):
        report_id = string(data, "id", 64)
        selection = standards.configured(data.get("profiles"), data.get("reviews"))
        revision = data.get("revision")
        if type(revision) is not int:
            raise ValueError("Reload the report before editing assessment profiles.")
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT payload FROM reports WHERE id = ?", (report_id,)).fetchone()
            report = json.loads(row[0]) if row else None
            if not report or report["kind"] == "Example":
                return self.json(404, {"error": "Assessment unavailable."})
            previous = report.get("standardsSelection", {})
            if revision != previous.get("revision", 0):
                return self.json(409, {"error": "Assessment profiles changed. Reopen the report before editing."})
            for code, review in selection["reviews"].items():
                old = previous.get("reviews", {}).get(code, {})
                if old and all(old.get(key) == value for key, value in review.items()):
                    selection["reviews"][code] = old
                else:
                    review.update(by=actor, at=utc())
            report["standardsSelection"] = dict(selection, revision=revision + 1)
            db.execute("UPDATE reports SET payload = ? WHERE id = ?", (json.dumps(report), report_id))
            audit(db, actor, "Updated standards assessment profiles", report["asset"])
        return self.json(200, self.report_view(report))

    def update_coverage(self, data, actor):
        report_id = string(data, "id", 64)
        report = self.get_report(report_id)
        action = data.get("action")
        if not report or report["kind"] not in TLS_KINDS or (action == "deployment" and report["kind"] != "HTTPS"):
            return self.json(404, {"error": "TLS assessment unavailable for this action."})
        if action == "path":
            profile = string(data, "profile", 64)
            result = verify_path(report, profile, data.get("anchor", ""), data.get("intermediates", ""), data.get("crls", ""),
                                 data.get("ocsp", ""))
        elif action == "deployment":
            result = deployment_evidence(data.get("evidence"), self.get_report)
        else:
            raise ValueError("Choose certificate path or deployment evidence.")
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT payload FROM reports WHERE id = ?", (report_id,)).fetchone()
            report = json.loads(row[0])
            if action == "path":
                report.setdefault("verifiedPaths", {})[profile] = result
                if result.get("anchor"):
                    anchor = fingerprint(result["anchor"]["fingerprint"])
                    report.setdefault("verifiedPathsByAnchor", {}).setdefault(profile, {})[anchor] = result
            else:
                previous = report.get("deploymentEvidence", {})
                for row in result["clients"]:
                    for old in previous.get("clients", []):
                        same = {key: val for key, val in old.items() if key != "collectorProof"} == row
                        if same and old.get("collectorProof"):
                            row["collectorProof"] = old["collectorProof"]
                            break
                prior_control = previous.get("fallback", {})
                prior_decision = prior_control.get("decisionEvidence", {})
                current_decision = result["fallback"].get("decisionEvidence")
                same_decision = ({key: val for key, val in prior_decision.items() if key != "collectorProof"} ==
                                 current_decision)
                if (same_decision and prior_decision.get("collectorProof") and
                        prior_control.get("control") == result["fallback"].get("control")):
                    current_decision["collectorProof"] = prior_decision["collectorProof"]
                report["deploymentEvidence"] = result
            db.execute("UPDATE reports SET payload = ? WHERE id = ?", (json.dumps(report), report_id))
            audit(db, actor, "Verified certificate path" if action == "path" else "Saved deployment coverage", report["asset"])
        return self.json(200, self.report_view(report))

    def update_workflow(self, data, actor):
        state = string(data, "state")
        note = string(data, "note", 1500)
        if state not in STATES:
            raise ValueError("Choose a valid migration state.")
        if state in ("Exception", "Verified") and not note:
            raise ValueError("Record the exception rationale or verification evidence.")
        ctx = context(data)
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            record = db.execute("SELECT payload FROM reports WHERE id = ?", (string(data, "id"),)).fetchone()
            if not record:
                return self.json(404, {"error": "Report unavailable."})
            report = json.loads(record[0])
            history = report["workflow"]["history"]
            history.append(dict(at=utc(), state=state, note=note, owner=ctx["owner"], due=ctx["due"]))
            report.update(context=ctx, workflow=dict(state=state, note=note, history=history))
            db.execute("UPDATE reports SET payload = ? WHERE id = ?", (json.dumps({key: value for key, value in report.items() if key not in {"findings", "tlsPolicy"}}), report["id"]))
            audit(db, actor, f"Updated migration state to {state}", report["asset"])
        self.json(200, self.report_view(report))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT",8765)))
    parser.add_argument("--database", type=Path, default=ROOT / "qananse.sqlite3")
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--guard-sign-key", type=Path, help="Local ML-DSA private key for decision exports.")
    parser.add_argument("--monitor-database", type=Path, help="Read scheduled TLS check results from this file.")
    parser.add_argument("--reset-password", action="store_true", help="Change the administrator password while the application is stopped.")
    args = parser.parse_args()
    auth = Auth(args.database)
    if args.reset_password:
        try:
            auth.reset_password()
        except ValueError as exc:
            parser.error(str(exc))
        print("Administrator password updated. Start the app to sign in.")
        return
    with sqlite3.connect(args.database) as db:
        db.execute("CREATE TABLE IF NOT EXISTS reports (id TEXT PRIMARY KEY, asset TEXT, kind TEXT, payload TEXT)")
        db.execute("CREATE INDEX IF NOT EXISTS report_asset_kind ON reports (asset, kind)")
        db.execute("CREATE TABLE IF NOT EXISTS guard_cases (id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS fraud_cases (id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS finance_drafts (actor TEXT PRIMARY KEY, revision INTEGER NOT NULL, payload TEXT NOT NULL)")
        db.execute("""CREATE TABLE IF NOT EXISTS saved_claims (
            id TEXT PRIMARY KEY, asset TEXT NOT NULL, kind TEXT NOT NULL, text TEXT NOT NULL,
            actor TEXT NOT NULL, created TEXT NOT NULL, checked_report TEXT NOT NULL,
            baseline TEXT NOT NULL, latest TEXT NOT NULL)""")
        db.execute("CREATE INDEX IF NOT EXISTS saved_claim_scope ON saved_claims (asset, kind)")
    with ThreadingHTTPServer(("0.0.0.0", args.port), Handler) as server:
        server.database = args.database
        server.guard_sign_key = args.guard_sign_key
        server.monitor_database = args.monitor_database or ROOT / "qananse.monitor.sqlite3"
        server.auth = auth
        url = f"http://0.0.0.0:{server.server_port}"
        print(f"QAnanse Lab | {url}", flush=True)
        if auth.setup_code:
            print(f"First-run setup code: {auth.setup_code}", flush=True)
        if not args.no_browser:
            webbrowser.open(url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass

if __name__ == "__main__":
    main()
