"""Versioned assessment mappings for selected standards and guidance."""
import re

from scanner import EXTENDED_PROFILES, TLS_KINDS
from claims import auth_kind, key_kind, observations
from tls_policy import DEFAULT_SCOPE, SCOPES, FAIL, PASS, UNVERIFIED, combine

CNSA = "cnsa-2.0-faq-2.1@1"
ETSI = "etsi-ts-103-744-1.2.2@1"
ENISA = "enisa-pqc-integration-2022@1"
BSI = "bsi-tr-02102-2-2025-01@1"
NIST = "nist-fips-203-204-205-2024@1"
NCSC = "uk-ncsc-pqc-timeline-2025@1"


def check(code, title, clause, request, target_year=None):
    return dict(code=code, title=title, clause=clause, request=request, targetYear=target_year)


# Published keys identify immutable mappings. Add a new key when changing a mapping.
PROFILES = {
    NIST: dict(name="NIST PQC algorithm evidence", edition="FIPS 203, 204 and 205 (August 2024)",
               source="https://csrc.nist.gov/news/2024/postquantum-cryptography-fips-approved",
               scope="Observes standardized PQ algorithm families for the examined TLS connection. The FIPS publications define algorithms, not a deployment-specific requirement to use hybrid TLS.",
               manual=[
                   check("NIST-IMPLEMENTATION", "Implementation validation evidence", "FIPS 203, 204 and 205",
                         "Cite applicable algorithm implementation and validation records, with the module and version in scope.")]),
    CNSA: dict(name="NSA CNSA 2.0", edition="Quantum Computing FAQ v2.1 (December 2024)",
               source="https://www.nsa.gov/Portals/75/documents/CNSA%20Suite%20documents%2009-2026/CSI_CNSA_2.0_FAQ_.pdf",
               scope="Selected algorithm parameters on the assessed TLS connection. Applicability to a U.S. National Security System, product validation, and protocol authorization require review.",
               manual=[
                   check("CNSA-APPLICABILITY", "Applicability and product approval", "CNSA 2.0 FAQ, scope, timelines and Hybrids",
                         "Cite the governing protocol profile, product or module approval, applicable transition decision, and any authorization for hybrid use.")]),
    ETSI: dict(name="ETSI TS 103 744", edition="V1.2.2 (February 2026)",
               source="https://www.etsi.org/deliver/etsi_ts/103700_103799/103744/01.02.02_60/ts_103744v010202p.pdf",
               scope="Hybrid key establishment evidence and documented implementation review.",
               manual=[
                   check("ETSI-CONSTRUCTION", "Hybrid construction implementation review", "ETSI TS 103 744 V1.2.2, clauses 5–7",
                         "Cite a review or conformance test identifying the construction, key derivation, and context formatting used by the implementation.")]),
    ENISA: dict(name="ENISA PQC Integration", edition="Integration study (October 2022)",
                source="https://www.enisa.europa.eu/publications/post-quantum-cryptography-integration-study",
                scope="Readiness review questions derived from the study for the declared system or estate.",
                manual=[
                    check("ENISA-INTEGRATION", "Protocol integration plan", "ENISA integration study, protocol integration",
                          "Cite the protocols and dependencies in scope and the design showing where PQC is integrated."),
                    check("ENISA-HYBRID", "Hybrid design and transition rationale", "ENISA integration study, hybrid systems",
                          "Cite the design review covering retained classical protection and the chosen post-quantum construction."),
                    check("ENISA-VALIDATION", "Integration and interoperability evidence", "QAnanse review question derived from the ENISA integration study",
                          "Cite test evidence for representative clients, negotiation behavior and deployment constraints.")]),
    BSI: dict(name="BSI TR-02102-2", edition="Version 2025-01",
              source="https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-2.pdf?__blob=publicationFile&v=10",
              scope="Selected TLS recommendations in the pinned TR-02102-2 edition. Sections 3.3–3.6 and additional applicable guidance require an implementation review.",
              manual=[
                  check("BSI-COVERAGE", "Remaining TLS recommendations", "TR-02102-2, sections 3.3–3.6 and 4",
                        "Cite the configuration and review for parameters, authentication, key storage and any TLS 1.2 cipher suites in scope.")]),
    NCSC: dict(name="UK NCSC PQC Migration", edition="Migration timeline guidance (March 2025)",
               source="https://www.ncsc.gov.uk/guidance/pqc-migration-timelines",
               scope="Milestone readiness across the estate declared in the evidence references.",
               manual=[
                   check("NCSC-2028", "Discovery and initial migration plan", "NCSC migration timeline, by 2028",
                         "Cite migration goals, an estate-wide cryptographic inventory and the initial plan.", 2028),
                   check("NCSC-2031", "Priority migrations and refined plan", "NCSC migration timeline, by 2031",
                         "Cite completed priority migrations and the refined plan for the remaining estate.", 2031),
                   check("NCSC-2035", "Completion across the estate", "NCSC migration timeline, by 2035",
                         "Cite sign-off and verification evidence for all in-scope systems, services and products.", 2035)]),
}

BSI_TLS13_SUITES = {"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_AES_128_CCM_SHA256"}
UNKNOWN_ALGORITHMS = {"", "unknown", "(none)", "none", "not recorded"}


def catalog():
    return [dict(profile, id=profile_id, mappingVersion=1) for profile_id, profile in PROFILES.items()]


def configured(ids, reviews):
    if (not isinstance(ids, list) or len(ids) > len(PROFILES)
            or any(not isinstance(profile_id, str) or profile_id not in PROFILES for profile_id in ids)
            or len(ids) != len(set(ids))):
        raise ValueError("Choose distinct supported assessment profile editions.")
    allowed = {row["code"] for profile_id in ids for row in PROFILES[profile_id]["manual"]}
    if not isinstance(reviews, dict) or reviews.keys() - allowed:
        raise ValueError("Submit review evidence only for selected assessment profiles.")
    cleaned = {}
    for code, review in reviews.items():
        if (not isinstance(review, dict) or set(review) != {"status", "reference"}
                or review["status"] not in (PASS, FAIL, UNVERIFIED)):
            raise ValueError("Choose a valid documented review result.")
        status, reference = review["status"], review["reference"]
        if not isinstance(reference, str) or len(reference) > 1000:
            raise ValueError("Evidence references must be text of at most 1000 characters.")
        reference = reference.strip()
        if status != UNVERIFIED and not reference:
            raise ValueError("Cite evidence for each reviewed pass or gap.")
        if status != UNVERIFIED or reference:
            cleaned[code] = dict(status=status, reference=reference)
    return dict(ids=ids, reviews=cleaned)


def mapped_result(value, usable, acceptable, known=None):
    if not usable or value.lower() in UNKNOWN_ALGORITHMS or (known is not None and not known):
        return UNVERIFIED
    return PASS if value in acceptable else FAIL


def technical_checks(profile_id, row):
    name = row["profile"]
    group = row["group"].split(",", 1)[0].strip().lower()
    signature = row["signature"].strip().lower()
    protocol, cipher = row["protocol"], row["cipher"]
    usable = row["usable"]
    group_kind, signature_kind = key_kind(group), auth_kind(signature)

    def result(code, title, clause, request, status, field):
        return dict(check(code, title, clause, request), profile=name, method="Observed TLS",
                    status=status, evidence=field, trust=row["verification"])

    if profile_id == NIST:
        standardized_signature = bool(re.fullmatch(
            r"ml[-_]?dsa[-_]?(?:44|65|87)|slh[-_]?dsa[-_](?:sha2|shake)[-_](?:128|192|256)[fs]", signature))
        return [
            result("NIST-KEM", "Recognized ML-KEM component", "FIPS 203, standardized parameter sets",
                   "Collect a trusted negotiation with a recognizable ML-KEM parameter set.",
                   mapped_result(group_kind, usable, {"pq", "hybrid"}), row["group"]),
            result("NIST-SIG", "Recognized ML-DSA or SLH-DSA signature", "FIPS 204 and FIPS 205",
                   "Collect the recognized server handshake signature and parameter set.",
                   PASS if usable and standardized_signature else FAIL if usable and signature_kind in ("rsa", "classical")
                   else UNVERIFIED, row["signature"]),
        ]
    if profile_id == CNSA:
        suite = mapped_result(cipher, usable and protocol == "TLSv1.3", {"TLS_AES_256_GCM_SHA384"})
        return [
            result("CNSA-KEM", "ML-KEM-1024 parameter", "CNSA 2.0 FAQ, algorithm table",
                   "Obtain a trusted negotiation showing ML-KEM-1024. A matching hybrid component does not establish that its use is authorized.",
                   mapped_result(group, usable, {"mlkem1024", "ml-kem-1024", "ml_kem_1024", "secp384r1mlkem1024"},
                                 group_kind != "unknown"), row["group"]),
            result("CNSA-SIG", "ML-DSA-87 server signature", "CNSA 2.0 FAQ, algorithm table",
                   "Obtain a trusted negotiation using ML-DSA-87 for the actual server handshake signature.",
                   mapped_result(signature, usable, {"mldsa87", "ml-dsa-87", "ml_dsa_87"}, signature_kind != "unknown"), row["signature"]),
            result("CNSA-SUITE", "TLS 1.3 AES-256 and SHA-384", "CNSA 2.0 FAQ, algorithm table",
                   "Obtain a TLS 1.3 observation showing the applicable cipher and hash parameters, or review them separately for other protocols.",
                   suite, cipher),
        ]
    if profile_id == ETSI:
        hybrid = mapped_result(group_kind, usable, {"hybrid"})
        return [result("ETSI-HYBRID", "Observed hybrid capability", "ETSI TS 103 744 V1.2.2, clause 1 (scope mapping)",
                       "Collect a trusted hybrid handshake. Confirm construction details independently using implementation evidence.",
                       hybrid, row["group"])]
    if profile_id == BSI:
        acceptable = {"TLSv1.2", "TLSv1.3"}
        known = protocol in acceptable | {"TLSv1", "TLSv1.0", "TLSv1.1", "SSLv2", "SSLv3"}
        suite = mapped_result(cipher, usable and protocol == "TLSv1.3", BSI_TLS13_SUITES)
        checks = [
            result("BSI-VERSION", "Negotiated TLS version", "TR-02102-2, section 3.2",
                   "Verify allowed TLS versions in the service configuration and use TLS 1.2 or 1.3 for this edition.",
                   mapped_result(protocol, usable, acceptable, known), protocol),
            result("BSI-SUITE", "TLS 1.3 cipher suite", "TR-02102-2, section 3.4.4, Table 12",
                   "Compare the negotiated TLS 1.3 suite with Table 12. Review TLS 1.2 against section 3.3 separately.",
                   suite, cipher),
        ]
        if signature_kind == "rsa":
            bits = str(row.get("leafBits", ""))
            status = UNVERIFIED
            if usable and bits.isascii() and bits.isdecimal() and len(bits) <= 6:
                status = PASS if int(bits) >= 3000 else FAIL
            checks.append(result("BSI-RSA", "RSA authentication key length", "TR-02102-2, section 3.6.1, Table 13",
                                 "Check the RSA leaf authentication key against the recommended minimum of 3000 bits.",
                                 status, f"{bits} bits" if status != UNVERIFIED else "Unverified RSA leaf key length"))
        return checks
    return []


def assess(report):
    config = report.get("standardsSelection", {})
    ids = config.get("ids", [])
    if not ids:
        return []
    configured_scope = report.get("policyScope", DEFAULT_SCOPE)
    rows = []
    diagnostics = []
    if report["kind"] in TLS_KINDS:
        negotiated = {row["profile"]: row for row in observations(report)}
        raw = {row["name"]: row for row in report["profiles"]}
        required = SCOPES[configured_scope]
        extra = [name for name in EXTENDED_PROFILES if name in raw]
        for name in (*required, *extra):
            details = raw.get(name, {})
            leaf = (details.get("chain") or [{}])[0]
            (rows if name in required else diagnostics).append(dict(negotiated.get(name, dict(profile=name, usable=False, group="Unknown",
                                                       signature="Unknown", verification="Not recorded")),
                             protocol=details.get("protocol", "Unknown"), cipher=details.get("cipher", "Unknown"),
                             leafBits=leaf.get("bits", "")))
    results = []
    for profile_id in ids:
        profile = PROFILES[profile_id]
        checks = [row for observation in rows for row in technical_checks(profile_id, observation)]
        if not rows and profile_id in (CNSA, ETSI, BSI, NIST):
            missing = dict(profile="Live TLS assessment required", usable=False, group="Unknown",
                           signature="Unknown", verification="Not recorded", protocol="Unknown", cipher="Unknown")
            checks = technical_checks(profile_id, missing)
        for definition in profile["manual"]:
            review = config.get("reviews", {}).get(definition["code"], {})
            checks.append(dict(definition, method="Operator review", status=review.get("status", UNVERIFIED),
                               evidence=review.get("reference", ""), reviewedBy=review.get("by"), reviewedAt=review.get("at")))
        results.append(dict(id=profile_id, name=profile["name"], edition=profile["edition"], mappingVersion=1,
                            source=profile["source"], scope=profile["scope"], checks=checks,
                            diagnostics=[row for observation in diagnostics for row in technical_checks(profile_id, observation)],
                            verdict=combine([row["status"] for row in checks])))
    return results
