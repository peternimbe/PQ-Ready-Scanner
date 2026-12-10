"""Read-only cryptographic observation and inventory classification."""
import ipaddress
import re
import shutil
import subprocess
import time
from urllib.parse import urlsplit

PROFILES = {
    "Default": [],
    "Hybrid TLS 1.3 only": ["-tls1_3", "-groups", "X25519MLKEM768"],
    "Classical TLS 1.3 only": ["-tls1_3", "-groups", "X25519:P-256"],
}
EXTENDED_PROFILES = {
    "Hybrid P-256 / ML-KEM-768": ["-tls1_3", "-groups", "SecP256r1MLKEM768"],
    "Hybrid P-384 / ML-KEM-1024": ["-tls1_3", "-groups", "SecP384r1MLKEM1024"],
    "ML-KEM-1024 only": ["-tls1_3", "-groups", "MLKEM1024"],
}
TLS_TRANSPORTS = {"https": (443, []), "tls": (None, []), "smtp": (25, ["-starttls", "smtp"]),
                  "imap": (143, ["-starttls", "imap"]), "postgres": (5432, ["-starttls", "postgres"])}
TLS_KINDS = ("HTTPS", "Service TLS")
CLASSICAL_PROFILE = "Classical TLS 1.3 only"

ROLES = ("Key establishment", "Authentication", "Certificate signature", "Signing",
         "Key wrapping", "Encryption", "Hashing", "Library", "Unclassified")
CLASSICAL = re.compile(r"RSA|ECDH|ECDSA|EC(?:PUBLICKEY)|ED25519|ED448|X25519|X448|PRIME256V1|(?:SEC)?P-?(?:256|384|521)|DIFFIE[- ]HELLMAN|FFDHE|\bDH(E)?\b|\bDSA\b", re.I)
PQC = re.compile(r"ML[-_ ]?(?:KEM|DSA)|SLH[-_ ]?DSA", re.I)

def classification(algorithm, role):
    if algorithm == "Unknown":
        return "Unknown"
    if PQC.search(algorithm):
        return "Hybrid" if CLASSICAL.search(algorithm) else "PQC detected"
    if re.search(r"\b(?:MD5|SHA-?1|3DES|RC4|DES)\b", algorithm, re.I) or re.search(r"With(?:MD5|SHA1)(?:Encryption)?$", algorithm, re.I):
        return "Legacy"
    if CLASSICAL.search(algorithm):
        return "Quantum-vulnerable"
    if role in ("Encryption", "Hashing") and re.search(r"AES|CHACHA20|SHA-?[235]|BLAKE", algorithm, re.I):
        return "Symmetric or hash"
    return "Review"

def item(algorithm, role, evidence, confidence="Observed", location=""):
    return dict(algorithm=algorithm, role=role, evidence=evidence, confidence=confidence,
                location=location, classification=classification(algorithm, role))

def endpoint(value, transport="https"):
    if transport not in TLS_TRANSPORTS:
        raise ValueError("Choose a supported TLS transport.")
    if not isinstance(value, str) or len(value) > 2048 or re.search(r"[\x00-\x20\x7f]", value):
        raise ValueError("Enter a valid endpoint or hostname.")
    url = urlsplit(value if "://" in value else transport + "://" + value)
    if url.scheme != transport or not url.hostname or url.username is not None:
        raise ValueError(f"Enter a {transport} endpoint without URL credentials.")
    host = url.hostname.rstrip(".")
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
        host = host.encode("idna").decode("ascii")
        if len(host) > 253 or not all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", part) for part in host.split(".")):
            raise ValueError("The hostname is invalid.")
    if transport != "https" and (url.path not in ("", "/") or url.query or url.fragment):
        raise ValueError("Enter a service host and port without a path, query, or fragment.")
    port = TLS_TRANSPORTS[transport][0] if url.port is None else url.port
    if port is None:
        raise ValueError("Enter an explicit port for direct TLS.")
    if not port:
        raise ValueError("The port must be between 1 and 65535.")
    address = f"[{host}]" if ":" in host else host
    return f"{transport}://{address}:{port}", host, port, is_ip

def command(openssl, args, data="", timeout=8):
    return subprocess.run([openssl, *args], input=data, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout)

def extract(pattern, output, default="Unknown"):
    result = re.search(pattern, output, re.MULTILINE | re.IGNORECASE)
    return result[1].strip() if result else default

def certificate(openssl, pem):
    output = command(openssl, ["x509", "-noout", "-subject", "-issuer", "-dates", "-fingerprint", "-sha256", "-text"], pem, 3).stdout
    info = {
        "subject": extract(r"^subject=(.+)$", output),
        "issuer": extract(r"^issuer=(.+)$", output),
        "expires": extract(r"^notAfter=(.+)$", output),
        "starts": extract(r"^notBefore=(.+)$", output),
        "fingerprint": extract(r"Fingerprint=(.+)$", output),
        "publicKey": extract(r"^\s*Public Key Algorithm:\s*(.+)$", output),
        "bits": extract(r"Public-Key:\s*\((\d+) bit\)", output),
        "signature": extract(r"^\s*Signature Algorithm:\s*(.+)$", output),
    }
    return info

def client_hello_random(trace):
    match = re.search(r"^>>>[^\n]*, ClientHello\n((?:[ \t]+(?:[0-9a-f]{2}[ \t]*)+\n)+)", trace, re.M | re.I)
    if not match:
        return None
    data = bytes.fromhex(match[1])
    return data[6:38].hex() if len(data) >= 38 and data[0] == 1 else None

def scan_tls(value, require_hybrid, progress=None, *, transport="https", extended=False, profiles=None):
    asset, host, port, is_ip = endpoint(value, transport)
    profiles_to_run = PROFILES | EXTENDED_PROFILES if extended else PROFILES
    if profiles is not None:
        profiles_to_run = {name: profiles_to_run[name] for name in profiles}
    transport_switches = TLS_TRANSPORTS[transport][1]
    openssl = shutil.which("openssl")
    if not openssl:
        raise ValueError("OpenSSL was not found on PATH. Install OpenSSL 3.5+ for live checks.")
    address = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    identity = ["-verify_ip", host] if is_ip else ["-servername", host, "-verify_hostname", host]
    profiles, rows, notes, cert_cache = [], [], [], {}
    path_inputs = {}
    version = command(openssl, ["version"], timeout=3).stdout.strip()
    for completed, (name, switches) in enumerate(profiles_to_run.items()):
        if progress:
            progress(completed + 1, len(profiles_to_run) + 2,
                     f"Checking {name} · {completed} of {len(profiles_to_run)} client profiles finished")
        now = time.perf_counter()
        profile = dict(name=name, protocol="Unknown", group="Unknown", cipher="Unknown",
                       authentication="Unknown", trust="Unknown", chain=[], status="Unverified")
        profiles.append(profile)
        try:
            trace = ["-msg"] if name == CLASSICAL_PROFILE else []
            result = command(openssl, ["s_client", "-connect", address, "-showcerts", *transport_switches, *identity, *switches, *trace])
        except subprocess.TimeoutExpired:
            profile.update(status="Timed out", elapsedMs=round((time.perf_counter() - now) * 1000))
            continue
        profile["elapsedMs"] = round((time.perf_counter() - now) * 1000)
        raw = result.stdout + "\n" + result.stderr
        if trace:
            profile["clientHelloRandom"] = client_hello_random(raw)
        profile["protocol"] = extract(r"^New,\s*([^,]+),\s*Cipher is", raw)
        profile["cipher"] = extract(r"^New,\s*[^,]+,\s*Cipher is\s*([^\r\n]+)", raw)
        profile["group"] = extract(r"^(?:Negotiated TLS1\.3 group|Negotiated group|Peer Temp Key|Server Temp Key):\s*(.+)$", raw)
        profile["authentication"] = extract(r"^Peer signature type:\s*(.+)$", raw)
        profile["trust"] = extract(r"^\s*Verify return code:\s*(.+)$", raw)
        if profile["cipher"] in ("(NONE)", "NONE", "Unknown", "0000"):
            unsupported = re.search(r"unsupported group|cannot be set|group .*not found|unknown option", raw, re.I)
            profile["status"] = "Client profile unavailable" if unsupported else "Handshake unverified"
            continue
        profile["status"] = "Negotiated"
        pems = re.findall(r"-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----", result.stdout)
        path_inputs[name] = pems[:16]
        for index, pem in enumerate(pems[:16], 1):
            if pem not in cert_cache:
                cert_cache[pem] = certificate(openssl, pem)
            cert = cert_cache[pem]
            profile["chain"].append(cert)
            if index == 1:
                rows.append(item(cert["publicKey"], "Authentication", f"Leaf certificate public key ({cert['bits']} bits if reported)", location=name))
            rows.append(item(cert["signature"], "Certificate signature", f"Certificate {index} signed by {cert['issuer']}", location=name))
        rows.append(item(profile["group"], "Key establishment", "Negotiated group in the tested connection", "Observed" if profile["group"] != "Unknown" else "Unverified", name))
        if profile["authentication"] != "Unknown":
            rows.append(item(profile["authentication"], "Authentication", "Handshake signature type reported by OpenSSL", location=name))
        if not profile["trust"].startswith("0 "):
            notes.append(f"{name} certificate verification: {profile['trust']}.")
        if profile["protocol"] in ("TLSv1", "TLSv1.1"):
            notes.append(f"{name} negotiated a legacy protocol: {profile['protocol']}.")
        if require_hybrid and classification(profile["group"], "Key establishment") == "Quantum-vulnerable":
            notes.append(f"{name} negotiated classical key establishment. Review this profile against the hybrid requirement.")
    if not rows:
        rows.append(item("Unknown", "Key establishment", "No TLS handshake was positively identified.", "Unverified"))
    if not any(profile["status"] == "Negotiated" for profile in profiles):
        notes.append("Check connectivity, the target port, OpenSSL version, and whether the endpoint requires a client certificate.")
    notes.append("Origin links, other clients and other gateway locations require their own evidence." if transport == "https" else
                 "The result covers this service's TLS negotiation. Account authentication and application operations were outside the probe.")
    return dict(asset=asset, kind="HTTPS" if transport == "https" else "Service TLS",
                transport=transport, extendedProfiles=extended, observations=rows, profiles=profiles, notes=notes, client=version, pathInputs=path_inputs)

RULES = [
    (r"\b(?:RSA(?:_generate_key(?:_ex)?|_new)?|EVP_PKEY_RSA|rsa\.generate_private_key)\b", "RSA", "Unclassified"),
    (r"\b(?:ECDH|X25519|X448)\b", None, "Key establishment"),
    (r"\b(?:ECDSA|Ed25519|Ed448|SECP256R1|secp256k1)\b", None, "Signing"),
    (r"\b(?:ML[-_]?KEM(?:[-_]?\d+)?|X25519MLKEM768)\b", None, "Key establishment"),
    (r"\b(?:ML[-_]?DSA(?:[-_]?\d+)?|SLH[-_]?DSA)\b", None, "Signing"),
    (r"\b(?:AES(?:GCM|CCM)?|ChaCha20Poly1305|3DES|DES|RC4)\b", None, "Encryption"),
    (r"\b(?:SHA-?256|SHA-?384|SHA-?512|SHA-?1|MD5)\b", None, "Hashing"),
    (r"\b(?:openssl|libcrypto|liboqs|cryptography|bouncycastle|libsodium|boringssl|wolfssl|ring|rustls)\b", None, "Library"),
]
RULES = [(re.compile(pattern, re.I), name, role) for pattern, name, role in RULES]

def scan_source(asset, files, progress=None):
    if not isinstance(files, list) or not 1 <= len(files) <= 60:
        raise ValueError("Select 1 to 60 text files.")
    observations = []
    total_matches = 0
    for completed, file in enumerate(files):
        if progress:
            progress(completed + 1, len(files) + 2, f"Inspecting file {completed + 1} of {len(files)}")
        if not isinstance(file, dict) or not isinstance(file.get("text"), str) or not isinstance(file.get("name"), str):
            raise ValueError("Each source entry must have a filename and text.")
        name = file["name"][:240]
        for number, line in enumerate(file["text"].splitlines(), 1):
            if "\x00" in line:
                continue
            for pattern, algorithm, role in RULES:
                match = pattern.search(line)
                if match:
                    total_matches += 1
                    if len(observations) < 300:
                        observations.append(item(algorithm or match[0], role, "Matched a source or configuration heuristic", "Inferred", f"{name}:{number}"))
    notes = ["Text matches can include comments, tests and unused dependencies. A match needs runtime or configuration confirmation."]
    if total_matches > 300:
        notes.append(f"Stored the first 300 of {total_matches} matching lines and rule combinations.")
    if not observations:
        notes.append("The selected files had no matches for the included rules.")
    return dict(asset=asset, kind="Source", observations=observations, profiles=[], notes=notes)
