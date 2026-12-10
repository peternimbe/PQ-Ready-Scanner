"""Exercise the scanner against authenticated TLS configurations on loopback."""
import os
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from scanner import scan_tls

CASES = {
    "mixed": ("X25519MLKEM768:X25519", True),
    "classical": ("X25519", True),
    "untrusted": ("X25519MLKEM768:X25519", False),
    "hybrid_only": ("X25519MLKEM768", True),
}

def loopback_reports():
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("Install OpenSSL 3.5+ or use --fixtures-only.")
    version = subprocess.check_output([openssl, "version"], text=True, timeout=5).strip()
    with tempfile.TemporaryDirectory() as folder:
        cert, key = Path(folder) / "cert.pem", Path(folder) / "key.pem"
        other, other_key = Path(folder) / "other.pem", Path(folder) / "other-key.pem"
        for destination, private_key in [(cert, key), (other, other_key)]:
            subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                            "-keyout", str(private_key), "-out", str(destination)],
                           check=True, capture_output=True, timeout=10)
        previous = os.environ.get("SSL_CERT_FILE")
        os.environ["SSL_CERT_FILE"] = str(cert)
        try:
            observed = {}
            for name, (groups, trusted) in CASES.items():
                with socket.socket() as reserve:
                    reserve.bind(("127.0.0.1", 0))
                    port = reserve.getsockname()[1]
                selected_cert, selected_key = (cert, key) if trusted else (other, other_key)
                server = subprocess.Popen([openssl, "s_server", "-accept", f"127.0.0.1:{port}",
                                           "-cert", str(selected_cert), "-key", str(selected_key),
                                           "-tls1_3", "-groups", groups, "-www"],
                                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                          stderr=subprocess.DEVNULL)
                try:
                    for _ in range(40):
                        if server.poll() is not None:
                            raise RuntimeError(f"The local TLS server could not start for {name}.")
                        try:
                            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                                break
                        except OSError:
                            time.sleep(0.05)
                    else:
                        raise RuntimeError(f"The local TLS server did not become reachable for {name}.")
                    observed[name] = scan_tls(f"https://127.0.0.1:{port}", require_hybrid=False)["profiles"]
                finally:
                    server.terminate()
                    try:
                        server.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        server.kill()
                        server.wait()
        finally:
            if previous is None:
                os.environ.pop("SSL_CERT_FILE", None)
            else:
                os.environ["SSL_CERT_FILE"] = previous
    return version, observed
