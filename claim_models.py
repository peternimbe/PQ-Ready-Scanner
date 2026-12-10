"""Offline supervised claim classifiers. TLS evidence is evaluated separately."""
import cmath
import math
import re
from collections import Counter
from functools import lru_cache

MODES = {
    "rules": "Rule-based",
    "classical_ml": "Classical ML",
    "quantum_ml": "Quantum ML (simulated)",
}

TRAINING = {
    "hybrid": (
        "A combined traditional and post quantum key exchange is negotiated by capable clients",
        "Compatible devices can establish session keys with hybrid key agreement",
        "A hybrid key exchange is available to clients that can negotiate it",
        "The HTTPS service offers hybrid protection for key establishment",
        "The observed public link negotiated a hybrid session key exchange",
    ),
    "key": (
        "Compatible clients negotiate post quantum key agreement",
        "The portal offers quantum resistant key establishment",
        "The TLS connection sets up session keys with post quantum key exchange",
        "Post quantum key establishment works for the observed public connection",
        "Post quantum cryptography protects the key exchange for supported devices",
    ),
    "auth": (
        "A tested client observed a post quantum server signature",
        "Post quantum digital signatures identify the server",
        "The server proves its identity with post quantum signatures",
        "The handshake uses post quantum cryptography to authenticate the server",
        "The service signs its server authentication with a post quantum signature",
    ),
    "rsa": (
        "The endpoint proves its identity with an RSA signature",
        "Verifying the server uses RSA signatures",
        "The handshake authentication is an RSA signature",
        "RSA signatures authenticate the web server",
        "The server identity was confirmed using an RSA signature",
    ),
    "rsa_pss": (
        "RSA PSS signatures authenticate the server",
        "The server proves its identity with RSA-PSS",
        "The handshake used PSS padding for the RSA server signature",
        "RSA-PSS protects server identity during the handshake",
        "An RSA PSS signature verified server authentication",
    ),
    "classical_x25519": (
        "The tested TLS connection negotiated ordinary X25519 for key agreement",
        "The observed endpoint uses X25519 alone for key establishment",
        "The conventional key exchange uses X25519",
        "The TLS client negotiated classical X25519 key agreement",
        "The connection completed a traditional X25519 key exchange",
    ),
}
STOP = {"a", "an", "the", "of", "with", "to", "its", "for", "by", "in", "is", "was", "our", "and", "at", "here"}
ALIASES = {
    "connects": "connection", "connections": "connection", "negotiated": "negotiate",
    "negotiates": "negotiate", "negotiate": "negotiate", "available": "support",
    "supports": "support", "offers": "support", "compatible": "capable",
    "signature": "signature", "signatures": "signature", "traditional": "classical",
    "conventional": "classical", "ordinary": "classical", "authenticate": "authentication",
    "authenticates": "authentication", "authenticated": "authentication",
    "clients": "client", "devices": "client", "uses": "use", "used": "use",
    "servers": "server", "keys": "key", "agreement": "exchange", "establishment": "exchange",
    "quantum-resistant": "post_quantum",
}

def tokens(text):
    text = re.sub(r"(?:post[- ]quantum|pqc|quantum[- ]resistant)", "post_quantum", text.casefold())
    return [ALIASES.get(word, word) for word in re.findall(r"[a-z0-9_]+", text) if word not in STOP]

def features(text):
    words = tokens(text)
    return Counter(words + [f"{a} {b}" for a, b in zip(words, words[1:])])

TRAIN = [(topic, features(text)) for topic, examples in TRAINING.items() for text in examples]
DF = Counter(term for _, vector in TRAIN for term in vector)
IDF = {term: (1 + math.log((1 + len(TRAIN)) / (1 + count))) * (0.65 if " " in term else 1)
       for term, count in DF.items()}

def normalize(vector):
    weights = {term: (1 + math.log(count)) * IDF[term] for term, count in vector.items() if term in IDF}
    norm = math.sqrt(sum(weight ** 2 for weight in weights.values()))
    return {term: weight / norm for term, weight in weights.items()} if norm else {}

VECTORS = [(topic, normalize(vector)) for topic, vector in TRAIN]

def cosine(a, b):
    return sum(weight * b.get(term, 0) for term, weight in a.items())

def affinities(vector):
    return tuple(max(cosine(vector, example) for label, example in VECTORS if label == topic)
                 for topic in TRAINING)

def statevector(values):
    """Simulate H on each qubit followed by data-dependent single and pair Z phases."""
    n = len(values)
    amplitude = 1 / math.sqrt(2 ** n)
    state = []
    for basis in range(2 ** n):
        z = [1 if not (basis >> i & 1) else -1 for i in range(n)]
        single = sum(value * sign for value, sign in zip(values, z))
        pair = sum(values[i] * values[(i + 1) % n] * z[i] * z[(i + 1) % n] for i in range(n))
        state.append(amplitude * cmath.exp(1j * (1.7 * single + 0.65 * pair)))
    return tuple(state)

QUANTUM_TRAIN = [(topic, statevector(affinities(vector))) for topic, vector in VECTORS]

def fidelity(a, b):
    return min(1.0, abs(sum(x.conjugate() * y for x, y in zip(a, b))) ** 2)

def guarded_topic(text):
    value = text.casefold().replace("‑", "-").replace("–", "-")
    # Keep richer scope, alternatives and negation in the full-clause rules.
    if re.search(r"https?://|\b[\w-]+\.[a-z]{2,}\b|[?\"“”]|\b(?:all|every|only|always|never|not|no|without|except|but|however|unless|or|if|could|might|will|soon|plan|planned|can.t|don.t|doesn.t|isn.t|aren.t|must|should|internal|downstream|origin|back[- ]?end|upstream|behind|certificate|firmware|fully|company|organization|organisation|future|third[- ]party|fallback|including|would|design|default|expects?|expected|says?|said|assert\w*|promise\w*|require\w*|reject\w*|fails?|failed|assum\w*|claim\w*|guarantee|switch|before|after|prior)\b", value):
        return None
    words = set(tokens(value))
    if not words & {"connection", "tls", "https", "endpoint", "portal", "server", "public", "client", "handshake", "service"}:
        return None
    if len(words) < 5:
        return None
    key = "key" in words and bool(words & {"exchange", "session", "negotiate"})
    auth = bool(words & {"signature", "authentication", "identity"}) and bool(words & {"server", "handshake", "identity"})
    if key and auth:
        return None
    if key:
        if "hybrid" in words:
            return "hybrid"
        if "post_quantum" in words:
            return "key"
        if "x25519" in words and words & {"classical", "alone"}:
            return "classical_x25519"
    if auth:
        if "rsa" in words and "post_quantum" in words:
            return None
        if "rsa" in words:
            return "rsa_pss" if "pss" in words else "rsa"
        if "post_quantum" in words:
            return "auth"
    return None

@lru_cache(maxsize=256)
def predict(text, mode):
    guard = guarded_topic(text)
    vector = normalize(features(text))
    if not guard or not vector:
        return None
    if mode == "classical_ml":
        scores = dict(zip(TRAINING, affinities(vector)))
        minimum, margin = 0.22, 0.025
    else:
        state = statevector(affinities(vector))
        scores = {topic: max(fidelity(state, example) for label, example in QUANTUM_TRAIN if label == topic)
                  for topic in TRAINING}
        minimum, margin = 0.38, 0.015
    order = sorted(scores, key=scores.get, reverse=True)
    first, second = order[:2]
    if first != guard or scores[first] < minimum or scores[first] - scores[second] < margin:
        return None
    return first
