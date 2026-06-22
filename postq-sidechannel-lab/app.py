"""postq-sidechannel-lab — a deliberately vulnerable PQC-wrapper side-channel lab.

This Flask service exposes an ML-KEM-themed "decapsulation" API and leaks the
same demo wrapper key through THREE different side channels, each with a
hardened twin that closes the leak:

  TIME  (how long the response takes)
    * POST /vulnerable/decaps        — secret-dependent timing (Lucky 13 / KyberSlash shape)
    * POST /hardened/decaps          — constant-time compare + uniform timing

  SIZE  (how big the compressed response is)
    * POST /vulnerable/decaps-size   — compression oracle (CRIME / BREACH shape)
    * POST /hardened/decaps-size     — fixed-length response; no size signal

  ERROR (which validity answer comes back)
    * POST /vulnerable/decaps-error  — prefix/validity oracle (Bleichenbacher / POODLE / ROBOT shape)
    * POST /hardened/decaps-error    — uniform error; no structural signal

All three recover the SAME secret with the SAME byte-by-byte loop; only the
*observable* differs (time vs. size vs. error).

SAFETY / SCOPE
--------------
This is a self-contained lab service that you own and run yourself. It does NOT
attack Azure, Azure Key Vault, Entra ID, or any real service. The only secret
involved is the demo string ``DEMO_PRIVATE_KEY`` below — there is no real key
material anywhere in this app.

    This does not break ML-KEM. It demonstrates how a PQC service wrapper can
    leak private material through timing, size, and error side channels.

The real cryptographic algorithm (ML-KEM / Kyber) is assumed correct. The bugs
being demonstrated live in the *wrapper* around it. That class of bug is real and
has bitten many otherwise-correct crypto deployments.
"""

import base64
import gzip
import hashlib
import hmac
import os
import time

from flask import Flask, Response, jsonify, request

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Demo configuration
# ---------------------------------------------------------------------------

# Demo-only "wrapper" secret. This is NOT a real key and protects nothing. The
# whole point of the lab is to recover this string from timing alone. Kept short
# so the character-by-character attack finishes quickly, even over the internet.
DEMO_PRIVATE_KEY = "pq-key"

# Per-correct-character delay for the vulnerable endpoint (8-15 ms is a good
# range for a visible-but-quick demo). Configurable so the leak can be made
# larger than the network jitter when running against a remote (Azure) host.
LEAK_DELAY_S = max(0.0, float(os.environ.get("LEAK_DELAY_MS", "12")) / 1000.0)

# Fixed response-time floor for the hardened endpoint. Every hardened response
# is padded up to (at least) this wall-clock duration, removing the timing
# signal regardless of the guess.
HARDENED_FLOOR_S = max(0.0, float(os.environ.get("HARDENED_FLOOR_MS", "250")) / 1000.0)

# Size channel (CRIME/BREACH): a known field-name "anchor" that prefixes both the
# secret value and the attacker-reflected guess in the compressed body. The
# anchor guarantees a >=3-byte run for DEFLATE to match even at position 0.
SIZE_ANCHOR = "wrapper_key="
# How many interleaved secret/guess line pairs to compress. Higher = stronger,
# more reliable size signal (each correct prefix byte extends N back-references).
SIZE_AMPLIFY = 40
# Fixed length (bytes) of every hardened size response, so size carries no info.
HARDENED_SIZE_BYTES = 256

DISCLAIMER = (
    "This does not break ML-KEM. It demonstrates how a PQC service wrapper can "
    "leak private material through timing, size, and error side channels."
)


# ---------------------------------------------------------------------------
# Public key (pseudo by default; real ML-KEM-768 if liboqs happens to be present)
# ---------------------------------------------------------------------------

def _pseudo_public_key() -> bytes:
    """Deterministic, clearly-labeled PSEUDO ML-KEM-768 public key.

    ML-KEM-768 public keys are 1184 bytes. We expand a fixed seed to that length
    so ``/public-key`` returns a stable, realistically-shaped blob without
    requiring liboqs to be built into the container. It is NOT a real key.
    """
    out = bytearray()
    counter = 0
    seed = b"postq-sidechannel-lab/ML-KEM-768-DEMO/public-key"
    while len(out) < 1184:
        out += hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return bytes(out[:1184])


_PUBLIC_KEY_ALG = "ML-KEM-768-DEMO"
_PUBLIC_KEY_B64 = base64.b64encode(_pseudo_public_key()).decode()

# Optional upgrade: if liboqs-python ("oqs") is installed, publish a *real*
# ML-KEM-768 public key instead. This is never required and the demo never
# depends on it — the timing behaviour is identical either way.
try:  # pragma: no cover - exercised only when oqs is installed
    import oqs  # type: ignore

    _kem = oqs.KeyEncapsulation("ML-KEM-768")
    _PUBLIC_KEY_B64 = base64.b64encode(_kem.generate_keypair()).decode()
    _PUBLIC_KEY_ALG = "ML-KEM-768"
except Exception:  # noqa: BLE001 - any failure simply keeps the pseudo key
    pass


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _read_request():
    """Parse the JSON body, tolerating malformed input.

    Returns ``(ciphertext_b64, key_guess)`` as strings. Bad input never changes
    the response body or (for the hardened path) the response timing.
    """
    data = request.get_json(silent=True) or {}
    ciphertext_b64 = data.get("ciphertext_b64", "")
    key_guess = data.get("key_guess", "")
    if not isinstance(ciphertext_b64, str):
        ciphertext_b64 = ""
    if not isinstance(key_guess, str):
        key_guess = ""
    return ciphertext_b64, key_guess


def _simulate_decaps(ciphertext_b64: str) -> None:
    """Simulate the PQC decapsulation boundary (shape only, secret-independent).

    A real wrapper would run ML-KEM decapsulation here. We just do a tiny,
    constant, secret-independent piece of work so the endpoint looks realistic.
    Its cost does not depend on ``DEMO_PRIVATE_KEY`` or on the guess.
    """
    try:
        base64.b64decode(ciphertext_b64.encode(), validate=False)
    except Exception:  # noqa: BLE001 - malformed ciphertext is ignored
        pass


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/")
def index():
    return jsonify(
        {
            "service": "postq-sidechannel-lab",
            "description": (
                "Intentionally vulnerable PQC-wrapper timing side-channel lab. "
                "Compare /vulnerable/decaps with /hardened/decaps."
            ),
            "disclaimer": DISCLAIMER,
            "algorithm": _PUBLIC_KEY_ALG,
            "endpoints": {
                "GET /": "This description.",
                "GET /public-key": "Return the (demo) ML-KEM public key.",
                "POST /vulnerable/decaps": "TIME channel: leaks the key via response timing.",
                "POST /hardened/decaps": "TIME hardened: constant-time + uniform timing.",
                "POST /vulnerable/decaps-size": "SIZE channel: compression oracle (CRIME/BREACH).",
                "POST /hardened/decaps-size": "SIZE hardened: fixed-length response.",
                "POST /vulnerable/decaps-error": "ERROR channel: prefix/validity oracle (Bleichenbacher).",
                "POST /hardened/decaps-error": "ERROR hardened: uniform error response.",
            },
            "channels": {
                "time": "what the attacker observes = how long the response takes",
                "size": "what the attacker observes = compressed response length",
                "error": "what the attacker observes = which validity answer comes back",
            },
            "safety": (
                "Self-contained lab service you own. Do not point attacks at any "
                "real service — only at this lab endpoint."
            ),
        }
    )


@app.get("/public-key")
def public_key():
    return jsonify({"alg": _PUBLIC_KEY_ALG, "public_key_b64": _PUBLIC_KEY_B64})


def leaky_prefix_check(guess: str, secret: str) -> bool:
    """VULNERABLE BY DESIGN comparison.

    Two classic timing-leak ingredients combined:
      1. a secret-dependent *early return* on the first mismatching character, and
      2. work (a sleep) that is performed once per *correct* leading character.

    The result is that the response time grows with the length of the correct
    prefix of ``guess`` — which is exactly enough to recover ``secret`` one
    character at a time.
    """
    for i in range(min(len(guess), len(secret))):
        if guess[i] != secret[i]:
            return False
        time.sleep(LEAK_DELAY_S)
    return len(guess) == len(secret)


@app.post("/vulnerable/decaps")
def vulnerable_decaps():
    ciphertext_b64, key_guess = _read_request()

    # Simulate the PQC decapsulation boundary (constant, secret-independent).
    _simulate_decaps(ciphertext_b64)

    # The leak: timing depends on how many leading characters of the guess match
    # the demo wrapper key. The boolean result is intentionally discarded.
    leaky_prefix_check(key_guess, DEMO_PRIVATE_KEY)

    # Always the exact same body — only the *timing* differs. The secret is
    # never placed in the response or in logs.
    return jsonify({"status": "reject"})


@app.post("/hardened/decaps")
def hardened_decaps():
    start = time.perf_counter()

    ciphertext_b64, key_guess = _read_request()

    # Same simulated decapsulation boundary.
    _simulate_decaps(ciphertext_b64)

    # (1) Constant-time comparison: no secret-dependent branch or early return.
    is_valid = hmac.compare_digest(key_guess, DEMO_PRIVATE_KEY)

    # (2) Identical generic work for every request, regardless of the guess. The
    #     digest is computed and discarded so all code paths look the same.
    hmac.new(
        b"postq-sidechannel-lab",
        (ciphertext_b64 + "\x00" + key_guess).encode(),
        hashlib.sha256,
    ).digest()

    # The response is identical whether or not the guess was correct.
    _ = is_valid

    # (3) Uniform response time: pad every request up to a fixed floor so the
    #     attacker observes the same latency no matter what they send.
    elapsed = time.perf_counter() - start
    if elapsed < HARDENED_FLOOR_S:
        time.sleep(HARDENED_FLOOR_S - elapsed)

    return jsonify({"status": "reject"})


# ===========================================================================
# SIZE channel — a compression oracle (CRIME / BREACH)
#
# TLS encrypts content but NOT length. If a response compresses the secret and
# attacker-reflected input together, a guess that shares a longer prefix with
# the secret creates a longer repeated run, so DEFLATE shrinks the response.
# The attacker never sees the secret in cleartext — only the COMPRESSED LENGTH,
# which is visible even over HTTPS. Correct next character => smallest response.
# ===========================================================================

def _leaky_compressed_body(guess: str) -> bytes:
    """Compress the secret field and the reflected guess together (VULNERABLE).

    Both share the known ``SIZE_ANCHOR`` prefix, so even a 1-character correct
    guess produces a >=3-byte run (anchor + char) for DEFLATE to back-reference.

    To turn DEFLATE's coarse, bucketed length codes into a crisp per-character
    signal we emit ``SIZE_AMPLIFY`` interleaved secret/guess line pairs, each
    tagged with a matching line index. A correct prefix byte then extends every
    one of those back-references at once (N-fold amplification), so the compressed
    length drops monotonically and the correct candidate is the unique minimum.
    This is the same "compression reveals overlap" principle as CRIME/BREACH,
    amplified so it is reliable in a quick demo.
    """
    lines = []
    for i in range(SIZE_AMPLIFY):
        lines.append(f"{i}:{SIZE_ANCHOR}{DEMO_PRIVATE_KEY}")
        lines.append(f"{i}:{SIZE_ANCHOR}{guess}")
    return gzip.compress("\n".join(lines).encode(), 9)


@app.post("/vulnerable/decaps-size")
def vulnerable_decaps_size():
    _, key_guess = _read_request()

    # The body is compressed gibberish (the secret never appears in cleartext);
    # only its LENGTH leaks. Returned as raw bytes so Content-Length == the
    # compressed size exactly, which is what an attacker reads off the wire.
    payload = _leaky_compressed_body(key_guess)
    return Response(payload, mimetype="application/octet-stream")


@app.post("/hardened/decaps-size")
def hardened_decaps_size():
    _read_request()

    # Defense: never compress attacker-controlled input together with the secret,
    # and pad every response to a fixed length so size carries no information.
    payload = b"\x00" * HARDENED_SIZE_BYTES
    return Response(payload, mimetype="application/octet-stream")


# ===========================================================================
# ERROR channel — a prefix / validity oracle (Bleichenbacher / POODLE / ROBOT)
#
# The wrapper leaks ONE BIT per request through its response *type*: whether the
# guess was structurally valid (here: a correct prefix of the secret). Real
# padding oracles leak "was the padding/MAC valid?" the same way, and that single
# bit is enough to decrypt or recover material from otherwise-correct crypto.
# Deterministic: exactly one candidate per position returns the "valid" answer.
# ===========================================================================

@app.post("/vulnerable/decaps-error")
def vulnerable_decaps_error():
    _, key_guess = _read_request()

    # VULNERABLE: a correct, non-empty prefix gets past the first ("format")
    # check and fails later at the "mac" stage (HTTP 422). A wrong prefix is
    # rejected immediately at the "format" stage (HTTP 400). The two distinct
    # error stages are the leak — the body is otherwise the same "reject".
    if key_guess and DEMO_PRIVATE_KEY.startswith(key_guess):
        return jsonify({"status": "reject", "stage": "mac"}), 422
    return jsonify({"status": "reject", "stage": "format"}), 400


@app.post("/hardened/decaps-error")
def hardened_decaps_error():
    _, key_guess = _read_request()

    # Defense: do the constant-time check, then return an IDENTICAL status and
    # body regardless of whether the guess was valid or a correct prefix. No
    # structural information leaks through the error channel.
    _ = hmac.compare_digest(key_guess, DEMO_PRIVATE_KEY)
    return jsonify({"status": "reject"}), 400


if __name__ == "__main__":
    # Local convenience runner. Production/containers use gunicorn (see Dockerfile).
    port = int(os.environ.get("PORT", "8080"))
    app.run(host="0.0.0.0", port=port)
