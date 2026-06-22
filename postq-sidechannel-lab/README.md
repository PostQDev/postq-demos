# postq-sidechannel-lab

A small, self-contained lab that **demonstrates side-channel leaks in a PQC
(ML-KEM-themed) service wrapper** — leaking the same demo key through **three
different channels** — and then shows a hardened version of each that removes the
leak.

Every endpoint has an identical request shape and an (almost) identical response
body. What leaks is never the response *content* — it's an **observable**: how
long the response takes, how big it is, or which error it returns.

| Channel | Vulnerable endpoint | Hardened twin | What the attacker observes | Real-world name |
|---|---|---|---|---|
| **time** | `POST /vulnerable/decaps` | `POST /hardened/decaps` | response **latency** | Lucky 13, KyberSlash |
| **size** | `POST /vulnerable/decaps-size` | `POST /hardened/decaps-size` | compressed **length** | CRIME / BREACH |
| **error** | `POST /vulnerable/decaps-error` | `POST /hardened/decaps-error` | which **validity answer** | Bleichenbacher / POODLE / ROBOT |

A local `attack.py` recovers the demo wrapper key `pq-key` from each vulnerable
endpoint using only that channel's observable, then runs the same attack against
each hardened twin and recovers nothing. All three use the **same** byte-by-byte
recovery loop — only the observable changes.

> **This does not break ML-KEM. It demonstrates how a PQC service wrapper can
> leak private material through timing, size, and error side channels.**

---

## 1. What this demo proves

- A cryptographic service can be **correct at the algorithm level** (ML-KEM /
  Kyber) and still **leak secret material** because of how the surrounding
  *wrapper* code compares, compresses, or reports errors on that secret.
- The **same secret** falls out three different ways — proving side channels are
  about *what an attacker can observe*, not about the response body (which is
  effectively constant: `{"status": "reject"}`):
  - **time** — a non-constant-time comparison makes latency grow with the
    correct-prefix length.
  - **size** — compressing the secret together with attacker input makes the
    response *shrink* as the guess overlaps more of the secret (CRIME/BREACH).
  - **error** — a structural/validity check leaks one bit ("valid prefix?") per
    request through the status code (a padding-oracle).
- Each leak is recovered **one character at a time**, and the size/error channels
  are **deterministic** (no statistics needed).
- The **fixes are cheap and well understood**: constant-time comparison, uniform
  response timing, fixed response size, and uniform errors.

## 2. What this demo does **not** prove

- It does **not** break, weaken, or attack ML-KEM / Kyber. The KEM math is
  assumed correct and is not the target.
- It does **not** attack Azure, Azure Key Vault, Entra ID, or any real or
  third-party service. The only "secret" is the demo string `pq-key`,
  which protects nothing.
- It is **not** a general statement that PQC is insecure. The opposite: it shows
  that PQC deployments need the same **constant-time, side-channel-aware
  engineering** that classical crypto has always required.

This is a deliberately vulnerable lab service that **you own and run yourself**.

---

## 3. Local run

Run with Docker:

```bash
docker build -t postq-sidechannel-lab .
docker run -p 8080:8080 postq-sidechannel-lab
```

In another terminal, run the attack:

```bash
python attack.py --base-url http://localhost:8080            # time channel (default)
python attack.py --base-url http://localhost:8080 --mode all # all three channels
```

> `attack.py` needs the `requests` package: `pip install requests` (or
> `pip install -r requirements.txt`).

Prefer not to use Docker? Run the app directly:

```bash
pip install -r requirements.txt
python app.py            # serves on http://localhost:8080
```

Useful knobs:

- `--mode {time,size,error,all}` (attack, default `time`) — which side channel
  to attack.
- `LEAK_DELAY_MS` (server, default `12`) — per-correct-character delay on the
  **time** endpoint. Increase it (e.g. `25`) when attacking over a noisy network
  so the signal dominates jitter. (Size/error don't need this — they're
  deterministic.)
- `HARDENED_FLOOR_MS` (server, default `250`) — uniform response floor for the
  hardened **time** endpoint.
- `--samples` (attack, default `6`) — rounds per character for the **time**
  channel; raise to `10` for remote/noisy targets.
- `--distribution` (attack) — print the observable-vs-prefix ladder for each
  attacked channel (see below).

## 4. Azure deploy (Azure Container Apps)

```bash
az login
chmod +x deploy_azure.sh cleanup_azure.sh
./deploy_azure.sh
```

The script builds the image in the cloud (`az acr build`, **no local Docker
needed**), deploys a single-replica Container App with external ingress on port
8080, and prints the FQDN and base URL. Then attack the deployed endpoint:

```bash
python attack.py --base-url https://<your-app>.<region>.azurecontainerapps.io --mode all --samples 10
```

> The app is pinned to **one replica** on purpose: a timing demo must hit the
> same process every request, otherwise the ingress load balancer adds noise.
> (The size and error channels are deterministic and would survive multiple
> replicas, but the time channel would not.)

Default resource names (override via environment variables):

```
RESOURCE_GROUP=rg-postq-sidechannel-lab
LOCATION=westus2
ACR_NAME=<auto-generated unique name>
APP_NAME=postq-sidechannel-lab
ENV_NAME=postq-sidechannel-env
IMAGE_NAME=postq-sidechannel-lab
```

## 5. Cleanup

```bash
./cleanup_azure.sh
```

This deletes the whole resource group (registry, environment, app, image):

```bash
az group delete --name rg-postq-sidechannel-lab --yes --no-wait
```

---

## 6. Expected output

Run all three channels with `--mode all --distribution`. Each vulnerable endpoint
leaks `pq-key`; each hardened twin leaks nothing. The observables differ:

**TIME** — latency climbs with the correct prefix, so the right next char is the *slowest*:

```
== [time] Attacking VULNERABLE endpoint: .../vulnerable/decaps ==
pos=0 best='p' recovered='p' median=8.8 ms delta=7.5 ms
pos=1 best='q' recovered='pq' median=17.3 ms delta=7.0 ms
...
pos=5 best='y' recovered='pq-key' median=48.7 ms delta=6.8 ms
pos=6 no timing signal (delta=0.4 ms < 3.5 ms) — stopping
```

**SIZE** — the response *shrinks* as the guess overlaps more of the secret, so the right next char is the *smallest* (deterministic, 1 request/candidate):

```
== [size] Attacking VULNERABLE endpoint: .../vulnerable/decaps-size ==
pos=0 best='p' recovered='p' len=215 B (baseline 230 B, -14 B)
pos=1 best='q' recovered='pq' len=215 B (baseline 230 B, -14 B)
...
pos=5 best='y' recovered='pq-key' len=138 B (baseline 219 B, -81 B)
pos=6 no size signal (baseline-min=2 B < 3 B) — stopping
```

**ERROR** — a correct prefix returns `HTTP 422` ("reached MAC stage"), a wrong one `HTTP 400` ("format reject"). One bit/request, fully deterministic:

```
== [error] Attacking VULNERABLE endpoint: .../vulnerable/decaps-error ==
pos=0 best='p' recovered='p' (HTTP 422 = prefix valid)
...
pos=5 best='y' recovered='pq-key' (HTTP 422 = prefix valid)
pos=6 no valid-prefix answer (all != 422) — stopping
```

**Combined summary:**

```
==================== SUMMARY ====================
channel  vulnerable recovered     hardened recovered
time     pq-key                   (none)
size     pq-key                   (none)
error    pq-key                   (none)

Conclusion: each vulnerable wrapper leaked the same private key through a
different observable (time / size / error); each hardened wrapper removed it.
This does not break ML-KEM — it shows a PQC service wrapper leaking material.
```

The `--distribution` ladders make each leak obvious at a glance — vulnerable
changes with the prefix, hardened is flat:

```
Timing distribution — VULNERABLE:    1.5 →  9.5 → 24.3 → 39.0 → 46.2 ms   (climbs)
Timing distribution — HARDENED:    ~128 ms at every prefix                (flat)

Compressed-size — VULNERABLE:    222 → 215 → 209 → 204 → 138 B            (shrinks)
Compressed-size — HARDENED:      256 B at every prefix                    (flat)

Error-status — VULNERABLE:    400 → 422 → 422 → 422 → 422                 (flips)
Error-status — HARDENED:      400 at every prefix                         (flat)
```

> Exact values vary with `LEAK_DELAY_MS`, `HARDENED_FLOOR_MS`, and network
> conditions. The **shape** is the point: vulnerable moves with the prefix;
> hardened doesn't.

---

## 7. Prevention explanation

### TIME — non-constant-time comparison

```python
def leaky_prefix_check(guess, secret):
    for i in range(min(len(guess), len(secret))):
        if guess[i] != secret[i]:
            return False        # secret-dependent EARLY RETURN
        time.sleep(LEAK_DELAY_S)  # work done per CORRECT character
    return len(guess) == len(secret)
```

The early return + per-correct-char work makes response time encode the
correct-prefix length. **Fix (hardened):** `hmac.compare_digest`, no
secret-dependent branching, and a fixed response-time floor so every reply takes
the same wall-clock time.

### SIZE — compression oracle (CRIME / BREACH)

The vulnerable endpoint compresses the secret and the attacker's reflected guess
together. A guess that shares a longer prefix with the secret creates a longer
repeated run, so DEFLATE shrinks the response. **TLS encrypts content but not
length**, so the attacker reads the size straight off the wire. **Fix
(hardened):** never compress attacker input together with secrets, and return a
fixed-length response so size carries no information.

> The lab amplifies the signal (it compresses many interleaved secret/guess
> pairs) so a single byte of overlap is clearly visible. Real BREACH uses canary
> padding and many trials to pull the same signal out of noisier pages.

### ERROR — padding / validity oracle (Bleichenbacher / POODLE / ROBOT)

The vulnerable endpoint returns a *different error stage* depending on whether
the guess is a structurally valid prefix (`HTTP 422` vs `400`). That single bit,
queried adaptively, recovers the secret. This is the exact shape of a
padding-oracle, which has repeatedly broken **correct** crypto. **Fix
(hardened):** return an identical status and body regardless of validity — uniform
errors, no structural tell.

> Note: adding **random jitter / random padding** is *not* a fix — averaging over
> enough samples defeats it. The real mitigations are constant-time logic and a
> uniform response envelope (time, size, **and** error), which is what the
> hardened endpoints use.

## 8. PQC mapping

- **This does not break ML-KEM.** The KEM algorithm is assumed correct.
- It shows how a **PQC / KEM service wrapper can leak private material** through
  three observables even if the underlying crypto is correct. Each maps to a real
  attack family:
  - **time** → Lucky 13 (TLS), and **KyberSlash (2024)** — a secret-dependent
    division in real ML-KEM/Kyber code leaked the key through timing.
  - **size** → **CRIME (2012)** and **BREACH (2013)** — compression length leaks
    secrets even over HTTPS.
  - **error** → **Bleichenbacher (1998)**, **POODLE (2014)**, **ROBOT (2017)** —
    a one-bit validity oracle decrypts/recovers material from correct crypto.
- Real PQC systems therefore need: **constant-time implementations**, **uniform
  timing**, **uniform response size**, **uniform error handling**, **fuzzing**,
  **timing/statistical tests in CI**, **rate limiting**, and **careful review of
  optimized/fast paths** (a common place for data-dependent branches to sneak
  back in — see Clangover 2024, where a compiler reintroduced a Kyber leak).

---

## Repository layout

```
postq-sidechannel-lab/
├── app.py             # Flask: /, /public-key, and time/size/error vuln+hardened endpoints
├── attack.py          # Local attack with --mode time|size|error|all + distribution ladders
├── requirements.txt   # flask, gunicorn, requests (optional: oqs)
├── Dockerfile         # python:3.12-slim + gunicorn on :8080
├── deploy_azure.sh    # Build (cloud) + deploy to Azure Container Apps
├── cleanup_azure.sh   # Delete the resource group
└── README.md
```

## Safety boundary

Everything here targets **only** the local or user-deployed lab endpoint. There
is no offensive scanning of third-party services, and nothing in this repo
attacks Azure, Azure Key Vault, Entra ID, ML-KEM, or any real key material.
