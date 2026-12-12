# ADR-003: PQC EKM Endpoints, >=384-Bit ECC Floor, ECDSA-P256 Deprecation & Automated CI Verification (`v3.0.0`)

## Status
Accepted (`2026-12-12`)

## Context
Following the late-2026 **NISTIR 8547** PQC transition mandate and accelerated early-2027 browser/OS distrust deadlines (**Microsoft Windows Feb 23, 2027**; **Google Chrome & Microsoft Edge Mar 15, 2027** for ECDSA P-256 CA chains), `ctm-ekm-lab` must align with `crypto-lab v3.0.0` by:
1. Eliminating legacy `RSA-2048` certificate generation and prohibiting all elliptic curves below 384 bits (`ECDSA-P256`/`secp256r1`/`prime256v1`, `ES256` JWTs).
2. Exposing native **FIPS 203 (`ML-KEM-768`)** and **FIPS 204 (`ML-DSA-65`)** REST endpoints on `mock-cm-ce/server.py` backed by `cryptography>=51.0.1` (OpenSSL 3.5+/4.0) over strict **TLS 1.3 + mTLS**.
3. Establishing automated build & deploy verification via GitHub Actions (`ci-tests.yml` + SHA-pinned `jsi-build-verify` `v1.0.5`).

## Before vs. After: What Used to Be Acceptable vs. What Must Now Be Considered

| Control Plane Area | Before (`v2.0.0` / Previously Acceptable) | Now (`v3.0.0` / Mandatory Consideration) |
| :--- | :--- | :--- |
| **Vault/Proxy mTLS Certs** | `scripts/generate_vault_oidc_certs.sh` generated `RSA-2048` + `SHA-256` leaf certs. | **DISALLOWED (`RSA-2048` / `P-256`).** Defaults to **`RSA-4096` + `SHA-384`**, with opt-in **`ML-DSA-65`** (OpenSSL 3.5+/4.0) or **`ECDSA-P384`** (`>=384-bit` bridge). |
| **EKM Key Policy (`mock-cm-ce`)** | Accepted arbitrary key creation payloads without curve/size checks; AES-256 only. | **Enforces `validate_key_policy()`**: rejects `P-256`/`secp256r1`/`prime256v1`/`secp256k1`, `RSA<3072`, and `AES<256` with `HTTP 400`. Supports native **`ML-KEM-768`**, **`ML-DSA-65`**, **`ECDSA-P384/P521`**, and **`AES-256`**. |
| **OIDC JWT Verification (`proxy.py`)** | Hardcoded `RS256` only; duplicate `@app.after_request` security header decorator. | **Explicitly rejects `ES256` (ECDSA P-256), `none`, and symmetric `HS*` JWTs** before JWKS lookup; allows `ES384`, `ES512`, `PS384`, `RS384`, `RS256`; duplicate decorator removed. |
| **Transport Security (`mock-cm-ce`)** | Default TLS context (permitted TLS 1.2). | **Strict `TLS 1.3` minimum** (`ssl.TLSVersion.TLSv1_3`) with X.509 v3 mTLS (`CERT_REQUIRED`). |
| **Python Dependency Pinning** | Unpinned `pip install cryptography` in Docker Compose. | Pinned [requirements.txt](../requirements.txt) (`cryptography>=51.0.1`, `flask>=3.1.0`, `PyJWT>=2.10.1`, `requests>=2.32.4`, `gunicorn>=23.0.0`). |
| **Build & Deploy Testing** | No `.github/workflows/` CI or automated verification. | Comprehensive `tests/test_ctm_ekm_lab.py` + `.github/workflows/ci-tests.yml` + SHA-pinned `.github/workflows/verify.yml` (`jsi-build-verify v1.0.5`, `commit_mode: auto`). |

## Decision
1. Enforce the `>=384-bit` ECC floor and `RSA>=3072`/`4096` floor across PKI scripts, `mock-cm-ce/server.py`, and `vault-oidc-proxy/proxy.py`.
2. Ship native FIPS 203 (`ML-KEM-768`) and FIPS 204 (`ML-DSA-65`) REST endpoints on `mock-cm-ce/server.py` while keeping 100% backwards compatibility with `crypto-lab`'s 8 live mTLS integration tests.
3. Bump `ctm-ekm-lab` to **`v3.0.0`** in lockstep with `crypto-lab v3.0.0`.

## Consequences
- Running `mock-cm-ce/server.py` requires `cryptography>=51.0.1` (OpenSSL 3.5+/4.0 backend).
- Clients attempting to provision `ECDSA-P256` keys or present `ES256` JWTs receive immediate `HTTP 400` / `403` policy rejections.
- `.github/workflows/verify.yml` requires `GEMINI_API_KEY` in GitHub Actions Secrets to execute live LLM-backed verification runs.
