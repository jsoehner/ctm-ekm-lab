# Frequently Asked Questions (FAQ) — `ctm-ekm-lab`

## 1. Why does `mock-cm-ce/server.py` reject `ECDSA-P256`, `secp256r1`, and `RSA-2048` with `HTTP 400`?
Per [ADR-003](../ADRs/003-pqc-mtls-ecdsa-p256-deprecation-and-ci-verification.md), `ctm-ekm-lab v3.0.0` enforces a strict **`>=384-bit` elliptic curve floor** and **`RSA>=3072`** minimum ahead of the **Feb 23, 2027 (Windows)** and **Mar 15, 2027 (Chrome/Edge)** ECDSA P-256 CA distrust deadlines and **NISTIR 8547**. Provision **`ML-DSA-65`** (FIPS 204), **`ML-KEM-768`** (FIPS 203), **`AES-256`**, or **`ECDSA-P384`/`P-521`** (transitional bridge) instead.

## 2. Why does `vault-oidc-proxy/proxy.py` reject `ES256` JWTs?
`ES256` uses ECDSA P-256 (`secp256r1`). The Stage 2 OIDC proxy explicitly blocks `ES256`, `none`, and symmetric `HS*` algorithms and requires **`ES384`**, **`ES512`**, **`PS384`**, **`RS384`**, or **`RS256`** for Layer-7 identity tokens.

## 3. How do I generate Post-Quantum (`ML-DSA-65`) or `ECDSA-P384` lab mTLS certificates?
Both `scripts/generate_mtls_certs.sh` and `scripts/generate_vault_oidc_certs.sh` accept `CERT_KEY_MODE`:
```bash
# Default: RSA-4096 + SHA-384 (broadest TLS 1.3 client compatibility)
bash scripts/generate_mtls_certs.sh

# CNSA-aligned >=384-bit ECC transitional bridge
CERT_KEY_MODE=p384 bash scripts/generate_mtls_certs.sh

# Native FIPS 204 ML-DSA-65 (OpenSSL 3.5+/4.0+; auto-falls back to rsa4096 if unsupported)
CERT_KEY_MODE=mldsa65 bash scripts/generate_mtls_certs.sh
```
Passing `p256`, `secp256r1`, `prime256v1`, or `rsa2048` fails immediately with exit code `1`.

## 4. Which native PQC endpoints does `mock-cm-ce/server.py` expose?
- `POST /api/v1/vault/keys2` with `{"name": "...", "algorithm": "ML-DSA-65"}` or `"ML-KEM-768"`
- `POST /api/v1/crypto/pqc/sign` & `/verify` (FIPS 204 `ML-DSA-65` with optional base64 `context`)
- `POST /api/v1/crypto/pqc/encapsulate` & `/decapsulate` (FIPS 203 `ML-KEM-768`)

## 5. How do I run the build & deploy test suite locally?
```bash
# ctm-ekm-lab standalone test suite (PKI policy, TLS 1.3 mTLS, PQC APIs, proxy checks)
python3 -m unittest discover -s tests -p 'test_*.py' -v

# Joint live mTLS verification with crypto-lab
cd /home/jsoehner/crypto-lab
set -a && source /home/jsoehner/ctm-ekm-lab/.env.ciphertrust && set +a
python3 -m unittest discover -s python -p 'test_*.py' -v
```
