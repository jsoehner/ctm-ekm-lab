# CTM EKM Lab — Sovereign EKM & PQC Control Plane (`v3.0.0`)

Companion infrastructure, PKI, and bootstrap repository for running **Thales CipherTrust Manager Community Edition (CM CE)**, the **Stage 2 Vault Transit + Keycloak OIDC mTLS Proxy**, and **Stage 3 Multi-Cloud Sovereign EKM** connected to [crypto-lab](https://github.com/jsoehner/crypto-lab) (`v3.0.0`).

![Sovereign EKM & Post-Quantum Cryptography Architecture](docs/assets/ekms-control-plane-infographic.jpg)

---

## Before vs. After (`v2.0.0` → `v3.0.0`)

| Control Plane Area | Previously Acceptable (`v2.0.0`) | Now Mandatory (`v3.0.0`) |
| :--- | :--- | :--- |
| **PKI & mTLS Certificates** | `RSA-2048` + `SHA-256` leaf certs in Vault/Proxy script | **`RSA-2048` & `ECDSA-P256` DISALLOWED.** Defaults to **`RSA-4096` + `SHA-384`**, with opt-in **`ML-DSA-65`** (OpenSSL 3.5+/4.0) or **`ECDSA-P384`** (`>=384-bit` floor). |
| **EKM Key Policy (`mock-cm-ce`)** | Accepted arbitrary key payloads; AES-256 only | **Rejects all ECC `<384-bit`** (`P-256`/`secp256r1`/`prime256v1`/`secp256k1`, distrusted Feb/Mar 2027), `RSA<3072`, and `AES<256` with `HTTP 400`. Adds native **`ML-KEM-768`** & **`ML-DSA-65`** endpoints. |
| **OIDC JWT Auth (`proxy.py`)** | `RS256` only; duplicate `@app.after_request` decorator | **Explicitly rejects `ES256` (ECDSA-P256), `none`, and `HS*` JWTs**; allows `ES384`, `ES512`, `PS384`, `RS384`, `RS256`. |
| **Transport Security** | Default TLS context (TLS 1.2 permitted) | **Strict `TLS 1.3` minimum** (`ssl.TLSVersion.TLSv1_3`) + X.509 v3 mTLS (`CERT_REQUIRED`). |
| **Build & Deploy Testing** | Manual local verification only | Automated `tests/test_ctm_ekm_lab.py`, `.github/workflows/ci-tests.yml`, and SHA-pinned `.github/workflows/verify.yml` (`jsi-build-verify v1.0.5`, `commit_mode: auto`). |

See [ADR-003](ADRs/003-pqc-mtls-ecdsa-p256-deprecation-and-ci-verification.md) and [FAQ](docs/FAQ.md) for full rationale and timelines.

---

## Three-Stage Sovereign EKM & PQC Flow

```mermaid
flowchart LR
  subgraph S1["Stage 1: Sovereign eKMS Control Plane (TLS 1.3 + mTLS)"]
    CL["crypto-lab v3.0 Client<br/>(X.509 v3 mTLS + JWT)"]
    CM["CipherTrust CM CE / mock-cm-ce (:8443)<br/>AES-256 · ML-KEM-768 · ML-DSA-65<br/>Blocks ECC < 384-bit (HTTP 400)"]
    CL -- "TLS 1.3 mTLS + Bearer JWT" --> CM
  end

  subgraph S2["Stage 2: OIDC + mTLS Vault Proxy"]
    KC["Keycloak OIDC<br/>(ES384 / RS384 — Blocks ES256)"]
    PRX["vault-oidc-proxy v3.0<br/>(Layer-4 mTLS + Policy)"]
    VLT["HashiCorp Vault Transit<br/>(Layer-1 KEK Engine)"]
    KC --> PRX --> VLT
  end

  subgraph S3["Stage 3: Multi-Cloud EKM Cascade"]
    AZ["Azure CCKM / Managed HSM"]
    GCP["GCP Cloud EKM / Cloud KMS"]
    CM --> AZ
    VLT --> GCP
  end
```

---

## Quickstart

### 1. Generate Lab mTLS Certificates (`RSA-4096`, `P-384`, or `ML-DSA-65`)
```bash
# Default: RSA-4096 + SHA-384 (P-256 and RSA-2048 are disallowed)
bash scripts/generate_mtls_certs.sh

# Optional: P-384 (>=384-bit ECC) or native FIPS 204 ML-DSA-65 (OpenSSL 3.5+/4.0+)
CERT_KEY_MODE=mldsa65 bash scripts/generate_mtls_certs.sh
```

### 2. Start Local TLS 1.3 + mTLS Lab Server & Bootstrap
```bash
pip install -r requirements.txt
CM_REQUIRE_MTLS=true python3 mock-cm-ce/server.py &
bash scripts/bootstrap_cm_ce.sh
```
*(Or run via Docker/Podman with `docker compose up -d`.)*

### 3. Run Comprehensive Build & Deploy Test Suites
```bash
# Standalone ctm-ekm-lab suite (PKI policy, TLS 1.3 mTLS, AES-256, ML-KEM-768, ML-DSA-65, proxy)
python3 -m unittest discover -s tests -p 'test_*.py' -v

# Joint live mTLS integration tests from crypto-lab
cd ../crypto-lab
set -a && source ../ctm-ekm-lab/.env.ciphertrust && set +a
python3 -m unittest discover -s python -p 'test_*.py' -v
```

### Native PQC & EKM REST Endpoints (`mock-cm-ce/server.py`)
- **Key Lifecycle & Policy:** `POST /api/v1/vault/keys2` (`AES`, `ML-KEM-768`, `ML-DSA-65`, `ECDSA-P384`/`P521`; rejects `P-256` / `RSA<3072` / `AES<256` with `HTTP 400`), `GET /api/v1/vault/keys2/{name}`, `/deactivate`, `/reactivate`, `/rotate`
- **AES-256 Envelope:** `POST /api/v1/crypto/encrypt`, `/decrypt` (AAD & tag verified)
- **FIPS 204 Signatures:** `POST /api/v1/crypto/pqc/sign`, `/verify` (`ML-DSA-65` with optional `context`)
- **FIPS 203 Key Encapsulation:** `POST /api/v1/crypto/pqc/encapsulate`, `/decapsulate` (`ML-KEM-768`)

---

## Architectural Decision Records (Latest 4)

See the master ADR index at [`ADRs/README.md`](ADRs/README.md):

| ADR | Decision | Status | Summary |
| :--- | :--- | :--- | :--- |
| [ADR-003](ADRs/003-pqc-mtls-ecdsa-p256-deprecation-and-ci-verification.md) | PQC EKM Endpoints, `>=384-Bit` ECC Floor, ECDSA-P256 Deprecation & CI Verification (`v3.0.0`) | Accepted | Enforces TLS 1.3, blocks `P-256`/`ES256`/`RSA-2048`, adds native `ML-KEM-768` & `ML-DSA-65` APIs, onboards `ci-tests.yml` & `jsi-build-verify`. |
| [ADR-002](ADRs/002-stage2-vault-oidc-proxy-and-stage3-multicloud-ekm.md) | Stage 2 Vault Transit + Keycloak OIDC Proxy & Stage 3 Multi-Cloud EKM | Accepted | Absorbed `ekm-demo` Layer-7 OIDC + Layer-4 mTLS Vault Transit proxy and multi-cloud cascade. |
| [ADR-001](ADRs/001-local-ekm-control-plane-and-mtls-architecture.md) | Local eKMS Control Plane and mTLS Architecture | Accepted | Zero-appliance local CipherTrust REST lab server and X.509 v3 mTLS PKI. |

---

## Guides, FAQ & Automated Verification

- **FAQ:** [`docs/FAQ.md`](docs/FAQ.md)
- **Guides:** [Stage 2 Vault + OIDC Guide](docs/vault-oidc-ekm-guide.md) · [Stage 3 Multi-Cloud EKM](docs/stage3-multi-cloud-architecture.md) · [Azure & GCP EKM Integration](docs/azure-gcp-ekm-integration.md)
- **CI & Automated Verification:** [`.github/workflows/ci-tests.yml`](.github/workflows/ci-tests.yml) · [`.github/workflows/verify.yml`](.github/workflows/verify.yml) (`jsoehner/jsi-build-verify` `v1.0.5`, `commit_mode: auto`) · [`docs/BUILD_VERIFICATION.md`](docs/BUILD_VERIFICATION.md)
- **Version:** [`3.0.0`](VERSION) ([`CHANGELOG.md`](CHANGELOG.md))
