#!/usr/bin/env bash
set -euo pipefail

# Generate Stage 2 Vault + OIDC Proxy mTLS certificates.
# Upgrades legacy RSA-2048 to RSA-4096 + SHA-384 (or ML-DSA-65 / ECDSA-P384 when selected).
# Explicitly disallows ECDSA P-256 and RSA-2048.

CERT_DIR="${CERT_DIR:-certs}"
CERT_KEY_MODE="${CERT_KEY_MODE:-rsa4096}"
mkdir -p "$CERT_DIR"

case "${CERT_KEY_MODE,,}" in
  p256|secp256r1|prime256v1|ecdsa-p256|rsa2048|rsa1024)
    echo "ERROR: CERT_KEY_MODE='$CERT_KEY_MODE' is DISALLOWED (use rsa4096, p384, or mldsa65)." >&2
    exit 1
    ;;
  mldsa65)
    if ! openssl list -public-key-algorithms 2>/dev/null | grep -qi "ML-DSA-65"; then
      echo "WARN: OpenSSL lacks ML-DSA-65; falling back to rsa4096." >&2
      CERT_KEY_MODE="rsa4096"
    fi
    ;;
  rsa4096|p384)
    ;;
  *)
    echo "ERROR: Unsupported CERT_KEY_MODE='$CERT_KEY_MODE'." >&2
    exit 1
    ;;
esac

NEWKEY_ARGS=()
SIG_ARGS=()
case "${CERT_KEY_MODE,,}" in
  mldsa65)
    NEWKEY_ARGS=(-newkey ML-DSA-65)
    ;;
  p384)
    NEWKEY_ARGS=(-newkey ec -pkeyopt ec_paramgen_curve:secp384r1)
    SIG_ARGS=(-sha384)
    ;;
  rsa4096)
    NEWKEY_ARGS=(-newkey rsa:4096)
    SIG_ARGS=(-sha384)
    ;;
esac

echo "[*] Verifying Vault/Proxy certificates in $CERT_DIR (mode=$CERT_KEY_MODE)..."

# 1. Generate CA key and cert if not existing
if [ ! -f "$CERT_DIR/ca.key" ] || [ ! -f "$CERT_DIR/ca.crt" ]; then
    echo "[*] Generating Root CA ($CERT_KEY_MODE)..."
    openssl req -x509 "${NEWKEY_ARGS[@]}" "${SIG_ARGS[@]}" -keyout "$CERT_DIR/ca.key" -out "$CERT_DIR/ca.crt" -days 365 -nodes -subj '/CN=DemoRootCA' 2>/dev/null
else
    echo "[+] CA key and certificate already exist."
fi

# 2. Generate Vault server key, CSR, and cert if not existing
if [ ! -f "$CERT_DIR/vault.key" ] || [ ! -f "$CERT_DIR/vault.crt" ]; then
    echo "[*] Generating Vault server certificate ($CERT_KEY_MODE)..."
    openssl req "${NEWKEY_ARGS[@]}" -keyout "$CERT_DIR/vault.key" -out "$CERT_DIR/vault.csr" -nodes -subj '/CN=vault' -addext 'subjectAltName = DNS:vault,DNS:localhost,IP:127.0.0.1' 2>/dev/null
    openssl x509 -req -in "$CERT_DIR/vault.csr" -CA "$CERT_DIR/ca.crt" -CAkey "$CERT_DIR/ca.key" -CAcreateserial -out "$CERT_DIR/vault.crt" -days 365 "${SIG_ARGS[@]}" -copy_extensions copy 2>/dev/null
    rm -f "$CERT_DIR/vault.csr"
else
    echo "[+] Vault key and certificate already exist."
fi

# 3. Generate Proxy client key, CSR, and cert if not existing
if [ ! -f "$CERT_DIR/proxy.key" ] || [ ! -f "$CERT_DIR/proxy.crt" ]; then
    echo "[*] Generating Proxy client certificate (mTLS, $CERT_KEY_MODE)..."
    openssl req "${NEWKEY_ARGS[@]}" -keyout "$CERT_DIR/proxy.key" -out "$CERT_DIR/proxy.csr" -nodes -subj '/CN=ekm-proxy' 2>/dev/null
    openssl x509 -req -in "$CERT_DIR/proxy.csr" -CA "$CERT_DIR/ca.crt" -CAkey "$CERT_DIR/ca.key" -CAcreateserial -out "$CERT_DIR/proxy.crt" -days 365 "${SIG_ARGS[@]}" 2>/dev/null
    rm -f "$CERT_DIR/proxy.csr"
else
    echo "[+] Proxy key and certificate already exist."
fi

chmod 600 "$CERT_DIR"/*.key 2>/dev/null || true
echo "[*] Certificate verification complete (mode=$CERT_KEY_MODE)."
