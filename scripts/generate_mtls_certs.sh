#!/usr/bin/env bash
set -euo pipefail

# Generate local lab CA and mTLS certificates with >=384-bit ECC / RSA-4096 / ML-DSA-65 policy.
# Disallows ECDSA P-256 (secp256r1/prime256v1) and RSA-2048.
#
# Modes (CERT_KEY_MODE):
#   rsa4096 (default) — RSA-4096 + SHA-384 (universally compatible with TLS 1.3 mTLS clients)
#   p384              — ECDSA P-384 (secp384r1) + SHA-384 (CNSA-aligned >=384-bit ECC bridge)
#   mldsa65           — FIPS 204 ML-DSA-65 (requires OpenSSL 3.5+/4.0+; falls back to rsa4096)

CERT_DIR="$(cd "$(dirname "$0")/.." && pwd)/certs"
CERT_KEY_MODE="${CERT_KEY_MODE:-rsa4096}"
mkdir -p "$CERT_DIR"

case "${CERT_KEY_MODE,,}" in
  p256|secp256r1|prime256v1|ecdsa-p256|rsa2048|rsa1024)
    echo "ERROR: CERT_KEY_MODE='$CERT_KEY_MODE' is DISALLOWED (below >=384-bit ECC / RSA-4096 minimum and affected by Feb/Mar 2027 P-256 distrust)." >&2
    exit 1
    ;;
  mldsa65)
    if ! openssl list -public-key-algorithms 2>/dev/null | grep -qi "ML-DSA-65"; then
      echo "WARN: OpenSSL on this host lacks ML-DSA-65; falling back to rsa4096 (per PQC fallback policy)." >&2
      CERT_KEY_MODE="rsa4096"
    fi
    ;;
  rsa4096|p384)
    ;;
  *)
    echo "ERROR: Unsupported CERT_KEY_MODE='$CERT_KEY_MODE'. Use rsa4096, p384, or mldsa65." >&2
    exit 1
    ;;
esac

gen_key() {
  local out_path="$1"
  case "${CERT_KEY_MODE,,}" in
    mldsa65)
      openssl genpkey -algorithm ML-DSA-65 -out "$out_path"
      ;;
    p384)
      openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp384r1 -out "$out_path"
      ;;
    rsa4096)
      openssl genrsa -out "$out_path" 4096
      ;;
  esac
}

SIG_ARGS=()
if [ "${CERT_KEY_MODE,,}" != "mldsa65" ]; then
  SIG_ARGS=(-sha384)
fi

echo "Generating local lab CA and mTLS certificates in $CERT_DIR (mode=$CERT_KEY_MODE) ..."

cat > "$CERT_DIR/ca-ext.cnf" <<EOF
[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
EOF

gen_key "$CERT_DIR/lab-ca.key"
openssl req -x509 -new -nodes -key "$CERT_DIR/lab-ca.key" "${SIG_ARGS[@]}" -days 365 \
  -subj "/CN=CipherTrust-Lab-CA" \
  -config <(cat /etc/ssl/openssl.cnf "$CERT_DIR/ca-ext.cnf") \
  -extensions v3_ca \
  -out "$CERT_DIR/lab-ca.crt"

# Generate mTLS client certificate
gen_key "$CERT_DIR/ekm-client.key"
openssl req -new -key "$CERT_DIR/ekm-client.key" \
  -subj "/CN=ekm-reference-client" -out "$CERT_DIR/ekm-client.csr"
cat > "$CERT_DIR/client-ext.cnf" <<EOF
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
EOF
openssl x509 -req -in "$CERT_DIR/ekm-client.csr" \
  -CA "$CERT_DIR/lab-ca.crt" -CAkey "$CERT_DIR/lab-ca.key" -CAcreateserial \
  -extfile "$CERT_DIR/client-ext.cnf" \
  -out "$CERT_DIR/ekm-client.crt" -days 365 "${SIG_ARGS[@]}"

# Generate server certificate for local lab testing (localhost / 127.0.0.1)
gen_key "$CERT_DIR/cm-server.key"
openssl req -new -key "$CERT_DIR/cm-server.key" \
  -subj "/CN=localhost" -out "$CERT_DIR/cm-server.csr"
cat > "$CERT_DIR/server-ext.cnf" <<EOF
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
EOF
openssl x509 -req -in "$CERT_DIR/cm-server.csr" \
  -CA "$CERT_DIR/lab-ca.crt" -CAkey "$CERT_DIR/lab-ca.key" -CAcreateserial \
  -extfile "$CERT_DIR/server-ext.cnf" \
  -out "$CERT_DIR/cm-server.crt" -days 365 "${SIG_ARGS[@]}"

rm -f "$CERT_DIR"/*.csr "$CERT_DIR"/*.cnf
chmod 600 "$CERT_DIR"/*.key
echo "Done (mode=$CERT_KEY_MODE). Upload $CERT_DIR/lab-ca.crt as a Trusted CA in CipherTrust Manager."
