#!/usr/bin/env python3
"""Local HTTPS (TLS 1.3) + mTLS CipherTrust Manager REST API Lab Server (v3.0.0).

Provides a lightweight, zero-appliance-download local endpoint compatible with
`crypto-lab/python/ciphertrust_ekm_example.py` and `scripts/bootstrap_cm_ce.sh`,
extended in v3.0.0 with:
- Strict TLS 1.3 minimum transport version.
- >=384-bit ECC policy enforcement (disallowing ECDSA P-256 / secp256r1 and RSA < 3072).
- Native FIPS 203 (ML-KEM-768) and FIPS 204 (ML-DSA-65) key lifecycle & crypto endpoints
  backed by PyCA `cryptography>=51.0.1` (OpenSSL 3.5+/4.0).
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import ssl
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEYS: dict[str, dict[str, Any]] = {}
TOKENS: set[str] = set()

DISALLOWED_CURVES = {
    "p-256",
    "p256",
    "secp256r1",
    "prime256v1",
    "nistp256",
    "secp256k1",
    "p-224",
    "p224",
    "secp224r1",
    "p-192",
    "p192",
    "secp192r1",
    "ecdsa-p256",
}
APPROVED_TRANSITIONAL_CURVES = {"p-384", "p384", "secp384r1", "p-521", "p521", "secp521r1"}
APPROVED_ALGORITHMS = {"AES", "ML-KEM-768", "ML-DSA-65", "ECDSA-P384", "ECDSA-P521"}


def validate_key_policy(algorithm: str, size: int | None = None, curve: str | None = None) -> tuple[bool, str]:
    """Enforce >=384-bit ECC floor, disallow ECDSA-P256 / RSA<3072, and approve PQC/AES-256."""
    alg_u = (algorithm or "AES").strip().upper()
    curve_l = (curve or "").strip().lower()

    if alg_u.lower() in DISALLOWED_CURVES or curve_l in DISALLOWED_CURVES:
        return (
            False,
            f"Disallowed elliptic curve '{curve or algorithm}': curves below 384-bit "
            f"(including ECDSA P-256 / secp256r1) are prohibited due to Feb/Mar 2027 "
            f"Windows/Chrome/Edge CA distrust and NISTIR 8547. Use ML-DSA-65 (FIPS 204) "
            f"or a >=384-bit transitional bridge (ECDSA-P384 / ECDSA-P521).",
        )

    if alg_u in {"EC", "ECDSA"}:
        if curve_l not in APPROVED_TRANSITIONAL_CURVES:
            return (
                False,
                f"Disallowed EC curve '{curve or 'unspecified'}': minimum 384-bit curve "
                f"(secp384r1 / secp521r1) required for transitional ECC keys.",
            )
        return True, "OK"

    if alg_u.startswith("RSA"):
        if size is not None and int(size) < 3072:
            return False, f"Disallowed RSA key size {size}: minimum 3072-bit required (prefer ML-KEM-768 / ML-DSA-65)."
        return True, "OK"

    if alg_u == "AES":
        if size is not None and int(size) < 256:
            return False, f"Disallowed AES key size {size}: 256-bit minimum required for Grover resistance."
        return True, "OK"

    if alg_u in APPROVED_ALGORITHMS:
        return True, "OK"

    return False, f"Unsupported or disallowed algorithm '{algorithm}'."


def _generate_key_material(algorithm: str) -> tuple[Any, int]:
    alg_u = algorithm.upper()
    if alg_u == "AES":
        return os.urandom(32), 256
    if alg_u == "ML-KEM-768":
        return mlkem.MLKEM768PrivateKey.generate(), 768
    if alg_u == "ML-DSA-65":
        return mldsa.MLDSA65PrivateKey.generate(), 65
    if alg_u == "ECDSA-P384":
        return ec.generate_private_key(ec.SECP384R1()), 384
    if alg_u == "ECDSA-P521":
        return ec.generate_private_key(ec.SECP521R1()), 521
    raise ValueError(f"Unsupported algorithm: {algorithm}")


class CipherTrustHandler(BaseHTTPRequestHandler):
    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length == 0:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _require_auth(self) -> bool:
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer ") or auth[7:] not in TOKENS:
            self._send_json(401, {"error": "Unauthorized"})
            return False
        return True

    def do_GET(self) -> None:  # noqa: N802
        if not self._require_auth():
            return
        if self.path.startswith("/api/v1/vault/keys2/"):
            name = self.path.split("/")[5]
            rec = KEYS.get(name)
            if not rec:
                self._send_json(404, {"error": "Key not found"})
                return
            self._send_json(
                200,
                {
                    "id": rec["id"],
                    "name": name,
                    "algorithm": rec["algorithm"],
                    "size": rec["size"],
                    "state": rec["state"],
                    "version": rec["current_version"],
                },
            )
            return
        self._send_json(404, {"error": f"Unknown endpoint: {self.path}"})

    def do_POST(self) -> None:  # noqa: N802
        payload = self._read_json()

        if self.path == "/api/v1/auth/tokens":
            expected_user = os.environ.get("CM_ADMIN_USER", "admin")
            expected_pass = os.environ.get("CM_ADMIN_PASSWORD", "lab-bootstrap-pass")
            if payload.get("username") == expected_user and payload.get("password") == expected_pass:
                token = secrets.token_urlsafe(32)
                TOKENS.add(token)
                self._send_json(200, {"jwt": token, "token_type": "Bearer"})
            else:
                self._send_json(401, {"error": "Invalid credentials"})
            return

        if not self._require_auth():
            return

        if self.path == "/api/v1/vault/keys2":
            name = payload["name"]
            algorithm = str(payload.get("algorithm", "AES")).upper()
            size = payload.get("size")
            curve = payload.get("curve")

            ok, reason = validate_key_policy(algorithm, size=size, curve=curve)
            if not ok:
                self._send_json(400, {"error": reason})
                return

            if algorithm in {"EC", "ECDSA"} and curve:
                algorithm = "ECDSA-P521" if "521" in str(curve) else "ECDSA-P384"

            if name not in KEYS:
                key_mat, key_size = _generate_key_material(algorithm)
                KEYS[name] = {
                    "id": f"cm-lab-{len(KEYS) + 1}",
                    "name": name,
                    "algorithm": algorithm,
                    "size": key_size,
                    "current_version": 1,
                    "versions": {1: key_mat},
                    "state": "Active",
                }
            rec = KEYS[name]
            self._send_json(
                201,
                {
                    "id": rec["id"],
                    "name": name,
                    "algorithm": rec["algorithm"],
                    "size": rec["size"],
                    "state": rec["state"],
                    "version": rec["current_version"],
                },
            )
            return

        if self.path.startswith("/api/v1/vault/keys2/") and self.path.endswith("/deactivate"):
            name = self.path.split("/")[5]
            if name not in KEYS:
                self._send_json(404, {"error": "Key not found"})
                return
            KEYS[name]["state"] = "Deactivated"
            self._send_json(200, {"name": name, "state": "Deactivated"})
            return

        if self.path.startswith("/api/v1/vault/keys2/") and self.path.endswith("/reactivate"):
            name = self.path.split("/")[5]
            if name not in KEYS:
                self._send_json(404, {"error": "Key not found"})
                return
            KEYS[name]["state"] = "Active"
            self._send_json(200, {"name": name, "state": "Active"})
            return

        if self.path.startswith("/api/v1/vault/keys2/") and self.path.endswith("/rotate"):
            name = self.path.split("/")[5]
            rec = KEYS.get(name)
            if not rec:
                self._send_json(404, {"error": "Key not found"})
                return
            new_ver = rec["current_version"] + 1
            new_mat, _ = _generate_key_material(rec["algorithm"])
            rec["current_version"] = new_ver
            rec["versions"][new_ver] = new_mat
            self._send_json(200, {"id": rec["id"], "name": name, "version": new_ver, "state": rec["state"]})
            return

        if self.path == "/api/v1/crypto/encrypt":
            name = payload["id"]
            rec = KEYS.get(name)
            if not rec or rec["state"] != "Active":
                self._send_json(403, {"error": "Key inactive or missing"})
                return
            ver = rec["current_version"]
            nonce = os.urandom(12)
            aad = base64.b64decode(payload.get("aad", "")) if payload.get("aad") else b""
            pt = base64.b64decode(payload["plaintext"])
            ct_tag = AESGCM(rec["versions"][ver]).encrypt(nonce, pt, aad)
            self._send_json(
                200,
                {
                    "id": rec["id"],
                    "version": ver,
                    "ciphertext": base64.b64encode(ct_tag[:-16]).decode("ascii"),
                    "iv": base64.b64encode(nonce).decode("ascii"),
                    "tag": base64.b64encode(ct_tag[-16:]).decode("ascii"),
                },
            )
            return

        if self.path == "/api/v1/crypto/decrypt":
            name = payload["id"]
            rec = KEYS.get(name)
            if not rec or rec["state"] != "Active":
                self._send_json(403, {"error": "Key inactive or missing"})
                return
            ver = int(payload.get("version", rec["current_version"]))
            key_mat = rec["versions"].get(ver)
            if not key_mat:
                self._send_json(404, {"error": f"Key version {ver} not found"})
                return
            nonce = base64.b64decode(payload["iv"])
            ct = base64.b64decode(payload["ciphertext"])
            tag = base64.b64decode(payload["tag"])
            aad = base64.b64decode(payload.get("aad", "")) if payload.get("aad") else b""
            try:
                pt = AESGCM(key_mat).decrypt(nonce, ct + tag, aad)
            except Exception:
                self._send_json(400, {"error": "Decryption or authentication tag check failed"})
                return
            self._send_json(200, {"plaintext": base64.b64encode(pt).decode("ascii")})
            return

        if self.path == "/api/v1/crypto/pqc/sign":
            name = payload["id"]
            rec = KEYS.get(name)
            if not rec or rec["state"] != "Active" or rec["algorithm"] != "ML-DSA-65":
                self._send_json(403, {"error": "Active ML-DSA-65 key required"})
                return
            ver = rec["current_version"]
            msg = base64.b64decode(payload["message"])
            ctx_bytes = base64.b64decode(payload["context"]) if payload.get("context") else None
            sig = rec["versions"][ver].sign(msg, context=ctx_bytes)
            self._send_json(
                200,
                {
                    "id": rec["id"],
                    "algorithm": "ML-DSA-65",
                    "version": ver,
                    "signature": base64.b64encode(sig).decode("ascii"),
                },
            )
            return

        if self.path == "/api/v1/crypto/pqc/verify":
            name = payload["id"]
            rec = KEYS.get(name)
            if not rec or rec["algorithm"] != "ML-DSA-65":
                self._send_json(404, {"error": "ML-DSA-65 key not found"})
                return
            ver = int(payload.get("version", rec["current_version"]))
            msg = base64.b64decode(payload["message"])
            sig = base64.b64decode(payload["signature"])
            ctx_bytes = base64.b64decode(payload["context"]) if payload.get("context") else None
            try:
                rec["versions"][ver].public_key().verify(sig, msg, context=ctx_bytes)
                valid = True
            except InvalidSignature:
                valid = False
            self._send_json(200, {"valid": valid, "algorithm": "ML-DSA-65", "version": ver})
            return

        if self.path == "/api/v1/crypto/pqc/encapsulate":
            name = payload["id"]
            rec = KEYS.get(name)
            if not rec or rec["state"] != "Active" or rec["algorithm"] != "ML-KEM-768":
                self._send_json(403, {"error": "Active ML-KEM-768 key required"})
                return
            ver = rec["current_version"]
            shared_secret, kem_ct = rec["versions"][ver].public_key().encapsulate()
            self._send_json(
                200,
                {
                    "id": rec["id"],
                    "algorithm": "ML-KEM-768",
                    "version": ver,
                    "ciphertext": base64.b64encode(kem_ct).decode("ascii"),
                    "shared_secret": base64.b64encode(shared_secret).decode("ascii"),
                },
            )
            return

        if self.path == "/api/v1/crypto/pqc/decapsulate":
            name = payload["id"]
            rec = KEYS.get(name)
            if not rec or rec["state"] != "Active" or rec["algorithm"] != "ML-KEM-768":
                self._send_json(403, {"error": "Active ML-KEM-768 key required"})
                return
            ver = int(payload.get("version", rec["current_version"]))
            kem_ct = base64.b64decode(payload["ciphertext"])
            shared_secret = rec["versions"][ver].decapsulate(kem_ct)
            self._send_json(
                200,
                {
                    "id": rec["id"],
                    "algorithm": "ML-KEM-768",
                    "version": ver,
                    "shared_secret": base64.b64encode(shared_secret).decode("ascii"),
                },
            )
            return

        self._send_json(404, {"error": f"Unknown endpoint: {self.path}"})

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


def create_server(port: int, cert_dir: Path, require_mtls: bool = False) -> HTTPServer:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=str(cert_dir / "cm-server.crt"), keyfile=str(cert_dir / "cm-server.key"))
    ctx.load_verify_locations(cafile=str(cert_dir / "lab-ca.crt"))
    if require_mtls:
        ctx.verify_mode = ssl.CERT_REQUIRED

    server = HTTPServer(("127.0.0.1", port), CipherTrustHandler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    return server


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    cert_dir = root / "certs"
    port = int(os.environ.get("CM_PORT", "8443"))
    require_mtls = os.environ.get("CM_REQUIRE_MTLS", "false").lower() == "true"

    server = create_server(port=port, cert_dir=cert_dir, require_mtls=require_mtls)
    print(f"CipherTrust Lab HTTPS (TLS 1.3) server listening on https://127.0.0.1:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
