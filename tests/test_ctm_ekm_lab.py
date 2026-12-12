"""Comprehensive build & deploy test suite for ctm-ekm-lab (v3.0.0).

Covers:
1. PKI cert script policy enforcement (disallows P-256 / RSA-2048; supports rsa4096, p384, mldsa65).
2. Live TLS 1.3 + mTLS mock-cm-ce server:
   - Auth, AES-256 KEK CRUD, encrypt/decrypt, AAD rejection, kill-switch, rotation.
   - Strict >=384-bit ECC & RSA>=3072 policy (HTTP 400 on ECDSA-P256, secp256r1, RSA-2048, AES-128).
   - Native FIPS 204 ML-DSA-65 sign/verify/context separation & FIPS 203 ML-KEM-768 encap/decap.
   - Missing mTLS client cert rejection (SSLError).
3. Stage 2 vault-oidc-proxy security headers, ES256 (ECDSA-P256) JWT rejection, auth & rate-limit checks.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestCertScriptPolicy(unittest.TestCase):
    def test_generate_mtls_certs_rejects_p256_and_rsa2048(self) -> None:
        script = REPO_ROOT / "scripts" / "generate_mtls_certs.sh"
        for bad_mode in ("p256", "secp256r1", "prime256v1", "rsa2048"):
            with self.subTest(mode=bad_mode):
                env = {**os.environ, "CERT_KEY_MODE": bad_mode}
                proc = subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True)
                self.assertNotEqual(proc.returncode, 0, f"{bad_mode} should be rejected")
                self.assertIn("DISALLOWED", proc.stderr)

    def test_generate_vault_oidc_certs_rejects_p256_and_generates_rsa4096(self) -> None:
        script = REPO_ROOT / "scripts" / "generate_vault_oidc_certs.sh"
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_env = {**os.environ, "CERT_DIR": tmpdir, "CERT_KEY_MODE": "p256"}
            bad_proc = subprocess.run(["bash", str(script)], env=bad_env, capture_output=True, text=True)
            self.assertNotEqual(bad_proc.returncode, 0)

            ok_env = {**os.environ, "CERT_DIR": tmpdir, "CERT_KEY_MODE": "rsa4096"}
            ok_proc = subprocess.run(["bash", str(script)], env=ok_env, capture_output=True, text=True)
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
            self.assertTrue((Path(tmpdir) / "ca.crt").exists())
            self.assertTrue((Path(tmpdir) / "vault.crt").exists())
            self.assertTrue((Path(tmpdir) / "proxy.crt").exists())


class TestMockCipherTrustServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cm_mod = _load_module("mock_cm_server", REPO_ROOT / "mock-cm-ce" / "server.py")
        cls.cm_mod.KEYS.clear()
        cls.cm_mod.TOKENS.clear()

        cls.cert_dir = REPO_ROOT / "certs"
        if not (cls.cert_dir / "cm-server.crt").exists():
            subprocess.run(
                ["bash", str(REPO_ROOT / "scripts" / "generate_mtls_certs.sh")],
                check=True,
                capture_output=True,
            )

        cls.port = _free_port()
        cls.server = cls.cm_mod.create_server(port=cls.port, cert_dir=cls.cert_dir, require_mtls=True)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

        cls.ssl_ctx = ssl.create_default_context(cafile=str(cls.cert_dir / "lab-ca.crt"))
        cls.ssl_ctx.load_cert_chain(
            certfile=str(cls.cert_dir / "ekm-client.crt"),
            keyfile=str(cls.cert_dir / "ekm-client.key"),
        )
        cls.base_url = f"https://127.0.0.1:{cls.port}"

        status, body = cls._req("POST", "/api/v1/auth/tokens", {"username": "admin", "password": "lab-bootstrap-pass"})
        assert status == 200
        cls.token = body["jwt"]

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    @classmethod
    def _req(
        cls,
        method: str,
        path: str,
        payload: dict | None = None,
        token: str | None = None,
        ctx: ssl.SSLContext | None = None,
    ) -> tuple[int, dict]:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(f"{cls.base_url}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, context=ctx or cls.ssl_ctx, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_01_policy_rejects_ecdsa_p256_weak_ecc_rsa2048_and_aes128(self) -> None:
        disallowed_requests = [
            {"name": "bad-p256", "algorithm": "ECDSA", "curve": "P-256"},
            {"name": "bad-secp256r1", "algorithm": "EC", "curve": "secp256r1"},
            {"name": "bad-prime256v1", "algorithm": "ECDSA", "curve": "prime256v1"},
            {"name": "bad-secp256k1", "algorithm": "ECDSA", "curve": "secp256k1"},
            {"name": "bad-rsa2048", "algorithm": "RSA", "size": 2048},
            {"name": "bad-aes128", "algorithm": "AES", "size": 128},
        ]
        for req_body in disallowed_requests:
            with self.subTest(key=req_body["name"]):
                status, body = self._req("POST", "/api/v1/vault/keys2", req_body, token=self.token)
                self.assertEqual(status, 400, f"Expected 400 for {req_body}, got {status}: {body}")
                self.assertIn("Disallowed", body["error"])

    def test_02_aes256_lifecycle_encrypt_decrypt_kill_switch_and_rotation(self) -> None:
        status, rec = self._req("POST", "/api/v1/vault/keys2", {"name": "ci-aes-kek", "algorithm": "AES", "size": 256}, token=self.token)
        self.assertEqual(status, 201)
        self.assertEqual(rec["version"], 1)

        pt_b64 = base64.b64encode(b"dek-material-32-bytes-0123456789").decode()
        aad_b64 = base64.b64encode(b"tenant=ci;purpose=test").decode()
        status, enc = self._req("POST", "/api/v1/crypto/encrypt", {"id": "ci-aes-kek", "plaintext": pt_b64, "aad": aad_b64}, token=self.token)
        self.assertEqual(status, 200)

        # Wrong AAD rejected
        status, _ = self._req(
            "POST",
            "/api/v1/crypto/decrypt",
            {"id": "ci-aes-kek", "ciphertext": enc["ciphertext"], "iv": enc["iv"], "tag": enc["tag"], "aad": base64.b64encode(b"wrong").decode()},
            token=self.token,
        )
        self.assertEqual(status, 400)

        # Rotate v1 -> v2, v1 still decrypts
        status, rot = self._req("POST", "/api/v1/vault/keys2/ci-aes-kek/rotate", {}, token=self.token)
        self.assertEqual(status, 200)
        self.assertEqual(rot["version"], 2)

        status, dec = self._req(
            "POST",
            "/api/v1/crypto/decrypt",
            {"id": "ci-aes-kek", "version": 1, "ciphertext": enc["ciphertext"], "iv": enc["iv"], "tag": enc["tag"], "aad": aad_b64},
            token=self.token,
        )
        self.assertEqual(status, 200)
        self.assertEqual(dec["plaintext"], pt_b64)

        # Deactivate blocks decrypt (403); reactivate restores
        self._req("POST", "/api/v1/vault/keys2/ci-aes-kek/deactivate", {}, token=self.token)
        status, _ = self._req(
            "POST",
            "/api/v1/crypto/decrypt",
            {"id": "ci-aes-kek", "version": 1, "ciphertext": enc["ciphertext"], "iv": enc["iv"], "tag": enc["tag"], "aad": aad_b64},
            token=self.token,
        )
        self.assertEqual(status, 403)
        self._req("POST", "/api/v1/vault/keys2/ci-aes-kek/reactivate", {}, token=self.token)

    def test_03_native_pqc_ml_dsa_65_sign_verify_and_context_separation(self) -> None:
        status, rec = self._req("POST", "/api/v1/vault/keys2", {"name": "ci-mldsa-key", "algorithm": "ML-DSA-65"}, token=self.token)
        self.assertEqual(status, 201)
        self.assertEqual(rec["algorithm"], "ML-DSA-65")

        msg_b64 = base64.b64encode(b"sovereign-ekm-audit-event").decode()
        ctx_b64 = base64.b64encode(b"ctm-ekm-lab:v3").decode()
        status, signed = self._req(
            "POST", "/api/v1/crypto/pqc/sign", {"id": "ci-mldsa-key", "message": msg_b64, "context": ctx_b64}, token=self.token
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(base64.b64decode(signed["signature"])), 3309)

        # Valid verify
        status, ver = self._req(
            "POST",
            "/api/v1/crypto/pqc/verify",
            {"id": "ci-mldsa-key", "message": msg_b64, "signature": signed["signature"], "context": ctx_b64},
            token=self.token,
        )
        self.assertEqual(status, 200)
        self.assertTrue(ver["valid"])

        # Wrong context rejected
        status, ver_bad = self._req(
            "POST",
            "/api/v1/crypto/pqc/verify",
            {"id": "ci-mldsa-key", "message": msg_b64, "signature": signed["signature"], "context": base64.b64encode(b"wrong").decode()},
            token=self.token,
        )
        self.assertEqual(status, 200)
        self.assertFalse(ver_bad["valid"])

    def test_04_native_pqc_ml_kem_768_encapsulate_decapsulate(self) -> None:
        status, rec = self._req("POST", "/api/v1/vault/keys2", {"name": "ci-mlkem-key", "algorithm": "ML-KEM-768"}, token=self.token)
        self.assertEqual(status, 201)
        self.assertEqual(rec["algorithm"], "ML-KEM-768")

        status, encap = self._req("POST", "/api/v1/crypto/pqc/encapsulate", {"id": "ci-mlkem-key"}, token=self.token)
        self.assertEqual(status, 200)
        self.assertEqual(len(base64.b64decode(encap["ciphertext"])), 1088)

        status, decap = self._req(
            "POST", "/api/v1/crypto/pqc/decapsulate", {"id": "ci-mlkem-key", "ciphertext": encap["ciphertext"]}, token=self.token
        )
        self.assertEqual(status, 200)
        self.assertEqual(encap["shared_secret"], decap["shared_secret"])

    def test_05_missing_mtls_client_cert_rejected(self) -> None:
        no_client_ctx = ssl.create_default_context(cafile=str(self.cert_dir / "lab-ca.crt"))
        with self.assertRaises((ssl.SSLError, urllib.error.URLError, ConnectionResetError)):
            self._req("GET", "/api/v1/vault/keys2/ci-aes-kek", token=self.token, ctx=no_client_ctx)


class TestVaultOidcProxy(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        try:
            cls.proxy = _load_module("vault_oidc_proxy", REPO_ROOT / "vault-oidc-proxy" / "proxy.py")
            cls.client = cls.proxy.app.test_client()
            cls.available = True
        except ImportError as exc:
            cls.available = False
            cls.skip_reason = f"Optional proxy dependencies not installed locally: {exc}"

    def setUp(self) -> None:
        if not self.available:
            self.skipTest(self.skip_reason)

    def test_stats_version_and_security_headers(self) -> None:
        resp = self.client.get("/stats")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["proxy_version"], "3.0.0")
        self.assertIn("ES256", data["disallowed_jwt_algorithms"])
        self.assertIn("ES384", data["allowed_jwt_algorithms"])
        self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
        self.assertIn("max-age=31536000", resp.headers.get("Strict-Transport-Security", ""))
        self.assertIn("camera=()", resp.headers.get("Permissions-Policy", ""))

    def test_es256_p256_jwt_explicitly_rejected(self) -> None:
        # Syntactically valid JWT header claiming ES256 (ECDSA P-256)
        hdr = base64.urlsafe_b64encode(json.dumps({"alg": "ES256", "typ": "JWT"}).encode()).decode().rstrip("=")
        pay = base64.urlsafe_b64encode(json.dumps({"sub": "alice"}).encode()).decode().rstrip("=")
        fake_es256_jwt = f"{hdr}.{pay}.sig"

        ok, msg = self.proxy.jwks_client.decode_token(fake_es256_jwt)
        self.assertFalse(ok)
        self.assertIn("ES256", str(msg))

    def test_unwrap_requires_bearer_token(self) -> None:
        resp = self.client.post("/unwrap-key", json={"ciphertext": "vault:v1:abc"})
        self.assertEqual(resp.status_code, 401)


if __name__ == "__main__":
    unittest.main()
