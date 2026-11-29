"""
Patched JWT ES256 Authentication Service (RFC 6979 Deterministic Nonce + Key Rotation)
-------------------------------------------------------------------------------------
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import importlib.util
import json
import os
import secrets
import sys
import time
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[2]
DEMO_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from curves.ecc import ECC, Point, FindOrder  # noqa: E402
from signatures.key_storage import save_private_key, load_private_key  # noqa: E402


def _load_base_app():
    """Load chính xác `system-demos/jwt-es256/app.py` để tái sử dụng helper, tránh đụng tên module."""
    spec = importlib.util.spec_from_file_location("jwt_es256_vuln_app", DEMO_DIR / "app.py")
    if spec is None or spec.loader is None:
        raise ImportError(f"Không tìm thấy {DEMO_DIR / 'app.py'}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_base_app = _load_base_app()
P256_P: int = _base_app.P256_P
P256_A: int = _base_app.P256_A
P256_B: int = _base_app.P256_B
b64url_encode = _base_app.b64url_encode
b64url_decode = _base_app.b64url_decode
_sha256_int = _base_app._sha256_int


def rfc6979_generate_k(private_key_d: int, message_hash: bytes, order_n: int) -> int:
    """
    Sinh nonce k tất định theo chuẩn RFC 6979 (Section 3.2) với HMAC-SHA256:
    - Mỗi cặp (private_key_d, message_hash) cho ra duy nhất một giá trị k ∈ [1, n-1].
    - Loại bỏ hoàn toàn nguy cơ lặp nonce k giữa hai thông điệp khác nhau hoặc lỗi PRNG.
    """
    qlen = order_n.bit_length()
    holen = hashlib.sha256().digest_size
    rolen = (qlen + 7) // 8

    def bits2int(b: bytes) -> int:
        v = int.from_bytes(b, "big")
        vlen = len(b) * 8
        if vlen > qlen:
            v >>= (vlen - qlen)
        return v

    def bits2octets(b: bytes) -> bytes:
        z1 = bits2int(b)
        z2 = z1 - order_n if z1 >= order_n else z1
        return z2.to_bytes(rolen, "big")

    bx = private_key_d.to_bytes(rolen, "big") + bits2octets(message_hash)
    v = b"\x01" * holen
    k = b"\x00" * holen

    k = hmac.new(k, v + b"\x00" + bx, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + bx, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()

    while True:
        t = b""
        while len(t) < rolen:
            v = hmac.new(k, v, hashlib.sha256).digest()
            t += v
        candidate = bits2int(t)
        if 1 <= candidate < order_n:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


@dataclass
class KeyRecord:
    """Bản ghi một phiên bản khóa ký ES256 trong vòng đời Key Rotation."""

    kid: str
    secret_d: int
    public_Q: Point
    created_at: float
    expires_at: float
    status: str = "active"  # "active" | "verify_only" | "revoked"
    keystore_file: str | None = None

    def to_jwk(self) -> dict[str, Any]:
        return {
            "kty": "EC",
            "crv": "P-256",
            "alg": "ES256",
            "use": "sig",
            "kid": self.kid,
            "x": b64url_encode(self.public_Q.x.to_bytes(32, "big")),
            "y": b64url_encode(self.public_Q.y.to_bytes(32, "big")),
        }


class PatchedJWTES256Service:
    """Dịch vụ ký/xác thực JWT ES256 đã vá bằng RFC 6979 + Key Rotation + Encrypted Keystore."""

    def __init__(
        self,
        initial_secret_d: int | None = None,
        key_ttl_sec: int = 3600,
        grace_period_sec: int = 900,
        keystore_dir: str | Path | None = None,
        keystore_passphrase: str = "patched-es256-strong-passphrase",
    ):
        self.curve = ECC(P256_A, P256_B, P256_P)
        self.G = self.curve.find_generator()
        self.order_n = FindOrder(self.G)

        self.key_ttl_sec = key_ttl_sec
        self.grace_period_sec = grace_period_sec
        self.keystore_dir = Path(keystore_dir).resolve() if keystore_dir else None
        self.keystore_passphrase = keystore_passphrase

        self._keys: dict[str, KeyRecord] = {}
        self._active_kid: str | None = None
        self.issued_count = 0
        self.rotation_count = 0

        if self.keystore_dir:
            self._load_existing_keystore()

        if self._active_kid is None:
            self.rotate_key(secret_d=initial_secret_d)

    def _load_existing_keystore(self) -> None:
        """Khôi phục các khóa đã lưu từ thư mục keystore theo đúng thứ tự thời gian tạo file."""
        if not self.keystore_dir or not self.keystore_dir.exists():
            return
        now = time.time()
        files = sorted(self.keystore_dir.glob("*.json"), key=lambda p: p.stat().st_mtime)
        for fp in files:
            try:
                loaded = load_private_key(fp, passphrase=self.keystore_passphrase)
                if loaded["curve"] != self.curve:
                    continue
                kid = loaded["key_id"]
                self._keys[kid] = KeyRecord(
                    kid=kid,
                    secret_d=loaded["private_d"],
                    public_Q=loaded["public_key"],
                    created_at=now,
                    expires_at=now + self.key_ttl_sec + self.grace_period_sec,
                    status="verify_only",
                    keystore_file=str(fp),
                )
            except Exception:
                continue

        if self._keys:
            self.rotation_count = len(self._keys)
            latest_kid = list(self._keys.keys())[-1]
            self._keys[latest_kid].status = "active"
            self._active_kid = latest_kid

    def rotate_key(
        self,
        secret_d: int | None = None,
        now: float | None = None,
    ) -> KeyRecord:
        """
        Xoay vòng khóa ký JWT ES256:
        - Hạ cấp khóa `active` hiện tại sang `verify_only` trong `grace_period_sec`.
        - Sinh khóa mới d ∈ [2, n - 2] bằng CSPRNG (`secrets.randbelow`).
        - Lưu xuống đĩa qua `signatures.key_storage.save_private_key(..., mode="encrypted")`
          nếu cấu hình `--keystore-dir`.
        """
        now = time.time() if now is None else now
        if self._active_kid and self._active_kid in self._keys:
            prev = self._keys[self._active_kid]
            if prev.status == "active":
                prev.status = "verify_only"
                prev.expires_at = min(prev.expires_at, now + self.grace_period_sec)

        self.rotation_count += 1
        kid = f"jwt-es256-k{self.rotation_count}-{int(now)}-{secrets.token_hex(3)}"
        d = (
            (secret_d % self.order_n)
            if secret_d is not None
            else (2 + secrets.randbelow(self.order_n - 3))
        )
        if not (1 <= d < self.order_n):
            raise ValueError("Khóa riêng tư d không hợp lệ")

        Q_pub = d * self.G
        ks_file_str: str | None = None
        if self.keystore_dir:
            self.keystore_dir.mkdir(parents=True, exist_ok=True)
            ks_path = self.keystore_dir / f"{kid}.json"
            save_private_key(
                ks_path,
                self.curve,
                d,
                generator=self.G,
                order_n=self.order_n,
                mode="encrypted",
                passphrase=self.keystore_passphrase,
                key_id=kid,
            )
            ks_file_str = str(ks_path)

        record = KeyRecord(
            kid=kid,
            secret_d=d,
            public_Q=Q_pub,
            created_at=now,
            expires_at=now + self.key_ttl_sec + self.grace_period_sec,
            status="active",
            keystore_file=ks_file_str,
        )
        self._keys[kid] = record
        self._active_kid = kid
        self._cleanup_expired(now)
        return record

    def revoke_key(self, kid: str, now: float | None = None) -> bool:
        """Thu hồi khẩn cấp một khóa theo `kid`; tự động xoay khóa mới nếu thu hồi khóa active."""
        now = time.time() if now is None else now
        rec = self._keys.get(kid)
        if rec is None:
            return False
        rec.status = "revoked"
        if self._active_kid == kid:
            self._active_kid = None
            self.rotate_key(now=now)
        return True

    def _cleanup_expired(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        for rec in self._keys.values():
            if rec.status != "revoked" and now > rec.expires_at:
                rec.status = "revoked"

    def get_active_key(self, now: float | None = None) -> KeyRecord:
        now = time.time() if now is None else now
        if self._active_kid is None or self._active_kid not in self._keys:
            return self.rotate_key(now=now)
        active = self._keys[self._active_kid]
        if active.status != "active" or now > (active.created_at + self.key_ttl_sec):
            return self.rotate_key(now=now)
        return active

    def get_verification_key(self, kid: str, now: float | None = None) -> KeyRecord | None:
        now = time.time() if now is None else now
        self._cleanup_expired(now)
        rec = self._keys.get(kid)
        if rec is None or rec.status == "revoked":
            return None
        return rec

    def sign_es256_raw(self, signing_input: bytes, key_rec: KeyRecord) -> bytes:
        """
        Ký ECDSA trên P-256 dùng nonce tất định RFC 6979 và chuẩn hóa Low-S,
        trả về 64 bytes (r || s) theo chuẩn RFC 7518.
        """
        digest = hashlib.sha256(signing_input).digest()
        z = _sha256_int(signing_input, self.order_n)
        k = rfc6979_generate_k(key_rec.secret_d, digest, self.order_n)

        R = k * self.G
        r = R.x % self.order_n
        if r == 0:
            raise RuntimeError("RFC 6979 sinh ra r = 0")

        k_inv = pow(k, -1, self.order_n)
        s = (k_inv * (z + r * key_rec.secret_d)) % self.order_n
        if s == 0:
            raise RuntimeError("RFC 6979 sinh ra s = 0")

        if s > self.order_n // 2:
            s = self.order_n - s

        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def verify_es256_raw(self, signing_input: bytes, signature: bytes, public_Q: Point) -> bool:
        """Xác thực chữ ký JWT ES256 kèm kiểm tra điểm công khai hợp lệ trên đường cong."""
        if len(signature) != 64:
            return False
        if public_Q.is_infinity or public_Q.curve != self.curve:
            return False
        if not self.curve.is_on_curve(public_Q.x, public_Q.y):
            return False

        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        if not (1 <= r < self.order_n and 1 <= s < self.order_n):
            return False

        z = _sha256_int(signing_input, self.order_n)
        w = pow(s, -1, self.order_n)
        u1 = (z * w) % self.order_n
        u2 = (r * w) % self.order_n

        P_check = (u1 * self.G) + (u2 * public_Q)
        if P_check.is_infinity:
            return False
        return (P_check.x % self.order_n) == r

    def issue_jwt(
        self,
        username: str,
        role: str = "user",
        ttl_sec: int = 3600,
        now: float | None = None,
    ) -> str:
        now_f = time.time() if now is None else now
        now_i = int(now_f)
        key_rec = self.get_active_key(now=now_f)

        header = {"alg": "ES256", "typ": "JWT", "kid": key_rec.kid}
        payload = {
            "sub": username,
            "role": role,
            "iat": now_i,
            "exp": now_i + ttl_sec,
            "jti": f"tok-{self.issued_count + 1}-{secrets.token_hex(4)}",
        }
        signing_input = (
            f"{b64url_encode(json.dumps(header, separators=(',', ':')).encode())}."
            f"{b64url_encode(json.dumps(payload, separators=(',', ':')).encode())}"
        ).encode("ascii")
        sig = self.sign_es256_raw(signing_input, key_rec)
        self.issued_count += 1
        return f"{signing_input.decode('ascii')}.{b64url_encode(sig)}"

    def verify_jwt(self, token: str, now: float | None = None) -> dict[str, Any]:
        now_f = time.time() if now is None else now
        parts = token.strip().split(".")
        if len(parts) != 3:
            raise ValueError("JWT phải có đủ 3 phần header.payload.signature")

        header_b64, payload_b64, sig_b64 = parts
        header = json.loads(b64url_decode(header_b64).decode("utf-8"))
        if header.get("alg") != "ES256":
            raise ValueError(f"Thuật toán không được phép: {header.get('alg')}")

        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise ValueError("Thiếu trường 'kid' trong JWT header")

        key_rec = self.get_verification_key(kid, now=now_f)
        if key_rec is None:
            raise ValueError(f"Khóa '{kid}' không tồn tại, đã hết hạn ân hạn hoặc bị thu hồi")

        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        signature = b64url_decode(sig_b64)
        if not self.verify_es256_raw(signing_input, signature, key_rec.public_Q):
            raise ValueError("Chữ ký ES256 không hợp lệ")

        payload = json.loads(b64url_decode(payload_b64).decode("utf-8"))
        if "exp" in payload and int(payload["exp"]) < int(now_f):
            raise ValueError("JWT đã hết hạn")
        return payload

    def get_jwks_payload(self, now: float | None = None) -> dict[str, Any]:
        now_f = time.time() if now is None else now
        self._cleanup_expired(now_f)
        active = self.get_active_key(now_f)
        valid_keys = [
            rec.to_jwk()
            for rec in self._keys.values()
            if rec.status in ("active", "verify_only")
        ]
        return {
            "active_kid": active.kid,
            "keys": valid_keys,
            "curve_params": {
                "p": str(self.curve.p),
                "a": str(self.curve.a),
                "b": str(self.curve.b),
                "order_n": str(self.order_n),
                "gx": str(self.G.x),
                "gy": str(self.G.y),
                "qx": str(active.public_Q.x),
                "qy": str(active.public_Q.y),
            },
        }


class PatchedJWTES256RequestHandler(BaseHTTPRequestHandler):
    service: PatchedJWTES256Service
    admin_rotation_token: str

    def log_message(self, format: str, *args: Any) -> None:
        if os.environ.get("JWT_API_VERBOSE") == "1":
            super().log_message(format, *args)

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        data = json.loads(self.rfile.read(length).decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Body JSON phải là object")
        return data

    def _extract_bearer_token(self) -> str:
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            raise ValueError("Thiếu header 'Authorization: Bearer <token>'")
        return auth[len("Bearer "):].strip()

    def _check_admin_secret(self) -> bool:
        provided = self.headers.get("X-Admin-Rotation-Token", "")
        return bool(provided) and hmac.compare_digest(provided, self.admin_rotation_token)

    def do_GET(self) -> None:
        if self.path == "/health":
            active = self.service.get_active_key()
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "alg": "ES256",
                    "nonce_mode": "RFC6979_DETERMINISTIC_HMAC_SHA256",
                    "active_kid": active.kid,
                    "rotation_count": self.service.rotation_count,
                    "tokens_issued": self.service.issued_count,
                },
            )
            return

        if self.path == "/jwks":
            self._send_json(HTTPStatus.OK, self.service.get_jwks_payload())
            return

        if self.path == "/admin/flag":
            try:
                token = self._extract_bearer_token()
                claims = self.service.verify_jwt(token)
            except Exception as exc:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": str(exc)})
                return

            if claims.get("role") != "admin":
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {
                        "error": "Access denied: yêu cầu claim role='admin'",
                        "your_claims": claims,
                    },
                )
                return

            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ADMIN_ACCESS_GRANTED",
                    "flag": "FLAG{RFC6979_AND_KEY_ROTATION_SECURED_JWT}",
                    "authenticated_as": claims,
                },
            )
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {self.path}"})

    def do_POST(self) -> None:
        try:
            data = self._read_json()
        except Exception as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"JSON không hợp lệ: {exc}"})
            return

        if self.path == "/auth/login":
            username = str(data.get("username") or "guest").strip()
            token = self.service.issue_jwt(username=username, role="user")
            self._send_json(
                HTTPStatus.OK,
                {
                    "access_token": token,
                    "token_type": "Bearer",
                    "role": "user",
                    "active_kid": self.service.get_active_key().kid,
                },
            )
            return

        if self.path == "/auth/verify":
            token = str(data.get("token") or "")
            try:
                claims = self.service.verify_jwt(token)
                self._send_json(HTTPStatus.OK, {"valid": True, "claims": claims})
            except Exception as exc:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"valid": False, "error": str(exc)})
            return

        if self.path == "/admin/rotate-key":
            if not self._check_admin_secret():
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"error": "Thiếu hoặc sai header X-Admin-Rotation-Token"},
                )
                return
            rec = self.service.rotate_key()
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "KEY_ROTATED",
                    "new_active_kid": rec.kid,
                    "rotation_count": self.service.rotation_count,
                },
            )
            return

        if self.path == "/admin/revoke-key":
            if not self._check_admin_secret():
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"error": "Thiếu hoặc sai header X-Admin-Rotation-Token"},
                )
                return
            kid = str(data.get("kid") or "").strip()
            if not kid or not self.service.revoke_key(kid):
                self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Không tìm thấy kid '{kid}'"})
                return
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "KEY_REVOKED",
                    "revoked_kid": kid,
                    "new_active_kid": self.service.get_active_key().kid,
                },
            )
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {self.path}"})


def create_server(
    host: str = "127.0.0.1",
    port: int = 8002,
    initial_secret_d: int | None = None,
    key_ttl_sec: int = 3600,
    grace_period_sec: int = 900,
    keystore_dir: str | Path | None = None,
    keystore_passphrase: str = "patched-es256-strong-passphrase",
    admin_rotation_token: str | None = None,
) -> tuple[ThreadingHTTPServer, PatchedJWTES256Service, str]:
    service = PatchedJWTES256Service(
        initial_secret_d=initial_secret_d,
        key_ttl_sec=key_ttl_sec,
        grace_period_sec=grace_period_sec,
        keystore_dir=keystore_dir,
        keystore_passphrase=keystore_passphrase,
    )
    rot_secret = admin_rotation_token or secrets.token_urlsafe(24)

    class BoundHandler(PatchedJWTES256RequestHandler):
        pass

    BoundHandler.service = service
    BoundHandler.admin_rotation_token = rot_secret
    server = ThreadingHTTPServer((host, port), BoundHandler)
    return server, service, rot_secret


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Patched JWT ES256 Service (RFC 6979 + Key Rotation)"
    )
    parser.add_argument("--host", default="127.0.0.1", help="Địa chỉ bind (mặc định: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8002, help="Cổng HTTP (mặc định: 8002)")
    parser.add_argument("--secret-d", type=lambda s: int(s, 0), default=None, help="Khóa ký ban đầu")
    parser.add_argument("--key-ttl", type=int, default=3600, help="Thời gian sống khóa active (giây)")
    parser.add_argument("--grace-period", type=int, default=900, help="Thời gian ân hạn khóa cũ (giây)")
    parser.add_argument("--keystore-dir", default=None, help="Thư mục lưu keystore mã hóa (tùy chọn)")
    parser.add_argument(
        "--keystore-passphrase",
        default="patched-es256-strong-passphrase",
        help="Mật khẩu mã hóa Scrypt + AES-256-GCM cho keystore",
    )
    parser.add_argument(
        "--admin-token",
        default=None,
        help="Token quản trị cho endpoint /admin/rotate-key và /admin/revoke-key",
    )
    args = parser.parse_args()

    server, service, rot_token = create_server(
        host=args.host,
        port=args.port,
        initial_secret_d=args.secret_d,
        key_ttl_sec=args.key_ttl,
        grace_period_sec=args.grace_period,
        keystore_dir=args.keystore_dir,
        keystore_passphrase=args.keystore_passphrase,
        admin_rotation_token=args.admin_token,
    )
    active = service.get_active_key()
    print(f"[*] Patched JWT ES256 API listening on http://{args.host}:{args.port}")
    print(f"    - Nonce Mode : RFC 6979 Deterministic HMAC-SHA256 + Low-S")
    print(f"    - Active KID : {active.kid}")
    print(f"    - Public Key : ({active.public_Q.x}, {active.public_Q.y})")
    print(f"    - Admin Token: {rot_token}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Shutting down Patched JWT ES256 API...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()