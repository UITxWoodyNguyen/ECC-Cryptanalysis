"""
Patched ECDH Key Exchange API (Strict Point Validation + Subgroup Validation)
-----------------------------------------------------------------------------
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
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[2]
DEMO_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from curves.ecc import ECC, Point, FindOrder  # noqa: E402


def _load_base_ecdh_app():
    """Load chính xác `system-demos/ecdh-api/app.py` để tái sử dụng tham số & helper."""
    spec = importlib.util.spec_from_file_location("ecdh_api_vuln_app", DEMO_DIR / "app.py")
    if spec is None or spec.loader is None:
        raise ImportError(f"Không tìm thấy {DEMO_DIR / 'app.py'}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_base_app = _load_base_ecdh_app()
P256_P: int = _base_app.P256_P
P256_A: int = _base_app.P256_A
P256_B: int = _base_app.P256_B
DEMO64_P: int = _base_app.DEMO64_P
DEMO64_A: int = _base_app.DEMO64_A
DEMO64_B: int = _base_app.DEMO64_B
DEMO64_GX: int = _base_app.DEMO64_GX
DEMO64_GY: int = _base_app.DEMO64_GY
DEMO64_N: int = _base_app.DEMO64_N
derive_session_key = _base_app.derive_session_key


def validate_public_point(curve: ECC, order_n: int, x: int, y: int) -> Point:

    p = curve.p
    if not (0 <= x < p and 0 <= y < p):
        raise ValueError(f"Tọa độ điểm ngoài miền [0, p - 1]: ({x}, {y})")

    if not curve.is_on_curve(x, y):
        raise ValueError("Invalid-Curve Rejected: điểm không nằm trên đường cong E")

    P_client = Point(curve, x, y)
    if P_client.is_infinity:
        raise ValueError("Invalid Point: không chấp nhận điểm vô cực O")

    check_inf = order_n * P_client
    if not check_inf.is_infinity:
        raise ValueError("Subgroup Validation Failed: điểm không thuộc nhóm con bậc n (n * P != O)")

    return P_client


class PatchedECDHService:

    def __init__(
        self,
        curve: ECC | None = None,
        generator: Point | None = None,
        order_n: int | None = None,
        secret_d: int | None = None,
        use_p256: bool = False,
    ):
        if curve is not None:
            self.curve = curve
            self.G = generator or self.curve.find_generator()
            self.order_n = order_n or FindOrder(self.G)
        elif use_p256:
            self.curve = ECC(P256_A, P256_B, P256_P)
            self.G = generator or self.curve.find_generator()
            self.order_n = order_n or FindOrder(self.G)
        else:
            self.curve = ECC(DEMO64_A, DEMO64_B, DEMO64_P)
            if generator is not None:
                self.G = generator
                self.order_n = order_n or FindOrder(self.G)
            elif self.curve.is_on_curve(DEMO64_GX, DEMO64_GY):
                self.G = Point(self.curve, DEMO64_GX, DEMO64_GY)
                self.order_n = order_n or DEMO64_N
            else:
                # Fallback tự động nếu điểm G mẫu từ app.py không nằm trên đường cong
                self.G = self.curve.find_generator()
                self.order_n = FindOrder(self.G)

        # Xác thực luôn điểm sinh G của chính server khi khởi tạo
        validate_public_point(self.curve, self.order_n, self.G.x, self.G.y)

        self.secret_d = (
            (secret_d % self.order_n)
            if secret_d is not None
            else (2 + secrets.randbelow(self.order_n - 3))
        )
        if not (1 <= self.secret_d < self.order_n):
            raise ValueError("Khóa bí mật tĩnh d của server không hợp lệ")

        self.Q_pub = self.secret_d * self.G
        self.exchange_count = 0
        self.rejected_count = 0

    def public_params(self) -> dict[str, Any]:
        return {
            "curve": {
                "p": str(self.curve.p),
                "a": str(self.curve.a),
                "b": str(self.curve.b),
                "order_n": str(self.order_n),
                "gx": str(self.G.x),
                "gy": str(self.G.y),
            },
            "server_public_key": {
                "qx": str(self.Q_pub.x),
                "qy": str(self.Q_pub.y),
            },
            "point_validation": "STRICT_ON_CURVE_AND_SUBGROUP_ENABLED",
            "exchanges_processed": self.exchange_count,
            "invalid_points_rejected": self.rejected_count,
        }

    def exchange(self, client_x: int, client_y: int) -> dict[str, Any]:
        try:
            P_client = validate_public_point(
                self.curve,
                self.order_n,
                int(client_x),
                int(client_y),
            )
        except ValueError:
            self.rejected_count += 1
            raise

        S = self.secret_d * P_client
        if S.is_infinity:
            self.rejected_count += 1
            raise ValueError("Shared secret S không được phép là điểm vô cực O")

        self.exchange_count += 1
        session_key = derive_session_key(S.x, S.y)
        confirmation_mac = hmac.new(
            session_key, b"ECDH-HANDSHAKE-OK", hashlib.sha256
        ).hexdigest()

        return {
            "status": "ok",
            "session_key_sha256_prefix": session_key.hex()[:16],
            "handshake_mac": confirmation_mac,
            "client_point_on_curve": True,
            "subgroup_verified": True,
        }


class PatchedECDHRequestHandler(BaseHTTPRequestHandler):
    service: PatchedECDHService

    def log_message(self, format: str, *args: Any) -> None:
        if os.environ.get("ECDH_API_VERBOSE") == "1":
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

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "protocol": "Static-ECDH",
                    "point_validation": "STRICT_ON_CURVE_AND_SUBGROUP_ENABLED",
                    "exchanges_processed": self.service.exchange_count,
                    "invalid_points_rejected": self.service.rejected_count,
                },
            )
            return

        if self.path == "/params":
            self._send_json(HTTPStatus.OK, self.service.public_params())
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {self.path}"})

    def do_POST(self) -> None:
        try:
            data = self._read_json()
        except Exception as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"JSON không hợp lệ: {exc}"})
            return

        if self.path == "/ecdh/exchange":
            if "x" not in data or "y" not in data:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "Thiếu tọa độ điểm công khai 'x' và 'y' của client"},
                )
                return
            try:
                client_x = int(data["x"], 0) if isinstance(data["x"], str) else int(data["x"])
                client_y = int(data["y"], 0) if isinstance(data["y"], str) else int(data["y"])
                result = self.service.exchange(client_x, client_y)
                self._send_json(HTTPStatus.OK, result)
            except ValueError as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {
                        "status": "REJECTED",
                        "error": str(exc),
                        "invalid_points_rejected": self.service.rejected_count,
                    },
                )
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if self.path == "/ecdh/verify-secret":
            if "secret_d" not in data:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Thiếu trường 'secret_d'"})
                return
            try:
                cand_raw = data["secret_d"]
                cand_d = int(cand_raw, 0) if isinstance(cand_raw, str) else int(cand_raw)
                if cand_d % self.service.order_n == self.service.secret_d:
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "status": "SERVER_PRIVATE_KEY_COMPROMISED",
                            "flag": "FLAG{INVALID_CURVE_RECOVERS_STATIC_ECDH_KEY}",
                        },
                    )
                else:
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"status": "INVALID_KEY", "error": "Khóa bí mật không khớp"},
                    )
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {self.path}"})


def create_server(
    host: str = "127.0.0.1",
    port: int = 8004,
    secret_d: int | None = None,
    use_p256: bool = False,
) -> tuple[ThreadingHTTPServer, PatchedECDHService]:
    service = PatchedECDHService(
        secret_d=secret_d,
        use_p256=use_p256,
    )

    class BoundHandler(PatchedECDHRequestHandler):
        pass

    BoundHandler.service = service
    server = ThreadingHTTPServer((host, port), BoundHandler)
    return server, service


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Patched ECDH API Service (Strict On-Curve + Subgroup Validation)"
    )
    parser.add_argument("--host", default="127.0.0.1", help="Địa chỉ bind (mặc định: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8004, help="Cổng HTTP (mặc định: 8004)")
    parser.add_argument("--secret-d", type=lambda s: int(s, 0), default=None, help="Khóa bí mật tĩnh d")
    parser.add_argument(
        "--p256",
        action="store_true",
        help="Dùng đường cong NIST P-256 thay vì đường cong an toàn 64-bit mặc định",
    )
    args = parser.parse_args()

    server, service = create_server(
        host=args.host,
        port=args.port,
        secret_d=args.secret_d,
        use_p256=args.p256,
    )
    print(f"[*] Patched ECDH API listening on http://{args.host}:{args.port}")
    print(f"    - Validation  : STRICT ON-CURVE + SUBGROUP CHECK (n * P == O)")
    print(f"    - Curve Mod p : {service.curve.p} ({service.curve.p.bit_length()} bit)")
    print(f"    - Public Key Q: ({service.Q_pub.x}, {service.Q_pub.y})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Shutting down Patched ECDH API...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()