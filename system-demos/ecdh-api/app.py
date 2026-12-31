"""
Vulnerable ECDH Key Exchange API (Missing Point Validation / Invalid-Curve Attack)
-----------------------------------------------------------------------------------
Mô phỏng dịch vụ trao đổi khóa tĩnh ECDH (Static-Ephemeral ECDH) dùng đường cong
Weierstrass trên trường nguyên tố F_p (mặc định dùng đường cong 64-bit / NIST P-256
tùy cấu hình, hỗ trợ mode demo nhanh cho tấn công Invalid-Curve) nhưng mắc lỗ hổng
nghiêm trọng: KHÔNG kiểm tra điểm công khai P_client có thuộc đường cong E hay không
(`curve.is_on_curve(x, y)` bị bỏ qua).
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import random
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from curves.ecc import ECC, Point, FindOrder  # noqa: E402


# Tham số mặc định: NIST P-256 (secp256r1) hoặc đường cong 64-bit phục vụ demo nhanh
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B

# Đường cong 64-bit bậc nguyên tố thật (lấy từ D2_rho_overnight.csv dòng 64-bit, h=1, k>50)
DEMO64_P = 14067813745713839777
DEMO64_A = 8228414187599353425
DEMO64_B = 3584338906111322374
DEMO64_GX = 8533083229588863586
DEMO64_GY = 8682484199544053443
DEMO64_N = 14067813751780617209  # Nguyên tố 64-bit (h = 1), kháng Pohlig-Hellman trên E gốc


def derive_session_key(shared_x: int, shared_y: int) -> bytes:
    """Dẫn xuất khóa phiên 256-bit từ tọa độ điểm chung S = d_server * P_client."""
    material = f"{shared_x}:{shared_y}".encode("ascii")
    return hashlib.sha256(material).digest()


class VulnerableECDHService:
    """Dịch vụ ECDH tĩnh mắc lỗ hổng không kiểm tra điểm đầu vào P_client ∈ E."""

    def __init__(
        self,
        curve: ECC | None = None,
        generator: Point | None = None,
        order_n: int | None = None,
        secret_d: int | None = None,
        seed: int = 2026,
        use_p256: bool = False,
        expose_raw_shared_point: bool = True,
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
            self.G = generator or Point(self.curve, DEMO64_GX, DEMO64_GY)
            self.order_n = order_n or DEMO64_N

        self.rng = random.Random(seed)
        self.secret_d = (
            (secret_d % self.order_n)
            if secret_d is not None
            else self.rng.randint(2, self.order_n - 2)
        )
        if self.secret_d == 0:
            self.secret_d = 2

        self.Q_pub = self.secret_d * self.G
        self.expose_raw_shared_point = expose_raw_shared_point
        self.exchange_count = 0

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
            "point_validation": "DISABLED_VULNERABLE",
            "exchanges_processed": self.exchange_count,
        }

    def exchange(self, client_x: int, client_y: int) -> dict[str, Any]:
        """
        Thực hiện trao đổi khóa ECDH:
        [VULNERABILITY] Không kiểm tra `self.curve.is_on_curve(client_x, client_y)`!
        Khởi tạo thẳng `P_client = Point(self.curve, x, y)` và tính `S = d_server * P_client`.
        """
        p = self.curve.p
        x = int(client_x) % p
        y = int(client_y) % p

        # [VULNERABILITY] Bỏ qua hoàn toàn kiểm tra điểm thuộc đường cong:
        # if not self.curve.is_on_curve(x, y):
        #     raise ValueError("Invalid curve point: điểm không nằm trên đường cong")
        on_curve = self.curve.is_on_curve(x, y)

        P_client = Point(self.curve, x, y)
        S = self.secret_d * P_client
        self.exchange_count += 1

        if S.is_infinity:
            session_key = hashlib.sha256(b"INFINITY").digest()
            shared_x_str = None
            shared_y_str = None
        else:
            session_key = derive_session_key(S.x, S.y)
            shared_x_str = str(S.x)
            shared_y_str = str(S.y)

        # Tạo token xác nhận phiên (MAC) để hỗ trợ cả kịch bản oracle không lộ trực tiếp S
        confirmation_mac = hmac.new(
            session_key, b"ECDH-HANDSHAKE-OK", hashlib.sha256
        ).hexdigest()

        resp: dict[str, Any] = {
            "status": "ok",
            "session_key_sha256_prefix": session_key.hex()[:16],
            "handshake_mac": confirmation_mac,
            "client_point_on_curve": on_curve,
        }
        if self.expose_raw_shared_point:
            resp["shared_point"] = {
                "is_infinity": S.is_infinity,
                "sx": shared_x_str,
                "sy": shared_y_str,
            }
        return resp

    def verify_flag_request(self, client_x: int, client_y: int, client_mac: str) -> bool:
        """Kiểm tra client có thực sự sở hữu khóa phiên khớp với server hay không."""
        res = self.exchange(client_x, client_y)
        return hmac.compare_digest(res["handshake_mac"], client_mac)


class ECDHRequestHandler(BaseHTTPRequestHandler):
    service: VulnerableECDHService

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
                    "point_validation": "DISABLED_VULNERABLE",
                    "exchanges_processed": self.service.exchange_count,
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
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if self.path == "/ecdh/verify-secret":
            # Kẻ tấn công chứng minh đã khôi phục được d_server bằng cách gửi d_candidate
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
                            "recovered_d": str(self.service.secret_d),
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
    port: int = 8003,
    secret_d: int | None = None,
    seed: int = 2026,
    use_p256: bool = False,
    expose_raw_shared_point: bool = True,
) -> tuple[ThreadingHTTPServer, VulnerableECDHService]:
    service = VulnerableECDHService(
        secret_d=secret_d,
        seed=seed,
        use_p256=use_p256,
        expose_raw_shared_point=expose_raw_shared_point,
    )

    class BoundHandler(ECDHRequestHandler):
        pass

    BoundHandler.service = service
    server = ThreadingHTTPServer((host, port), BoundHandler)
    return server, service


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Vulnerable ECDH API Service (Missing Point Validation)"
    )
    parser.add_argument("--host", default="127.0.0.1", help="Địa chỉ bind (mặc định: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8003, help="Cổng HTTP (mặc định: 8003)")
    parser.add_argument("--secret-d", type=lambda s: int(s, 0), default=None, help="Khóa bí mật tĩnh d")
    parser.add_argument("--seed", type=int, default=2026, help="Seed sinh khóa bí mật")
    parser.add_argument(
        "--p256",
        action="store_true",
        help="Dùng đường cong NIST P-256 thay vì đường cong an toàn 64-bit mặc định",
    )
    parser.add_argument(
        "--oracle-only",
        action="store_true",
        help="Ẩn tọa độ điểm chung S, chỉ trả về handshake_mac (chế độ oracle thực tế)",
    )
    args = parser.parse_args()

    server, service = create_server(
        host=args.host,
        port=args.port,
        secret_d=args.secret_d,
        seed=args.seed,
        use_p256=args.p256,
        expose_raw_shared_point=not args.oracle_only,
    )
    print(f"[*] Vulnerable ECDH API listening on http://{args.host}:{args.port}")
    print(f"    - Curve Mod p : {service.curve.p} ({service.curve.p.bit_length()} bit)")
    print(f"    - Public Key Q: ({service.Q_pub.x}, {service.Q_pub.y})")
    print(f"    - [DEMO ONLY] Static Secret d = {service.secret_d}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Shutting down Vulnerable ECDH API...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()