"""
scripts/generate_d5_corpus.py
=============================

Sinh tập dữ liệu phụ D5 (`data/D5_verifier_matrix.csv`) cho Track C — ma trận
kiểm thử Accepted/Rejected của các phiên bản JWT ES256 verifier:
  1. `v0_vuln_jwt_app`       (`system-demos/jwt-es256/app.py`)
  2. `v1_patched_jwt_app`    (`system-demos/jwt-es256/patched_app.py`)
  3. `ref_cryptography_es256` (`cryptography` P-256 + JWKS pin + exp/alg/kid check)

Tuân thủ `AGENTS.md`: không lưu `secret_d` hay `d_recovered` xuống đĩa; xác thực
mọi dòng sinh ra bằng `jsonschema` dựa trên `data/schema_definition.json`.
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import importlib.util
import json
import sys
import time
from pathlib import Path
from typing import Any

import jsonschema
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from signatures.base_signer import get_curve, get_git_commit, now_iso  # noqa: E402
from signatures.nonce_reuse_attacker import recover_private_key  # noqa: E402

SEED = 20261210
RUN_ID = "run-c-d5-matrix-v1"
SCHEMA_PATH = ROOT_DIR / "data" / "schema_definition.json"
OUT_PATH = ROOT_DIR / "data" / "D5_verifier_matrix.csv"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Không nạp được module từ {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _parse_sig(token: str, b64url_decode) -> dict[str, str]:
    h64, p64, s64 = token.split(".")
    raw = b64url_decode(s64)
    return {
        "r": str(int.from_bytes(raw[:32], "big")),
        "s": str(int.from_bytes(raw[32:], "big")),
        "msg_hash": hashlib.sha256(f"{h64}.{p64}".encode("ascii")).hexdigest(),
    }


def _sign_jwt_custom(
    header: dict[str, Any],
    payload: dict[str, Any],
    private_d: int,
    b64url_encode,
    *,
    force_low_s: bool = True,
    flip_high_s: bool = False,
) -> str:
    h64 = b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p64 = b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h64}.{p64}".encode("ascii")

    priv = ec.derive_private_key(private_d, ec.SECP256R1())
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    r, s = decode_dss_signature(priv.sign(signing_input, ec.ECDSA(hashes.SHA256())))
    order_n = get_curve("P-256").n
    if force_low_s and s > order_n // 2:
        s = order_n - s
    if flip_high_s and s <= order_n // 2:
        s = order_n - s
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return f"{h64}.{p64}.{b64url_encode(raw_sig)}"


def _verify_ref_cryptography(
    token: str,
    jwks_payload: dict[str, Any],
    b64url_decode,
    now_ts: float,
) -> tuple[bool, dict[str, Any] | None, str]:
    """Reference verifier độc lập bằng `cryptography`, ghim alg=ES256, kid->JWKS, exp."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        return False, None, "malformed_jwt_parts"
    h64, p64, s64 = parts
    try:
        header = json.loads(b64url_decode(h64).decode("utf-8"))
        payload = json.loads(b64url_decode(p64).decode("utf-8"))
        sig_bytes = b64url_decode(s64)
    except Exception as exc:
        return False, None, f"decode_error:{type(exc).__name__}"

    if header.get("alg") != "ES256":
        return False, None, f"unsupported_alg:{header.get('alg')}"
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        return False, None, "missing_kid"

    key_entry = next((k for k in jwks_payload["keys"] if k["kid"] == kid), None)
    if key_entry is None:
        return False, None, "unknown_or_revoked_kid"

    if len(sig_bytes) != 64:
        return False, None, "invalid_signature_length"
    r = int.from_bytes(sig_bytes[:32], "big")
    s = int.from_bytes(sig_bytes[32:], "big")
    order_n = get_curve("P-256").n
    if not (1 <= r < order_n and 1 <= s < order_n):
        return False, None, "r_or_s_out_of_range"

    qx = int.from_bytes(b64url_decode(key_entry["x"]), "big")
    qy = int.from_bytes(b64url_decode(key_entry["y"]), "big")
    pub_key = ec.EllipticCurvePublicNumbers(qx, qy, ec.SECP256R1()).public_key()
    der_sig = encode_dss_signature(r, s)
    try:
        pub_key.verify(der_sig, f"{h64}.{p64}".encode("ascii"), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False, None, "invalid_signature"

    if "exp" in payload and int(payload["exp"]) < int(now_ts):
        return False, None, "token_expired"
    return True, payload, "ok"


def build_d5_rows() -> list[dict[str, Any]]:
    app_mod = _load_module("jwt_es256_vuln_d5", ROOT_DIR / "system-demos" / "jwt-es256" / "app.py")
    patched_mod = _load_module("jwt_es256_patched_d5", ROOT_DIR / "system-demos" / "jwt-es256" / "patched_app.py")
    b64url_encode = app_mod.b64url_encode
    b64url_decode = app_mod.b64url_decode

    now_i = int(time.time())
    commit = get_git_commit()
    ts = now_iso()

    # 1. Khởi chạy service dễ tổn thương và khôi phục secret_d trong RAM từ 2 token trùng r
    vsvc = app_mod.VulnerableJWTES256Service(seed=SEED)
    tok_a = vsvc.issue_jwt("d5-alice", role="user")
    tok_b = vsvc.issue_jwt("d5-bob", role="user")
    rec_res = recover_private_key(
        get_curve("P-256"),
        [_parse_sig(tok_a, b64url_decode), _parse_sig(tok_b, b64url_decode)],
        public_key=(vsvc.Q_pub.x, vsvc.Q_pub.y),
    )
    assert rec_res.success and rec_res.d == vsvc.secret_d and rec_res.verified_by_public_key
    recovered_legacy_d = rec_res.d

    # 2. Khởi chạy service đã vá: tạo khóa k1 bị revoke và khóa k2 đang active
    psvc = patched_mod.PatchedJWTES256Service()
    rec_k1 = psvc.rotate_key()
    psvc.revoke_key(rec_k1.kid)
    active_rec = psvc.get_active_key()
    patched_jwks = psvc.get_jwks_payload()

    def make_cases_for_key(key_d: int, active_kid: str) -> list[dict[str, Any]]:
        base_claims = lambda role, exp_delta=600: {
            "sub": f"d5-{role}",
            "role": role,
            "iat": now_i,
            "exp": now_i + exp_delta,
            "jti": f"d5-{role}-{exp_delta}",
        }
        valid_user = _sign_jwt_custom(
            {"alg": "ES256", "typ": "JWT", "kid": active_kid},
            base_claims("user"),
            key_d,
            b64url_encode,
        )
        valid_admin = _sign_jwt_custom(
            {"alg": "ES256", "typ": "JWT", "kid": active_kid},
            base_claims("admin"),
            key_d,
            b64url_encode,
        )
        forged_legacy_admin = _sign_jwt_custom(
            {"alg": "ES256", "typ": "JWT", "kid": "jwt-es256-signing-key"},
            base_claims("admin"),
            recovered_legacy_d,
            b64url_encode,
        )
        missing_kid_tok = _sign_jwt_custom(
            {"alg": "ES256", "typ": "JWT"},
            base_claims("user"),
            key_d,
            b64url_encode,
        )
        revoked_kid_tok = _sign_jwt_custom(
            {"alg": "ES256", "typ": "JWT", "kid": rec_k1.kid},
            base_claims("admin"),
            rec_k1.secret_d,
            b64url_encode,
        )
        unknown_kid_tok = _sign_jwt_custom(
            {"alg": "ES256", "typ": "JWT", "kid": "unknown-kid-999"},
            base_claims("user"),
            key_d,
            b64url_encode,
        )

        # alg=none confusion
        h_none = b64url_encode(json.dumps({"alg": "none", "typ": "JWT"}, separators=(",", ":")).encode())
        p_admin = b64url_encode(json.dumps(base_claims("admin"), separators=(",", ":")).encode())
        alg_none_tok = f"{h_none}.{p_admin}."

        # alg=HS256 confusion (ký HMAC bằng tọa độ Qx công khai của service)
        h_hs = b64url_encode(
            json.dumps({"alg": "HS256", "typ": "JWT", "kid": active_kid}, separators=(",", ":")).encode()
        )
        hs_input = f"{h_hs}.{p_admin}".encode("ascii")
        hs_mac = hmac.new(vsvc.Q_pub.x.to_bytes(32, "big"), hs_input, hashlib.sha256).digest()
        alg_hs256_tok = f"{h_hs}.{p_admin}.{b64url_encode(hs_mac)}"

        # tampered_payload (sửa role=admin mà giữ nguyên chữ ký của valid_user)
        uh, _, us = valid_user.split(".")
        tampered_tok = f"{uh}.{p_admin}.{us}"

        expired_tok = _sign_jwt_custom(
            {"alg": "ES256", "typ": "JWT", "kid": active_kid},
            base_claims("user", exp_delta=-600),
            key_d,
            b64url_encode,
        )
        high_s_tok = _sign_jwt_custom(
            {"alg": "ES256", "typ": "JWT", "kid": active_kid},
            base_claims("user"),
            key_d,
            b64url_encode,
            force_low_s=False,
            flip_high_s=True,
        )
        # zero r/s (64 bytes toàn 0)
        uh_ok, up_ok, _ = valid_user.split(".")
        zero_rs_tok = f"{uh_ok}.{up_ok}.{b64url_encode(b'\x00' * 64)}"
        trunc_tok = f"{uh_ok}.{up_ok}.{b64url_encode(b'\x01' * 32)}"

        return [
            ("d5-01", "valid_user_active", "ES256", "active", True, "accept", valid_user),
            ("d5-02", "valid_admin_active", "ES256", "active", True, "accept", valid_admin),
            ("d5-03", "forged_admin_leaked_key", "ES256", "leaked_legacy", True, "reject", forged_legacy_admin),
            ("d5-04", "missing_kid", "ES256", "missing", True, "reject", missing_kid_tok),
            ("d5-05", "revoked_kid", "ES256", "revoked", True, "reject", revoked_kid_tok),
            ("d5-06", "unknown_kid", "ES256", "unknown", True, "reject", unknown_kid_tok),
            ("d5-07", "alg_none_confusion", "none", "missing", False, "reject", alg_none_tok),
            ("d5-08", "alg_hs256_confusion", "HS256", "active", False, "reject", alg_hs256_tok),
            ("d5-09", "tampered_payload", "ES256", "active", False, "reject", tampered_tok),
            ("d5-10", "expired_token", "ES256", "active", True, "reject", expired_tok),
            ("d5-11", "high_s_malleable", "ES256", "active", False, "accept", high_s_tok),
            ("d5-12", "zero_r_or_s", "ES256", "active", False, "reject", zero_rs_tok),
            ("d5-13", "truncated_signature", "ES256", "active", False, "reject", trunc_tok),
        ]

    v0_cases = make_cases_for_key(vsvc.secret_d, "jwt-es256-signing-key")
    v1_cases = make_cases_for_key(active_rec.secret_d, active_rec.kid)

    rows: list[dict[str, Any]] = []
    verifiers = [
        ("v0_vuln_jwt_app", v0_cases),
        ("v1_patched_jwt_app", v1_cases),
        ("ref_cryptography_es256", v1_cases),
    ]
    for ver_name, cases in verifiers:
        for case_id, t_class, alg_hdr, kid_st, sig_canon, expected_sec, token in cases:
            if ver_name == "v0_vuln_jwt_app":
                try:
                    claims = vsvc.verify_jwt(token)
                    v_res = "accept"
                    reason = "accepted_fips186_high_s_allowed" if t_class == "high_s_malleable" else "accepted"
                    admin_res = "granted" if claims.get("role") == "admin" else "denied_403"
                except Exception as exc:
                    v_res = "reject"
                    reason = str(exc)
                    admin_res = "denied_401"
            elif ver_name == "v1_patched_jwt_app":
                try:
                    claims = psvc.verify_jwt(token, now=now_i)
                    v_res = "accept"
                    reason = "accepted_fips186_high_s_allowed" if t_class == "high_s_malleable" else "accepted"
                    admin_res = "granted" if claims.get("role") == "admin" else "denied_403"
                except Exception as exc:
                    v_res = "reject"
                    reason = str(exc)
                    admin_res = "denied_401"
            else:
                ok, claims, reason = _verify_ref_cryptography(token, patched_jwks, b64url_decode, now_i)
                if ok and claims is not None:
                    v_res = "accept"
                    if t_class == "high_s_malleable":
                        reason = "accepted_fips186_high_s_allowed"
                    admin_res = "granted" if claims.get("role") == "admin" else "denied_403"
                else:
                    v_res = "reject"
                    admin_res = "denied_401"

            rows.append(
                {
                    "case_id": case_id,
                    "token_class": t_class,
                    "verifier_version": ver_name,
                    "curve": "P-256",
                    "alg_header": alg_hdr,
                    "kid_status": kid_st,
                    "signature_canonical": sig_canon,
                    "verifier_result": v_res,
                    "admin_access_result": admin_res,
                    "expected_secure_result": expected_sec,
                    "matches_secure_policy": (v_res == expected_sec),
                    "error_reason": None if v_res == "accept" and t_class != "high_s_malleable" else reason,
                    "run_id": RUN_ID,
                    "seed": SEED,
                    "timestamp": ts,
                    "git_commit": commit,
                }
            )

    del recovered_legacy_d
    return rows


def main() -> int:
    schema = json.load(open(SCHEMA_PATH, encoding="utf-8"))
    d5_schema = {"$defs": schema["$defs"], **schema["datasets"]["D5"]["row_schema"]}
    validator = jsonschema.Draft202012Validator(d5_schema)
    fieldnames = list(schema["datasets"]["D5"]["row_schema"]["properties"].keys())

    rows = build_d5_rows()
    errors = 0
    for idx, row in enumerate(rows):
        for err in validator.iter_errors(row):
            print(f"[SCHEMA ERR] row {idx}: {err.message}")
            errors += 1
    assert errors == 0, f"D5 có {errors} lỗi schema!"

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT_PATH, "w", newline="\n", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames, lineterminator="\n")
        w.writeheader()
        for r in rows:
            csv_row = {}
            for col in fieldnames:
                val = r[col]
                if val is None:
                    csv_row[col] = ""
                elif isinstance(val, bool):
                    csv_row[col] = "true" if val else "false"
                else:
                    csv_row[col] = str(val)
            w.writerow(csv_row)

    print(f"PASS — Đã sinh {len(rows)} dòng D5 (0 lỗi schema) -> {OUT_PATH}")
    for ver in ("v0_vuln_jwt_app", "v1_patched_jwt_app", "ref_cryptography_es256"):
        sub = [r for r in rows if r["verifier_version"] == ver]
        acc = sum(1 for r in sub if r["verifier_result"] == "accept")
        ok_pol = sum(1 for r in sub if r["matches_secure_policy"])
        forged = next(r for r in sub if r["token_class"] == "forged_admin_leaked_key")
        print(
            f"  {ver:<24}: accept={acc}/{len(sub)} | policy_match={ok_pol}/{len(sub)} | "
            f"forged_admin={forged['verifier_result']} ({forged['admin_access_result']})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
