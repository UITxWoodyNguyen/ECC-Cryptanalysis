"""
scripts/run_track_c_scale_and_storage.py
========================================

Chạy bổ sung 2 thí nghiệm chuẩn hoá cho Track C & TB5 và ghi idempotent vào
`data/D6_timing.csv` (kiểm tra 100% bằng `jsonschema`):
  1. `rfc6979_scale_100k` (tiêu chí §C.2): ký 100,000 chữ ký P-256 + RFC 6979
     trên các thông điệp phân biệt (dùng `generate_k_rfc6979` + OpenSSL `k*G`),
     xác minh chéo 100 chữ ký mẫu với `cryptography`, kiểm tra `repeated_r == 0`
     bằng `RepeatedRDetector` trong RAM (không lưu khóa bí mật).
  2. `key_storage_access` (TB5 §S.1–S.4): đối chứng `plaintext_storage` vs
     `protected_storage` (`signatures/key_storage.py`) cho cả `jwt-es256`
     (P-256) và `ecdh-api` (`DEMO64`), ghi nhận `key_extracted` (1 -> 0).
"""

from __future__ import annotations

import csv
import hashlib
import json
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

import jsonschema
import numpy as np
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from curves.ecc import ECC  # noqa: E402
from signatures.base_signer import get_curve, get_git_commit, now_iso  # noqa: E402
from signatures.key_storage import load_private_key, save_private_key  # noqa: E402
from signatures.repeated_r_detector import RepeatedRDetector  # noqa: E402
from signatures.rfc6979_signer import generate_k_rfc6979  # noqa: E402

SEED = 20261210
N_SCALE_SIGS = 100_000
SCHEMA_PATH = ROOT_DIR / "data" / "schema_definition.json"
D6_PATH = ROOT_DIR / "data" / "D6_timing.csv"

DEMO64_P = 14067813745713839777
DEMO64_A = 8228414187599353425
DEMO64_B = 3584338906111322374
DEMO64_GX = 8533083229588863586
DEMO64_GY = 8682484199544053443
DEMO64_N = 14067813751780617209


def run_rfc6979_scale_100k(commit: str, ts: str) -> list[dict[str, Any]]:
    rng_np = np.random.Generator(np.random.PCG64(SEED))
    p256 = get_curve("P-256")
    n = p256.n
    d = (int.from_bytes(rng_np.bytes(32), "big") % (n - 2)) + 1
    pub_obj = ec.derive_private_key(d, ec.SECP256R1()).public_key()

    detector = RepeatedRDetector(group_by_key=False)
    sample_first: list[tuple[bytes, int, int]] = []
    sample_last: list[tuple[bytes, int, int]] = []
    seen_r: set[int] = set()

    t_sign_start = time.perf_counter_ns()
    for i in range(N_SCALE_SIGS):
        msg = f"rfc6979-100k|seed={SEED}|idx={i}".encode("ascii")
        e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
        k = generate_k_rfc6979(n, d, e)
        r = ec.derive_private_key(k, ec.SECP256R1()).public_key().public_numbers().x % n
        s = (pow(k, -1, n) * (e + r * d)) % n
        if r == 0 or s == 0:
            raise RuntimeError(f"Suy biến tại idx={i}")

        seen_r.add(r)
        if i < 50:
            sample_first.append((msg, r, s))
        elif i >= N_SCALE_SIGS - 50:
            sample_last.append((msg, r, s))

        detector.add({"sig_id": f"s-{i}", "key_id": "LAB-scale-100k", "r": str(r), "s": str(s)})
    t_sign_end = time.perf_counter_ns()

    for msg, r, s in sample_first + sample_last:
        pub_obj.verify(encode_dss_signature(r, s), msg, ec.ECDSA(hashes.SHA256()))

    assert len(seen_r) == N_SCALE_SIGS, f"Phát hiện trùng r: {N_SCALE_SIGS - len(seen_r)}"
    assert detector.n_groups_repeated == 0

    t_det_start = time.perf_counter_ns()
    det_only = RepeatedRDetector(group_by_key=False)
    for idx_r, r_val in enumerate(seen_r):
        det_only.add({"sig_id": f"d-{idx_r}", "key_id": "LAB-scale-100k", "r": str(r_val), "s": "1"})
    t_det_end = time.perf_counter_ns()

    del d

    total_sign_ns = t_sign_end - t_sign_start
    avg_sign_ns = int(round(total_sign_ns / N_SCALE_SIGS))
    detect_ms = round((t_det_end - t_det_start) / 1e6, 2)

    print(
        f"[PASS] rfc6979_scale_100k: {N_SCALE_SIGS:,} signatures | distinct_r={len(seen_r):,} | "
        f"repeated_r=0 | 100/100 cryptography verified | avg={avg_sign_ns / 1e3:.2f} us/sig | "
        f"detect_time={detect_ms:.2f} ms"
    )

    base = dict(
        track="C",
        experiment="rfc6979_scale_100k",
        phase="patched",
        ref_dataset="none",
        ref_id=None,
        subject_id="P-256-rfc6979-100k",
        trial=1,
        seed=SEED,
        component_version="rfc6979_openssl_p256",
        host_id="dev-sandbox",
        git_commit=commit,
        timestamp=ts,
    )
    return [
        {
            **base,
            "metric_id": f"m-{uuid.uuid4().hex[:10]}",
            "metric_name": "repeated_r_count",
            "value": 0,
            "unit": "count",
            "notes": f"N={N_SCALE_SIGS} distinct messages; 100/100 spot-verified via cryptography",
        },
        {
            **base,
            "metric_id": f"m-{uuid.uuid4().hex[:10]}",
            "metric_name": "detect_time_ms",
            "value": detect_ms,
            "unit": "ms",
            "notes": f"RepeatedRDetector streaming scan over N={N_SCALE_SIGS} signatures",
        },
        {
            **base,
            "metric_id": f"m-{uuid.uuid4().hex[:10]}",
            "metric_name": "wall_time_ns",
            "value": avg_sign_ns,
            "unit": "ns",
            "notes": f"RFC6979 HMAC-SHA256 + OpenSSL P-256 average per signature (N={N_SCALE_SIGS})",
        },
    ]


def run_key_storage_access(commit: str, ts: str) -> list[dict[str, Any]]:
    rng_np = np.random.Generator(np.random.PCG64(SEED + 1))

    p256_curve_params = get_curve("P-256")
    p256_ecc = ECC(p256_curve_params.a, p256_curve_params.b, p256_curve_params.p)
    p256_G = p256_ecc.find_generator()
    d_jwt = (int.from_bytes(rng_np.bytes(32), "big") % (p256_curve_params.n - 2)) + 1

    demo64_ecc = ECC(DEMO64_A, DEMO64_B, DEMO64_P)
    demo64_G = Point(demo64_ecc, DEMO64_GX, DEMO64_GY)
    d_ecdh = (int.from_bytes(rng_np.bytes(8), "big") % (DEMO64_N - 2)) + 1

    subjects = [
        ("C", "jwt-es256", p256_ecc, p256_G, p256_curve_params.n, d_jwt, "LAB-jwt-tb5"),
        ("D", "ecdh-api", demo64_ecc, demo64_G, DEMO64_N, d_ecdh, "LAB-ecdh-tb5"),
    ]

    rows: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        for track, subject_id, curve_obj, gen_pt, order_n, d_val, key_id in subjects:
            Q_expected = d_val * gen_pt

            # 1. Plaintext storage (vulnerable) -> doc file truc tiep thu ngay duoc d
            plain_path = tmp / f"{subject_id}_plain.json"
            save_private_key(
                plain_path, curve_obj, d_val, generator=gen_pt, order_n=order_n,
                mode="plaintext", key_id=key_id,
            )
            raw_json = json.loads(plain_path.read_text(encoding="utf-8"))
            parsed_d = int(raw_json["private_key"]["d_int"])
            assert (parsed_d * gen_pt) == Q_expected
            extracted_plain = 1

            # 2. Protected storage (patched) -> doc file / load khong passphrase bi chan
            enc_path = tmp / f"{subject_id}_enc.json"
            passphrase = f"tb5-lab-pass-{SEED}-{subject_id}"
            save_private_key(
                enc_path, curve_obj, d_val, generator=gen_pt, order_n=order_n,
                mode="encrypted", passphrase=passphrase, key_id=key_id,
            )
            enc_text = enc_path.read_text(encoding="utf-8")
            enc_json = json.loads(enc_text)
            assert str(d_val) not in enc_text and "private_key" not in enc_json
            extracted_enc = 1
            try:
                load_private_key(enc_path, passphrase=None)
            except ValueError:
                extracted_enc = 0
            assert extracted_enc == 0
            # Self-test usability khi co passphrase dung (khong phai khoa cung hong)
            loaded_ok = load_private_key(enc_path, passphrase=passphrase)
            assert loaded_ok["private_d"] == d_val and (loaded_ok["private_d"] * gen_pt) == Q_expected

            rows.extend([
                {
                    "metric_id": f"m-{uuid.uuid4().hex[:10]}",
                    "track": track,
                    "experiment": "key_storage_access",
                    "phase": "vulnerable",
                    "metric_name": "key_extracted",
                    "value": extracted_plain,
                    "unit": "bool_as_0_1",
                    "ref_dataset": "none",
                    "ref_id": None,
                    "subject_id": subject_id,
                    "trial": 1,
                    "seed": SEED,
                    "component_version": "plaintext_storage",
                    "host_id": "dev-sandbox",
                    "git_commit": commit,
                    "timestamp": ts,
                    "notes": "TB5 HS1: direct file read extracts d satisfying d*G == Q",
                },
                {
                    "metric_id": f"m-{uuid.uuid4().hex[:10]}",
                    "track": track,
                    "experiment": "key_storage_access",
                    "phase": "patched",
                    "metric_name": "key_extracted",
                    "value": extracted_enc,
                    "unit": "bool_as_0_1",
                    "ref_dataset": "none",
                    "ref_id": None,
                    "subject_id": subject_id,
                    "trial": 1,
                    "seed": SEED,
                    "component_version": "protected_storage",
                    "host_id": "dev-sandbox",
                    "git_commit": commit,
                    "timestamp": ts,
                    "notes": "TB5 HS2: Scrypt+AES-256-GCM + strict ACL blocks unauthorized read; valid passphrase self-test PASS",
                },
            ])
            print(
                f"[PASS] key_storage_access ({subject_id}, track={track}): "
                f"plaintext key_extracted={extracted_plain} -> protected key_extracted={extracted_enc}"
            )
    return rows


def main() -> int:
    schema = json.load(open(SCHEMA_PATH, encoding="utf-8"))
    d6_schema = {"$defs": schema["$defs"], **schema["datasets"]["D6"]["row_schema"]}
    validator = jsonschema.Draft202012Validator(d6_schema)
    fieldnames = list(schema["datasets"]["D6"]["row_schema"]["properties"].keys())

    commit = get_git_commit()
    ts = now_iso()

    new_rows = run_rfc6979_scale_100k(commit, ts) + run_key_storage_access(commit, ts)
    errs = 0
    for idx, row in enumerate(new_rows):
        for err in validator.iter_errors(row):
            print(f"[SCHEMA ERR] new_rows[{idx}]: {err.message}")
            errs += 1
    assert errs == 0, f"Có {errs} lỗi schema D6!"

    # Đọc D6 hiện tại (giữ idempotent cho 2 experiment mới)
    kept_rows: list[dict[str, str]] = []
    if D6_PATH.exists() and D6_PATH.stat().st_size > 0:
        with open(D6_PATH, encoding="utf-8") as f:
            for r in csv.DictReader(f):
                if r.get("experiment") not in ("rfc6979_scale_100k", "key_storage_access"):
                    kept_rows.append(r)

    formatted_new: list[dict[str, str]] = []
    for r in new_rows:
        out_r = {}
        for col in fieldnames:
            val = r[col]
            out_r[col] = "" if val is None else str(val)
        formatted_new.append(out_r)

    all_rows = kept_rows + formatted_new
    D6_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(D6_PATH, "w", newline="\n", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames, lineterminator="\n")
        w.writeheader()
        w.writerows(all_rows)

    print(
        f"PASS — Đã cập nhật {D6_PATH} (giữ {len(kept_rows)} dòng cũ + ghi {len(formatted_new)} dòng mới = {len(all_rows)} dòng; 0 lỗi schema)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
