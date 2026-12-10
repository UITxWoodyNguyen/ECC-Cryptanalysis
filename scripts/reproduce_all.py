"""
scripts/reproduce_all.py
========================

Quy trình tái lập & kiểm chứng tự động toàn bộ mã nguồn lõi, schema dữ liệu D1–D6,
thử nghiệm quy mô 100,000 chữ ký RFC 6979 và đối chứng lưu trữ khóa TB5.

Cách chạy:
  python scripts/reproduce_all.py
  python scripts/reproduce_all.py --skip-100k   # bỏ qua bước ký 100k khi kiểm tra nhanh
"""

from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
import time
from pathlib import Path

import jsonschema
import pandas as pd

ROOT_DIR = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT_DIR / "data" / "schema_definition.json"


def _run_step(label: str, cmd: list[str]) -> None:
    t0 = time.perf_counter()
    print(f"\n=== [{label}] ===")
    res = subprocess.run(cmd, cwd=ROOT_DIR)
    dt = time.perf_counter() - t0
    if res.returncode != 0:
        raise SystemExit(f"[FAIL] {label} exited with code {res.returncode}")
    print(f"[OK] {label} ({dt:.2f}s)")


def validate_all_datasets() -> None:
    print("\n=== [Schema & Secret Audit: D1–D6] ===")
    schema = json.load(open(SCHEMA_PATH, encoding="utf-8"))
    defs = schema["$defs"]

    for ds in ("D1", "D2", "D3", "D4", "D5", "D6"):
        defn = schema["datasets"][ds]
        path = ROOT_DIR / defn["file"]
        assert path.is_file() and path.stat().st_size > 0, f"{ds} missing or empty: {path}"
        exp_cols = list(defn["row_schema"]["properties"].keys())
        df = pd.read_csv(path, dtype=str, keep_default_na=False)
        act_cols = df.columns.tolist()
        assert act_cols == exp_cols, f"{ds} header mismatch: expected={exp_cols}, actual={act_cols}"
        if ds in ("D3", "D5", "D6"):
            for forbidden in ("secret_d", "private_d", "d_recovered"):
                assert forbidden not in act_cols, f"Forbidden secret column {forbidden} in {ds}"
            if "ground_truth_k" in act_cols:
                assert (df["ground_truth_k"] == "").all(), f"{ds} must keep ground_truth_k empty on disk"
        print(f"  [PASS] {ds:<3}: rows={len(df):<4} cols={len(act_cols):<3} file={defn['file']}")

    # Full jsonschema row validation for D5 and D6
    d5_val = jsonschema.Draft202012Validator({"$defs": defs, **schema["datasets"]["D5"]["row_schema"]})
    with open(ROOT_DIR / schema["datasets"]["D5"]["file"], encoding="utf-8") as f:
        for i, r in enumerate(csv.DictReader(f)):
            obj = dict(r)
            obj["seed"] = int(obj["seed"])
            obj["signature_canonical"] = obj["signature_canonical"] == "true"
            obj["matches_secure_policy"] = obj["matches_secure_policy"] == "true"
            if obj["error_reason"] == "":
                obj["error_reason"] = None
            errs = list(d5_val.iter_errors(obj))
            assert not errs, f"D5 row {i} schema error: {errs[0].message}"

    d6_val = jsonschema.Draft202012Validator({"$defs": defs, **schema["datasets"]["D6"]["row_schema"]})
    with open(ROOT_DIR / schema["datasets"]["D6"]["file"], encoding="utf-8") as f:
        for i, r in enumerate(csv.DictReader(f)):
            obj = dict(r)
            obj["value"] = float(obj["value"])
            for k in ("trial", "seed"):
                obj[k] = int(obj[k]) if obj.get(k, "") != "" else None
            for k in ("ref_id", "notes", "component_version"):
                if obj.get(k) == "":
                    obj[k] = None
            errs = list(d6_val.iter_errors(obj))
            assert not errs, f"D6 row {i} schema error: {errs[0].message}"
    print("  [PASS] Full jsonschema row checks passed for D5 & D6 (0 errors).")


def main() -> int:
    parser = argparse.ArgumentParser(description="Automated verification & reproducibility runner")
    parser.add_argument("--skip-100k", action="store_true", help="Skip 100k RFC6979 + TB5 run")
    args = parser.parse_args()

    py = sys.executable
    _run_step("1/8 Dependency check (pip check)", [py, "-m", "pip", "check"])
    _run_step("2/8 Self-test signatures/base_signer.py", [py, "signatures/base_signer.py"])
    _run_step("3/8 Self-test signatures/key_storage.py", [py, "signatures/key_storage.py"])
    _run_step("4/8 Self-test signatures/vulnerable_signer.py", [py, "signatures/vulnerable_signer.py"])
    _run_step("5/8 Self-test signatures/nonce_reuse_attacker.py", [py, "signatures/nonce_reuse_attacker.py"])
    _run_step("6/8 Self-test signatures/repeated_r_detector.py + D3", [py, "-m", "signatures.repeated_r_detector"])
    _run_step("7/8 Self-test validation/strict_validator.py", [py, "validation/strict_validator.py", "--selftest"])
    _run_step("8a/8 Generate & verify D5 verifier matrix", [py, "scripts/generate_d5_corpus.py"])
    if not args.skip_100k:
        _run_step("8b/8 Run Track C 100k RFC6979 + TB5 key storage -> D6", [py, "scripts/run_track_c_scale_and_storage.py"])

    validate_all_datasets()
    print("\nALL REPRODUCIBILITY & SCHEMA VERIFICATION CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
