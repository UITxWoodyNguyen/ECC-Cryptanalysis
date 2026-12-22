"""
scripts/reproduce_all.py
========================

Quy trình tái lập & kiểm chứng tự động toàn bộ mã nguồn lõi, schema dữ liệu D1–D7,
mô hình hóa CVE ECC (Checklist #7), thử nghiệm quy mô 100,000 chữ ký RFC 6979
và đối chứng lưu trữ khóa TB5.

Cách chạy:
  python scripts/reproduce_all.py
  python scripts/reproduce_all.py --skip-100k   # bỏ qua bước ký 100k khi kiểm tra nhanh
"""

from __future__ import annotations

import argparse
import csv
import json
import re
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


def _schema_types(prop: dict, defs: dict) -> set[str]:
    if "$ref" in prop:
        prop = defs[prop["$ref"].rsplit("/", 1)[-1]]
    t = prop.get("type", ())
    return {t} if isinstance(t, str) else set(t)


def _coerce_csv_row(ds: str, row_idx: int, raw: dict[str, str], props: dict, defs: dict) -> dict:
    obj: dict = {}
    for col, val in raw.items():
        if val == "":
            obj[col] = None
            continue
        types = _schema_types(props[col], defs)
        if "boolean" in types and "string" not in types:
            assert val in ("true", "false"), f"{ds} row {row_idx}.{col} must be lowercase true/false, got {val!r}"
            obj[col] = val == "true"
        elif "integer" in types and "string" not in types:
            obj[col] = int(val)
        elif "number" in types and "string" not in types:
            obj[col] = float(val)
        elif types & {"array", "object"}:
            obj[col] = json.loads(val)
        else:
            obj[col] = val
    return obj


def validate_all_datasets() -> None:
    print("\n=== [Schema & Secret Audit: D1–D7] ===")
    schema = json.load(open(SCHEMA_PATH, encoding="utf-8"))
    defs = schema["$defs"]
    placeholder_re = re.compile(r"\bTODO\b|\bTBD\b|cần xác minh", re.IGNORECASE)
    seen_cves: set[str] = set()
    modeled_cves = 0
    d7_rows_count = 0
    rfc_by_kr: dict[tuple[str, str], set[str]] = {}
    rfc_by_km: dict[tuple[str, str], set[tuple[str, str]]] = {}

    for ds in ("D1", "D2", "D3", "D4", "D5", "D6", "D7"):
        defn = schema["datasets"][ds]
        path = ROOT_DIR / defn["file"]
        assert path.is_file() and path.stat().st_size > 0, f"{ds} missing or empty: {path}"
        props = defn["row_schema"]["properties"]
        exp_cols = list(props.keys())
        df = pd.read_csv(path, dtype=str, keep_default_na=False)
        act_cols = df.columns.tolist()
        assert act_cols == exp_cols, f"{ds} header mismatch: expected={exp_cols}, actual={act_cols}"
        if ds in ("D3", "D5", "D6", "D7"):
            for forbidden in ("secret_d", "private_d", "d_recovered"):
                assert forbidden not in act_cols, f"Forbidden secret column {forbidden} in {ds}"
            if "ground_truth_k" in act_cols:
                assert (df["ground_truth_k"] == "").all(), f"{ds} must keep ground_truth_k empty on disk"

        validator = jsonschema.Draft202012Validator({"$defs": defs, **defn["row_schema"]})
        with open(path, encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        for i, r in enumerate(rows):
            obj = _coerce_csv_row(ds, i, r, props, defs)
            if ds == "D7":
                for k, v in obj.items():
                    if v is not None:
                        assert not placeholder_re.search(str(v)), f"D7-02 error: forbidden placeholder in row {i}.{k}"
                assert obj["cve_id"] not in seen_cves, f"D7-01 duplicate cve_id={obj['cve_id']}"
                seen_cves.add(obj["cve_id"])
                if obj["reproduced_or_modeled"] in ("modeled_in_lab", "modeled_and_patched_ref_verified"):
                    modeled_cves += 1
            elif ds == "D3" and obj.get("signer_version") == "rfc6979":
                rfc_by_kr.setdefault((obj["key_id"], obj["r"]), set()).add(obj["msg_hash"])
                rfc_by_km.setdefault((obj["key_id"], obj["msg_hash"]), set()).add((obj["r"], obj["s"]))
            errs = list(validator.iter_errors(obj))
            assert not errs, f"{ds} row {i} schema error: {errs[0].message}"
        if ds == "D7":
            d7_rows_count = len(rows)
        print(f"  [PASS] {ds:<3}: rows={len(rows):<4} cols={len(act_cols):<3} file={defn['file']}")

    for (kid, r_val), msgs in rfc_by_kr.items():
        assert len(msgs) == 1, f"D3-05 failed: rfc6979 distinct msg_hash shared r for key_id={kid}, r={r_val}"
    for (kid, mh), rs_set in rfc_by_km.items():
        assert len(rs_set) == 1, f"D3-05 failed: rfc6979 non-deterministic (r, s) for key_id={kid}, msg_hash={mh}"
    assert d7_rows_count >= 4 and modeled_cves >= 2, f"D7-03 failed: rows={d7_rows_count}, modeled={modeled_cves}"
    print("  [PASS] Full jsonschema row checks passed for D1–D7 (0 errors) + D3-05 verified.")

    reg_path = ROOT_DIR / "data" / "D2_track_a_regression_summary.csv"
    assert reg_path.is_file() and reg_path.stat().st_size > 0, f"Track A regression summary missing: {reg_path}"
    with open(reg_path, encoding="utf-8", newline="") as f:
        reg_rows = {r["algorithm"]: r for r in csv.DictReader(f)}
    assert len(reg_rows) == 4, f"Expected 4 algorithms in Track A regression summary, got {len(reg_rows)}"
    for algo, row in reg_rows.items():
        assert row["x_source"] == "exact_ln_subgroup_n", f"{algo} used unexpected x_source={row['x_source']}"
    for algo in ("bsgs", "pollard_rho", "exhaustive"):
        assert reg_rows[algo]["verdict"] == "PASS", f"Track A {algo} verdict={reg_rows[algo]['verdict']}"
    print("  [PASS] Track A OLS regression summary verified (exact_ln_subgroup_n, 3 generic PASS).")


def main() -> int:
    parser = argparse.ArgumentParser(description="Automated verification & reproducibility runner")
    parser.add_argument("--skip-100k", action="store_true", help="Skip 100k RFC6979 + TB5 run")
    args = parser.parse_args()

    py = sys.executable
    _run_step("1/11 Dependency check (pip check)", [py, "-m", "pip", "check"])
    _run_step("2/11 Self-test signatures/base_signer.py", [py, "signatures/base_signer.py"])
    _run_step("3/11 Self-test signatures/key_storage.py", [py, "signatures/key_storage.py"])
    _run_step("4/11 Self-test signatures/vulnerable_signer.py", [py, "signatures/vulnerable_signer.py"])
    _run_step("5/11 Self-test signatures/nonce_reuse_attacker.py", [py, "signatures/nonce_reuse_attacker.py"])
    _run_step("6/11 Self-test signatures/repeated_r_detector.py + D3", [py, "-m", "signatures.repeated_r_detector"])
    _run_step("7/11 Self-test validation/strict_validator.py", [py, "validation/strict_validator.py", "--selftest"])
    _run_step("8a/11 Generate & verify D5 verifier matrix", [py, "scripts/generate_d5_corpus.py"])
    if not args.skip_100k:
        _run_step("8b/11 Run Track C 100k RFC6979 + TB5 key storage -> D6", [py, "scripts/run_track_c_scale_and_storage.py"])
    _run_step("9/11 Build D7 verified CVE evidence corpus", [py, "cve-corpus/build_d7_corpus.py"])
    _run_step("10/11 Verify CVE lab modeling & patched reference", [py, "cve-corpus/verify_cve_models.py"])
    _run_step("11/11 Compute & verify Track A OLS regression summary", [py, "scripts/compute_track_a_regression.py"])

    validate_all_datasets()
    print("\nALL REPRODUCIBILITY & SCHEMA VERIFICATION CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
