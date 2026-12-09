"""
validation/strict_validator.py
==============================

Strict Point Validation (v2_oncurve_subgroup & v2_uniform_response) theo
NIST SP 800-56A Rev. 3 cho Track D (Invalid-Curve / Small-Subgroup Attack).

Tái sử dụng (import) trực tiếp:
- `signatures.base_signer`: `PointValidator`, `ValidationOutcome`, `NoValidation`,
  `OnCurveValidator`, `BaseECDHEngine`, `CurveParams`, `Point`, `is_on_curve`,
  `scalar_mult`, `now_iso`, `get_git_commit`
- `curves.ecc`: `ECC`, `Point as EccPoint`, `validate_public_key`
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from curves.ecc import ECC, Point as EccPoint, validate_public_key
from signatures.base_signer import (
    BaseECDHEngine,
    CurveParams,
    NoValidation,
    OnCurveValidator,
    Point,
    PointValidator,
    ValidationOutcome,
    get_git_commit,
    is_on_curve,
    now_iso,
    scalar_mult,
)

__all__ = [
    "StrictValidator",
    "UniformResponseValidator",
    "VALIDATOR_CLASSES",
    "load_expected_result_matrix",
    "validate_point_strict",
    "evaluate_d4_point",
]

_SCHEMA_PATH = ROOT_DIR / "data" / "schema_definition.json"


def load_expected_result_matrix(schema_path: Path = _SCHEMA_PATH) -> Dict[str, Dict[str, str]]:
    """Đọc `expected_result_matrix.rows` trực tiếp từ `data/schema_definition.json`."""
    with open(schema_path, "r", encoding="utf-8") as f:
        schema = json.load(f)
    return schema["expected_result_matrix"]["rows"]


class StrictValidator(PointValidator):
    """v2_oncurve_subgroup — kiểm tra đầy đủ theo NIST SP 800-56A Rev. 3:
    1. Không phải điểm vô cực (P != O)
    2. Tọa độ trong miền [0, p - 1]
    3. Thuộc đường cong E: y^2 == x^3 + ax + b (mod p)
    4. Thuộc đúng nhóm con bậc n: [n]P == O
    """

    version = "v2_oncurve_subgroup"

    def validate(self, curve: CurveParams, point: Point) -> ValidationOutcome:
        if point is None:
            return ValidationOutcome(
                on_curve=None,
                in_subgroup=None,
                accepted=False,
                reason="point_at_infinity",
            )
        x, y = point
        if not (0 <= x < curve.p and 0 <= y < curve.p):
            return ValidationOutcome(
                on_curve=None,
                in_subgroup=None,
                accepted=False,
                reason="coordinate_out_of_range",
            )
        if not is_on_curve(curve, point):
            return ValidationOutcome(
                on_curve=False,
                in_subgroup=False,
                accepted=False,
                reason="not_on_curve",
            )
        ecc_pt = EccPoint(ECC(curve.a, curve.b, curve.p), x, y)
        in_sub, _ = validate_public_key(ecc_pt, order=curve.n)
        return ValidationOutcome(
            on_curve=True,
            in_subgroup=in_sub,
            accepted=in_sub,
            reason="strict_validation_passed" if in_sub else "not_in_subgroup",
        )


class UniformResponseValidator(PointValidator):
    """v2_uniform_response — cùng logic kiểm tra như `StrictValidator` nhưng
    trả về mã lỗi đồng nhất (`invalid_public_key`) cho mọi điểm không hợp lệ
    để tránh oracle phân biệt nguyên nhân từ chối.
    """

    version = "v2_uniform_response"

    def __init__(self) -> None:
        self._strict = StrictValidator()

    def validate(self, curve: CurveParams, point: Point) -> ValidationOutcome:
        outcome = self._strict.validate(curve, point)
        if outcome.accepted:
            return ValidationOutcome(
                on_curve=outcome.on_curve,
                in_subgroup=outcome.in_subgroup,
                accepted=True,
                reason="strict_validation_passed",
            )
        return ValidationOutcome(
            on_curve=outcome.on_curve,
            in_subgroup=outcome.in_subgroup,
            accepted=False,
            reason="invalid_public_key",
        )


VALIDATOR_CLASSES: Dict[str, type[PointValidator]] = {
    "v0_none": NoValidation,
    "v1_oncurve": OnCurveValidator,
    "v2_oncurve_subgroup": StrictValidator,
    "v2_uniform_response": UniformResponseValidator,
}


def validate_point_strict(
    curve: ECC,
    order_n: int,
    x: Optional[int],
    y: Optional[int],
    is_infinity: bool = False,
) -> Tuple[bool, str]:
    """Wrapper tiện ích dùng `curves.ecc.validate_public_key` cho các module dùng `ECC`/`Point`."""
    if is_infinity or x is None or y is None:
        return validate_public_key(EccPoint(curve, is_infinity=True), order=order_n)
    return validate_public_key(EccPoint(curve, x, y), order=order_n)


def evaluate_d4_point(
    *,
    point_id: str,
    curve: CurveParams,
    curve_id: str,
    source_curve_id: Optional[str],
    point_class: str,
    point: Point,
    on_curve_truth: Optional[bool],
    point_order_truth: Optional[int],
    subgroup_class_truth: str,
    run_id: str,
    seed: int,
    private_key: int,
    oracle_type: str = "value_oracle",
    timestamp: Optional[str] = None,
    git_commit: Optional[str] = None,
    expected_matrix: Optional[Dict[str, Dict[str, str]]] = None,
    validator_versions: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Chạy 1 điểm qua toàn bộ các phiên bản validator (`v0_none`, `v1_oncurve`,
    `v2_oncurve_subgroup`, `v2_uniform_response`) bằng `BaseECDHEngine`, trả về
    danh sách các dòng D4 chuẩn `schema_definition.json` v1.1.0.
    """
    matrix = expected_matrix or load_expected_result_matrix()
    versions = validator_versions or list(VALIDATOR_CLASSES.keys())
    ts = timestamp or now_iso()
    commit = git_commit or get_git_commit()
    x_val = None if point is None else str(point[0])
    y_val = None if point is None else str(point[1])

    rows: List[Dict[str, Any]] = []
    for ver in versions:
        validator = VALIDATOR_CLASSES[ver]()
        outcome = validator.validate(curve, point)
        validator_result = "accept" if outcome.accepted else "reject"
        expected_result = matrix[ver][point_class]
        match = validator_result == expected_result

        if oracle_type == "na":
            protocol_result: Optional[str] = None
        elif validator_result == "accept":
            engine = BaseECDHEngine(
                curve=curve,
                private_key=private_key,
                key_id=f"LAB-d4-{ver}",
                validator=validator,
            )
            res = engine.compute_shared_secret(point)
            protocol_result = (
                f"shared_secret_hash:{res.shared_secret_hash}"
                if res.shared_secret_hash is not None
                else None
            )
        else:
            protocol_result = f"error:{outcome.reason}"

        rows.append(
            {
                "point_id": point_id,
                "curve_id": curve_id,
                "source_curve_id": source_curve_id,
                "point_class": point_class,
                "x": x_val,
                "y": y_val,
                "on_curve": on_curve_truth,
                "point_order": str(point_order_truth) if point_order_truth is not None else None,
                "subgroup_class": subgroup_class_truth,
                "validator_version": ver,
                "validator_result": validator_result,
                "expected_result": expected_result,
                "match": match,
                "protocol_result": protocol_result,
                "oracle_type": oracle_type,
                "run_id": run_id,
                "seed": seed,
                "timestamp": ts,
                "git_commit": commit,
            }
        )
    return rows


def selftest() -> None:
    """Kiểm thử nhanh ma trận 7 lớp điểm × 4 validator trên curve unit (p=97) và cof."""
    from curves.toy_curve_gen import load_csv
    from signatures.base_signer import curve_from_d1_record

    d1_rows = load_csv(str(ROOT_DIR / "data" / "D1_curves.csv"))
    cof_row = next(r for r in d1_rows if r["category"] == "cofactor_gt1")
    cof_curve = curve_from_d1_record(cof_row)
    matrix = load_expected_result_matrix()

    # Tìm điểm small_subgroup trên cof_curve (h > 1)
    ecc_cof = ECC(cof_curve.a, cof_curve.b, cof_curve.p)
    e_count = int(cof_row["E_count"])
    h_cof = int(cof_row["cofactor_h"])
    small_pt: Point = None
    for i in range(1, 100):
        cand = ecc_cof.random_point()
        sub = cof_curve.n * cand
        if not sub.is_infinity:
            small_pt = (sub.x, sub.y)
            break
    assert small_pt is not None, "Không tìm được điểm small_subgroup trên curve_cof"

    cases = [
        ("valid", cof_curve.G, True, cof_curve.n, "in_subgroup"),
        ("infinity", None, None, None, "na"),
        ("out_of_range", (cof_curve.p + 1, cof_curve.G[1]), None, None, "na"),
        ("wrong_curve", (cof_curve.G[0], (cof_curve.G[1] + 1) % cof_curve.p), False, None, "na"),
        ("small_subgroup", small_pt, True, h_cof, "small_order"),
    ]

    for p_class, pt, on_c, ord_t, sub_c in cases:
        out_rows = evaluate_d4_point(
            point_id=f"pt-selftest-{p_class}",
            curve=cof_curve,
            curve_id=cof_row["curve_id"],
            source_curve_id=cof_row["curve_id"] if on_c else None,
            point_class=p_class,
            point=pt,
            on_curve_truth=on_c,
            point_order_truth=ord_t,
            subgroup_class_truth=sub_c,
            run_id="run-selftest",
            seed=2026,
            private_key=12345,
            expected_matrix=matrix,
        )
        for row in out_rows:
            assert row["match"], (
                f"Mismatch {row['validator_version']} x {p_class}: "
                f"got {row['validator_result']}, expected {row['expected_result']}"
            )
    print("[PASS] strict_validator.py selftest: tat ca 5x4=20 o khop expected_result_matrix.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Strict Point Validator (Track D)")
    parser.add_argument("--selftest", action="store_true", help="Chay tu kiem ma tran validator")
    args = parser.parse_args()
    if args.selftest:
        selftest()
    else:
        parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
