from __future__ import annotations

import argparse
import csv
import json
import math
import random
import sys
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from curves.ecc import ECC, FindOrder, factorint
from curves.toy_curve_gen import count_points, git_commit, load_csv
from signatures.base_signer import curve_from_d1_record, now_iso
from validation.strict_validator import (
    VALIDATOR_CLASSES,
    evaluate_d4_point,
    load_expected_result_matrix,
)

DEMO64_P = 14067813745713839777
DEMO64_A = 8228414187599353425
DEMO64_B = 3584338906111322374
DEMO64_N = 14067813751780617209

D4_COLUMNS = [
    "point_id",
    "curve_id",
    "source_curve_id",
    "point_class",
    "x",
    "y",
    "on_curve",
    "point_order",
    "subgroup_class",
    "validator_version",
    "validator_result",
    "expected_result",
    "match",
    "protocol_result",
    "oracle_type",
    "run_id",
    "seed",
    "timestamp",
    "git_commit",
]


def find_invalid_curve_points(
    p: int,
    a: int,
    orig_b: int,
    target_order_n: int,
    max_subgroup_prime: int = 100_000,
    min_subgroup_prime: int = 3,
    seed: int = 2026,
    max_curve_trials: int = 500,
) -> list[dict[str, Any]]:
    """Tìm các đường cong giả E'(a, b') có điểm bậc nhỏ r_i cho tới khi lcm(r_i) > n."""
    rng = random.Random(seed)
    orig_curve = ECC(a, orig_b, p)
    collected_primes: dict[int, dict[str, Any]] = {}
    lcm_product = 1
    trials = 0

    while lcm_product <= target_order_n and trials < max_curve_trials:
        trials += 1
        b_prime = rng.randrange(1, p)
        if b_prime == (orig_b % p):
            continue

        E_prime = ECC(a, b_prime, p)
        if not E_prime.is_nonsingular():
            continue

        try:
            group_order = count_points(E_prime, rng)
        except RuntimeError:
            continue

        factors = factorint(group_order)
        useful_primes = [
            r
            for r in sorted(factors.keys())
            if min_subgroup_prime <= r <= max_subgroup_prime and r not in collected_primes
        ]
        if not useful_primes:
            continue

        for r_i in useful_primes:
            cofactor = group_order // r_i
            for _ in range(10):
                Q = E_prime.random_point(rng)
                P_i = cofactor * Q
                if P_i.is_infinity:
                    continue
                if FindOrder(P_i, group_order_hint=group_order) == r_i:
                    collected_primes[r_i] = {
                        "subgroup_order_r": r_i,
                        "curve_b_prime": b_prime,
                        "curve_order_E_prime": group_order,
                        "point_x": P_i.x,
                        "point_y": P_i.y,
                        "is_on_original_curve": orig_curve.is_on_curve(P_i.x, P_i.y),
                    }
                    lcm_product = math.lcm(lcm_product, r_i)
                    break

            if lcm_product > target_order_n:
                break

    return [collected_primes[r] for r in sorted(collected_primes.keys())]


def _find_small_order_point(E: ECC, group_order: int, r: int, rng: random.Random):
    """Tìm 1 điểm trên E có bậc đúng bằng r (r | group_order)."""
    cof = group_order // r
    for _ in range(30):
        Q = E.random_point(rng)
        P_sub = cof * Q
        if not P_sub.is_infinity and FindOrder(P_sub, group_order_hint=group_order) == r:
            return P_sub
    return None


def _find_twist_xy(E: ECC, rng: random.Random) -> tuple[int, int]:
    """Sinh 1 cặp (x, y) thuộc quadratic twist (x^3 + ax + b không là thặng dư bậc 2 mod p)."""
    p = E.p
    exp = (p - 1) // 2
    for _ in range(200):
        x = rng.randrange(0, p)
        rhs = E.rhs(x)
        if rhs != 0 and pow(rhs, exp, p) == p - 1:
            y = rng.randrange(1, p)
            if not E.is_on_curve(x, y):
                return x, y
    raise RuntimeError("Không tìm được điểm twist")


def build_d4_validation_rows(
    d1_curve_row: dict[str, Any],
    source_invalid_rows: list[dict[str, Any]] | None = None,
    *,
    num_valid: int = 4,
    seed: int = 2026,
    run_id: str = "run-d4-0001",
    private_key: int = 12345,
    oracle_type: str = "value_oracle",
    start_index: int = 1,
) -> tuple[list[dict[str, Any]], int]:
    """Sinh các dòng D4 chuẩn `schema_definition.json` v1.1.0 cho 1 curve trong D1
    (mỗi point_id được đánh giá trên cả 4 validator_version).
    Trả về `(rows, next_point_index)`.
    """
    rng = random.Random(seed)
    curve_params = curve_from_d1_record(d1_curve_row)
    curve_id = d1_curve_row["curve_id"]
    E = ECC(curve_params.a, curve_params.b, curve_params.p)
    G_pt = E.random_point(rng)  # chỉ để fallback type; dùng G chuẩn từ curve_params
    from curves.ecc import Point as EccPoint

    G = EccPoint(E, curve_params.G[0], curve_params.G[1])
    n = curve_params.n
    h = curve_params.h
    E_count = int(d1_curve_row["E_count"])

    matrix = load_expected_result_matrix()
    commit = git_commit()
    ts = now_iso()
    rows: list[dict[str, Any]] = []
    idx = start_index

    def emit(
        p_class: str,
        pt: tuple[int, int] | None,
        on_c: bool | None,
        ord_t: int | None,
        sub_c: str,
        src_cid: str | None = None,
    ) -> None:
        nonlocal idx
        pid = f"pt-{idx:06x}"
        idx += 1
        rows.extend(
            evaluate_d4_point(
                point_id=pid,
                curve=curve_params,
                curve_id=curve_id,
                source_curve_id=src_cid,
                point_class=p_class,
                point=pt,
                on_curve_truth=on_c,
                point_order_truth=ord_t,
                subgroup_class_truth=sub_c,
                run_id=run_id,
                seed=seed,
                private_key=private_key,
                oracle_type=oracle_type,
                timestamp=ts,
                git_commit=commit,
                expected_matrix=matrix,
                validator_versions=list(VALIDATOR_CLASSES.keys()),
            )
        )

    # 1. valid: điểm thuộc <G>
    for _ in range(num_valid):
        k = rng.randrange(2, n - 1)
        P = k * G
        emit("valid", (P.x, P.y), True, n, "in_subgroup", src_cid=curve_id)

    # 2. infinity: điểm vô cực O
    emit("infinity", None, None, None, "na")

    # 3. out_of_range: tọa độ >= p (BigIntString không âm theo schema)
    emit("out_of_range", (curve_params.p, G.y), None, None, "na")
    emit("out_of_range", (G.x, curve_params.p + 1), None, None, "na")

    # 4. small_subgroup & on_curve_not_in_G (khi cofactor h > 1)
    if h > 1:
        small_pt = None
        for r_small in sorted(factorint(h).keys()):
            P_sub = _find_small_order_point(E, E_count, r_small, rng)
            if P_sub is not None:
                small_pt = (P_sub, r_small)
                emit("small_subgroup", (P_sub.x, P_sub.y), True, r_small, "small_order", src_cid=curve_id)
        if small_pt is not None:
            P_sub, r_small = small_pt
            P_out = G + P_sub
            emit("on_curve_not_in_G", (P_out.x, P_out.y), True, r_small * n, "outside", src_cid=curve_id)

    # 5. wrong_curve: điểm từ các curve invalid_curve_component trong D1 (cùng p, khác b/a)
    for src_row in source_invalid_rows or []:
        if int(src_row["p"]) != curve_params.p:
            continue
        if int(src_row["a"]) == curve_params.a and int(src_row["b"]) == curve_params.b:
            continue
        E_prime = ECC(int(src_row["a"]), int(src_row["b"]), int(src_row["p"]))
        e_prime_count = int(src_row["E_count"])
        orders_raw = src_row.get("small_order_available") or []
        orders_list = orders_raw if isinstance(orders_raw, list) else json.loads(orders_raw)
        orders = [int(x) for x in orders_list]
        for r_i in orders:
            P_inv = _find_small_order_point(E_prime, e_prime_count, r_i, rng)
            if P_inv is not None and not E.is_on_curve(P_inv.x, P_inv.y):
                emit(
                    "wrong_curve",
                    (P_inv.x, P_inv.y),
                    False,
                    r_i,
                    "na",
                    src_cid=src_row["curve_id"],
                )

    # 6. twist_point: tọa độ trên quadratic twist
    tx, ty = _find_twist_xy(E, rng)
    emit("twist_point", (tx, ty), False, None, "na")

    return rows, idx


def _format_csv_row(row: dict[str, Any]) -> dict[str, str]:
    """Chuyển đổi dict Python sang định dạng CSV chuẩn `schema_definition.json`."""
    out: dict[str, str] = {}
    for col in D4_COLUMNS:
        val = row.get(col)
        if val is None:
            out[col] = ""
        elif isinstance(val, bool):
            out[col] = "true" if val else "false"
        else:
            out[col] = str(val)
    return out


def write_d4_csv(rows: list[dict[str, Any]], path: str | Path, append: bool = False) -> None:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    exists = append and out.exists() and out.stat().st_size > 0
    with open(out, "a" if exists else "w", newline="\n", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=D4_COLUMNS, lineterminator="\n")
        if not exists:
            w.writeheader()
        for row in rows:
            w.writerow(_format_csv_row(row))


def main() -> int:
    parser = argparse.ArgumentParser(description="Build D4 Point Validation Corpus (Schema v1.1.0)")
    parser.add_argument("--d1", default=str(ROOT_DIR / "data" / "D1_curves.csv"))
    parser.add_argument("--out", default=str(ROOT_DIR / "data" / "D4_validation.csv"))
    parser.add_argument("--seed", type=int, default=2026)
    args = parser.parse_args()

    d1_rows = load_csv(args.d1)
    invalid_sources = [r for r in d1_rows if r["category"] == "invalid_curve_component"]
    targets = [
        r for r in d1_rows
        if r["category"] in ("safe_prime_order", "cofactor_gt1") and int(r["p_bits"]) <= 28
    ][:6]

    all_rows: list[dict[str, Any]] = []
    next_idx = 1
    for i, target in enumerate(targets):
        rows, next_idx = build_d4_validation_rows(
            target,
            source_invalid_rows=invalid_sources,
            num_valid=3,
            seed=args.seed + i,
            run_id="run-d4-v1",
            start_index=next_idx,
        )
        all_rows.extend(rows)

    write_d4_csv(all_rows, args.out)
    print(f"Đã ghi {len(all_rows)} bản ghi D4 chuẩn schema v1.1.0 -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
