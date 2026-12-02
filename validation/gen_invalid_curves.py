from __future__ import annotations

import argparse
import csv
import math
import random
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from curves.ecc import ECC, Point, FindOrder, factorint
from curves.toy_curve_gen import count_points, git_commit

DEMO64_P = 18446744073709551557
DEMO64_A = 2
DEMO64_B = 3
DEMO64_N = 18446744071562067969

D4_COLUMNS = [
    "point_id",
    "target_curve_id",
    "p",
    "a",
    "b",
    "subgroup_n",
    "point_x",
    "point_y",
    "is_infinity",
    "point_class",
    "source_b_prime",
    "subgroup_order_r",
    "expected_valid",
    "expected_rejection_reason",
    "notes",
    "git_commit",
    "created_at",
]


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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


def build_d4_validation_rows(
    p: int = DEMO64_P,
    a: int = DEMO64_A,
    b: int = DEMO64_B,
    order_n: int | None = None,
    target_curve_id: str = "crv-demo64",
    num_valid: int = 10,
    max_subgroup_prime: int = 100_000,
    seed: int = 2026,
) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    E = ECC(a, b, p)
    G = E.find_generator()
    g_order = FindOrder(G)
    if order_n is None:
        n = g_order
    else:
        n = order_n
        if not (n * G).is_infinity:
            if g_order % n == 0:
                G = (g_order // n) * G
            else:
                n = g_order

    commit = git_commit()
    now = _utc_now()
    rows: list[dict[str, Any]] = []
    idx = 1

    def add_row(
        x: int | None,
        y: int | None,
        is_inf: bool,
        p_class: str,
        valid: bool,
        reason: str,
        b_prime: int | None = None,
        sub_r: int | None = None,
        note: str = "",
    ) -> None:
        nonlocal idx
        rows.append({
            "point_id": f"pt-{idx:06x}",
            "target_curve_id": target_curve_id,
            "p": str(p),
            "a": str(a),
            "b": str(b),
            "subgroup_n": str(n),
            "point_x": "" if x is None else str(x),
            "point_y": "" if y is None else str(y),
            "is_infinity": "true" if is_inf else "false",
            "point_class": p_class,
            "source_b_prime": "" if b_prime is None else str(b_prime),
            "subgroup_order_r": "" if sub_r is None else str(sub_r),
            "expected_valid": "true" if valid else "false",
            "expected_rejection_reason": reason,
            "notes": note,
            "git_commit": commit,
            "created_at": now,
        })
        idx += 1

    # 1. Điểm hợp lệ thuộc nhóm con <G>
    for _ in range(num_valid):
        k = rng.randrange(2, n - 1)
        P = k * G
        add_row(P.x, P.y, False, "valid_subgroup_point", True, "", sub_r=n, note=f"k={k}")

    # 2. Điểm vô cực O
    add_row(None, None, True, "point_at_infinity", False, "Point at infinity", note="O")

    # 3. Điểm ngoài miền [0, p - 1]
    add_row(-1, G.y, False, "out_of_range", False, "Coordinates out of range", note="x < 0")
    add_row(p + G.x, G.y, False, "out_of_range", False, "Coordinates out of range", note="x >= p")
    add_row(G.x, p, False, "out_of_range", False, "Coordinates out of range", note="y == p")

    # 4. Điểm thuộc nhóm con bậc nhỏ trên cùng đường cong E (nếu E có cofactor h > 1)
    N_E = count_points(E, rng)
    if N_E > n:
        h = N_E // n
        for r_small in sorted(factorint(h).keys()):
            cof = N_E // r_small
            for _ in range(15):
                Q = E.random_point(rng)
                P_sub = cof * Q
                if not P_sub.is_infinity and FindOrder(P_sub, group_order_hint=N_E) == r_small:
                    add_row(
                        P_sub.x, P_sub.y, False, "small_subgroup", False,
                        "Subgroup validation failed", sub_r=r_small,
                        note=f"on E, order r={r_small}",
                    )
                    break

    # 5. Điểm thuộc đường cong giả E': y^2 = x^3 + ax + b' (Invalid-Curve Attack)
    inv_points = find_invalid_curve_points(
        p=p,
        a=a,
        orig_b=b,
        target_order_n=n,
        max_subgroup_prime=max_subgroup_prime,
        seed=seed,
    )
    for item in inv_points:
        if not item["is_on_original_curve"]:
            add_row(
                item["point_x"], item["point_y"], False, "invalid_curve", False,
                "Point is not on the curve",
                b_prime=item["curve_b_prime"],
                sub_r=item["subgroup_order_r"],
                note=f"on E'(b'={item['curve_b_prime']}), r={item['subgroup_order_r']}",
            )

    return rows


def write_d4_csv(rows: list[dict[str, Any]], path: str | Path, append: bool = False) -> None:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    exists = append and out.exists() and out.stat().st_size > 0
    with open(out, "a" if exists else "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=D4_COLUMNS)
        if not exists:
            w.writeheader()
        w.writerows(rows)


def main() -> int:
    parser = argparse.ArgumentParser(description="Build D4 Point Validation Corpus (CSV)")
    parser.add_argument("--out", default=str(ROOT_DIR / "data" / "D4_validation.csv"))
    parser.add_argument("--seed", type=int, default=2026)
    args = parser.parse_args()

    rows = build_d4_validation_rows(seed=args.seed)
    write_d4_csv(rows, args.out)
    print(f"Đã ghi {len(rows)} bản ghi kiểm thử điểm -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())