from __future__ import annotations

import math
import random
import sys
from pathlib import Path
from typing import Any, Sequence

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from curves.ecc import ECC, Point, CRT, FindOrder, factorint, is_prime


def generalized_crt(remainders: list[int], moduli: list[int]) -> tuple[int, int]:
    """
    CRT tổng quát cho phép các moduli không nguyên tố cùng nhau (dùng cho Invalid Curve Attack).
    Trả về (d, lcm_moduli).
    """
    if len(remainders) != len(moduli) or not moduli:
        raise ValueError("Danh sách remainders và moduli phải khác rỗng và có cùng độ dài")

    d = remainders[0] % moduli[0]
    m = moduli[0]
    for d_i, r_i in zip(remainders[1:], moduli[1:]):
        d_i %= r_i
        g = math.gcd(m, r_i)
        diff = d_i - d
        if diff % g != 0:
            raise ValueError(f"Hệ đồng dư vô nghiệm: {d} != {d_i} (mod {g})")
        lcm_m = (m // g) * r_i
        r_red = r_i // g
        inv = pow(m // g, -1, r_red)
        k = ((diff // g) * inv) % r_red
        d = (d + m * k) % lcm_m
        m = lcm_m
    return d, m


def solve_crt_from_solutions(
    solutions: Sequence[Any],
    target_order_n: int | None = None,
) -> dict[str, Any]:
    """
    Nhận trực tiếp output `SubgroupSolution` từ `validation.subgroup_ecdlp.batch_solve_subgroups`,
    tổng hợp khóa d mod lcm(r_i) bằng `generalized_crt`.
    """
    valid_sols = [s for s in solutions if getattr(s, "ok", False) and getattr(s, "k", None) is not None]
    if not valid_sols:
        return {
            "d_mod_m": None,
            "modulus_m": 1,
            "used_count": 0,
            "sufficient": False,
        }

    remainders = [int(s.k) for s in valid_sols]
    moduli = [int(s.r) for s in valid_sols]
    d_mod_m, lcm_m = generalized_crt(remainders, moduli)

    return {
        "d_mod_m": d_mod_m,
        "modulus_m": lcm_m,
        "used_count": len(valid_sols),
        "sufficient": (lcm_m >= target_order_n) if target_order_n is not None else None,
    }


def complete_partial_secret_bsgs(
    d_mod_m: int,
    modulus_m: int,
    Q_pub: Point,
    G: Point,
    order_n: int,
) -> int | None:
    """
    Nếu lcm(r_i) = M < n, viết d = d_mod_m + k * M với 0 <= k <= n // M.
    Giải nốt k bằng BSGS trên phương trình: Q_pub - d_mod_m * G = k * (M * G).
    """
    if modulus_m >= order_n:
        cand = d_mod_m % order_n
        return cand if (cand * G) == Q_pub else None

    bound = (order_n // modulus_m) + 1
    step_m = math.isqrt(bound) + 1

    base = modulus_m * G
    target = Q_pub - (d_mod_m * G)
    if target.is_infinity:
        return d_mod_m % order_n

    table: dict[Point, int] = {}
    baby = Point(G.curve, is_infinity=True)
    for j in range(step_m):
        table.setdefault(baby, j)
        baby = baby + base

    giant = step_m * base
    curr = target
    for i in range(step_m):
        if curr in table:
            k = i * step_m + table[curr]
            cand = (d_mod_m + k * modulus_m) % order_n
            if (cand * G) == Q_pub:
                return cand
        curr = curr - giant
    return None


def resolve_signed_crt_candidates(
    unsigned_remainders: Sequence[int],
    moduli: Sequence[int],
    Q_pub: Point,
    G: Point,
    order_n: int,
) -> int | None:
    """
    Giải quyết mơ hồ dấu (±k_i mod r_i) khi oracle chỉ trả về tọa độ x(S) (oracle O1).
    Thử 2^k tổ hợp dấu bằng `generalized_crt`, kiểm chứng bằng `d * G == Q_pub`
    (hoặc `complete_partial_secret_bsgs` nếu lcm(r_i) < order_n).
    """
    from itertools import product

    if len(unsigned_remainders) != len(moduli) or not moduli:
        raise ValueError("Danh sách remainders và moduli phải khác rỗng và cùng độ dài")

    sign_choices = [
        (r_val % mod_val, (-r_val) % mod_val) if (r_val % mod_val) not in (0, mod_val - (r_val % mod_val))
        else (r_val % mod_val,)
        for r_val, mod_val in zip(unsigned_remainders, moduli)
    ]

    for combo in product(*sign_choices):
        try:
            d_mod_m, lcm_m = generalized_crt(list(combo), list(moduli))
        except ValueError:
            continue
        cand = complete_partial_secret_bsgs(d_mod_m, lcm_m, Q_pub, G, order_n)
        if cand is not None:
            return cand
    return None


def generate_pohlig_hellman_crt_vector(bits: int = 32, seed: int = 42) -> dict:
    """
    Dùng ECC, Point, FindOrder, factorint, CRT từ ecc.py để sinh một bộ test vector
    tổng hợp khóa bí mật d từ các mảnh subgroup (d_i mod q_i^e_i).
    """
    rng = random.Random(seed)
    while True:
        p = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if p % 4 == 3 and all(p % q != 0 for q in (3, 5, 7, 11, 13)):
            if is_prime(p):
                curve = ECC(a=2, b=3, p=p)
                if curve.is_nonsingular():
                    try:
                        G = curve.find_generator()
                        order_G = FindOrder(G)
                        factors = factorint(order_G)
                        if len(factors) >= 3:
                            break
                    except RuntimeError:
                        continue

    d_secret = rng.randrange(2, order_G - 1)
    Q = d_secret * G

    remainders = []
    moduli = []
    for q, e in factors.items():
        pe = q ** e
        remainders.append(d_secret % pe)
        moduli.append(pe)

    d_from_ecc_crt = CRT(remainders, moduli)
    d_from_gen_crt, _ = generalized_crt(remainders, moduli)

    assert d_from_ecc_crt == d_secret
    assert d_from_gen_crt == d_secret
    assert (d_from_ecc_crt * G) == Q

    return {
        "p": p,
        "order_G": order_G,
        "remainders": remainders,
        "moduli": moduli,
        "expected_d": d_secret,
    }


if __name__ == "__main__":
    vec = generate_pohlig_hellman_crt_vector(bits=32)
    print("=== Test Vector for C CRT Solver ===")
    print(f"Moduli (r_i)    : {vec['moduli']}")
    print(f"Remainders (d_i): {vec['remainders']}")
    print(f"Expected d      : {vec['expected_d']} ({hex(vec['expected_d'])})")