"""
validation/subgroup_ecdlp.py -- Giai ECDLP tren nhom con bac nho r_i
=====================================================================
Topic 14: ECC Cryptanalysis -- Track D (Invalid-Curve / Small-Subgroup Attack).

Ngu canh:
Trong tan cong Invalid-Curve / Small-Subgroup, ke tan cong gui cho nan nhan mot
diem P_i KHONG thuoc duong cong that E (hoac thuoc mot nhom con nho cua E), voi
P_i co bac nho r_i da biet truoc. Nan nhan -- neu khong validate diem dau vao --
van thuc hien phep nhan vo huong va tra ve (truc tiep hoac qua oracle)
diem phan hoi:

        R_i = [d] P_i

trong do d la khoa bi mat that cua nan nhan. Vi ord(P_i) = r_i, nhom con sinh
boi P_i dang cau voi Z/r_iZ, nen:

        R_i = [d mod r_i] P_i

=> chi can giai MOT ECDLP nho trong nhom cap r_i de tim k_i = d mod r_i, voi
chi phi O(sqrt(r_i)) (BSGS) thay vi O(sqrt(n)) tren toan nhom that.

Module nay cung cap:
    1. solve_small_subgroup_ecdlp(P_i, R_i, r_i)
       -- BSGS tong quat (khong doi hoi r_i nguyen to) giai k_i trong [0, r_i).
    2. SubgroupSample / batch_solve_subgroups(...)
       -- goi nhieu mau (P_i, R_i, r_i) tu nhieu duong cong invalid khac nhau
          (moi mau co the o mot ECC rieng) va giai hang loat.
    3. recover_secret_via_crt(...)
       -- ghep cac residue (k_i mod r_i) bang CRT (dung lai curves.ecc.CRT) de
          suy ra d mod prod(r_i); day la buoc cau noi sang validation/crt_solver.py
          (Thanh vien B) -- file nay van tu chay doc lap duoc de kiem thu T9.
    4. selftest() + CLI
       -- dung mo phong mot nan nhan "khong kiem tra diem" tren nhieu curve
          invalid nho, roi kiem chung khoi phuc dung d mod M.
    
    ----------------------------------------------------------------------------
    python validation/subgroup_ecdlp.py --selftest

    # Sinh smooth curve 32 bit rồi giải
    python validation/subgroup_ecdlp.py --bits 32

    # Tuỳ chỉnh seed, cận smooth, khoá bí mật
    python validation/subgroup_ecdlp.py --bits 40 --seed 7 --smooth-bound 256 --secret 123456789

    # Chạy cả hai
    python validation/subgroup_ecdlp.py --selftest --bits 24
    ----------------------------------------------------------------------------

Gioi han: day la cong cu cho toy curve.
Khong dung cho muc dich tan cong he thong that ngoai pham vi bai tap.
"""
import argparse
import random
import sys
import time                      
from dataclasses import dataclass, field
from math import isqrt, prod
from pathlib import Path
from typing import List, Optional, Sequence, Set, Tuple

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from curves.ecc import ECC, Point, FindOrder, CRT, factorint
from curves.toy_curve_gen import (   
    generate_curve,
    curve_from_row,
    base_point_from_row,
    verify_row,
)


# ---------------------------------------------------------------------------
# 1. BSGS tong quat trong mot nhom con cap r_i da biet (khong can r_i nguyen to)
# ---------------------------------------------------------------------------
def _build_baby_table(base: Point, order: int) -> Tuple[dict, Point, int]:
    """Dung bang baby-step {[j] base : j} cho j = 0..m-1, m = ceil(sqrt(order))."""
    m = isqrt(order) + 1
    table: dict = {}
    baby = Point(base.curve, is_infinity=True)
    for j in range(m):
        table.setdefault(baby, j)
        baby = baby + base
    giant_stride = m * base
    return table, giant_stride, m


def _bsgs_in_subgroup(target: Point, base: Point, order: int) -> Optional[int]:
    """Giai k sao cho target = [k] base, voi 0 <= k < order (gia su ord(base) | order).

    Day la BSGS "thuan" O(sqrt(order)) thoi gian & bo nho, khong phu thuoc
    cau truc nguyen to cua order (khac voi pohlig_hellman.solve_subgroup, von
    gia dinh order = p^e). Dung truc tiep vi r_i trong Invalid-Curve attack la
    bac cua mot diem tren mot duong cong KHAC curve that, nen khong the dung lai
    FindOrder/pohlig_hellman cua curve that.
    """
    if target.is_infinity:
        return 0
    table, giant_stride, m = _build_baby_table(base, order)
    curr = target
    for i in range(m):
        if curr in table:
            k = (i * m + table[curr]) % order
            return k
        curr = curr - giant_stride
    return None


def solve_small_subgroup_ecdlp(
    P_i: Point,
    R_i: Point,
    r_i: int,
    *,
    verify_order: bool = True,
) -> Optional[int]:
    """Giai k_i sao cho R_i = [k_i] P_i (mod r_i), voi P_i co bac dung r_i.

    Day la buoc loi cua Invalid-Curve / Small-Subgroup attack (T9): P_i la
    diem (thuong tren mot duong cong E' != E) co bac nho r_i da biet; R_i la
    phan hoi [d] P_i cua nan nhan dung khoa bi mat d thuc. Ham tra ve
    k_i = d mod r_i, hoac None neu du lieu khong nhat quan (vi du R_i khong
    nam trong nhom con sinh boi P_i).

    Tham so:
        P_i: diem cong khai bac nho ma ke tan cong gui di.
        R_i: phan hoi cua nan nhan, phai cung curve voi P_i.
        r_i: bac (da biet/da xac minh) cua P_i.
        verify_order: neu True, kiem tra [r_i] P_i = O truoc khi giai; neu
            khong dung thi fail som thay vi tra ve ket qua sai.

    Tra ve:
        k_i trong [0, r_i) sao cho [k_i] P_i == R_i, hoac None neu khong giai duoc.
    """
    if P_i.curve != R_i.curve:
        raise ValueError("P_i va R_i phai nam tren cung mot duong cong")
    if r_i < 1:
        raise ValueError("r_i phai la so nguyen duong")

    if verify_order and not (r_i * P_i).is_infinity:
        raise ValueError(f"[r_i] P_i != O: r_i={r_i} khong phai boi so cua ord(P_i)")

    k_i = _bsgs_in_subgroup(R_i, P_i, r_i)
    if k_i is None:
        return None

    # Kiem chung lai de chac chan khong co false positive do va cham hash
    if (k_i * P_i) != R_i:
        return None
    return k_i


# ---------------------------------------------------------------------------
# 2. Goi nhieu mau tu nhieu duong cong invalid khac nhau, giai hang loat
# ---------------------------------------------------------------------------
@dataclass
class SubgroupSample:
    """Mot mau (P_i, R_i, r_i) thu duoc tu mot lan gui diem invalid.

    label: nhan tuy chon (vi du ten duong cong invalid, hoac chi so lan goi
        oracle) de truy vet trong bao cao.
    """

    P: Point
    R: Point
    r: int
    label: str = ""


@dataclass
class SubgroupSolution:
    """Ket qua giai mot SubgroupSample."""

    label: str
    r: int
    k: Optional[int]
    ok: bool = field(init=False)

    def __post_init__(self) -> None:
        self.ok = self.k is not None


def batch_solve_subgroups(
    samples: Sequence[SubgroupSample],
    *,
    verify_order: bool = True,
) -> List[SubgroupSolution]:
    """Giai ECDLP tren tung nhom con nho, tra ve danh sach SubgroupSolution.

    Cac mau co the nam tren cac duong cong (ECC) khac nhau -- dieu nay khong
    anh huong vi moi mau duoc giai doc lap trong nhom con cua chinh no.
    """
    results: List[SubgroupSolution] = []
    for idx, s in enumerate(samples):
        label = s.label or f"sample[{idx}] r={s.r}"
        try:
            k = solve_small_subgroup_ecdlp(s.P, s.R, s.r, verify_order=verify_order)
        except ValueError:
            k = None
        results.append(SubgroupSolution(label=label, r=s.r, k=k))
    return results


# ---------------------------------------------------------------------------
# 3. Ghep CRT de suy ra d mod prod(r_i) tu cac residue da giai duoc
# ---------------------------------------------------------------------------
def recover_secret_via_crt(
    solutions: Sequence[SubgroupSolution],
    *,
    require_all_ok: bool = False,
) -> Tuple[Optional[int], int, List[SubgroupSolution]]:
    """Ghep cac k_i = d mod r_i (da giai duoc) bang CRT.

    Day la cau noi toi validation/crt_solver.py (Thanh vien B); o day chi dung
    lai curves.ecc.CRT de co the tu kiem thu T9 (giai subgroup ECDLP) ma
    khong phu thuoc module CRT rieng chua hoan thanh.

    Tra ve:
        (d_mod_M, M, used): d_mod_M la gia tri d mod M (None neu khong co
        residue hop le nao), M = prod(r_i) tren cac mau DUOC dung (cac r_i
        phai doi mot nguyen to cung nhau -- cac r_i trung lap hoac khong
        nguyen to cung nhau se bi loai, uu tien giu mau dau tien xuat hien),
        used la danh sach cac solution thuc su duoc dung de ghep.

    Luu y: d mod M chi la MOT PHAN cua khoa d day du. Muon khoi phuc toan bo
    d can prod(r_i) >= n (bac nhom that cua diem sinh G); neu khong, ket qua
    o day la gia tri can thiet de ket hop tiep voi generic search (BSGS/
    Pollard rho) tren phan con lai, dung theo tinh than Pohlig-Hellman.
    """
    ok_solutions = [s for s in solutions if s.ok]
    if require_all_ok and len(ok_solutions) != len(solutions):
        return None, 1, []

    remainders: List[int] = []
    moduli: List[int] = []
    used: List[SubgroupSolution] = []
    seen_moduli: set = set()

    for s in ok_solutions:
        if s.r in seen_moduli:
            continue  # bo qua modulus trung lap (khong cho them thong tin CRT)
        # Dam bao doi mot nguyen to cung nhau voi cac modulus da chon
        if any(_gcd(s.r, m) != 1 for m in moduli):
            continue
        remainders.append(s.k)  # type: ignore[arg-type]
        moduli.append(s.r)
        seen_moduli.add(s.r)
        used.append(s)

    if not moduli:
        return None, 1, []

    d_mod_m = CRT(remainders, moduli)
    M = prod(moduli)
    return d_mod_m, M, used


def _gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return a


# ---------------------------------------------------------------------------
# 4. Mo phong nan nhan (khong validate diem) -- dung cho selftest/demo
# ---------------------------------------------------------------------------
def simulate_victim_response(d_secret: int, P_i: Point) -> Point:
    """Mo phong mot nan nhan ECDH 'khong kiem tra diem': tra ve [d] P_i tren
    bat ky curve nao ma P_i gui den (kha cao do trong invalid-curve attack).
    """
    return d_secret * P_i


def find_point_of_exact_order(curve: ECC, r: int, rng: random.Random, max_tries: int = 20000) -> Point:
    """Tim mot diem tren `curve` co bac CHINH XAC bang r (dung cho dung kich ban demo).

    Day KHONG phai thuat toan sinh invalid-curve day du (thuoc T8 - Thanh vien B,
    xem validation/gen_invalid_curves.py); chi la tien ich toi thieu de tu kiem
    thu module nay doc lap.
    """
    for _ in range(max_tries):
        P = curve.random_point(rng)
        n = FindOrder(P)
        if n % r == 0:
            cand = (n // r) * P
            if not cand.is_infinity:
                return cand
    raise RuntimeError(f"Khong tim duoc diem bac {r} tren curve da cho sau {max_tries} lan thu")


def scan_small_order_points(
    p: int,
    rng: random.Random,
    *,
    target_product: int = 1,
    max_curves: int = 80,
    max_prime: int = 20_000,
    exclude_curve: Optional[ECC] = None,
) -> List[Tuple[Point, int, str]]:
    """Do (quet) nhieu duong cong E'_i tren CUNG truong F_p (khac
    `exclude_curve` neu co, vi du de khong vo tinh trung curve that cua nan
    nhan) de tim diem invalid-curve.

    Voi moi duong cong E'_i thu duoc: dem #E'_i, phan tich thua so, chon uoc
    nguyen to nho nhat CHUA DUNG (de cac r_i doi mot nguyen to cung nhau, san
    sang ghep CRT ma khong trung modulus), roi dung
    `find_point_of_exact_order()` o tren de lay dung mot diem P_i co bac
    chinh xac bang r_i.

    Day la buoc "sinh diem invalid" -- hoan toan tach biet voi buoc "goi oracle
    nan nhan": ham nay KHONG biet gi ve nan nhan hay khoa bi mat d, chi tra ve
    cac diem + bac cua chung. Nguoi goi (selftest() o duoi, hoac mot model nan
    nhan rieng nhu SimpleECDHVictim o T8) chiu trach nhiem gui tung diem cho
    oracle/nan nhan va dong goi phan hoi thanh SubgroupSample.
    """
    from curves.toy_curve_gen import count_points  # import cuc bo: tranh vong lap import

    samples: List[Tuple[Point, int, str]] = []
    used_primes: Set[int] = set()
    product = 1
    for i in range(max_curves):
        if target_product > 1 and product >= target_product:
            break
        a, b = rng.randrange(p), rng.randrange(p)
        E_inv = ECC(a, b, p)
        if not E_inv.is_nonsingular():
            continue
        if exclude_curve is not None and E_inv == exclude_curve:
            continue
        try:
            N_inv = count_points(E_inv, rng)
        except RuntimeError:
            continue
        fN = factorint(N_inv)
        candidates = sorted(q for q in fN if q not in used_primes and 1 < q <= max_prime)
        if not candidates:
            continue
        r_i = candidates[0]
        try:
            P_i = find_point_of_exact_order(E_inv, r_i, rng)
        except RuntimeError:
            continue
        used_primes.add(r_i)
        product *= r_i
        samples.append((P_i, r_i, f"invalid_E{i}(r={r_i})"))
    return samples



# ---------------------------------------------------------------------------
# 5. Selftest va CLI
# ---------------------------------------------------------------------------
def selftest() -> bool:
    ok = True
    rng = random.Random(1402)

    print("[1] Giai dung ECDLP tren mot nhom con nho don le")
    E = ECC(2, 3, 97)  # xem math_notes.md muc III.3: #E = 100 = 2^2 * 5^2
    G5 = Point(E, 3, 6)  # bac 5
    for k_true in (0, 1, 3, 4):
        R = k_true * G5
        k_found = solve_small_subgroup_ecdlp(G5, R, 5)
        good = k_found == k_true
        ok &= good
        print(f"    k_true={k_true} -> k_found={k_found} {'OK' if good else 'FAIL'}")

    print("[2] Phat hien du lieu khong nhat quan")
    # 2a. r_i sai (khong chia het bac that cua P_i) -> phai bi tu choi som
    try:
        solve_small_subgroup_ecdlp(G5, G5, 4)  # ord(G5)=5, nhung 4 khong phai boi cua 5
        rejects_bad_order = False
    except ValueError:
        rejects_bad_order = True
    ok &= rejects_bad_order
    print(f"    r_i khong chia het bac that bi tu choi: {'OK' if rejects_bad_order else 'FAIL'}")

    # 2b. R nam tren CUNG curve nhung o nhom con khac (vd bac 50, khong thuoc <G5>)
    #     thi khong the viet duoi dang [k] G5 voi k trong [0,5) -> solver phai tra None
    G50 = Point(E, 0, 10)  # bac 50 = 2*5^2 (xem math_notes.md muc III.3)
    R_foreign = 7 * G50  # mot diem "la" doi voi nhom con <G5>
    no_match = solve_small_subgroup_ecdlp(G5, R_foreign, 5, verify_order=False)
    good2b = no_match is None
    ok &= good2b
    print(f"    R thuoc nhom con khac -> tra None: {'OK' if good2b else 'FAIL'}")

    print("[3] Mo phong tan cong Invalid-Curve nhieu nhom con + ghep CRT")
    d_secret = rng.randrange(2, 1000)
    # Sinh vai duong cong "invalid" nho ngau nhien; voi moi curve, do bac that
    # cua mot diem ngau nhien roi chon mot uoc nguyen to nho lam r_i (dam bao
    # luon ton tai diem bac dung r_i, thay vi doan tay cac gia tri co the sai).
    samples: List[SubgroupSample] = []
    expected_residues = []
    used_r: set = set()
    for i in range(3):
        for _try in range(50):
            p = 101 if i == 0 else (131 if i == 1 else 151)
            E_inv = ECC(rng.randrange(2, p), rng.randrange(2, p), p)
            if not E_inv.is_nonsingular():
                continue
            P_full = E_inv.random_point(rng)
            n_full = FindOrder(P_full)
            fn = factorint(n_full)
            # chon uoc nguyen to nho nhat chua dung (de cac r_i doi mot nguyen to cung nhau)
            candidates = sorted(q for q in fn if q not in used_r and q > 1)
            if not candidates:
                continue
            r_i = candidates[0]
            P_i = (n_full // r_i) * P_full
            if P_i.is_infinity:
                continue
            used_r.add(r_i)
            R_i = simulate_victim_response(d_secret, P_i)
            samples.append(SubgroupSample(P=P_i, R=R_i, r=r_i, label=f"invalid_curve_{i}(r={r_i})"))
            expected_residues.append((d_secret % r_i, r_i))
            break
        else:
            print(f"    bo qua curve #{i} (khong tim duoc uoc nguyen to moi sau 50 lan thu)")

    solutions = batch_solve_subgroups(samples)
    for sol, (exp_k, exp_r) in zip(solutions, expected_residues):
        good = sol.ok and sol.k == exp_k
        ok &= good
        print(f"    {sol.label:<24} k_found={sol.k} (ky vong {exp_k}) {'OK' if good else 'FAIL'}")

    d_mod_m, M, used = recover_secret_via_crt(solutions)
    good_crt = d_mod_m == (d_secret % M)
    ok &= good_crt
    print(f"    CRT: d mod {M} = {d_mod_m} (ky vong {d_secret % M}) "
          f"dung {len(used)}/{len(solutions)} mau {'OK' if good_crt else 'FAIL'}")

    print("[4] Tinh tat dinh: cung seed -> cung ket qua")
    rng_a, rng_b = random.Random(7), random.Random(7)
    Ea, Eb = ECC(2, 3, 97), ECC(2, 3, 97)
    Pa = find_point_of_exact_order(Ea, 5, rng_a)
    Pb = find_point_of_exact_order(Eb, 5, rng_b)
    same = (Pa.x, Pa.y) == (Pb.x, Pb.y)
    ok &= same
    print(f"    {'OK' if same else 'FAIL'}")

    print("SELFTEST:", "PASS" if ok else "FAIL")
    return ok

# ---------------------------------------------------------------------------
# 6. Giai tren smooth curve do toy_curve_gen sinh ra theo so bit nhap vao
# ---------------------------------------------------------------------------
def solve_on_smooth_curve(
    n_bits: int,
    *,
    seed: int = 14,
    smooth_bound: Optional[int] = None,
    d_secret: Optional[int] = None,
    verify: bool = True,
    verbose: bool = True,
) -> bool:
    """Sinh smooth curve `n_bits` bit, mo phong nan nhan khong validate diem,
    giai ECDLP tren tung nhom con bac r_i = q^e roi ghep CRT de khoi phuc d.

    Cac buoc:
        1. generate_curve(n_bits, mode="smooth") -> curve E, diem sinh G, bac n,
           n = prod(q_i^e_i) voi moi q_i <= smooth_bound.
        2. Chon khoa bi mat d (ngau nhien theo seed, hoac d_secret neu duoc cho).
        3. Voi moi r_i = q_i^e_i: P_i = (n/r_i) G co bac dung r_i,
           R_i = [d] P_i (phan hoi cua nan nhan).
        4. batch_solve_subgroups -> k_i = d mod r_i.
        5. recover_secret_via_crt -> d mod prod(r_i) = d mod n  => khoi phuc du d.

    Tra ve True neu khoi phuc dung d.
    """
    def log(*a):
        if verbose:
            print(*a)

    t0 = time.perf_counter()

    # --- 1. Sinh smooth curve ---
    log(f"[A] Sinh smooth curve n_bits={n_bits} (seed={seed}, smooth_bound={smooth_bound})")
    try:
        row = generate_curve(n_bits, mode="smooth", seed=seed, smooth_bound=smooth_bound)
    except (ValueError, RuntimeError) as e:
        print(f"    LOI sinh curve: {e}")
        return False

    if verify:
        errs = verify_row(row, recount=False)
        if errs:
            print(f"    LOI verify_row: {errs}")
            return False

    E = curve_from_row(row)
    G = base_point_from_row(row, E)
    n = int(row["subgroup_n"])
    fn = {int(f["prime"]): int(f["exponent"]) for f in row["n_factorization"]}
    fn_str = " * ".join(f"{q}^{e}" if e > 1 else f"{q}" for q, e in fn.items())

    log(f"    n={n} ({n.bit_length()} bit)    category={row['category']}")
    log(f"    curve_id={row['curve_id']} \n    p={E.p} \n    a={E.a} \n    b={E.b}")
    log(f"    G=({G.x}, {G.y}) \n    ord(G)={FindOrder(G)}")
    log(f"    n = {fn_str}")

    # --- 2. Khoa bi mat ---
    rng = random.Random(seed)
    d = (d_secret % n) if d_secret is not None else rng.randrange(2, n)
    log(f"[B] Khoa bi mat cua nan nhan: d = {d}")

    # --- 3. Tao mau (P_i, R_i, r_i) cho moi luy thua nguyen to cua n ---
    samples: List[SubgroupSample] = []
    for q, e in fn.items():
        r = q ** e
        P_i = (n // r) * G                     # bac dung r
        R_i = simulate_victim_response(d, P_i)
        samples.append(SubgroupSample(P=P_i, R=R_i, r=r,
                                      label=f"subgroup(r={q}^{e}={r})" if e > 1
                                      else f"subgroup(r={r})"))

    # --- 4. Giai tung nhom con ---
    log(f"[C] Giai {len(samples)} ECDLP tren cac nhom con nho")
    solutions = batch_solve_subgroups(samples)
    all_ok = True
    for sol in solutions:
        exp_k = d % sol.r
        good = sol.ok and sol.k == exp_k
        all_ok &= good
        log(f"    {sol.label:<28} k_found={sol.k} (ky vong {exp_k}) {'OK' if good else 'FAIL'}")

    # --- 5. Ghep CRT ---
    log("[D] Ghep CRT")
    d_mod_m, M, used = recover_secret_via_crt(solutions)
    full = (M == n)
    good_crt = d_mod_m is not None and d_mod_m == d % M
    all_ok &= good_crt
    log(f"    d mod {M} = {d_mod_m} (ky vong {d % M}) "
        f"dung {len(used)}/{len(solutions)} mau {'OK' if good_crt else 'FAIL'}")

    if full and d_mod_m is not None:
        recovered = d_mod_m
        good_full = (recovered == d) and (recovered * G == d * G)
        all_ok &= good_full
        log(f"    Khoi phuc DAY DU: d = {recovered} (that = {d}) {'OK' if good_full else 'FAIL'}")
    else:
        log(f"    Chi khoi phuc d mod {M} (M != n={n}); can them thong tin de ra du d.")

    log(f"    Thoi gian: {time.perf_counter() - t0:.3f}s")
    log("SOLVE-SMOOTH:", "PASS" if all_ok else "FAIL")
    return all_ok

def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="Giai ECDLP tren nhom con bac nho r_i (Invalid-Curve / Small-Subgroup Attack, T9)."
    )
    ap.add_argument("--selftest", action="store_true", help="chay kiem thu noi bo roi thoat")
    ap.add_argument("--bits", type=int, default=None,
                    help="so bit n cua smooth curve (dung toy_curve_gen sinh curve roi giai)")
    ap.add_argument("--seed", type=int, default=14, help="seed sinh curve & khoa bi mat (mac dinh 14)")
    ap.add_argument("--smooth-bound", type=int, default=None,
                    help="can B-smooth cho uoc nguyen to cua n (mac dinh 2^max(4, bits//3))")
    ap.add_argument("--secret", type=int, default=None,
                    help="khoa bi mat d cua nan nhan (mac dinh: ngau nhien theo seed)")
    args = ap.parse_args(argv)

    ran = False
    rc = 0

    if args.selftest:
        ran = True
        rc |= 0 if selftest() else 1

    if args.bits is not None:
        ran = True
        ok = solve_on_smooth_curve(
            args.bits,
            seed=args.seed,
            smooth_bound=args.smooth_bound,
            d_secret=args.secret,
        )
        rc |= 0 if ok else 1

    if not ran:
        ap.print_help()
    return rc


if __name__ == "__main__":
    sys.exit(main())
