"""
validation/test_invalid_math.py
================================
T8 -- Kiểm thử điểm invalid trên mô hình ECDH đơn giản.
Topic 14: ECC Cryptanalysis -- Track D (Invalid-Curve / Small-Subgroup Attack).

Bối cảnh
--------
Bài test này dựng một "nạn nhân" ECDH đồ chơi (`SimpleECDHVictim`) mô phỏng
đúng lỗi triển khai kinh điển dẫn tới Invalid-Curve Attack (Biehl, Meyer &
Müller, 2000) và Small-Subgroup Confinement Attack: nạn nhân nhận một điểm
công khai P từ "đối tác", tính

        R = [d] P        (d là khóa bí mật cố định, không đổi theo phiên)

rồi trả R lại cho đối tác (hoặc dùng R trực tiếp làm shared secret) --
NHƯNG KHÔNG kiểm tra P có thực sự nằm trên đường cong công khai E hay không,
và cũng không kiểm tra P có nằm trong nhóm con bậc lớn (prime-order subgroup)
do G sinh ra hay không.

Vì vậy, nếu kẻ tấn công gửi một điểm P_i có bậc nhỏ r_i đã biết trước (trên
chính E nếu E có cofactor > 1, hoặc trên một đường cong "invalid" E'_i khác
nhưng cùng trường F_p), thì R_i = [d] P_i = [d mod r_i] P_i, và bài toán
ECDLP trong nhóm con cấp r_i chỉ tốn O(sqrt(r_i)) (BSGS) để lộ ra k_i =
d mod r_i. Gom đủ nhiều r_i đôi một nguyên tố cùng nhau sao cho
prod(r_i) >= n (bậc nhóm con thật), CRT sẽ khôi phục được d mod prod(r_i) =
d TOÀN PHẦN (vì 0 <= d < n <= prod(r_i)).

File này KIỂM THỬ (chứ không chỉ demo) bốn việc:
  1. `SimpleECDHVictim` hoạt động đúng trong kịch bản ECDH hợp lệ.
  2. Catalog đa dạng các điểm "invalid" (`build_invalid_point_catalog`):
     điểm vô cực, tọa độ ngoài miền [0, p), tọa độ âm, điểm không thỏa
     phương trình đường cong, điểm thuộc đường cong khác (invalid-curve),
     và điểm đúng trên E thật nhưng sai subgroup (small-subgroup) -- rà
     soát `validate_public_key()` trên TỪNG lớp điểm này một cách có hệ
     thống, đối chứng với một điểm hợp lệ (positive control).
  3. Khi không kiểm tra điểm đầu vào (`validate=False`), tấn công
     small-subgroup / invalid-curve thực sự khôi phục đúng khóa bí mật d
     (một phần dư, rồi toàn bộ qua CRT). Toàn bộ phần CORE -- dò curve
     invalid (`scan_small_order_points`), giải ECDLP nhóm con nhỏ
     (`solve_small_subgroup_ecdlp`/`batch_solve_subgroups`) và ghép CRT
     (`recover_secret_via_crt`) -- được KẾ THỪA nguyên vẹn từ
     `validation/subgroup_ecdlp.py` (T9) và `curves/ecc.py`; file T8 này chỉ
     thêm lớp victim/validate ở trên, không viết lại bất kỳ phần core nào.
  4. Hai lớp phòng thủ theo SP 800-56A chặn đứng tấn công:
       a. `validate_public_key()` (kiểm tra on-curve + subgroup membership)
          từ chối mọi điểm invalid-curve / sai subgroup trước khi victim
          kịp tính toán với khóa bí mật.
       b. `cofactor_clearing()` (nhân điểm với cofactor h trước khi dùng)
          triệt tiêu thành phần subgroup nhỏ ngay cả khi không validate
          on-curve, khiến phản hồi luôn là điểm vô cực -> không rò rỉ gì.

Giới hạn: toàn bộ test chạy trên toy curve nhỏ (16-20 bit) để giữ runtime
nhanh; đây là bài tập học thuật minh hoạ lỗ hổng, KHÔNG nhắm vào hệ thống
thật ngoài phạm vi môn học.
"""
from __future__ import annotations

import random
import sys
import unittest
from pathlib import Path
from typing import List, NamedTuple, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from curves.ecc import (
    ECC,
    Point,
    FindOrder,
    factorint,
    validate_public_key,
    cofactor_clearing,
)
from curves.toy_curve_gen import (
    generate_curve,
    curve_from_row,
    base_point_from_row,
)
from validation.subgroup_ecdlp import (
    SubgroupSample,
    solve_small_subgroup_ecdlp,
    batch_solve_subgroups,
    recover_secret_via_crt,
    find_point_of_exact_order,
    scan_small_order_points,
)


# =====================================================================
# 1. Mô hình ECDH "nạn nhân" tối giản
# =====================================================================
class SimpleECDHVictim:
    """Mô phỏng một bên tham gia ECDH, có 2 cờ bật/tắt độc lập để so sánh
    triển khai không an toàn vs. đã vá:

    - `validate`: nếu True, áp dụng `validate_public_key()` (on-curve +
      subgroup-membership theo bậc `n`) trước khi dùng điểm của đối tác;
      nếu điểm không hợp lệ thì raise ValueError (từ chối) thay vì tính
      toán với khóa bí mật.
    - `clear_cofactor`: nếu True, nhân điểm đối tác với cofactor công khai
      `h` (`cofactor_clearing`) trước khi nhân với khóa bí mật -- triệt
      tiêu mọi thành phần nằm trong nhóm con cấp ước của h.

    Khóa bí mật `d` được sinh ngẫu nhiên trong [1, n) tại thời điểm khởi
    tạo và không đổi trong suốt vòng đời đối tượng (giống một khóa tĩnh
    dài hạn -- điều kiện cần để tấn công small-subgroup/invalid-curve có
    ý nghĩa: cùng một d được dùng lặp lại qua nhiều truy vấn).
    """

    def __init__(
        self,
        curve: ECC,
        G: Point,
        n: int,
        rng: random.Random,
        *,
        validate: bool = False,
        clear_cofactor: bool = False,
        h: int = 1,
    ):
        self.curve = curve
        self.G = G
        self.n = n
        self.h = h
        self.validate = validate
        self.clear_cofactor = clear_cofactor
        self.d = rng.randrange(1, n)
        self.Q = self.d * G

    def compute_shared_secret(self, peer_point: Point) -> Point:
        """Trả về [d] peer_point, mô phỏng oracle ECDH của nạn nhân.

        Raise ValueError nếu `validate=True` và điểm bị từ chối -- đây là
        hành vi của một triển khai ĐÃ VÁ.
        """
        if self.validate:
            ok, reason = validate_public_key(peer_point, order=self.n)
            if not ok:
                raise ValueError(f"Public key rejected: {reason}")
        P = peer_point
        if self.clear_cofactor and self.h > 1:
            P = cofactor_clearing(P, self.h)
        return self.d * P


# =====================================================================
# 2. Helper cho kẻ tấn công: dò nhiều đường cong invalid cùng trường F_p
# =====================================================================
# QUAN TRỌNG: dò curve invalid + trích điểm bậc nhỏ

def collect_invalid_curve_samples(
    p: int,
    victim: SimpleECDHVictim,
    target_product: int,
    rng: random.Random,
    max_curves: int = 80,
    max_prime: int = 20_000,
) -> List[SubgroupSample]:
    """Dò các đường cong invalid qua `scan_small_order_points()` (core, tái sử
    dụng từ `subgroup_ecdlp.py`), rồi gửi từng điểm cho `victim` để thu thập
    `SubgroupSample` (bỏ qua các điểm bị `victim` từ chối khi `validate=True`).
    """
    point_specs = scan_small_order_points(
        p,
        rng,
        target_product=target_product,
        max_curves=max_curves,
        max_prime=max_prime,
        exclude_curve=victim.curve,
    )

    samples: List[SubgroupSample] = []
    for P_i, r_i, label in point_specs:
        try:
            R_i = victim.compute_shared_secret(P_i)
        except ValueError:
            # victim đã validate và từ chối -- không có mẫu nào rò rỉ.
            continue
        samples.append(SubgroupSample(P=P_i, R=R_i, r=r_i, label=label))
    return samples


# =====================================================================
# 3. Catalog các loại điểm "invalid" để kiểm thử validate_public_key()
# =====================================================================
class InvalidPointCase(NamedTuple):
    """Một ca kiểm thử: (nhãn, điểm, có hợp lệ hay không, lý do dự kiến nếu
    bị từ chối -- dùng substring match, None nếu không cần kiểm tra chuỗi)."""

    label: str
    point: Point
    expect_valid: bool
    expect_reason_contains: Optional[str] = None


def _find_off_curve_point(E: ECC, rng: random.Random) -> Point:
    """Dò một cặp tọa độ (x, y) trong miền [0, p) nhưng KHÔNG thỏa phương
    trình đường cong -- dùng Point thô (không qua random_point) để chắc chắn
    vi phạm điều kiện on-curve."""
    for _ in range(2000):
        x, y = rng.randrange(E.p), rng.randrange(E.p)
        if not E.is_on_curve(x, y):
            return Point(E, x, y)
    raise RuntimeError("Không tìm được điểm off-curve (không nên xảy ra)")


def build_invalid_point_catalog(
    E: ECC, G: Point, n: int, h: int, rng: random.Random
) -> List[InvalidPointCase]:
    """Dựng một danh mục đa dạng các điểm công khai -- từ hợp lệ tới nhiều
    kiểu invalid khác nhau -- để rà soát `validate_public_key()` một cách có
    hệ thống, thay vì chỉ thử một loại tấn công.

    Các lớp điểm được bao phủ:
      0. Điểm hợp lệ, thuộc đúng nhóm con cấp n do G sinh ra (positive control).
      1. Điểm vô cực O.
      2. Tọa độ x vượt ngoài miền [0, p) (ví dụ x = p + 7).
      3. Tọa độ âm (x < 0).
      4. Điểm (x, y) trong miền hợp lệ nhưng KHÔNG thỏa y^2 = x^3+ax+b (on-curve fail).
      5. Điểm nằm trên một đường cong "invalid" E' khác (cùng p, khác (a, b))
         -- cốt lõi của Invalid-Curve Attack.
      6. Điểm nằm ĐÚNG trên E thật nhưng thuộc nhóm con sai (bậc r | h, r != n)
         -- cốt lõi của Small-Subgroup Confinement Attack (chỉ thêm nếu h > 1).
    """
    catalog: List[InvalidPointCase] = []

    # 0. Điểm hợp lệ trong đúng subgroup cấp n (dùng làm đối chứng dương)
    valid_point = 7 * G
    while valid_point.is_infinity:  # phòng trường hợp hi hữu n | 7
        valid_point = (7 + rng.randrange(1, n)) * G
    catalog.append(InvalidPointCase("valid_point_in_subgroup", valid_point, True))

    # 1. Điểm vô cực
    catalog.append(InvalidPointCase(
        "point_at_infinity", Point(E, is_infinity=True), False, "infinity"
    ))

    # 2. x vượt ngoài miền [0, p)
    catalog.append(InvalidPointCase(
        "x_out_of_range_overflow", Point(E, E.p + 7, 0), False, "out of range"
    ))

    # 3. Tọa độ âm
    catalog.append(InvalidPointCase(
        "x_negative", Point(E, -5, 0), False, "out of range"
    ))

    # 4. Điểm không thỏa phương trình curve (on-curve fail)
    off_curve_point = _find_off_curve_point(E, rng)
    catalog.append(InvalidPointCase(
        "not_on_curve", off_curve_point, False, "not on the curve"
    ))

    # 5. Điểm thuộc một đường cong invalid khác (cùng p, khác (a, b))
    while True:
        a2, b2 = rng.randrange(E.p), rng.randrange(E.p)
        E_other = ECC(a2, b2, E.p)
        if E_other.is_nonsingular() and E_other != E:
            break
    P_other = E_other.random_point(rng)
    # Dùng lại tọa độ (x, y) của P_other nhưng "diễn giải" trên E thật --
    # đúng kịch bản nạn nhân nhận một điểm tưởng là thuộc E nhưng thực ra
    # thuộc E' khác.
    catalog.append(InvalidPointCase(
        "wrong_curve_point", Point(E, P_other.x, P_other.y), False, "not on the curve"
    ))

    # 6. Điểm nằm trên chính E thật nhưng SAI subgroup (nếu cofactor h > 1)
    if h > 1:
        r = sorted(factorint(h))[0]
        P_small = find_point_of_exact_order(E, r, rng)
        catalog.append(InvalidPointCase(
            f"wrong_subgroup_order_{r}", P_small, False, "subgroup of order"
        ))

    return catalog


class TestInvalidPointValidationCatalog(unittest.TestCase):
    """Rà soát validate_public_key() trên nhiều LOẠI điểm invalid khác nhau
    cùng lúc, thay vì chỉ một kịch bản tấn công cụ thể -- đây là phần "demo
    kiểm thử các điểm invalid" theo đúng tên gọi của T8."""

    @classmethod
    def setUpClass(cls):
        # Dùng curve dạng cofactor (h > 1) để catalog bao phủ đủ cả 7 lớp
        # điểm (bao gồm cả trường hợp sai-subgroup-trên-chính-E).
        cls.row = generate_curve(16, mode="cofactor", seed=20269004, max_cofactor=16, curve_id="t8-catalog")
        cls.E = curve_from_row(cls.row)
        cls.G = base_point_from_row(cls.row, cls.E)
        cls.n = int(cls.row["subgroup_n"])
        cls.h = int(cls.row["cofactor_h"])
        cls.rng = random.Random(777)
        cls.catalog = build_invalid_point_catalog(cls.E, cls.G, cls.n, cls.h, cls.rng)

    def test_catalog_covers_every_point_class(self):
        """Catalog phải bao phủ đủ 7 lớp điểm: 1 hợp lệ + 6 loại invalid."""
        labels = {c.label for c in self.catalog}
        self.assertIn("valid_point_in_subgroup", labels)
        self.assertIn("point_at_infinity", labels)
        self.assertIn("x_out_of_range_overflow", labels)
        self.assertIn("x_negative", labels)
        self.assertIn("not_on_curve", labels)
        self.assertIn("wrong_curve_point", labels)
        self.assertTrue(any(l.startswith("wrong_subgroup_order_") for l in labels))

    def test_validate_public_key_matches_expected_verdict(self):
        """validate_public_key() phải trả đúng kết quả (và lý do) cho từng loại điểm."""
        for case in self.catalog:
            with self.subTest(label=case.label):
                ok, reason = validate_public_key(case.point, order=self.n)
                self.assertEqual(
                    ok, case.expect_valid,
                    f"{case.label}: kỳ vọng valid={case.expect_valid}, "
                    f"nhận được {ok} (lý do: {reason!r})",
                )
                if not case.expect_valid and case.expect_reason_contains:
                    self.assertIn(
                        case.expect_reason_contains.lower(), reason.lower(),
                        f"{case.label}: lý do từ chối '{reason}' không chứa "
                        f"'{case.expect_reason_contains}' như kỳ vọng",
                    )

    def test_patched_victim_rejects_every_invalid_point_in_catalog(self):
        """SimpleECDHVictim(validate=True) phải chặn MỌI loại điểm invalid trong catalog."""
        victim = SimpleECDHVictim(self.E, self.G, self.n, random.Random(888), validate=True)
        for case in self.catalog:
            with self.subTest(label=case.label):
                if case.expect_valid:
                    secret = victim.compute_shared_secret(case.point)
                    self.assertFalse(secret.is_infinity)
                else:
                    with self.assertRaises(ValueError):
                        victim.compute_shared_secret(case.point)


# =====================================================================
# 4. ECDH hợp lệ: đảm bảo mô hình nạn nhân đúng về mặt giao thức
# =====================================================================
class TestLegitimateECDH(unittest.TestCase):
    """ECDH hợp lệ: đảm bảo SimpleECDHVictim đúng giao thức trước khi dùng
    làm nền cho các kịch bản tấn công ở dưới."""

    @classmethod
    def setUpClass(cls):
        cls.row = generate_curve(16, mode="prime", seed=20269001, curve_id="t8-legit")
        cls.E = curve_from_row(cls.row)
        cls.G = base_point_from_row(cls.row, cls.E)
        cls.n = int(cls.row["subgroup_n"])

    def test_shared_secret_matches_both_sides(self):
        """Alice và Bob (cùng validate=True) phải tính ra CÙNG một shared secret."""
        rng = random.Random(42)
        alice = SimpleECDHVictim(self.E, self.G, self.n, rng, validate=True)
        bob = SimpleECDHVictim(self.E, self.G, self.n, rng, validate=True)

        shared_alice = alice.compute_shared_secret(bob.Q)
        shared_bob = bob.compute_shared_secret(alice.Q)

        self.assertFalse(shared_alice.is_infinity)
        self.assertEqual(shared_alice, shared_bob)

    def test_validation_accepts_legitimate_peer_key(self):
        """validate_public_key() phải CHẤP NHẬN một public key hợp lệ bình thường."""
        rng = random.Random(7)
        alice = SimpleECDHVictim(self.E, self.G, self.n, rng, validate=True)
        bob = SimpleECDHVictim(self.E, self.G, self.n, rng)
        ok, reason = validate_public_key(bob.Q, order=self.n)
        self.assertTrue(ok, reason)


# =====================================================================
# 5. Small-subgroup confinement attack (cùng đường cong thật E, h > 1)
# =====================================================================
class TestSmallSubgroupConfinement(unittest.TestCase):
    """Small-subgroup confinement attack trên CHÍNH đường cong thật E (cofactor h > 1):
    không cần đường cong invalid nào, chỉ cần một điểm bậc nhỏ r | h trên E."""

    @classmethod
    def setUpClass(cls):
        cls.row = generate_curve(16, mode="cofactor", seed=20269002, max_cofactor=16, curve_id="t8-cof")
        cls.E = curve_from_row(cls.row)
        cls.G = base_point_from_row(cls.row, cls.E)  # điểm sinh bậc n (nguyên tố)
        cls.n = int(cls.row["subgroup_n"])
        cls.h = int(cls.row["cofactor_h"])
        rng = random.Random(1402)
        cls.r = sorted(factorint(cls.h))[0]  # ước nguyên tố nhỏ nhất của cofactor
        cls.P_r = find_point_of_exact_order(cls.E, cls.r, rng)

    def test_cofactor_is_greater_than_one(self):
        """Điều kiện tiên quyết: curve phải có cofactor h > 1 và P_r đúng bậc r."""
        self.assertGreater(self.h, 1)
        self.assertEqual(FindOrder(self.P_r), self.r)

    def test_insecure_victim_leaks_d_mod_r(self):
        """Victim KHÔNG validate: gửi điểm bậc nhỏ r làm lộ đúng d mod r."""
        rng = random.Random(2024)
        victim = SimpleECDHVictim(self.E, self.G, self.n, rng, validate=False, clear_cofactor=False)

        R = victim.compute_shared_secret(self.P_r)
        k = solve_small_subgroup_ecdlp(self.P_r, R, self.r)

        self.assertIsNotNone(k)
        self.assertEqual(k, victim.d % self.r)

    def test_validate_public_key_rejects_small_order_point(self):
        """Phòng thủ #1: validate_public_key() phải từ chối điểm sai subgroup."""
        rng = random.Random(2025)
        victim = SimpleECDHVictim(self.E, self.G, self.n, rng, validate=True)

        with self.assertRaises(ValueError):
            victim.compute_shared_secret(self.P_r)

    def test_cofactor_clearing_neutralizes_attack(self):
        """Phòng thủ #2: cofactor_clearing() làm phản hồi luôn là điểm vô cực."""
        rng = random.Random(2026)
        victim = SimpleECDHVictim(
            self.E, self.G, self.n, rng, validate=False, clear_cofactor=True, h=self.h
        )
        R = victim.compute_shared_secret(self.P_r)
        # [h] P_r = O vì ord(P_r) = r | h -- phản hồi luôn là điểm vô cực,
        # không phụ thuộc d -> không rò rỉ bất kỳ thông tin nào về khóa bí mật.
        self.assertTrue(R.is_infinity)


# =====================================================================
# 6. Invalid-curve attack đầy đủ: khôi phục TOÀN BỘ khóa bí mật qua CRT
# =====================================================================
class TestInvalidCurveFullKeyRecovery(unittest.TestCase):
    """Invalid-curve attack đầy đủ: khôi phục TOÀN BỘ khóa bí mật qua nhiều
    đường cong invalid + CRT (không chỉ một phần dư d mod r)."""

    @classmethod
    def setUpClass(cls):
        # subgroup_n nguyên tố (mode="prime" -> h = 1) để đảm bảo cofactor
        # confinement trên chính E là KHÔNG thể; buộc kẻ tấn công phải dùng
        # các đường cong invalid thật sự (khác a, b).
        cls.row = generate_curve(16, mode="prime", seed=20269003, curve_id="t8-prime")
        cls.E = curve_from_row(cls.row)
        cls.G = base_point_from_row(cls.row, cls.E)
        cls.n = int(cls.row["subgroup_n"])

    def test_real_curve_has_prime_subgroup_order(self):
        """Điều kiện tiên quyết: n phải nguyên tố (h = 1 -> buộc dùng invalid-curve)."""
        fn = factorint(self.n)
        self.assertTrue(len(fn) == 1 and next(iter(fn.values())) == 1)

    def test_full_key_recovery_via_crt(self):
        """CRT phải khôi phục ĐÚNG TOÀN BỘ khóa bí mật d từ nhiều mẫu bậc nhỏ."""
        rng_attacker = random.Random(99)
        rng_victim = random.Random(12345)
        victim = SimpleECDHVictim(self.E, self.G, self.n, rng_victim, validate=False)

        samples = collect_invalid_curve_samples(
            self.E.p, victim, target_product=self.n * 4, rng=rng_attacker, max_curves=120
        )
        self.assertGreater(len(samples), 0, "Không thu được mẫu invalid-curve nào")

        solutions = batch_solve_subgroups(samples)
        self.assertTrue(all(s.ok for s in solutions), "Có mẫu không giải được ECDLP nhỏ")

        d_mod_m, M, used = recover_secret_via_crt(solutions)
        self.assertGreaterEqual(
            M, self.n, "Tích các bậc nhỏ thu được chưa đủ lớn hơn n để khôi phục toàn bộ d"
        )
        # Vì 0 <= d < n <= M, d mod M chính là d thật sự -- khôi phục TOÀN BỘ khóa.
        self.assertEqual(d_mod_m, victim.d)

        # Kiểm chứng độc lập: [d_mod_m] G phải khớp public key Q của victim.
        self.assertEqual(d_mod_m * self.G, victim.Q)

    def test_validate_public_key_blocks_every_invalid_point(self):
        """Phòng thủ: validate_public_key() phải chặn MỌI điểm invalid-curve, không để lọt mẫu nào."""
        rng_attacker = random.Random(99)
        rng_victim = random.Random(54321)
        victim_patched = SimpleECDHVictim(self.E, self.G, self.n, rng_victim, validate=True)

        # Dùng lại bộ dò curve invalid, nhưng lần này victim đã bật validate:
        # mọi lời gọi compute_shared_secret phải bị từ chối, nên
        # collect_invalid_curve_samples() không thu được mẫu nào.
        samples = collect_invalid_curve_samples(
            self.E.p, victim_patched, target_product=self.n, rng=rng_attacker, max_curves=60
        )
        self.assertEqual(
            len(samples), 0,
            "validate_public_key() phải chặn toàn bộ điểm invalid-curve, "
            "không được để lọt mẫu nào",
        )


# =====================================================================
# 7. Runner gọn & dễ đọc (gom nhóm theo class, chỉ hiện ✓/✗ + mô tả ngắn)
# =====================================================================
#
# `python -m unittest validation.test_invalid_math -v` in mặc định mỗi test
# thành 2 dòng kèm đường dẫn module đầy đủ (dài, khó quét mắt). Chạy trực
# tiếp file này (`python3 validation/test_invalid_math.py`) sẽ dùng runner
# dưới đây thay thế: gom nhóm theo từng lớp test, mỗi test chỉ còn 1 dòng
# "✓/✗ <mô tả ngắn>", kết thúc bằng một dòng tổng kết.
class _ReadableResult(unittest.TestResult):
    def __init__(self, stream):
        super().__init__()
        self.stream = stream
        self._current_class: Optional[str] = None

    def _print_group_header(self, test: unittest.TestCase) -> None:
        cls_name = test.__class__.__name__
        if cls_name != self._current_class:
            if self._current_class is not None:
                self.stream.write("\n")
            self.stream.write(f"{cls_name}\n")
            self._current_class = cls_name

    @staticmethod
    def _describe(test: unittest.TestCase) -> str:
        # Dòng đầu docstring của test method (nếu có), nếu không thì dùng tên hàm.
        return test.shortDescription() or test._testMethodName

    def addSuccess(self, test):
        super().addSuccess(test)
        self._print_group_header(test)
        self.stream.write(f"  ✓ {self._describe(test)}\n")

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self._print_group_header(test)
        self.stream.write(f"  ✗ {self._describe(test)}  [FAIL]\n")

    def addError(self, test, err):
        super().addError(test, err)
        self._print_group_header(test)
        self.stream.write(f"  ✗ {self._describe(test)}  [ERROR]\n")


def _run_readable() -> bool:
    import time

    loader = unittest.TestLoader()
    suite = loader.loadTestsFromModule(sys.modules[__name__])

    stream = sys.stdout
    result = _ReadableResult(stream)
    start = time.time()
    suite.run(result)
    elapsed = time.time() - start

    n_fail = len(result.failures) + len(result.errors)
    n_ok = result.testsRun - n_fail

    stream.write("\n" + "-" * 60 + "\n")
    verdict = "PASS" if n_fail == 0 else "FAIL"
    stream.write(
        f"Kết quả: {n_ok}/{result.testsRun} test OK trong {elapsed:.2f}s  -> {verdict}\n"
    )

    if n_fail:
        stream.write("\nChi tiết các test lỗi:\n")
        for test, tb in result.failures + result.errors:
            stream.write(f"\n--- {test} ---\n{tb}\n")

    return n_fail == 0


if __name__ == "__main__":
    success = _run_readable()
    sys.exit(0 if success else 1)