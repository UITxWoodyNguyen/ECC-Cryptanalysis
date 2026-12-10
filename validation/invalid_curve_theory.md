# Invalid-Curve Theory — Phân tích nguyên lý tấn công Invalid-Curve & Small-Subgroup trên ECDH

> **Vai trò tài liệu:** Cơ sở lý thuyết cho **Track D** — làm nền cho [gen_invalid_curves.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/validation/gen_invalid_curves.py) (sinh điểm tấn công và corpus D4), [subgroup_ecdlp.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/validation/subgroup_ecdlp.py) (giải ECDLP trên nhóm con bậc nhỏ), [crt_solver.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/validation/crt_solver.py) (ghép nghiệm CRT & khử mơ hồ dấu), [strict_validator.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/validation/strict_validator.py) (bản vá validation chuẩn SP 800-56A), cùng các notebook kiểm thử (`validation/test_invalid_math.ipynb`, `validation/test_crt_recovery.ipynb`) và System Demo 2 ([app.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/system-demos/ecdh-api/app.py), [patched_app.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/system-demos/ecdh-api/patched_app.py)).
>
> **Liên kết dự án:** [threat_model.md](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/docs/threat_model.md) (tầng sụp đổ **L2**, ranh giới **TB2/TB3**, tài sản **A2/A7/A12**), [experimental_design.md](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/docs/experimental_design.md) (§D.1–D.10), [ecc.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/curves/ecc.py), [schema_definition.json](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/data/schema_definition.json) (dataset **D4** và `expected_result_matrix`).

---

## 1. Vì sao đây là lỗi *validation* (L2), không phải đường cong yếu (L1)

Trong mô hình phân tầng của [threat_model.md](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/docs/threat_model.md) (§B.2–B.3), cần tách bạch dứt khoát giữa **tầng L1** (*Unsafe curve / weak domain parameters* — Track B) và **tầng L2** (*Invalid-Curve / Small-Subgroup* — Track D):

- **Tầng L1:** Bản thân đường cong hợp lệ $E(\mathbb{F}_p)$ có tham số yếu (chẳng hạn bậc nhóm trơn để Pohlig–Hellman phân rã trực tiếp, hoặc đường cong bất thường $\#E = p$).
- **Tầng L2:** Đường cong $E(\mathbb{F}_p)$ mà dịch vụ sử dụng **có thể hoàn toàn mạnh** (bậc nguyên tố lớn $n$, $h = 1$, ví dụ NIST P-256 hoặc đường cong 64-bit nguyên tố `DEMO64_N` trong `system-demos/ecdh-api/app.py`), nhưng dịch vụ **bỏ qua hoặc kiểm tra thiếu khóa công khai đầu vào** tại ranh giới tin cậy **TB2** (`Parser / validation boundary`) trong giao thức **Static ECDH**. Khi đó kẻ tấn công ép phép nhân vô hướng chạy trên một nhóm con khác có bậc nhỏ $r_i$ và thu hẹp bài toán tìm khóa tĩnh $d$:

$$W_{\text{ECDLP}} = O(\sqrt{n}) \quad \xrightarrow{\text{Thiếu validation tại TB2 + Oracle tại TB1}} \quad W_{\text{L2}} = \sum_{i=1}^{k} O(\sqrt{r_i}) + O(\text{CRT}) \;\; \bigl(+ O(\sqrt{n/M}) \text{ nếu } M < n\bigr)$$

Ba điều kiện tiên quyết để tấn công Invalid-Curve thành công:
1. **Khóa bí mật tĩnh hoặc tái sử dụng ($d_{\text{dh}}$):** Server dùng cùng một $d$ qua nhiều phiên trao đổi khóa để kẻ tấn công tích lũy các đồng dư $d \bmod r_i$ (ngược lại, **ECDHE thuần** sinh $d$ mới cho mỗi phiên và hủy ngay sau handshake sẽ khiến $d \bmod r_i$ vô dụng ở phiên sau).
2. **Thiếu kiểm tra điểm công khai (A7) tại TB2:** Server không kiểm tra điểm $P_{\text{client}} = (x', y')$ có thực sự nằm trên $E_{a,b}$ và thuộc nhóm con sinh bởi $G$ hay không trước khi tính $S = [d]P_{\text{client}}$.
3. **Có kênh quan sát phụ thuộc $S = [d]P_{\text{client}}$ (A12 — Oracle):** Server trả về giá trị dẫn xuất từ $S$ (ciphertext, MAC bắt tay, tiền tố hash, lỗi giải mã khác biệt) giúp phân biệt giả thuyết $k_i = d \bmod r_i$.

---

## 2. Nguyên lý toán học: Vì sao số học Weierstrass độc lập với tham số $b$

### 2.1 Phương trình đường cong Short Weierstrass

Xét trường nguyên tố $\mathbb{F}_p$ ($p > 3$). Đường cong elliptic dạng Short Weierstrass được xác định bởi bộ tham số $(p, a, b)$:

$$E_{a,b}(\mathbb{F}_p): \quad y^2 \equiv x^3 + ax + b \pmod{p}$$

với điều kiện không suy biến (non-singular):

$$\Delta_{a,b} = 4a^3 + 27b^2 \not\equiv 0 \pmod{p}$$

Trong đó hệ số $a$ xuất hiện trong đạo hàm riêng $3x^2 + a$ của tiếp tuyến đường cong, còn hằng số $b$ chỉ đóng vai trò **định nghĩa tập điểm** thuộc $E_{a,b}$ (thành phần đẳng cấu $E_{a,b}(\mathbb{F}_p)$ có thuộc tính nhóm nào).

### 2.2 Công thức cộng và nhân đôi điểm hoàn toàn không chứa $b$

Quan sát cài đặt `Point.__add__` trong [ecc.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/curves/ecc.py#L330-L348). Với hai điểm affine $P_1 = (x_1, y_1)$ và $P_2 = (x_2, y_2)$ khác $\mathcal{O}$ và $P_1 \neq -P_2$:

- **Cộng hai điểm phân biệt ($x_1 \neq x_2$):**
  $$\lambda_{\text{add}} \equiv (y_2 - y_1)(x_2 - x_1)^{-1} \pmod{p}$$
- **Nhân đôi điểm ($P_1 = P_2, \; y_1 \not\equiv 0 \pmod p$):**
  $$\lambda_{\text{dbl}} \equiv (3x_1^2 + a)(2y_1)^{-1} \pmod{p}$$
- **Tọa độ điểm tổng $P_3 = P_1 + P_2 = (x_3, y_3)$:**
  $$x_3 \equiv \lambda^2 - x_1 - x_2 \pmod{p}, \qquad y_3 \equiv \lambda(x_1 - x_3) - y_1 \pmod{p}$$

Không chỉ ở tọa độ Affine, ngay cả khi tăng tốc bằng **tọa độ Jacobian** (`JacobianPoint.double` và `JacobianPoint.__add__` trong [ecc.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/curves/ecc.py#L455-L498), với $M = 3X_1^2 + aZ_1^4 \bmod p$), **hệ số $b$ cũng hoàn toàn vắng mặt** trong mọi phép toán cộng/nhân đôi và nhân vô hướng (`Double-and-Add` hay `Montgomery Ladder`).

### 2.3 Hệ quả then chốt: Kẻ tấn công tự chọn đường cong $E'_{a,b'}$

Giả sử kẻ tấn công gửi một cặp tọa độ bất kỳ $P' = (x', y') \in \mathbb{F}_p^2$ lên server ECDH. Cặp $(x', y')$ luôn xác định duy nhất một tham số $b'$ sao cho $P'$ nằm trên đường cong giả $E'_{a,b'}$:

$$b' \equiv (y')^2 - (x')^3 - ax' \pmod{p}$$

Nếu $4a^3 + 27(b')^2 \not\equiv 0 \pmod{p}$ thì $E'_{a,b'}(\mathbb{F}_p)$ là một **nhóm elliptic hoàn toàn hợp lệ**. Khi server bỏ qua bước `is_on_curve(x', y')` và khởi tạo thẳng `Point(self.curve, x', y')` rồi tính `S = d * P'` (như trong [app.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/system-demos/ecdh-api/app.py#L118-L124)), mọi phép toán bên trong vòng lặp nhân vô hướng đều bảo toàn bất biến của $E'_{a,b'}$ và cho ra đúng điểm $S = [d]P' \in E'_{a,b'}(\mathbb{F}_p)$!

Theo **định lý Hasse**, khi thay đổi $b' \in \mathbb{F}_p$, số điểm trên đường cong giả phân bố trong khoảng:

$$\left| \#E'_{a,b'}(\mathbb{F}_p) - (p + 1) \right| \le 2\sqrt{p}$$

Do tập các giá trị $\#E'_{a,b'}(\mathbb{F}_p)$ trải rộng quanh $p + 1$, việc duyệt một số lượng nhỏ giá trị $b'$ khác nhau luôn nhanh chóng tìm được nhiều đường cong $E'_i(a, b'_i)$ có các ước nguyên tố nhỏ $r_i \mid \#E'_i$ (chú ý là trên một số $E'_i$ còn dùng được cho điểm có bậc nhỏ, hoàn toàn độc lập với tính nguyên tố của $n = \operatorname{ord}(G)$ trên $E_{a,b}$ gốc).

---

## 3. Quy trình tấn công 4 bước & Phân loại Oracle (O1 vs O2)

```
┌──────────────────────────────────┐     ┌────────────────────────────────────────┐
│ 1. Ngoại tuyến (Seed → E'ᵢ, Pᵢ)  │     │ 2. Truy vấn ECDH API (chạy v0_none)    │
│ • Duyệt b'ᵢ ≠ b mod p            │────►│ • Gửi Pᵢ = (xᵢ, yᵢ) ∈ E'ᵢ \ E          │
│ • Đếm #E'ᵢ, lấy ước nhỏ rᵢ       │     │ • Server bỏ qua check, tính Sᵢ = [d]Pᵢ │
│ • Dựng Pᵢ = [(#E'ᵢ/rᵢ)]R         │     │ • Trả phản hồi oracle O1 hoặc O2       │
│ • Tự kiểm tra: rᵢ·Pᵢ=O, q|rᵢ...  │     └───────────────────┬────────────────────┘
└──────────────────────────────────┘                         │
                                                             ▼
┌──────────────────────────────────┐     ┌────────────────────────────────────────┐
│ 4. Ghép CRT & Xác minh khóa d    │     │ 3. Giải ECDLP nhóm con bậc rᵢ          │
│ • generalized_crt(kᵢ, rᵢ) → d%M  │◄────│ • Rᵢ = [d]Pᵢ = [d mod rᵢ]Pᵢ            │
│ • Nếu M < n: BSGS tìm t ∈ [0,n/M]│     │ • BSGS giải kᵢ ∈ [0, rᵢ) trong O(√rᵢ) │
│ • Nếu chỉ biết x(Sᵢ): thử ±kᵢ    │     │ • bits_leaked += log₂(rᵢ)              │
│ • Chốt cuối: [d_rec]·G == Q_pub  │     │                                        │
└──────────────────────────────────┘     └────────────────────────────────────────┘
```

### Bước 1 — Chọn đường cong giả $E'_i$ và tự xác minh điểm bậc nhỏ $P_i$ (`validation/gen_invalid_curves.py`)

Hàm `find_invalid_curve_points()` trong [gen_invalid_curves.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/validation/gen_invalid_curves.py#L53-L116) sinh bộ điểm tấn công tất định từ `seed`:
1. Duyệt các giá trị $b' \in [1, p - 1]$ với $b' \not\equiv b \pmod p$, loại bỏ đường cong suy biến (`not E_prime.is_nonsingular()`).
2. Đếm bậc nhóm $N'_i = \#E'_i(\mathbb{F}_p)$ (`count_points(E_prime, rng)`) và phân tích thừa số `factorint(N'_i)`.
3. Với mỗi ước nguyên tố nhỏ $r_i$ chưa thu thập ($r_{\min} \le r_i \le r_{\max}$), chọn điểm ngẫu nhiên $Q \in E'_i$ và chiếu xuống nhóm con bậc $r_i$:
   $$P_i = \left\lfloor \frac{N'_i}{r_i} \right\rfloor Q$$
4. **Bước tự xác minh bắt buộc** trước khi dùng điểm để tấn công (`docs/experimental_design.md` §D.3 và `AGENTS.md` §3):
   - `E_prime.is_nonsingular()` (đường cong giả không suy biến),
   - `E_prime.is_on_curve(P_i.x, P_i.y)` và `not orig_curve.is_on_curve(P_i.x, P_i.y)`,
   - `[r_i] * P_i == O` và với mọi ước nguyên tố $q \mid r_i$: `[(r_i // q)] * P_i != O` (`FindOrder(P_i, group_order_hint=N'_i) == r_i`).
5. Tiếp tục thu thập cho tới khi $M = \operatorname{lcm}(r_1, \dots, r_k) > n$ (hoặc đủ lớn để phần không gian ứng viên còn lại $\le n/M$ giải tiếp bằng BSGS).

### Bước 2 — Truy vấn Oracle: O1 vs O2 (`docs/experimental_design.md` §D.3)

Tùy mức thông tin mà API ECDH trả về tại TB1, chi phí số truy vấn mạng (**A12**) thay đổi đáng kể:

| Loại Oracle | Phản hồi quan sát được từ server | Cách suy ra $k_i = d \bmod r_i$ | Số query cần thiết |
|---|---|---|---|
| **O1 — Value / Hash / MAC Oracle** | Trả trực tiếp $S_i = (x_S, y_S)$ hoặc giá trị xác định bởi $S_i$ (vd `handshake_mac` / `session_key_sha256_prefix` trong `system-demos/ecdh-api/app.py`, ciphertext) | So khớp **offline**: giải BSGS trên $(P_i, S_i)$ trong $O(\sqrt{r_i})$, hoặc băm thử $j = 0 \dots r_i - 1$ điểm $[j]P_i$ để khớp MAC trong $O(r_i)$ offline | **$\approx k$ query** (đúng 1 query cho mỗi $r_i$) |
| **O2 — Accept / Reject Oracle** | Chỉ trả về 1 bit đúng/sai (MAC hợp lệ hay không, lỗi giải mã khác nhau hay giống nhau) | Kẻ tấn công phải tự sinh MAC/ciphertext thử cho từng giả thuyết $j \in [0, r_i)$ và gửi lên API kiểm tra **online** | **Trung bình $\approx \tfrac{1}{2}\sum r_i$**, xấu nhất $\sum r_i$ query |

### Bước 3 — Giải ECDLP trong nhóm con bậc $r_i$ (`validation/subgroup_ecdlp.py`)

Vì $\operatorname{ord}_{E'_i}(P_i) = r_i$, với mọi khóa bí mật $d \in \mathbb{Z}$ ta luôn có $[r_i]P_i = \mathcal{O}$ nên:

$$S_i = [d]P_i = [q_i r_i + k_i]P_i = [k_i]P_i \quad \text{với } k_i = d \bmod r_i \in [0, r_i)$$

Hàm `solve_small_subgroup_ecdlp(P_i, R_i, r_i)` trong [subgroup_ecdlp.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/validation/subgroup_ecdlp.py#L111-L152) sử dụng thuật toán **Baby-Step Giant-Step (BSGS) tổng quát** (`m = isqrt(r_i) + 1`, không đòi hỏi $r_i$ nguyên tố), tìm đúng $k_i$ trong $O(\sqrt{r_i})$ phép cộng điểm trên $E'_i$ và kiểm chứng lại `[k_i] * P_i == R_i`.

Hai chỉ số lượng hóa mức độ sụp đổ theo `docs/experimental_design.md` §D.8:

$$\text{bits\_leaked} = \sum_{i=1}^{k} \log_2 r_i, \qquad \text{candidate\_space\_bits\_after} = \max\!\left(0,\; \log_2 n - \sum_{i=1}^{k} \log_2 r_i\right)$$

### Bước 4 — Ghép CRT & Hoàn tất không gian ứng viên (`validation/crt_solver.py`)

Sau khi có hệ đồng dư $d \equiv k_i \pmod{r_i}$ ($i = 1 \dots k$):

1. **Khi các $r_i$ đôi một nguyên tố cùng nhau:** Dùng Định lý Thặng dư Trung Hoa chuẩn (`curves.ecc.CRT`): đặt $M = \prod_{i=1}^k r_i$, $M_i = M / r_i$, $y_i = M_i^{-1} \bmod r_i$, khi đó:
   $$d_{\text{CRT}} \equiv \sum_{i=1}^{k} k_i \, M_i \, y_i \pmod{M}$$
2. **Trường hợp tổng quát (`generalized_crt` trong [crt_solver.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/validation/crt_solver.py#L16-L38)):** Xử lý được cả khi $\gcd(r_i, r_j) > 1$ (ví dụ dùng điểm hợp số trên đường cong giả). Thuật toán gộp từng cặp $(d \bmod m)$ và $(d_i \bmod r_i)$ bằng $g = \gcd(m, r_i)$:
   - Kiểm tra điều kiện tương thích $(d_i - d) \equiv 0 \pmod{g}$ (nếu không thỏa, dữ liệu oracle bị nhiễu/mâu thuẫn).
   - Cập nhật $d \leftarrow d + m \cdot \left(\frac{d_i - d}{g} \cdot \left(\frac{m}{g}\right)^{-1} \bmod \frac{r_i}{g}\right)$ modulo $M_{\text{new}} = \frac{m \cdot r_i}{g}$.
3. **Khi $M \ge n$:** Do $d \in [1, n - 1]$, nghiệm $d = d_{\text{CRT}} \bmod n$ được xác định duy nhất.
4. **Khi $M < n$ (`complete_partial_secret_bsgs` trong [crt_solver.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/validation/crt_solver.py#L70-L108)):** Viết $d = d_0 + t \cdot M$ với $d_0 = d_{\text{CRT}}$ và $0 \le t \le \lfloor n / M \rfloor$, biến đổi phương trình khóa công khai:
   $$Q_{\text{pub}} - [d_0]G = [t]\bigl([M]G\bigr)$$
   và giải tìm $t$ bằng BSGS với chi phí $O(\sqrt{n / M})$.
5. **Xác nhận bắt buộc:** Luôn kiểm chứng $[d_{\text{rec}}]G = Q_{\text{pub}}$ trước khi kết luận khôi phục thành công.

---

## 4. Ví dụ số thực tế (đã chạy kiểm chứng trên `crv-00000001` từ `data/D1_curves.csv`)

Lấy đường cong bậc nguyên tố `crv-00000001` từ `data/D1_curves.csv`:
- **Tham số đường cong thật $E_{a,b}$:** $p = 49009$, $a = 29891$, $b = 39617$, điểm sinh $G = (1747, 21243)$ có bậc nguyên tố $n = 49037$ ($h = 1$ — **miễn nhiễm Pohlig–Hellman và không có điểm bậc nhỏ trên $E$**).
- **Khóa bí mật demo & khóa công khai:** $d = 12347$, $Q_{\text{pub}} = [12347]G = (1440, 22854)$.

Chạy `find_invalid_curve_points(49009, 29891, 39617, 49037, max_subgroup_prime=60, min_subgroup_prime=3, seed=2026)` thu được 6 điểm invalid-curve (tất cả đều có `is_on_curve(x, y) == False` trên $E$ gốc) thuộc 3 đường cong giả $b' \in \{14634, 38439, 7807\}$:

| $i$ | $b'_i$ (trên $E'_i$) | $\#E'_i$ | Bậc điểm $r_i$ | Điểm gửi $P_i = (x_i, y_i)$ | `on_E` | Điểm phản hồi $S_i = [d]P_i$ | $k_i = d \bmod r_i$ |
|---:|---:|---:|---:|---|:-:|---|---:|
| 1 | `14634` | `48840` | `3` | `(47173, 41855)` | `False` | `(47173, 7154)` | `2` |
| 2 | `14634` | `48840` | `5` | `(1759, 29495)` | `False` | `(3610, 37451)` | `2` |
| 3 | `38439` | `49350` | `7` | `(25916, 5164)` | `False` | `(25916, 43845)` | `6` |
| 4 | `7807` | `48862` | `11` | `(14698, 39564)` | `False` | `(19805, 17750)` | `5` |
| 5 | `14634` | `48840` | `37` | `(21885, 47456)` | `False` | `(37861, 19673)` | `26` |
| 6 | `38439` | `49350` | `47` | `(29976, 16260)` | `False` | `(25590, 29502)` | `33` |

**Ghép CRT & kiểm tra lại:**
- Tích moduli: $M = 3 \times 5 \times 7 \times 11 \times 37 \times 47 = 2{,}008{,}545 \ge n = 49{,}037$.
- `generalized_crt([2, 2, 6, 5, 26, 33], [3, 5, 7, 11, 37, 47])` cho kết quả $d_{\text{rec}} = 12347$.
- Khi chỉ dùng tọa độ $x(S_i)$ (chỉ xác định được $\pm k_i \bmod r_i$, với các đại diện nhỏ nhất $\min(k_i, r_i - k_i) = [1, 2, 1, 5, 11, 14]$), hàm `resolve_signed_crt_candidates()` thử các tổ hợp dấu và cũng khôi phục chính xác $d_{\text{rec}} = 12347$ với `[12347] * G == (1440, 22854) == Q_pub`.

Đoạn mã tái lập trực tiếp bằng các module của dự án:

```python
from curves.ecc import ECC, Point
from curves.toy_curve_gen import load_csv
from signatures.base_signer import curve_from_d1_record
from validation.gen_invalid_curves import find_invalid_curve_points
from validation.subgroup_ecdlp import solve_small_subgroup_ecdlp
from validation.crt_solver import generalized_crt

rows = load_csv("data/D1_curves.csv")
r0 = next(r for r in rows if r["category"] == "safe_prime_order" and int(r["p_bits"]) <= 16)
c = curve_from_d1_record(r0)
E = ECC(c.a, c.b, c.p)
G = Point(E, c.G[0], c.G[1])

d_demo = 12347
Q = d_demo * G
pts = find_invalid_curve_points(c.p, c.a, c.b, c.n, max_subgroup_prime=60, min_subgroup_prime=3, seed=2026)

rems, mods = [], []
for row in pts:
    Ep = ECC(c.a, row["curve_b_prime"], c.p)
    Pi_ep = Point(Ep, row["point_x"], row["point_y"])
    # Phép nhân vô hướng trên E vẫn cho ra đúng điểm trên Ep do bỏ qua b
    Si_e = d_demo * Point(E, row["point_x"], row["point_y"])
    ki = solve_small_subgroup_ecdlp(Pi_ep, Point(Ep, Si_e.x, Si_e.y), row["subgroup_order_r"])
    rems.append(ki)
    mods.append(row["subgroup_order_r"])

d_rec, M = generalized_crt(rems, mods)
assert M >= c.n and d_rec == d_demo and (d_rec * G) == Q
```

---

## 5. Small-Subgroup Confinement ($h > 1$) & So sánh các biến thể tấn công ECDH

Khi đường cong gốc $E(\mathbb{F}_p)$ có cofactor $h = \#E / n > 1$ (nhóm `cofactor_gt1` trong `data/D1_curves.csv`), ngay trên chính đường cong hợp lệ $E$ đã tồn tại các điểm có bậc nhỏ $r \mid h$ (gọi là lớp **`small_subgroup`**, [gen_invalid_curves.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/validation/gen_invalid_curves.py#L224-L235)):

- **Lý do `v1_oncurve` thất bại trước Small-Subgroup:** Nếu dịch vụ chỉ kiểm tra `is_on_curve(x, y)` (validator `v1_oncurve`) mà quên kiểm tra `[n]P == O`, điểm $P_{\text{sub}} \in E$ bậc $r \mid h$ vẫn vượt qua bước kiểm tra tọa độ trên đường cong. Khi server tính $S = [d]P_{\text{sub}}$, kẻ tấn công thu được $d \bmod r$ ngay cả khi không gửi điểm từ đường cong giả.
- **Lớp điểm `on_curve_not_in_G` (Lim–Lee style):** Nếu kẻ tấn công gửi $P = G + P_{\text{sub}} \in E$, điểm này vẫn nằm trên đường cong thật và có bậc $r \cdot n$ lớn, nhưng khác với $\langle G \rangle$. Nếu dùng khóa công khai này cùng oracle, kết quả $[d]P = [d]G + [d \bmod r]P_{\text{sub}}$ vẫn làm rò rỉ thành phần $d \bmod r$ khi thiếu subgroup check. Tuy nhiên, riêng lượng rò rỉ tối đa từ small-subgroup trên $E$ bị chặn bởi $h$; để lộ toàn bộ $d$ khi $h$ nhỏ (chẳng hạn $h=2$ hay $h=8$), kẻ tấn công vẫn cần kết hợp invalid-curve (nếu thiếu on-curve) hoặc thu hẹp không gian tìm kiếm.

Bảng đối chiếu 3 lớp tấn công vào khóa công khai ECDH:

| Biến thể tấn công | Bề mặt bị vượt qua (TB2) | Điều kiện đường cong | Khối lượng thông tin rò rỉ | Biện pháp chặn triệt để |
|---|---|---|---|---|
| **Invalid-Curve (Weierstrass)** | Thiếu check `is_on_curve` | Đường cong Short Weierstrass bất kỳ | Toàn bộ $d$ (lần lượt từng mảnh $d \bmod r_i$ qua nhiều $E'_i$) | Check `0 <= x, y < p` và `y² ≡ x³ + ax + b (mod p)` |
| **Small-Subgroup Confinement** | Có `is_on_curve`, thiếu subgroup check `[n]P = O` | $h = \#E / n > 1$ | Lộ $d \bmod r$ với $r \mid h$ (tối đa $\log_2 h$ bit nếu chỉ dùng 1 đường cong $E$) | Check `[n]P == O` hoặc dùng **Cofactor Clearing** (`[h]P`) |
| **Twist Attack (x-only Montgomery)** | Chỉ truyền tọa độ $x$ ($u$), ladder không phụ thuộc $y$ ($v$) | Đường cong có quadratic twist yếu ($h_{\text{twist}}$ hoặc $\#E_{\text{twist}}$ có ước nhỏ) | Lộ $d \bmod r_{\text{twist}}$ qua đường cong twist | Chọn đường cong **twist-secure** (X25519: $\ell_2$ nguyên tố 253-bit) + clamping + check all-zero |

---

## 6. Các ca biên bắt buộc xử lý trong triển khai

Dựa trên kinh nghiệm triển khai trong [crt_solver.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/validation/crt_solver.py), [gen_invalid_curves.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/validation/gen_invalid_curves.py) và `system-demos/ecdh-api/`:

### 6.1 Mơ hồ dấu $\pm k_i \bmod r_i$ khi oracle chỉ tiết lộ $x(S_i)$

Nhiều API ECDH (bao gồm cả cấu hình chỉ băm $x(S)$ hoặc giao thức dùng KDF chỉ lấy hoành độ $x$) làm cho $S_i = [k_i]P_i$ và $-S_i = [r_i - k_i]P_i$ cho **cùng giá trị hoành độ $x$** và cùng phản hồi oracle. Khi đó với mỗi modulo $r_i > 2$, kẻ tấn công chỉ xác định được cặp $\{k_i, -k_i \bmod r_i\}$ (hai khả năng dấu).

- **Xử lý (`resolve_signed_crt_candidates` trong [crt_solver.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/validation/crt_solver.py#L111-L142)):** Nếu dùng $k$ đường cong giả, có tối đa $2^k$ tổ hợp dấu. Thuật toán duyệt `product(*sign_choices)`, ghép `generalized_crt`, gọi `complete_partial_secret_bsgs` (nếu $M < n$) và **chốt nghiệm bằng kiểm tra độc lập `[d]G == Q_pub`**.

### 6.2 Các $r_i$ không nguyên tố cùng nhau hoặc phản hồi mâu thuẫn

Nếu danh sách modulo $r_i$ chứa ước chung $g = \gcd(m, r_i) > 1$:
- Dùng `curves.ecc.CRT` chuẩn sẽ trả về sai nghiệm vì giả định $\gcd(r_i, r_j) = 1$.
- Phải dùng `generalized_crt()` để kiểm tra $(d_i - d) \bmod g == 0$: nếu mâu thuẫn chứng tỏ có lỗi oracle hoặc lỗi gán bậc $r_i$; thuật toán ném `ValueError` thay vì trả về `d` sai.

### 6.3 Điểm vô cực $S_i = \mathcal{O}$ khi $r_i \mid d$

Nếu khóa bí mật $d$ chia hết cho $r_i$, phép nhân tại server cho ra $S_i = [d]P_i = \mathcal{O}$ (`shared_point.is_infinity = True`, `sx = None, sy = None`).
- Về mặt toán học đây không phải lỗi mà chính là đồng dư **$k_i = d \bmod r_i = 0$** (`_bsgs_in_subgroup` xử lý ngay ở dòng 99–100: `if target.is_infinity: return 0`).
- Ở phía server (`app.py` dòng 127–129), khi `S.is_infinity` thì `session_key` phải được dẫn xuất rõ ràng (ví dụ hash nhãn `"INFINITY"`) thay vì truy cập thuộc tính `None` của `S.x, S.y`.

### 6.4 Đường cong suy biến và điểm chưa xác minh bậc chính xác

- Phải luôn kiểm tra `E_prime.is_nonsingular()` ($\Delta' \not\equiv 0 \pmod p$): đường cong có $\Delta' \equiv 0$ có cấu trúc kỳ dị (cusp/node), luật cộng affine thông thường không còn tạo thành nhóm elliptic.
- Không được tin mặc định rằng $P_i = \lfloor N'_i / r_i \rfloor Q$ chắc chắn có bậc $r_i$ (chẳng hạn nếu $\lfloor N'_i / r_i \rfloor Q = \mathcal{O}$ hoặc $r_i$ là hợp số dẫn tới bậc thật là ước của $r_i$): bắt buộc kiểm tra lại `[r_i] * P_i == O` và `[(r_i // q)] * P_i != O` cho mọi ước nguyên tố $q \mid r_i$.

### 6.5 Ràng buộc an toàn lab (`AGENTS.md` §1.5)

- Toàn bộ harness tấn công ECDH chỉ được chạy trên **loopback HTTP** (`127.0.0.1`, `localhost`, `::1`) và **chặn tuyệt đối các đường cong chuẩn OpenSSL** (`assert not curve.uses_openssl`).
- Trần kích thước bậc nhóm cho phép tấn công là `<= 48` bit với Track D baseline và `<= 64` bit riêng cho fixture `DEMO64` trong `system-demos/ecdh-api/`. Không lưu `secret_d` hay `d_recovered` vào bất kỳ file evidence JSON/CSV nào trên đĩa.

---

## 7. Phòng thủ: NIST SP 800-56A Rev. 3, Ma trận Ablation D4 & Ngoại lệ X25519 (RFC 7748)

### 7.1 Quy trình xác thực khóa công khai 4 bước (SP 800-56A Rev. 3)

Hàm `validate_public_key` ([ecc.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/curves/ecc.py#L526-L544)), lớp `StrictValidator` ([strict_validator.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/validation/strict_validator.py#L61-L101)) và hàm vá `validate_public_point` trong [patched_app.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/system-demos/ecdh-api/patched_app.py#L52-L69) triển khai đầy đủ 4 bước kiểm tra tại **TB2**:

1. **Từ chối điểm vô cực:** $P \neq \mathcal{O}$.
2. **Kiểm tra miền tọa độ:** $0 \le x < p$ và $0 \le y < p$ (chống nhập tọa độ chưa rút gọn mod $p$ hoặc số âm).
3. **Kiểm tra phương trình đường cong (`on-curve check`):** $y^2 \equiv x^3 + ax + b \pmod{p}$. **Chặn hoàn toàn Invalid-Curve (`wrong_curve`) và `twist_point`.**
4. **Kiểm tra thành viên nhóm con (`subgroup check` hoặc `cofactor clearing`):**
   - Kiểm tra $[n]P = \mathcal{O}$ (chỉ chấp nhận điểm có bậc chia hết $n$, loại `small_subgroup` và `on_curve_not_in_G`).
   - *Lưu ý tối ưu cho $h = 1$ (như NIST P-256):* Do $\#E = n$ nguyên tố, mọi điểm hữu hạn thỏa Bước 1–3 tự động thuộc $\langle G \rangle$ (Bước 3 kéo theo Bước 4), nên không tốn thêm chi phí một phép nhân vô hướng $[n]P$.
   - *Lưu ý cho $h > 1$:* Khi không kiểm tra $[n]P = \mathcal{O}$, SP 800-56A Rev. 3 cho phép dùng **ECC Cofactor Diffie–Hellman** (`cofactor_clearing(P, h) = [h]P` trong [ecc.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/curves/ecc.py#L547-L549)) trước khi nhân với $d$ (và từ chối nếu $[h]P = \mathcal{O}$).

### 7.2 Phản hồi đồng nhất & Giới hạn tần suất (HD4 — TB1 + TB2)

Theo giả thuyết **HD4** (`docs/experimental_design.md` §D.1): kiểm tra điểm hợp lệ vẫn có thể để lộ thông tin nếu thông báo lỗi khác nhau hoặc thời gian xử lý khác nhau giữa điểm ngoài curve và điểm ngoài subgroup (`UniformResponseValidator` trong [strict_validator.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/validation/strict_validator.py#L104-L129)):
- Trả về **một mã lỗi và chuỗi phản hồi đồng nhất** (`invalid_public_key`) cho mọi trường hợp từ chối tại TB2 (không tiết lộ điểm trượt ở bước on-curve hay bước subgroup).
- Áp dụng **rate limiting** tại TB1 để ngăn kẻ tấn công gửi hàng trăm/hàng nghìn query như trong kịch bản oracle O2.

### 7.3 Ma trận kiểm định `expected_result_matrix` (Ablation 4 validator × 7 lớp điểm D4)

Trích chính xác từ [schema_definition.json](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/data/schema_definition.json#L787-L808):

| Lớp điểm (`point_class`) | `v0_none` | `v1_oncurve` | `v2_oncurve_subgroup` | `v2_uniform_response` |
|---|:-:|:-:|:-:|:-:|
| `valid` | `accept` | `accept` | `accept` | `accept` |
| `infinity` | `accept` (**lỗ hổng**) | `reject` | `reject` | `reject` |
| `out_of_range` | `accept` (**lỗ hổng**) | `reject` | `reject` | `reject` |
| `wrong_curve` | `accept` (**lỗ hổng**) | `reject` | `reject` | `reject` |
| `small_subgroup` | `accept` (**lỗ hổng**) | `accept` (**lỗ hổng khi $h>1$**) | `reject` | `reject` |
| `on_curve_not_in_G` | `accept` (**lỗ hổng**) | `accept` (**lỗ hổng khi $h>1$**) | `reject` | `reject` |
| `twist_point` | `accept` (**lỗ hổng**) | `reject` | `reject` | `reject` |

### 7.4 Ngoại lệ thiết kế: X25519 (Montgomery x-only, RFC 7748)

Khác với đường cong Weierstrass, **X25519** ($v^2 = u^3 + 486662 u^2 + u \pmod{2^{255}-19}$, $h=8$) **không** yêu cầu kiểm tra `is_on_curve` cổ điển (vì không có $y$, và một số tọa độ $u$ thuộc quadratic twist là hợp lệ theo đặc tả). Thay vào đó, X25519 chống Invalid-Curve và Small-Subgroup bằng 3 cơ chế kết hợp (đã đối chứng trong [negative_controls.md](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/docs/negative_controls.md) §5.2):
1. **Twist-secure:** Cả $\#E = 8\ell_1$ lẫn bậc đường cong twist $\#E_{\text{twist}} = 4\ell_2$ đều có thừa số nguyên tố 253-bit ($\ell_1, \ell_2$ đều nguyên tố), khiến việc ép khóa công khai sang twist không lộ nhóm con nhỏ.
2. **Clamping scalar ($8 \mid k$):** Xóa 3 bit thấp nhất của khóa bí mật $k$, tự động nhân với cofactor $8$ để triệt tiêu toàn bộ 8 điểm bậc nhỏ $\{1, 2, 4, 8\}$ thành giá trị toàn byte `0`.
3. **Kiểm tra all-zero shared secret (RFC 7748 §6.1):** Bắt buộc loại bỏ kết quả 32 byte toàn `0` (thư viện `cryptography` tự động ném `ValueError`). Ứng dụng tự cài đặt ladder thô mà quên kiểm tra all-zero sẽ để kẻ tấn công ép session key về hằng số biết trước.

### 7.5 Ephemeral ECDH (ECDHE) & Rủi ro tồn dư (Residual Risks)

- **Dùng Ephemeral ECDH (ECDHE) kết hợp xác thực bằng chữ ký:** Nếu mỗi phiên handshake tạo mới hoàn toàn cặp khóa tạm $(d_{\text{eph}}, Q_{\text{eph}})$ và ký xác nhận bằng khóa ECDSA/EdDSA, ngay cả khi có điểm xấu thì thông tin rò rỉ trong 1 phiên cũng không ghép CRT sang phiên khác được (**Forward Secrecy**).
- **Rủi ro tồn dư cần ghi nhận theo `docs/experimental_design.md` §1.4:**
  1. **TB6 (Side-channel & Fault Attacks):** Kiểm tra điểm đầu vào hợp lệ tại TB2 **không** thay thế yêu cầu *constant-time scalar multiplication* (chống timing/cache/EM side-channel và fault injection trong bước tính $[d]P$).
  2. **TB5 (Secure Storage độc lập):** Theo §A.9 của [threat_model.md](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/docs/threat_model.md), vá triệt để TB2 vẫn hoàn toàn vô nghĩa nếu khóa tĩnh `d_dh` bị lưu plaintext trên đĩa.
  3. **Thông báo lỗi đồng nhất & Rate-limit:** Nếu bỏ qua `v2_uniform_response` hoặc thiếu rate limit ở TB1, độ trễ xử lý từ chối khác nhau vẫn có thể biến thành kênh oracle phụ.

---

## 8. Pseudocode triển khai & Ánh xạ tới mã nguồn dự án

### 8.1 Pseudocode quy trình tấn công (`validation/gen_invalid_curves.py` + `subgroup_ecdlp.py` + `crt_solver.py`)

```text
HÀM tan_cong_invalid_curve(E_goc, G, n, Q_pub, oracle, seed, max_r):
    # 0. Guardrail an toàn lab: cấm đường cong chuẩn OpenSSL và vượt trần toy
    KHẲNG_ĐỊNH KHÔNG E_goc.uses_openssl VÀ n.bit_length() <= 64

    # 1. Sinh và tự xác minh điểm bậc nhỏ trên các đường cong giả E'(a, b')
    DS_MAU ← []
    M ← 1
    CHO MỖI b' ≠ E_goc.b (duyệt tất định từ seed):
        E' ← ECC(E_goc.a, b', E_goc.p)
        NẾU KHÔNG E'.is_nonsingular(): TIẾP TỤC
        N' ← đếm_điểm(E')
        CHO MỖI ước nguyên tố r_i của N' trong [3, max_r] chưa dùng:
            Q_rand ← điểm ngẫu nhiên trên E' (từ seed)
            P_i ← [(N' // r_i)] * Q_rand
            NẾU P_i == O HOẶC E_goc.is_on_curve(P_i.x, P_i.y): TIẾP TỤC
            # Tự xác minh bậc thật của P_i trước khi gửi
            NẾU [r_i] * P_i != O HOẶC TỒN_TẠI q | r_i mà [(r_i // q)] * P_i == O: TIẾP TỤC

            # 2. Gửi P_i qua Oracle để nhận S_i (O1) hoặc thử j ∈ [0, r_i) (O2)
            S_i ← oracle.exchange(P_i.x, P_i.y)

            # 3. Giải ECDLP trên nhóm con bậc r_i (BSGS tổng quát)
            k_i ← solve_small_subgroup_ecdlp(P_i, S_i, r_i)
            THÊM (k_i, r_i) VÀO DS_MAU
            M ← lcm(M, r_i)
            NẾU M >= n: DỪNG

    # 4. Ghép CRT (hỗ trợ cả trường hợp x-only ±k_i và trường hợp M < n)
    NẾU chỉ quan sát được x(S_i):
        d_rec ← resolve_signed_crt_candidates([k_i], [r_i], Q_pub, G, n)
    NGƯỢC LẠI:
        d_mod_M, M ← generalized_crt([k_i], [r_i])
        d_rec ← complete_partial_secret_bsgs(d_mod_M, M, Q_pub, G, n)

    KHẲNG_ĐỊNH d_rec != None VÀ [d_rec] * G == Q_pub
    TRẢ VỀ d_rec
```

### 8.2 Pseudocode bản vá Strict Validator (`validation/strict_validator.py` & `patched_app.py`)

```text
HÀM validate_public_point(curve, n, x, y):
    NẾU P là điểm vô cực O:
        TRẢ VỀ TỪ_CHỐI("invalid_public_key")
    NẾU KHÔNG (0 <= x < curve.p VÀ 0 <= y < curve.p):
        TRẢ VỀ TỪ_CHỐI("invalid_public_key")
    NẾU KHÔNG curve.is_on_curve(x, y):            # Chặn Invalid-Curve (TB2/TB3)
        TRẢ VỀ TỪ_CHỐI("invalid_public_key")
    P ← Point(curve, x, y)
    NẾU ([n] * P) != O:                           # Chặn Small-Subgroup khi h > 1
        TRẢ VỀ TỪ_CHỐI("invalid_public_key")
    TRẢ VỀ CHẤP_NHẬN(P)
```

### 8.3 Bảng ánh xạ lý thuyết → mã nguồn dự án

| Phần lý thuyết | File / Module trong dự án | Vai trò cụ thể |
|---|---|---|
| Số học không phụ thuộc $b$ (§2) | [ecc.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/curves/ecc.py) & [app.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/system-demos/ecdh-api/app.py) | `Point.__add__` / `JacobianPoint` không dùng `b`; `VulnerableECDHService.exchange()` bỏ qua `is_on_curve` |
| Chọn $E'_i$, tự xác minh $P_i$, sinh D4 (§3.1, §7.3) | [gen_invalid_curves.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/validation/gen_invalid_curves.py) | `find_invalid_curve_points()`, `build_d4_validation_rows()`, `_find_twist_xy()` |
| Giải ECDLP nhóm con bậc $r_i$ (§3.3) | [subgroup_ecdlp.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/validation/subgroup_ecdlp.py) | `solve_small_subgroup_ecdlp()`, `batch_solve_subgroups()` |
| Ghép CRT tổng quát, dấu `±`, BSGS nốt (§3.4, §6) | [crt_solver.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/validation/crt_solver.py) | `generalized_crt()`, `resolve_signed_crt_candidates()`, `complete_partial_secret_bsgs()` |
| Phòng thủ SP 800-56A & phản hồi đồng nhất (§7.1–7.3) | [strict_validator.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/validation/strict_validator.py) & [patched_app.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/system-demos/ecdh-api/patched_app.py) | `StrictValidator`, `UniformResponseValidator`, `validate_public_point()` |
| Đối chứng âm P-256 & X25519 (§7.4) | [negative_control_test.ipynb](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/scripts/negative_control_test.ipynb) & [negative_controls.md](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/docs/negative_controls.md) | Chặn 100% invalid-curve P-256; X25519 clamping + twist 253-bit + chặn 8/8 all-zero |

---

## 9. Bối cảnh thực tế (CVE tầng L2) & Tài liệu tham khảo

Các sự cố thực tế dưới đây minh họa trực tiếp hậu quả khi triển khai thiếu kiểm tra TB2 trên các thư viện mật mã phổ biến (nguồn tổng hợp từ [threat_model.md](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/docs/threat_model.md) §B.4 và [references.md](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/docs/references.md) §VII):

| Mã CVE | Thư viện / Hệ thống | Tiền điều kiện lỗ hổng (theo guideline `[G]`/`[K]`) | Biện pháp khắc phục chuẩn |
|---|---|---|---|
| **CVE-2015-7940** | Bouncy Castle | ECDH thiếu kiểm tra điểm công khai thuộc đường cong (`is_on_curve`) | Bật validation on-curve + subgroup check |
| **CVE-2016-9121** | `go-jose` (JWE ECDH-ES) | Thiếu kiểm tra điểm peer thuộc cùng đường cong trong JWE ECDH-ES | Kiểm tra cùng curve & thuộc đường cong trước ECDH |
| **CVE-2019-9155** | OpenPGP.js | Phản hồi giải mã khác biệt tạo oracle kết hợp với điểm công khai không kiểm tra chặt | Validate khóa công khai + thông báo lỗi đồng nhất |
| **CVE-2026-26007** | `pyca/cryptography` *(đã vá ở 46.0.5 `[G]`)* | Đường cong nhị phân SECT có cofactor $h > 1$ thiếu prime-order subgroup check | Nâng cấp bản vá và bật subgroup validation |

*(Ghi chú provenance: Các dòng CVE trên kế thừa từ bảng theo dõi `[G]`/`[K]` trong `docs/threat_model.md` §B.4 và `docs/references.md` §VII; việc rà soát chi tiết phiên bản `affected/fixed` thuộc corpus D7 theo kế hoạch kiểm chứng của nhóm.)*

### Tài liệu tham khảo
1. **NIST SP 800-56A Rev. 3** (04/2018) — *Recommendation for Pair-Wise Key-Establishment Schemes Using Discrete Logarithm Cryptography* (Mục Partial & Full Public-Key Validation, Cofactor ECDH). https://csrc.nist.gov/pubs/sp/800/56/a/r3/final
2. **NIST SP 800-186** (02/2023) — *Recommendations for Discrete Logarithm-Based Cryptography: Elliptic Curve Domain Parameters*. https://doi.org/10.6028/NIST.SP.800-186
3. **RFC 7748** (01/2016) — *Elliptic Curves for Security* (X25519, clamping, twist security, all-zero shared secret check §6.1). https://www.rfc-editor.org/rfc/rfc7748
4. **I. Biehl, B. Meyer, V. Müller** (2000) — *Differential Fault Attacks on Elliptic Curve Cryptosystems* (CRYPTO 2000; nền tảng nguyên lý tính $[d]P'$ độc lập tham số $b$).
5. **C. H. Lim, P. J. Lee** (1997) — *A Key Recovery Attack on Discrete Log-based Schemes Using a Prime Order Subgroup* (CRYPTO '97; Small-Subgroup Confinement).
6. **Tài liệu nội bộ dự án:** [threat_model.md](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/docs/threat_model.md), [experimental_design.md](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/docs/experimental_design.md), [math_notes.md](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/curves/math_notes.md), [negative_controls.md](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/docs/negative_controls.md).
