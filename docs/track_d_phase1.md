# T8 — Báo cáo Lý thuyết Invalid-Curve & Kiểm thử Validation (Track D — Phase 1)

> **Phạm vi:** Phân tích lý thuyết và kiểm thử mô hình ECDH toy/lab trong tầm kiểm soát của dự án. Báo cáo này khẳng định lỗ hổng Invalid-Curve / Small-Subgroup thuộc **lỗi validation tại ranh giới tin cậy TB2 (tầng sụp đổ L2)**, không phải điểm yếu toán học của các đường cong chuẩn (tầng L1).
>
> **Cơ sở bằng chứng:** Tài liệu lý thuyết, mã nguồn, schema và CSV hiện có trong repository cùng output đã lưu trong các notebook; các notebook không được chạy lại trong lần viết báo cáo này.

---

## 1. Tóm tắt

Track D Phase 1 (T8) xây dựng cơ sở toán học, quy trình sinh điểm kiểm thử có tự xác minh bậc, ma trận ablation 4 mức validator trên 7 lớp điểm (`D4`), kiểm thử khai thác và vá lỗi trên mô hình ECDH đơn giản, cùng đối chứng âm trên hai đường cong chuẩn NIST P-256 và X25519.

Kết quả đã ghi nhận trong repository:

- **Lý thuyết & số học Weierstrass ([invalid_curve_theory.md](../validation/invalid_curve_theory.md)):** Chứng minh công thức cộng và nhân đôi điểm trên đường cong Short Weierstrass (cả tọa độ Affine `Point.__add__` lẫn Jacobian `JacobianPoint` trong [ecc.py](../curves/ecc.py)) hoàn toàn không chứa tham số $b$. Khi server bỏ qua kiểm tra `is_on_curve`, điểm gửi lên từ đường cong giả $E'_{a,b'}$ giữ nguyên bất biến nhóm trên $E'_{a,b'}$, làm sụp đổ work factor từ $O(\sqrt{n})$ xuống $\sum O(\sqrt{r_i}) + O(\text{CRT})$.
- **Kiểm thử ECDH đơn giản ([test_invalid_math.ipynb](../validation/test_invalid_math.ipynb)):**
  - *Small-Subgroup ($h = 3$, `#E = 106581 = 35527 × 3`):* `v0_none` và `v1_oncurve` đều rò rỉ $k = 2 \equiv d \pmod 3$; `v2_oncurve_subgroup` từ chối (`not_in_subgroup`) và `cofactor_clearing` triệt tiêu điểm về $\mathcal{O}$ (`0` bit rò rỉ).
  - *Ma trận 7 lớp điểm × 4 validator:* `28/28` ô khớp `expected_result_matrix`; `v2_uniform_response` trả về mã lỗi đồng nhất `invalid_public_key`.
  - *Invalid-Curve hoàn chỉnh trên đường cong bậc nguyên tố ($p = 38083, n = 38053, h = 1$):* Dùng 5 điểm trên các đường cong giả ($r_i \in \{3, 5, 7, 37, 59\}$, tích $M = 229{,}215 \ge n$) khôi phục chính xác `d_recovered == 27305 == victim.d`, xác minh độc lập `[27305]*G == Q`. Trong *identical re-test*, bản vá `v1` và `v2_uniform_response` từ chối `5/5` điểm invalid (`bits_leaked = 0`).
- **Tập dữ liệu D4 ([invalid_points_corpus.ipynb](../validation/invalid_points_corpus.ipynb) & [D4_validation.csv](../data/D4_validation.csv)):** Gồm **90 điểm duy nhất** trên **7 lớp** (`valid`: 27, `infinity`: 9, `out_of_range`: 18, `wrong_curve`: 17, `twist_point`: 9, `small_subgroup`: 5, `on_curve_not_in_G`: 5) đánh giá qua 4 validator tạo thành **360 dòng** (`run-d4-v1`), đạt `100%` `match=true` và vượt qua toàn bộ ràng buộc schema (`GEN-01`, `GEN-02`, `D4-01..D4-06`).
- **Đối chứng âm chuẩn công nghiệp ([negative_controls.md](negative_controls.md)):** `domain_checker.py` kiểm toán NIST P-256 đạt `overall = PASS` (12 `PASS`, 1 `INFO`); `validate_public_key` đồng thuận `100%` với `cryptography` chặn các điểm infinity, out-of-range và invalid-curve trên P-256. Với X25519 (RFC 7748), kiểm chứng xác nhận scalar clamping, $\ell_1$ và $\ell_2$ đều nguyên tố 253-bit (twist-secure), và `8/8` điểm bậc thấp/không chính tắc bị triệt tiêu thành 32 byte `0` (bị `cryptography.exchange()` từ chối).

---

## 2. Mục tiêu, Mô hình đe dọa & Cơ sở Toán học

### 2.1 Phân biệt tầng L1 và tầng L2 (`threat_model.md` §B.2–B.3)

- **Tầng L1 (*Unsafe curve / weak domain parameters* — Track B):** Đường cong hợp lệ $E(\mathbb{F}_p)$ tự thân có tham số yếu (bậc nhóm trơn cho phép Pohlig–Hellman, hoặc bất thường $\#E = p$).
- **Tầng L2 (*Invalid-Curve / Small-Subgroup* — Track D):** Đường cong $E(\mathbb{F}_p)$ mà dịch vụ sử dụng **hoàn toàn mạnh** (bậc nguyên tố lớn $n$, $h = 1$), nhưng dịch vụ bỏ qua hoặc kiểm tra thiếu khóa công khai đối tác tại ranh giới **TB2** (`Parser / validation boundary`) trong **Static ECDH**. Khi đó work factor sụp đổ:

$$W_{\text{ECDLP}} = O(\sqrt{n}) \quad \xrightarrow{\text{Thiếu validation tại TB2 + Oracle tại TB1}} \quad W_{\text{L2}} = \sum_{i=1}^{k} O(\sqrt{r_i}) + O(\text{CRT}) \;\; \bigl(+ O(\sqrt{n/M}) \text{ nếu } M < n\bigr)$$

Ba điều kiện tiên quyết để tấn công Invalid-Curve thành công:
1. **Khóa bí mật tĩnh hoặc tái sử dụng ($d_{\text{dh}}$):** Server dùng cùng $d$ qua nhiều phiên trao đổi khóa để tích lũy các đồng dư $d \bmod r_i$ (ECDHE thuần với khóa tạm hủy sau mỗi phiên sẽ vô hiệu hóa việc tích lũy).
2. **Thiếu kiểm tra điểm công khai (A7) tại TB2:** Server không xác minh $P_{\text{client}} = (x', y')$ nằm trên $E_{a,b}$ và thuộc nhóm con $\langle G \rangle$ trước khi tính $S = [d]P_{\text{client}}$.
3. **Có kênh quan sát phụ thuộc $S$ (A12 — Oracle):** Server trả về giá trị dẫn xuất từ $S$ (giá trị shared secret, MAC, tiền tố hash, hoặc phản hồi lỗi khác biệt).

### 2.2 Giả thuyết thực nghiệm HD1–HD4 (`experimental_design.md` §D.1)

| ID | Giả thuyết | Cơ chế kiểm chứng ở Phase 1 |
|---|---|---|
| **HD1** | Service không validate peer point (`v0_none`) $\Rightarrow$ mỗi điểm bậc nhỏ $r_i$ làm lộ $d \bmod r_i$; CRT ghép được $d$ khi $\prod r_i \ge n$ | Khôi phục thành công `d` trên toy `h=1` trong `test_invalid_math.ipynb` |
| **HD2** | Với $h > 1$, điểm bậc nhỏ **trên đúng curve** cũng lộ $d \bmod (\text{ước của } h)$ nếu thiếu subgroup check | Thử nghiệm `E_cof` (`h=3`) với `v0_none` và `v1_oncurve` |
| **HD3** | On-curve check chặn `wrong_curve`/`twist_point`; subgroup check (hoặc cofactor clearing) chặn `small_subgroup`/`on_curve_not_in_G` khi $h > 1$ | Ma trận 4 validator × 7 lớp điểm trên D4 (360 dòng) |
| **HD4** | Chỉ validation chưa đủ nếu thông báo lỗi khác nhau hoặc thời gian xử lý tạo oracle | Thiết kế `v2_uniform_response` chuẩn hóa nhãn lỗi `invalid_public_key` |

### 2.3 Vì sao số học Short Weierstrass độc lập với $b$

Trên trường nguyên tố $\mathbb{F}_p$ ($p > 3$), đường cong Short Weierstrass có dạng:

$$E_{a,b}(\mathbb{F}_p): \quad y^2 \equiv x^3 + ax + b \pmod{p}, \qquad \Delta_{a,b} = 4a^3 + 27b^2 \not\equiv 0 \pmod{p}$$

Trong các công thức cộng điểm phân biệt ($x_1 \neq x_2$) và nhân đôi điểm ($P_1 = P_2, y_1 \not\equiv 0 \pmod p$) ở tọa độ Affine ([ecc.py](../curves/ecc.py#L330-L348)):

$$\lambda_{\text{add}} \equiv (y_2 - y_1)(x_2 - x_1)^{-1} \pmod p, \qquad \lambda_{\text{dbl}} \equiv (3x_1^2 + a)(2y_1)^{-1} \pmod p$$
$$x_3 \equiv \lambda^2 - x_1 - x_2 \pmod p, \qquad y_3 \equiv \lambda(x_1 - x_3) - y_1 \pmod p$$

Cả `Point.__add__` lẫn tọa độ Jacobian (`JacobianPoint.double` và `JacobianPoint.__add__` trong [ecc.py](../curves/ecc.py#L455-L498) dùng $M = 3X_1^2 + aZ_1^4 \bmod p$) **đều không sử dụng hệ số $b$**. Do đó, mọi cặp tọa độ $(x', y') \in \mathbb{F}_p^2$ mà kẻ tấn công gửi lên đều xác định duy nhất một tham số $b' \equiv (y')^2 - (x')^3 - ax' \pmod p$. Nếu $\Delta_{a,b'} \not\equiv 0 \pmod p$, phép nhân vô hướng $[d]P'$ bảo toàn hoàn toàn bất biến nhóm trên đường cong giả $E'_{a,b'}(\mathbb{F}_p)$. Theo định lý Hasse $\left| \#E'_{a,b'}(\mathbb{F}_p) - (p + 1) \right| \le 2\sqrt{p}$, chỉ cần duyệt một số ít giá trị $b'$ là tìm được nhiều đường cong giả có ước nguyên tố nhỏ $r_i \mid \#E'_i$.

### 2.4 So sánh 3 biến thể tấn công khóa công khai ECDH & 2 loại Oracle

| Biến thể tấn công | Bề mặt bị vượt qua (TB2) | Điều kiện đường cong | Mức độ rò rỉ | Biện pháp chặn triệt để |
|---|---|---|---|---|
| **Invalid-Curve (Weierstrass)** | Thiếu check `is_on_curve` | Short Weierstrass bất kỳ | Toàn bộ $d$ qua nhiều $E'_i$ | Kiểm tra $0 \le x, y < p$ và $y^2 \equiv x^3 + ax + b \pmod p$ |
| **Small-Subgroup Confinement** | Có `is_on_curve`, thiếu check $[n]P = \mathcal{O}$ | $h = \#E / n > 1$ | Lộ $d \bmod r$ với $r \mid h$ | Kiểm tra $[n]P = \mathcal{O}$ hoặc Cofactor Clearing ($[h]P$) |
| **Twist Attack (x-only Montgomery)** | Chỉ truyền $u$, ladder không dùng $v$ | Quadratic twist có ước nhỏ | Lộ $d \bmod r_{\text{twist}}$ | Đường cong twist-secure (X25519) + clamping + check all-zero |

Hai mô hình oracle quyết định chi phí truy vấn mạng (`experimental_design.md` §D.3):
- **O1 — Value / Hash / MAC Oracle:** Trả trực tiếp $S_i$ hoặc giá trị xác định bởi $S_i$; attacker so khớp offline và chỉ cần **$\approx k$ query** (1 query cho mỗi $r_i$).
- **O2 — Accept / Reject Oracle:** Chỉ trả 1 bit đúng/sai; attacker phải thử trực tuyến từng giả thuyết $j \in [0, r_i)$, tốn trung bình **$\approx \frac{1}{2}\sum r_i$ query** (xấu nhất $\sum r_i$).

---

## 3. Triển khai & Hợp đồng dữ liệu (Phase 1)

### 3.1 Các thành phần mã nguồn Phase 1

| Thành phần | Vai trò trong Phase 1 |
|---|---|
| [invalid_curve_theory.md](../validation/invalid_curve_theory.md) | Chứng minh toán học, quy trình 4 bước, 6 ca biên triển khai, đối chiếu SP 800-56A Rev. 3 & RFC 7748. |
| [ecc.py](../curves/ecc.py) | Cài đặt `Point.__add__`, `JacobianPoint` (độc lập $b$), `validate_public_key()` (4 bước SP 800-56A), `cofactor_clearing()`. |
| [gen_invalid_curves.py](../validation/gen_invalid_curves.py) | `find_invalid_curve_points()` sinh điểm tất định từ `seed`, tự xác minh bậc (`[r_i]P_i == O` và `[(r_i//q)]P_i != O` với mọi $q \mid r_i$); `_find_small_order_point()`; `_find_twist_xy()`; `build_d4_validation_rows()`. |
| [strict_validator.py](../validation/strict_validator.py) | Triển khai `v0_none` (`NoValidation`), `v1_oncurve` (`OnCurveValidator`), `v2_oncurve_subgroup` (`StrictValidator`), `v2_uniform_response` (`UniformResponseValidator`) và đối chiếu `expected_result_matrix`. |
| [domain_checker.py](../validation/domain_checker.py) | Bộ kiểm toán 13 điều kiện cho domain parameters (đĩa chuẩn P-256 vs toy curve). |
| [test_invalid_math.ipynb](../validation/test_invalid_math.ipynb) | Kiểm thử tương tác đối chứng dương, small-subgroup ($h=3$), ma trận 28 ô, và tấn công + re-test invalid-curve trên toy $h=1$. |
| [invalid_points_corpus.ipynb](../validation/invalid_points_corpus.ipynb) | Sinh toàn bộ corpus `D4_validation.csv` (90 điểm × 4 validator = 360 dòng) và kiểm chứng schema. |

### 3.2 Hợp đồng dữ liệu (`schema_definition.json` v1.3.0)

- **D1 (`data/D1_curves.csv`):** Gồm 53 đường cong, trong đó 4 đường cong `safe_prime_order` (`crv-00000001..0004`), 5 đường cong `cofactor_gt1` (`crv-0000001b..0023`), và 6 đường cong gắn nhãn `invalid_curve_component` (`crv-0000002e..0033`) cấp fixture cho D4.
- **D4 (`data/D4_validation.csv`):** Ma trận long-format `point_id × validator_version` mang ground truth (`point_class`, `on_curve`, `point_order`, `subgroup_class`), kết quả thực tế/kỳ vọng, `match`, `oracle_type`, `seed` và `git_commit`. Schema kiểm soát các lớp điểm theo `expected_result_matrix`:

| `point_class` | `v0_none` | `v1_oncurve` | `v2_oncurve_subgroup` | `v2_uniform_response` |
|---|:-:|:-:|:-:|:-:|
| `valid` | `accept` | `accept` | `accept` | `accept` |
| `infinity` | `accept` *(lỗi)* | `reject` | `reject` | `reject` |
| `out_of_range` | `accept` *(lỗi)* | `reject` | `reject` | `reject` |
| `wrong_curve` | `accept` *(lỗi)* | `reject` | `reject` | `reject` |
| `twist_point` | `accept` *(lỗi)* | `reject` | `reject` | `reject` |
| `small_subgroup` | `accept` *(lỗi)* | `accept` *(lỗi khi $h>1$)* | `reject` | `reject` |
| `on_curve_not_in_G` | `accept` *(lỗi)* | `accept` *(lỗi khi $h>1$)* | `reject` | `reject` |

### 3.3 Các ca biên bắt buộc xử lý

1. **Mơ hồ dấu $\pm k_i \bmod r_i$:** Khi oracle chỉ tiết lộ hoành độ $x(S_i)$, $S_i$ và $-S_i$ cho cùng phản hồi, khiến mỗi $r_i > 2$ sinh hai khả năng dấu; cần duyệt tổ hợp dấu và chốt nghiệm bằng `[d]G == Q_pub`.
2. **Moduli không nguyên tố cùng nhau hoặc phản hồi mâu thuẫn:** Khi $\gcd(m, r_i) > 1$, phải dùng CRT tổng quát kiểm tra $(d_i - d) \bmod g == 0$ thay vì giả định các $r_i$ đôi một nguyên tố cùng nhau.
3. **Điểm vô cực $S_i = \mathcal{O}$ khi $r_i \mid d$:** Phản hồi $\mathcal{O}$ ứng với đồng dư hợp lệ $k_i = 0 \pmod{r_i}$; dịch vụ và harness phải xử lý `is_infinity` tường minh thay vì truy cập tọa độ `None`.
4. **Đường cong suy biến & xác minh bậc điểm:** Loại bỏ $\Delta' \equiv 0 \pmod p$ và kiểm tra lại `[r_i]P_i == O` cùng `[(r_i//q)]P_i != O` trước khi gửi điểm.
5. **Guardrail an toàn lab (`experimental_design.md` §1.5):** Cấm chạy harness tấn công trên đường cong chuẩn OpenSSL (`uses_openssl`), giới hạn kích thước toy (`<= 48` bit với Track D baseline) và không lưu khóa bí mật vào CSV/JSON.

---

## 4. Kết quả đã lưu

### 4.1 Kiểm thử trên mô hình ECDH đơn giản (`validation/test_invalid_math.ipynb`)

Output đã lưu (commit `4a18948dd07d`, seed `20261210`) ghi nhận 4 nhóm kiểm chứng:

1. **Đối chứng dương Alice & Bob:** Đường cong $E: y^2 = x^3 + 8299x + 52658 \pmod{61559}$, $n = 61519$ (nguyên tố). `SimpleECDHVictim` bật `v2_oncurve_subgroup` tính cùng shared secret `Point(14292, 54319)` cho cả hai bên (`[PASS]`).
2. **Small-Subgroup Confinement ($h > 1$):** Trên `E_cof` có `#E = 106581 = 35527 × 3`, điểm `small_subgroup` $P_r$ bậc `3`:
   - `v0_none`: **rò rỉ** `k = 2 == d mod 3`.
   - `v1_oncurve`: **vẫn bị vượt qua**, rò rỉ `k = 2 == d mod 3`.
   - `v2_oncurve_subgroup`: **từ chối** với lý do `not_in_subgroup`.
   - `cofactor_clearing`: `[3]P_r = Point(Infinity)` (`0` bit rò rỉ).
3. **Ma trận 7 lớp điểm × 4 validator:** Toàn bộ `28/28` ô khớp `expected_result_matrix`; `v2_uniform_response` trả về thông báo đồng nhất `'invalid_public_key'` cho mọi lớp từ chối.
4. **Invalid-Curve trên đường cong bậc nguyên tố ($h = 1$) & Identical Re-test:** Trên $E_{\text{real}}: y^2 = x^3 + 26636x + 13974 \pmod{38083}$, $n = 38053$ (nguyên tố, $h = 1$), thuật toán thu thập 5 điểm invalid-curve:

| $i$ | $b'_i$ | $r_i$ | $k_i = d \bmod r_i$ | $\prod r_i$ |
|---:|---:|---:|---:|---:|
| 1 | `37524` | `3` | `2` | `3` |
| 2 | `20938` | `5` | `0` | `15` |
| 3 | `20938` | `7` | `5` | `105` |
| 4 | `7258` | `37` | `36` | `3885` |
| 5 | `753` | `59` | `47` | `229215` |

- Ghép CRT từ 5 điểm khôi phục chính xác `d_recovered == victim.d` (`27305 == 27305`), thỏa `[27305] * G == Q` (`M = 229215 >= n = 38053`).
- Chạy lại đúng 5 điểm trên bản vá: `v1` chấp nhận `0/5`, `v2_uniform_response` chấp nhận `0/5`, trả mã lỗi đồng nhất `'invalid_public_key'` (`0` bit rò rỉ).

### 4.2 Corpus kiểm thử D4 (`validation/invalid_points_corpus.ipynb` & `data/D4_validation.csv`)

`D4_validation.csv` chứa **90 điểm duy nhất** thuộc **7 lớp** và **360 dòng** (`run-d4-v1`), `100%` bản ghi khớp schema v1.1.0/v1.3.0 (`GEN-01`, `GEN-02`, `D4-01..D4-06`) và `expected_result_matrix`:

| Lớp điểm (`point_class`) | Số điểm | `v0_none` (`accept`/`reject`) | `v1_oncurve` (`accept`/`reject`) | `v2_oncurve_subgroup` (`accept`/`reject`) | `v2_uniform_response` (`accept`/`reject`) |
|---|---:|:-:|:-:|:-:|:-:|
| `valid` | 27 | 27 / 0 | 27 / 0 | 27 / 0 | 27 / 0 |
| `infinity` | 9 | 9 / 0 | 0 / 9 | 0 / 9 | 0 / 9 |
| `out_of_range` | 18 | 18 / 0 | 0 / 18 | 0 / 18 | 0 / 18 |
| `wrong_curve` | 17 | 17 / 0 | 0 / 17 | 0 / 17 | 0 / 17 |
| `twist_point` | 9 | 9 / 0 | 0 / 9 | 0 / 9 | 0 / 9 |
| `small_subgroup` | 5 | 5 / 0 | **5 / 0** *(lọt)* | 0 / 5 | 0 / 5 |
| `on_curve_not_in_G` | 5 | 5 / 0 | **5 / 0** *(lọt)* | 0 / 5 | 0 / 5 |
| **Tổng** | **90** | **90 / 0** | **37 / 53** | **27 / 63** | **27 / 63** |

Phân tích độ phủ CRT theo đường cong mục tiêu trong `invalid_points_corpus.ipynb` cho thấy:
- `crv-00000001` (`safe_prime_order`, `n_bits=16`) có `8` điểm `wrong_curve` đạt `lcm_bits = 18` (`full_CRT = True`).
- `crv-00000002` (`n_bits=18`, `3` điểm, `lcm_bits=11`) và `crv-00000003` (`n_bits=20`, `6` điểm, `lcm_bits=18`) đạt `full_CRT = False` (cần thêm điểm hoặc hoàn tất bằng BSGS).
- Toàn bộ 5 đường cong `cofactor_gt1` (`crv-0000001b..0023`) đều có mẫu `small_subgroup` kiểm chứng.

Biểu đồ tổng quan và heatmap kết quả đã được lưu tại [d4_corpus_overview.png](charts/d4_corpus_overview.png) và [d4_validator_heatmap.png](charts/d4_validator_heatmap.png).

### 4.3 Đối chứng âm chuẩn công nghiệp (`docs/negative_controls.md` §2 & §5)

- **NIST P-256 (`domain_checker.py` & SP 800-56A Rev. 3):**
  - `check_domain_parameters("P-256")` đạt `overall = PASS` (12 `PASS` cho $\Delta \neq 0$, tính nguyên tố của $p, n$, $G$ on-curve, $nG=\mathcal{O}$, $\#E \neq p$, trace $t \neq 0$, embedding degree $k > 50$, $h=1$, twist security, Hasse bound, allowlist SP 800-186; và 1 `INFO` bỏ qua đếm điểm brute-force vì $p > 200{,}000$).
  - `validate_public_key()` đồng thuận `100%` với `cryptography` (`ec.SECP256R1` + `ec.ECDH()`): chấp nhận khóa hợp lệ (`32`-byte shared secret khớp nhau) và từ chối `point_at_infinity`, `out_of_range (x=-1, x=p)`, `invalid_curve (b'=b+1)` (`0` bit rò rỉ).
- **X25519 (RFC 7748):**
  - Khớp vector chuẩn RFC 7748 §6.1 (`4a5d9d5b...161742`).
  - `is_probable_prime(..., rounds=40)` xác nhận $p$ (255-bit), $\ell_1$ (253-bit, $\#E = 8\ell_1$) và $\ell_2$ (253-bit, $\#E_{\text{twist}} = 4\ell_2$) đều nguyên tố.
  - `8/8` đầu vào bậc thấp / không chính tắc (`u=0`, `u=1`, `u_order8_a`, `u_order8_b`, `u=p-1`, `u=p`, `u=p+1`, `u=0|2^255`) đều cho `ALL_ZERO (32B)` sau clamping ở ladder thô và bị `cryptography.exchange()` ném `ValueError`. Điểm thuộc quadratic twist (`u=2`) nằm trong nhóm con nguyên tố lớn $\ell_2$, không rò rỉ nhóm con nhỏ.

---

## 5. Đánh giá theo tiêu chí thực nghiệm (Phase 1 / T8)

| Tiêu chí liên quan Phase 1 (`experimental_design.md` & `references.md` T8) | Bằng chứng hiện có | Đánh giá |
|---|---|---|
| Chứng minh lý thuyết độc lập tham số $b$ và xác minh trên Weierstrass | `invalid_curve_theory.md` + `ecc.py` + `test_invalid_math.ipynb` (khôi phục `d=27305` từ 5 điểm) | **Đạt** trên mô hình lý thuyết/đơn giản. |
| Triển khai kiểm tra SP 800-56A bước 1–4 và đối chứng $h > 1$ (HD2, HD3) | `strict_validator.py` + `test_invalid_math.ipynb` (`v1` lọt `h=3`, `v2` chặn, `cofactor_clearing` triệt tiêu) | **Đạt** trên fixture toy. |
| Corpus D4 đủ lớp điểm và khớp 100% `expected_result_matrix` | `D4_validation.csv`: 90 điểm trên 7 lớp, 360/360 `match=true`, vượt qua schema v1.1.0/v1.3.0 | **Đạt** trên corpus D4. |
| Đối chứng âm đường cong chuẩn P-256 và X25519 | `negative_controls.md` §2 & §5 (`domain_checker.py`, P-256 SP 800-56A, X25519 RFC 7748) | **Đạt** về tính đúng đắn toán học & validation. |
| Ghép CRT tổng quát, API ECDH đầy đủ (`DEMO64`), và đo ma trận `D6` / latency | Thuộc phạm vi Phase 2 (T9) trong [track_d_phase2.md](track_d_phase2.md) | **Chuyển tiếp sang Phase 2** (xem `track_d_phase2.md`). |

---

## 6. Diễn giải, Giới hạn & Rủi ro tồn dư

- **Khác biệt bản chất L1 vs L2:** Đường cong bậc nguyên tố (`h = 1`) miễn nhiễm với Pohlig–Hellman và small-subgroup trên $E$, nhưng vẫn bị khai thác toàn bộ khóa tĩnh $d$ nếu thiếu bước `is_on_curve` tại TB2. Điều này chứng minh lỗi nằm ở tầng validation chứ không phải ở tham số đường cong.
- **Giới hạn của kiểm tra `on-curve` (`v1_oncurve`):** Trên đường cong có cofactor $h > 1$, `v1_oncurve` vẫn chấp nhận toàn bộ `5/5` điểm `small_subgroup` và `5/5` điểm `on_curve_not_in_G` trong D4. Cần kiểm tra $[n]P = \mathcal{O}$ hoặc áp dụng `cofactor_clearing` theo SP 800-56A Rev. 3.
- **Ngoại lệ X25519 (RFC 7748):** Không áp dụng máy móc quy tắc `is_on_curve` của Weierstrass cho X25519. Bảo mật X25519 dựa trên thiết kế twist-secure ($\ell_1, \ell_2$ 253-bit), clamping scalar và **bắt buộc kiểm tra từ chối all-zero shared secret** theo RFC 7748 §6.1 nếu gọi Montgomery ladder thô.
- **Rủi ro tồn dư chưa bao phủ ở Phase 1:**
  1. **TB6 (Timing / Cache / Fault side-channel):** Phase 1 không chạy đo `dudect` hay kiểm định phân phối độ trễ vi kiến trúc; validation đầu vào không thay thế *constant-time scalar multiplication*.
  2. **TB5 (Key Storage):** Vá triệt để TB2 không bảo vệ khóa tĩnh $d_{\text{dh}}$ nếu khóa bị lưu plaintext trên đĩa.
  3. **HD4 ở tầng HTTP API:** `v2_uniform_response` chuẩn hóa mã lỗi trong tầng validator, nhưng kiểm chứng ở tầng API thực tế (mã lỗi HTTP, rate limit, phân phối độ trễ) thuộc phạm vi tích hợp dịch vụ ở Phase 2.
- **Giới hạn bằng chứng:** Mọi số liệu tấn công đều thực hiện trên toy curve tuân thủ guardrail §1.5 và tổng hợp từ output notebook/CSV đã lưu, không đại diện cho khả năng khai thác đường cong chuẩn.

---

## 7. Khuyến nghị & Chuyển tiếp sang Phase 2

1. **Bắt buộc đủ 4 bước SP 800-56A Rev. 3 tại TB2** (khác $\mathcal{O}$, miền tọa độ $[0, p-1]$, `is_on_curve`, và `[n]P == O` hoặc `cofactor_clearing` khi $h > 1$) trước mọi phép nhân vô hướng với khóa tĩnh.
2. **Áp dụng `v2_uniform_response` + rate limiting tại TB1** để triệt tiêu oracle phân biệt lỗi và hạn chế truy vấn kiểu O2.
3. **Ưu tiên Ephemeral ECDH (ECDHE) có xác thực chữ ký** để đạt Forward Secrecy và cô lập rò rỉ nếu có sự cố ở một phiên đơn lẻ; với X25519 tự cài đặt ladder thô, bắt buộc kiểm tra từ chối shared secret 32-byte toàn `0`.
4. **Chuyển tiếp sang Phase 2 (T9):** Sử dụng bộ điểm và validator từ Phase 1 để mở rộng sang bài toán ghép CRT tổng quát (moduli không nguyên tố cùng nhau, mơ hồ dấu $\pm$, hoàn tất BSGS khi $M < n$), tích hợp System Demo 2 ECDH API (`DEMO64`) và ghi nhận metric chuẩn hóa vào `D6_timing.csv` — chi tiết tại [track_d_phase2.md](track_d_phase2.md).

---

## Nguồn trong repository

- [Invalid-Curve Theory](../validation/invalid_curve_theory.md) — nền tảng toán học, 6 ca biên, pseudocode và ánh xạ mã nguồn.
- [Experimental Design](experimental_design.md) — Track D HD1–HD4, tiêu chí chấp nhận, ma trận biến và guardrail §1.5.
- [Threat Model](threat_model.md) — tầng sụp đổ L2, ranh giới TB2/TB3 và bảng CVE thực tế (`CVE-2015-7940`, `CVE-2016-9121`, `CVE-2019-9155`, `CVE-2026-26007`).
- [Schema D1/D4 và `expected_result_matrix`](../data/schema_definition.json), [D1 curves](../data/D1_curves.csv), [D4 validation corpus](../data/D4_validation.csv).
- Mã nguồn: [ecc.py](../curves/ecc.py), [gen_invalid_curves.py](../validation/gen_invalid_curves.py), [strict_validator.py](../validation/strict_validator.py), [domain_checker.py](../validation/domain_checker.py).
- Output thực nghiệm đã lưu: [test_invalid_math.ipynb](../validation/test_invalid_math.ipynb), [invalid_points_corpus.ipynb](../validation/invalid_points_corpus.ipynb), [negative_controls.md](negative_controls.md).
- Biểu đồ liên quan: [d4_corpus_overview.png](charts/d4_corpus_overview.png), [d4_validator_heatmap.png](charts/d4_validator_heatmap.png).
- Báo cáo tiếp nối: [track_d_phase2.md](track_d_phase2.md).
