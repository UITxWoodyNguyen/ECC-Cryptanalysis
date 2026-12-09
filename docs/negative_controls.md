# Negative Controls: NIST P-256 & X25519 (Đối chứng âm cho Track A, C, D)

> [!NOTE]
> **Topic 14 – ECC Cryptanalysis · Track A, C, D**
> Tài liệu tổng hợp và giải thích kết quả thực thi thực tế của [negative_control_test.ipynb](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/scripts/negative_control_test.ipynb) (Git commit `b7113661c977`, `SEED = 20261208`).
> Toàn bộ bảng số liệu và biểu đồ $\log_{10}$ (Cell 6) được sinh và nhúng trực tiếp (inline) ngay trong notebook; quá trình chạy **không** xuất file CSV/PNG rời và **không** lưu bất kỳ khóa bí mật nào xuống đĩa theo quy chuẩn `docs/experimental_design.md` §1.5.

---

## 0. Phạm vi và các mục tiêu đối chứng âm

Thay vì dừng ở việc tấn công các tham số toy cố ý yếu, bộ đối chứng âm trong `scripts/negative_control_test.ipynb` kiểm chứng cả ba track (**Track A, C, D**) theo `docs/experimental_design.md` (§0, §1.4, §1.5, §A.8, §C.2, §D.9) để khẳng định **các lỗ hổng khai thác được đến từ lỗi triển khai hoặc kích thước toy, không phải từ toán học của đường cong chuẩn P-256 hay X25519**:

| Hạng mục kiểm chứng | Chuẩn / Cơ chế đối chiếu | Vị trí trong báo cáo |
|---|---|---|
| Môi trường tái lập & 14 dependency | `requirements.txt`, `PCG64(20261208)`, OpenSSL backend | [§1](#1-môi-trường-tái-lập-seed--kiểm-tra-dependency-cell-2) |
| Kiểm toán Domain Parameters NIST P-256 & Guardrail §1.5 | NIST SP 800-186 (`validation/domain_checker.py`), `uses_openssl`, trần 48-bit | [§2](#2-kiểm-toán-domain-parameters-nist-p-256--guardrail-15-cell-4) |
| Track A Negative Control: Ngoại suy work factor | Pollard's $\rho$ ($\sqrt{\pi n / 2}$), `data/D2_ecdlp_benchmarks.csv`, `recovered = NA` | [§3](#3-track-a-negative-control--ngoại-suy-work-factor-lý-thuyết-recovered--na-cell-6) |
| Track C Negative Control: ECDSA P-256 + RFC 6979 | KAT RFC 6979 Phụ lục A.2.5, 200 chữ ký xác minh độc lập, `repeated_r = 0` | [§4](#4-track-c-negative-control--ecdsa-p-256--rfc-6979-cell-8) |
| Track D Negative Control: Validation ECDH chuẩn | P-256 SP 800-56A Rev. 3 & X25519 RFC 7748 (twist 253-bit, clamping, all-zero) | [§5](#5-track-d-negative-control--p-256-sp-800-56a--x25519-rfc-7748-cell-10--12) |

> [!IMPORTANT]
> Phiên bản `scripts/negative_control_test.ipynb` hiện hành tập trung vào tính đúng đắn toán học, xác thực tham số/điểm công khai, RFC 6979 và ngoại suy work factor; **không** chạy kiểm định thống kê timing side-channel (`dudect` / Welch's $t$-test) ở cấp độ vi kiến trúc. Khía cạnh constant-time và chống fault attack được ghi nhận trung thực là rủi ro tồn dư (**TB6**) tại [§7](#7-kết-luận-giới-hạn--rủi-ro-tồn-dư-residual-risks).

---

## 1. Môi trường tái lập, Seed & Kiểm tra Dependency (Cell 2)

### 1.1 Siêu dữ liệu thực nghiệm
- **Project root:** `D:\UIT\NT219\ECC-Cryptanalysis\ECC-Cryptanalysis`
- **Git commit:** `b7113661c977`
- **Seed tất định:** `20261208` (`numpy.random.Generator(np.random.PCG64(20261208))`)
- **Python / OS:** `3.14.7` | `Windows-10-10.0.19045-SP0`
- **Xung nhịp CPU ước lượng (`scripts/measure_harness.py`):** `1.79 GHz`
- **Crypto backend:** `OpenSSL 4.0.3 29 Sep 2026`

### 1.2 Kiểm tra 14 dependency trong `requirements.txt` (`PASS`)
Tất cả 14 thư viện trong [requirements.txt](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/requirements.txt) đều thỏa mãn ràng buộc phiên bản và import thành công trong môi trường `.venv`:

| Package | Installed | Requirement |
|---|---|---|
| `cryptography` | `50.0.2` | `>=42.0.0` |
| `fastecdsa` | `4.0.0` | `>=2.3.0` |
| `ipykernel` | `7.4.0` | `>=6.29.0` |
| `jsonschema` | `4.26.0` | `>=4.20.0` |
| `jupyterlab` | `4.6.6` | `>=4.1.0` |
| `matplotlib` | `3.11.2` | `>=3.8.0` |
| `nbclient` | `0.11.0` | `>=0.10.0` |
| `nbconvert` | `7.17.2` | `>=7.16.0` |
| `nbformat` | `5.11.1` | `>=5.10.0` |
| `numpy` | `2.5.5` | `>=1.26.0` |
| `pandas` | `3.1.1` | `>=2.2.0` |
| `psutil` | `7.2.2` | `>=5.9.0` |
| `requests` | `2.34.2` | `>=2.31.0` |
| `rich` | `15.0.0` | `>=13.7.0` |

### 1.3 Hai đường cong chuẩn tham gia đối chứng
| Tham số | NIST P-256 (`secp256r1`) | Curve25519 / X25519 (RFC 7748) |
|---|---|---|
| Trường hữu hạn | $p = 2^{256}-2^{224}+2^{192}+2^{96}-1$ (256-bit) | $p = 2^{255}-19$ (255-bit) |
| Phương trình | Weierstrass $y^2 = x^3 + ax + b \pmod p$ | Montgomery $v^2 = u^3 + 486662\,u^2 + u \pmod p$ |
| Bậc nhóm con chính | $n$ (256-bit, nguyên tố) | $\ell_1 = 2^{252} + 27742317777372353535851937790883648493$ (253-bit, nguyên tố) |
| Cofactor / Twist | $h = 1$ | $h = 8$ ($\#E = 8\ell_1$); quadratic twist $\#E_{\text{twist}} = 4\ell_2$ với $\ell_2$ nguyên tố 253-bit |
| Triển khai đối chiếu | `curves.ecc` (OpenSSL/`fastecdsa`) & `cryptography` | `x25519_rfc7748_raw()` (Montgomery ladder Python) & `cryptography.x25519` |

---

## 2. Kiểm toán Domain Parameters NIST P-256 & Guardrail §1.5 (Cell 4)

### 2.1 Báo cáo `validation/domain_checker.py` cho `P-256` (`overall = PASS`)
`check_domain_parameters("P-256")` trong [domain_checker.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/validation/domain_checker.py) thực thi 13 kiểm tra và đạt **`overall = PASS`** (12 `[PASS]`, 1 `[INFO]`):

| Kiểm tra | Trạng thái | Kết quả quan sát |
|---|---|---|
| `discriminant_nonzero` | `PASS` | $\Delta = 76665531554481589733451106912866963084117386858640348521070896428385330110353 \bmod p \neq 0$ |
| `field_p_prime` | `PASS` | $p$ là số nguyên tố (`p.bit_length() = 256`) |
| `base_point_on_curve` | `PASS` | $G$ thỏa $y^2 = x^3 + ax + b \pmod p$ |
| `subgroup_order_primality` | `PASS` | Không tìm thấy ước nguyên tố $\le 1{,}000{,}000$ của $n$ (`256`-bit); coi "đủ nguyên tố" theo ngưỡng trial division (không thay thế chứng minh nguyên tố tuyệt đối) |
| `base_point_order_exact` | `PASS` | $n \cdot G = \mathcal{O}$ (xác nhận $n$ là bội của bậc $G$; chấp nhận được với đường cong chuẩn đã được certify) |
| `not_anomalous` | `PASS` | $\#E = 115792089210356248762697446949407573529996955224135760342422259061068512044369 \neq p$ (vô hiệu Smart's attack) |
| `trace_zero_heuristic` | `PASS` | Trace $t = p + 1 - \#E = 89188191154553853111372247798585809583 \neq 0$ (không khớp mẫu supersingular trace-zero) |
| `embedding_degree_sufficient` | `PASS` | Không tìm thấy $k \le 50$ với $n \mid (p^k - 1) \Rightarrow k > 50$ (an toàn trước MOV / Frey–Rück) |
| `cofactor_acceptable` | `PASS` | $h = 1 \Rightarrow$ mọi điểm on-curve $\neq \mathcal{O}$ tự động thuộc $\langle G \rangle$ |
| `twist_security` | `PASS` | $\#E_{\text{twist}}$ có ước lớn nhất tìm được $\approx 241$ bit trong ngưỡng trial division |
| `hasse_bound_consistency` | `PASS` | $t^2 \le 4p$ thỏa bất đẳng thức Hasse |
| `e_count_self_consistency` | `INFO` | Bỏ qua do $p > \text{brute\_force\_point\_count\_limit} = 200{,}000$ (không khả thi đếm trực tiếp) |
| `named_or_approved_allowlist` | `PASS` | Khớp chính xác tham số đường cong chuẩn `P-256` (NIST SP 800-186) |

### 2.2 Kiểm chứng Guardrail §1.5
Hàm `assert_toy_attack_guardrail(curve, order_n, max_bits=48)` bảo vệ mọi harness tấn công khỏi việc vô tình chạy trên đường cong chuẩn hoặc vượt ngưỡng toy:
- `ECC(P256.a, P256.b, P256.p).uses_openssl` trả về `True` (`PASS`).
- Thử gọi trên `P-256` ném `PermissionError`: *"Guardrail §1.5: từ chối chạy tấn công trên đường cong chuẩn OpenSSL (negative control only)."* (`PASS`).
- Thử gọi trên đường cong giả lập `ECC(2, 3, 97)` với bậc 64-bit (`(1 << 63) + 1`) ném `ValueError`: *"Guardrail §1.5: bậc nhóm 64 bit vượt trần toy 48 bit."* (`PASS`).

---

## 3. Track A Negative Control — Ngoại suy Work Factor lý thuyết (`recovered = NA`, Cell 6)

Thay vì chạy solver tấn công thật (bị cấm bởi Guardrail §1.5 và bất khả thi tính toán), Cell 6 thực hiện ngoại suy chi phí kỳ vọng của Pollard's $\rho$ theo công thức:

$$\text{ops}_\rho = \sqrt{\frac{\pi n}{2}}$$

với quy đổi `SECONDS_PER_YEAR = 365.25 * 24 * 3600` và `UNIVERSE_AGE_YEARS = 1.38e10`.

### 3.1 Tốc độ phép toán đo trên máy cục bộ
- **Python Pollard's Rho median throughput** (tính từ [D2_ecdlp_benchmarks.csv](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/data/D2_ecdlp_benchmarks.csv)): `521,983 group_ops/s` (`5.220e+05`)
- **OpenSSL P-256 scalar-mult throughput** (`measure(..., repeat=15, warmup=3)`): `4,941 scalar_muls/s` (`4.941e+03`)
- **OpenSSL X25519 exchange throughput** (`measure(..., repeat=30, warmup=5)`): `7,223 exchanges/s` (`7.223e+03`)
- **Mốc cụm tính toán giả định đối chiếu:** `1.000e+12 ops/s`

### 3.2 Bảng ngoại suy chi phí trên P-256 và X25519
| Đường cong | Order bits | Expected Rho ops | Rate (ops/s) | Est. Years | $\times$ Tuổi vũ trụ | `recovered` |
|---|---|---|---|---|---|---|
| NIST P-256 | 256 | `4.265e+38` | `5.220e+05` | `2.589e+25` | `1.876e+15` | `NA (Py Rho)` |
| NIST P-256 | 256 | `4.265e+38` | `4.941e+03` | `2.735e+27` | `1.982e+17` | `NA (OpenSSL P-256 mul)` |
| NIST P-256 | 256 | `4.265e+38` | `1.000e+12` | `1.351e+19` | `9.793e+08` | `NA (10^12/s cluster)` |
| X25519 ($\ell_1$) | 253 | `1.066e+38` | `5.220e+05` | `6.473e+24` | `4.690e+14` | `NA (Py Rho)` |
| X25519 ($\ell_1$) | 253 | `1.066e+38` | `7.223e+03` | `4.678e+26` | `3.390e+16` | `NA (OpenSSL X25519)` |
| X25519 ($\ell_1$) | 253 | `1.066e+38` | `1.000e+12` | `3.379e+18` | `2.448e+08` | `NA (10^12/s cluster)` |

Ngay cả với cụm giả định $10^{12}$ phép toán/giây, thời gian kỳ vọng vẫn đạt hàng trăm triệu lần tuổi vũ trụ (`9.793e+08`× cho P-256 và `2.448e+08`× cho X25519). Biểu đồ $\log_{10}(\text{time in seconds})$ theo $\log_2 n$ được vẽ inline ngay trong Cell 6 để đối chiếu đường cong thực đo của các toy curve trong `D2_ecdlp_benchmarks.csv` với hai điểm ngoại suy tại 253 bit và 256 bit cùng đường tham chiếu tuổi vũ trụ ($\approx 1.38 \times 10^{10}$ năm).

---

## 4. Track C Negative Control — ECDSA P-256 + RFC 6979 (Cell 8)

Kiểm chứng bản vá sinh nonce tất định [rfc6979_signer.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/signatures/rfc6979_signer.py) trên đường cong **P-256 / SHA-256**:

1. **Known-Answer Test (KAT) chuẩn RFC 6979 Phụ lục A.2.5 (`b"sample"`):**
   `BaseECDSASigner` sử dụng `RFC6979NonceStrategy()` khớp tuyệt đối cả ba giá trị chuẩn `(k, r, s)` (`PASS`).
2. **Ký và xác minh độc lập $N = 200$ thông điệp:**
   Khóa lab tạm (`key_id = LAB-negctrl-p256-20261208`) được sinh trong RAM từ `PCG64(20261208)` (không ghi ra đĩa) và ký 200 thông điệp phân biệt `negctrl-p256|seed=20261208|idx={i}`:
   - **200/200** chữ ký đều hợp lệ qua cả `BaseECDSASigner.verify()` lẫn verifier độc lập `cryptography` (`ec.SECP256R1` + `ec.ECDSA(hashes.SHA256())`).
   - Số cặp trùng `r`: **`repeated_r = 0`** (`distinct_r = 200`).
   - Bộ tấn công [nonce_reuse_attacker.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/signatures/nonce_reuse_attacker.py) (`recover_private_key()`) trả về **`recovery_success = False`**.
3. **Ca biên idempotence (cùng thông điệp):**
   Ký `b"identical-negctrl-msg"` hai lần cho ra hai chữ ký trùng hệt `(r, s)` đúng theo tính tất định của RFC 6979, và `recover_private_key()` trả về **`recovery_success = False`** (do $H_1 = H_2 \Rightarrow s_1 = s_2$, không cho phép giải phương trình khôi phục $d$).

---

## 5. Track D Negative Control — P-256 SP 800-56A & X25519 RFC 7748 (Cell 10 & 12)

### 5.1 NIST P-256 (Weierstrass, $h = 1$) theo SP 800-56A Rev. 3 (Cell 10)
So sánh trực tiếp hàm `validate_public_key(pt, order=P256.q)` trong [ecc.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/curves/ecc.py) với `cryptography` (`ec.SECP256R1` + `ec.ECDH()`) trên khóa hợp lệ và 4 lớp điểm tấn công (trong đó điểm invalid-curve được tạo tất định trên $E'(a_{\text{P256}}, b' = b + 1 \bmod p)$):

| Lớp điểm (P-256) | `validate_public_key` | `cryptography ECDH` | Kỳ vọng |
|---|---|---|---|
| `valid_peer_key` | `True` | `True` | `True` |
| `point_at_infinity` | `False` | `False` | `False` |
| `out_of_range (x=-1)` | `False` | `False` | `False` |
| `out_of_range (x=p)` | `False` | `False` | `False` |
| `invalid_curve (b'=b+1)` | `False` | `False` | `False` |

Cả hai bộ kiểm tra đồng thuận 100%; Alice và Bob trao đổi ECDH trên khóa hợp lệ khớp chính xác **32-byte shared secret**, và **0 bit** khóa bí mật bị rò rỉ từ các điểm invalid-curve hoặc ngoài miền.

### 5.2 X25519 (Montgomery x-only, $h = 8$) theo RFC 7748 (Cell 12)
1. **Vector chuẩn RFC 7748 §6.1:**
   Cả cài đặt tham chiếu `x25519_rfc7748_raw()` (clamping scalar `k[0] &= 248`, `k[31] &= 127`, `k[31] |= 64`, mask bit 255 của $u$, Montgomery ladder 255 vòng) lẫn `cryptography.x25519` đều cho đúng đầu ra chuẩn `4a5d9d5b...161742` (`PASS`).
2. **Bảo mật Twist (Twist Security):**
   `validation.domain_checker.is_probable_prime(..., rounds=40)` xác nhận $p$ (255-bit), $\ell_1$ (253-bit, $\#E = 8\ell_1$) và $\ell_2$ (253-bit, $\#E_{\text{twist}} = 4\ell_2$) đều là số nguyên tố (`PASS`).
3. **8 điểm bậc thấp và mã hóa không chính tắc:**
   Toàn bộ 8 đầu vào biên đều bị vô hiệu hóa thành 32 byte toàn `0` sau clamping ở tầng ladder thô và bị `cryptography.exchange()` từ chối:

| Low-order / Non-canonical input | `x25519_rfc7748_raw()` | `cryptography.exchange()` |
|---|---|---|
| `u=0 (order 1/2)` | `ALL_ZERO (32B)` | `REJECTED (ValueError)` |
| `u=1 (order 1)` | `ALL_ZERO (32B)` | `REJECTED (ValueError)` |
| `u_order8_a` | `ALL_ZERO (32B)` | `REJECTED (ValueError)` |
| `u_order8_b` | `ALL_ZERO (32B)` | `REJECTED (ValueError)` |
| `u=p-1 (order 2)` | `ALL_ZERO (32B)` | `REJECTED (ValueError)` |
| `u=p (mod p = 0)` | `ALL_ZERO (32B)` | `REJECTED (ValueError)` |
| `u=p+1 (mod p = 1)` | `ALL_ZERO (32B)` | `REJECTED (ValueError)` |
| `u=0 \| 2^255 (bit 255 set)` | `ALL_ZERO (32B)` | `REJECTED (ValueError)` |

4. **Điểm thuộc quadratic twist (`u = 2`):**
   Thử tọa độ $u = 2$ (không nằm trên Curve25519, thuộc quadratic twist): cả `x25519_rfc7748_raw()` và `cryptography.exchange()` trả về cùng giá trị shared secret khác `0` trong nhóm con nguyên tố lớn $\ell_2$ (253-bit), không rò rỉ qua nhóm con nhỏ (`PASS`).

---

## 6. Bảng tổng hợp Đối chứng âm: Toy Attack vs. Standard Negative Controls (Cell 14)

| Track | Kịch bản lỗi / Toy | Negative Control (P-256 / X25519) |
|---|---|---|
| `Track A — ECDLP` | Toy prime/smooth (16–48b): giải được | P-256 & X25519: guardrail chặn + ngoại suy >10^15 năm (NA) |
| `Track C — ECDSA Nonce` | Reuse k (F1–F4): lộ d từ 2 token | P-256 + RFC 6979: KAT pass, 0/200 lặp r, recovery=False |
| `Track D — Weierstrass` | app.py thiếu validate: lộ 73.94 bit | P-256 SP 800-56A: chặn 100% O / out-of-range / invalid-curve |
| `Track D — Montgomery` | h>1 thiếu subgroup check: lộ d mod r | X25519 RFC 7748: clamping + twist 253b + chặn 8/8 all-zero |

---

## 7. Kết luận, Giới hạn & Rủi ro tồn dư (Residual Risks)

- **Kết luận chính:** Các cuộc tấn công thành công trong Track A, C và D đều bắt nguồn từ **kích thước toy cố ý yếu** hoặc **lỗi triển khai** (tái sử dụng nonce `k`, bỏ qua `is_on_curve`/subgroup validation, lưu khóa plaintext), **không phải** do P-256 hay X25519 yếu về mặt toán học.
- **Rủi ro tồn dư & giới hạn cần nêu rõ theo `docs/experimental_design.md` §1.4:**
  1. **TB6 — Kênh kề vi kiến trúc & Fault Attack:** Notebook không chạy đo timing thống kê (`dudect`), cache-timing, đo công suất/EM hay tiêm lỗi; các hệ thống thực tế dùng P-256 + RFC 6979 hoặc X25519 vẫn bắt buộc dựa vào thư viện constant-time đã kiểm định (OpenSSL, libsodium, BoringSSL).
  2. **TB5 — Lưu trữ khóa bí mật:** Đường cong chuẩn không tự bảo vệ nếu khóa bí mật bị lưu plaintext trên đĩa hoặc lọt vào log/artifact.
  3. **Nghĩa vụ kiểm tra all-zero trên X25519 thô:** Như thấy ở §5.2, các điểm bậc thấp cho đầu ra 32 byte toàn `0`; nếu ứng dụng tự gọi Montgomery ladder thô (không qua wrapper cấp cao như `cryptography` vốn đã ném `ValueError`), bắt buộc phải tự kiểm tra và từ chối shared secret toàn `0` theo RFC 7748 §6.1 trước khi đưa vào KDF.
  4. **Phạm vi kiểm tra số học & ngoại suy:** `validation/domain_checker.py` dùng trial division tới $1{,}000{,}000$ và kiểm tra embedding degree tới $k \le 50$ (dựa vào bước khớp allow-list NIST SP 800-186 để xác nhận tham số chuẩn đầy đủ); phép ngoại suy ở §3 chỉ kiểm tra tính nhất quán về work factor $\sqrt{\pi n / 2}$ theo throughput đo trên máy cục bộ (có thể dao động theo tải CPU giữa các lần chạy), không thay thế chứng minh toán học độc lập.

---

## 8. Tái lập thực nghiệm

Chạy trong môi trường `.venv` với kernel `ecc-cryptanalysis` từ thư mục gốc dự án:

```powershell
# 1. Cài đặt / kiểm tra đầy đủ dependency
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 2. (Tuỳ chọn) Tái tạo dữ liệu benchmark Track A nếu chưa có data/D2_ecdlp_benchmarks.csv
.\.venv\Scripts\jupyter.exe nbconvert --to notebook --execute --inplace scripts/run_ecdlp_baselines.ipynb

# 3. Thực thi lại toàn bộ Negative Controls (7 code cells)
.\.venv\Scripts\jupyter.exe nbconvert --to notebook --execute --inplace --ExecutePreprocessor.timeout=120 scripts/negative_control_test.ipynb
```
