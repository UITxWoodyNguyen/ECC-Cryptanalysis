# Báo cáo Tổng hợp Chỉ số Thực nghiệm & Thống kê (`D1–D7`)

> **Phạm vi & Nguyên tắc (`AGENTS.md` §2):** Mọi chỉ số, dải bit, kích thước mẫu, hệ số góc hồi quy và trạng thái kiểm chứng dưới đây được trích nguyên trạng từ bộ dữ liệu [`data/`](../data/) (schema [`data/schema_definition.json`](../data/schema_definition.json) `v1.3.1`) và [`cve-corpus/cve_verification_summary.json`](../cve-corpus/cve_verification_summary.json).

---

## 1. Tổng quan Bộ dữ liệu `D1–D7` & Trạng thái Schema (`reproduce_all.py`)

| Dataset | Tệp dữ liệu | Quy mô (Dòng × Cột) | Track | Nội dung chính |
|---|---|---:|:-:|---|
| **D1** | [`data/D1_curves.csv`](../data/D1_curves.csv) | `53 × 29` | A, D | Corpus toy curve (`12–40 bit`), smooth-order, nguồn invalid-curve & metadata `256-bit` (`P-256`, `secp256k1`) |
| **D1 (phụ)** | [`data/D1_smooth_curves.csv`](../data/D1_smooth_curves.csv) | `9 × 25` | A/B | `9` đường cong bậc trơn (`16, 24, 32 bit`) cho phân tích Pohlig–Hellman |
| **D2** | [`data/D2_ecdlp_benchmarks.csv`](../data/D2_ecdlp_benchmarks.csv) | `225 × 22` | A | Benchmark Exhaustive, BSGS, Pollard's Rho, Pohlig–Hellman (`225/225` có `cpu_cycles` & `operations`) |
| **D2 (dài hạn)** | [`data/D2_rho_overnight.csv`](../data/D2_rho_overnight.csv) | `10 × 25` | A | Pollard's Rho song song `48–66 bit` (`9.88 giờ` tìm kiếm / `10.00 giờ` gồm sinh đường cong; giải tối đa `64 bit`) |
| **D3** | [`data/D3_signatures.csv`](../data/D3_signatures.csv) | `333 × 23` | C | Corpus chữ ký ECDSA P-256 (`6` run: 4 chế độ lỗi `F1–F4`, `random_ok`, `rfc6979`; `ground_truth_k=null`) |
| **D4** | [`data/D4_validation.csv`](../data/D4_validation.csv) | `360 × 19` | D | Ma trận `90` điểm (7 lớp) × `4` phiên bản validator (`match = 360/360`) |
| **D5** | [`data/D5_verifier_matrix.csv`](../data/D5_verifier_matrix.csv) | `39 × 16` | C (`L8`) | Ma trận đối chứng `13` lớp token JWT ES256 × `3` verifier |
| **D6** | [`data/D6_timing.csv`](../data/D6_timing.csv) | `57 × 17` | C, D | Chỉ số tổng hợp đã làm sạch (`35` dòng Track C + `22` dòng Track D): recovery time, overhead, `100k`, TB5, ECDH `DEMO64` |
| **D7** | [`data/D7_cve_evidence.csv`](../data/D7_cve_evidence.csv) | `8 × 18` | C, D | `8` CVE ECC đã xác minh (`4` mô phỏng trực tiếp, `2` đối chiếu cơ chế, `2` lý thuyết), tách bạch `cna_nvd_claim` vs `student_analysis` |

---

## 2. Chỉ số Track A — Generic Search, Hồi quy OLS & Smooth Order

### 2.1 Bảng hồi quy Log–Log OLS ([`data/D2_track_a_regression_summary.csv`](../data/D2_track_a_regression_summary.csv))

Tính bởi [`scripts/compute_track_a_regression.py`](../scripts/compute_track_a_regression.py) theo phương trình $\ln(\text{operations}) = \text{slope} \cdot \ln(\text{subgroup\_n}) + \text{intercept}$ (`x_source = exact_ln_subgroup_n` ghép từ `D1`, `git_commit = 03b5095`):

| Thuật toán | Dải `n_bits` | Số điểm ($n$) | Slope | CI 95% ($t$ / $z=1.96$) | $R^2$ | Slope lý thuyết | Đánh giá (`TOL=0.15`) |
|---|---|---:|---:|---|---:|---:|---|
| `bsgs` | `16–32` | `90` | **0.4763** | `[0.4661, 0.4864]` | `0.9898` | `0.5` | **PASS** |
| `pollard_rho` | `16–26` | `60` | **0.4780** | `[0.4150, 0.5410]` | `0.7923` | `0.5` | **PASS** |
| `exhaustive` | `16–18` | `10` | **1.0208** | `[0.0365, 2.0052]` | `0.4169` | `1.0` | **PASS** *(dải hẹp nên CI rộng)* |
| `pohlig_hellman` | `16–40` | `65` | **0.1507** | `[0.1430, 0.1584]` | `0.9589` | — | **N/A** *(phụ thuộc $q_{\max}$)* |

### 2.2 Benchmark tiêu biểu (`D2`), Smooth Speedup & Rho Overnight

- **Bộ nhớ BSGS vs Pollard's Rho (`D2`):** Ở `16–32 bit`, bộ nhớ đỉnh BSGS tăng từ `46.1 KiB` lên **`13,794.4 KiB`**, trong khi Pollard's Rho duy trì `5.8–26.4 KiB` ở dải `16–26 bit`. Ở `26-bit`, trung bình BSGS đạt `11,587.2` ops (`0.0298 s`) và Rho đạt `33,306.9` ops (`0.0851 s`).
- **Pohlig–Hellman trên Smooth Curves:** Trong [`data/smooth_curve_analysis.csv`](../data/smooth_curve_analysis.csv) (`9` đường cong `16, 24, 32 bit`, $q_{\max} \in [5, 3079]$), speedup **ước lượng lý thuyết** đạt **`4.82×–1,624.96×`** so với BSGS. Trên `D2`, speedup **đo thực tế theo median** trên `9` đường cong giao nhau (`16–32 bit`) đạt **`1.49×–46.97×` ops** (`1.21×–51.71×` wall-time); Pohlig–Hellman giải đường cong trơn **`40-bit`** chỉ mất trung bình **`4,457.0` ops (`0.0192 s`)**.
- **Pollard's Rho Overnight (`D2_rho_overnight.csv`):** Thành công `9/10` mức từ `48–64 bit` (`64-bit`: `4,386,140,928` steps trong **`6,627.43 s`**); mức **`66-bit`** dừng với kết quả âm **`recovered = False`** sau `13,302,879,488` steps (**`20,058.72 s`**).

---

## 3. Chỉ số Track C — Nonce Reuse, RFC 6979 (`100k`), JWT Demo & Verifier `D5`

| Thực nghiệm / Chỉ số | Giá trị đo được | Tiêu chí mục tiêu | Kết quả |
|---|---|---|:-:|
| **Repeated-r Detector (`D3`, 333 dòng)** | `precision = 1.000`, `recall = 1.000`, `F1 = 1.000` (`TP=94, FP=0, FN=0, TN=239`) | `precision = recall = 1.0` | **PASS** |
| **Tỉ lệ khôi phục `F1–F3` & `F4` (13 cấu hình lưới)** | `F1/F2/F3 = 100%`, `F4 = 66.7%` (âm tại `14-bit` theo sinh nhật), `random_ok = 0%` | Khôi phục khi có lặp `r` | **PASS** |
| **Overhead RFC 6979 (`D6` `corrected_wall_time_ns`)** | `10,356,104 ns` (RFC 6979) vs `10,347,372 ns` (`random_ok`) $\implies$ **`1.0008×` (`+0.08%`)** | Overhead chấp nhận được | **PASS** |
| **Quy mô `100,000` chữ ký RFC 6979 (`D6`)** | **`100,000/100,000` `r` phân biệt (`repeated_r_count = 0`)**, `161,925 ns/sig` (`161.93 µs`), quét `341.25 ms` | `0` lặp `r` trên $\ge 10^5$ chữ ký | **PASS** |
| **System Demo 1 (`jwt-es256`)** | Trước vá: `2` token $\to$ giả mạo `admin` HTTP `200`; Sau vá: token mới `r` khác nhau, khóa cũ `401` | Từ chối khóa cũ, không khôi phục được khóa mới | **PASS** |
| **Ma trận Verifier `D5` (39 dòng = 13 × 3)** | `v0_vuln_jwt_app`: `10/13` policy match (`forged_admin` granted); `v1_patched` & `ref`: **`13/13`** | `100%` policy match trên bản vá | **PASS** |
| **TB5 Key Storage (`jwt-es256` & `ecdh-api`)** | `plaintext_storage`: `key_extracted = 1` $\to$ `protected_storage`: **`key_extracted = 0`** (self-test `PASS`) | `1 -> 0` trên cả 2 demo | **PASS** |

---

## 4. Chỉ số Track D — Validation `D4`, System Demo 2 (`DEMO64`) & `D6`

- **Ma trận `D4_validation.csv` (`90` điểm = `27 valid + 9 infinity + 18 out_of_range + 17 wrong_curve + 9 twist_point + 5 small_subgroup + 5 on_curve_not_in_G`):**
  - `v0_none`: chấp nhận `90/90` (lọt toàn bộ `63/63` điểm invalid).
  - `v1_oncurve`: chặn `26/26` `wrong_curve`/`twist_point`, nhưng **vẫn chấp nhận `10/10` (`5 small_subgroup + 5 on_curve_not_in_G`)**.
  - `v2_oncurve_subgroup`: chấp nhận `27/27` `valid`, từ chối `63/63` invalid (4 mã lỗi phân biệt).
  - `v2_uniform_response`: chấp nhận `27/27` `valid`, từ chối `63/63` invalid với **1 chuỗi lỗi duy nhất (`error:invalid_public_key`)**.
- **System Demo 2 (`ecdh-api` trên `DEMO64` nguyên tố 64-bit, `D6` & notebook):**
  - Baseline `app.py`: **`12` truy vấn** $\to$ tích CRT `M = 5998520719157106912135` (`73` bit $\ge$ `64` bit), `bits_leaked = 72.3451`, thu hẹp `candidate_space` `63.61 -> 0.0` bit, giảm chi phí `12,978,229.87×`, giải mã & giả mạo thành công phiên **AES-256-GCM**; thử nghiệm oracle-only bổ sung đạt `5/5` (`100%`).
  - Re-test `patched_app.py`: **`12/12` điểm invalid bị từ chối** (HTTP `400`, `bits_leaked = 0.0`, giữ nguyên `63.61` bit), khóa cũ `d_old_recovered` bị từ chối tại `/ecdh/verify-secret` (HTTP `403`).

---

## 5. Chỉ số Negative Controls & Kho CVE (`D7`)

- **Negative Controls ([`docs/negative_controls.md`](negative_controls.md)):** `domain_checker("P-256") = PASS` (`12 PASS, 1 INFO`); ngoại suy Rho ở $10^{12}$ ops/s mất `9.793e+08×` tuổi vũ trụ cho `P-256` và `2.448e+08×` cho `X25519`; `P-256 + RFC 6979` đạt `0/200` lặp `r`; `P-256 SP 800-56A` chặn `4/4` lớp invalid; `X25519` chặn `8/8` điểm bậc thấp/không chính tắc (`ALL_ZERO` $\to$ `ValueError`).
- **Kho CVE `D7` ([`cve-corpus/cve_verification_summary.json`](../cve-corpus/cve_verification_summary.json)):** `8` CVE ECC xác minh ngày `2026-12-11` (`4` mô phỏng trực tiếp, `2` đối chiếu cơ chế, `2` lý thuyết); kiểm chứng `.venv cryptography == 50.0.2 >= 46.0.5` cho `CVE-2026-26007` (`SECT*` = `[]`, off-curve P-256 bị từ chối).
