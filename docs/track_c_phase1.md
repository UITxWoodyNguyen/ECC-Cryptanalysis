# Tổng kết Thực nghiệm Nonce Reuse — Track C (Phase 1)

> **Trạng thái:** COMPLETED (Phase 1 — Baseline dễ tổn thương & Khôi phục khóa) · **Đường cong mục tiêu:** NIST P-256 (`secp256r1`, khóa lab tiền tố `LAB-`)  
> **Phạm vi & Nguyên tắc (`docs/experimental_design.md` §1.5):** Toàn bộ thí nghiệm chạy trên khóa disposable sinh trong lab (`LAB-`). Đường cong P-256 **không** bị phá về toán học; lỗ hổng nằm ở **tầng triển khai sinh nonce $k$ (tầng sụp đổ L3 trong `docs/threat_model.md`)**, làm work factor sụp đổ từ $O(\sqrt{n}) \approx 2^{128}$ phép toán nhóm xuống $O(1)$ phép toán đại số trong $\mathbb{F}_n$.  
> **Tài liệu liên kết:** [docs/experimental_design.md](experimental_design.md) · [docs/threat_model.md](threat_model.md) · [signatures/nonce_theory.md](../signatures/nonce_theory.md) · [data/schema_definition.json](../data/schema_definition.json)

---

## 1. Tổng quan & Chuỗi phụ thuộc Phase 1

Track C Phase 1 xây dựng đầy đủ chuỗi từ lý thuyết đại số, mô phỏng các lớp lỗi sinh nonce thực tế, phát hiện tự động chữ ký lặp `r`, đến khôi phục toàn phần khóa ký ECDSA trên P-256 và xuất dữ liệu chuẩn hóa theo schema `D3` và `D6`.

```mermaid
flowchart LR
    T["signatures/nonce_theory.md (Lý thuyết & 4 ca biên)"] --> V["signatures/vulnerable_signer.py (F1–F4)"]
    B["signatures/base_signer.py (BaseECDSASigner & P-256)"] --> V
    V --> G["scripts/generate_d3_corpus.py -> data/D3_signatures.csv"]
    G --> D["signatures/repeated_r_detector.py (O(N) hash index)"]
    D --> A["signatures/nonce_reuse_attacker.py (Khôi phục d & Low-S)"]
    T --> A
    A --> NB["signatures/test_nonce_attack.ipynb -> data/D6_timing.csv"]
    V --> NB
```

| Thành phần | Vai trò trong Phase 1 | Đầu ra / Kiểm chứng chính |
|---|---|---|
| `signatures/nonce_theory.md` | Chứng minh công thức đại số và phân tích 4 ca biên | Công thức (3)–(4) + pseudocode `recover_private_key` |
| `signatures/vulnerable_signer.py` | Mô phỏng 4 failure mode F1–F4 trên `BaseECDSASigner` | Cả 4 mode sinh chữ ký hợp lệ (`verify() == True`) nhưng lộ `k` |
| `signatures/repeated_r_detector.py` | Phát hiện lặp `r` theo luồng $O(1)$/chữ ký, $O(N)$ tổng | `precision = 1.000`, `recall = 1.000` trên `D3_signatures.csv` |
| `signatures/nonce_reuse_attacker.py` | Khôi phục `d`, xử lý 4 tổ hợp dấu Low-S, xác minh `d·G == Q` | Tự kiểm nội bộ `6/6` kịch bản đều `PASS` |
| `data/D3_signatures.csv` | Synthetic corpus chuẩn D3 (6 run, 333 chữ ký P-256, 23 cột) | Không lưu khóa bí mật (`ground_truth_k=null`); kiểm chứng QA tự động |
| `signatures/test_nonce_attack.ipynb` | Walkthrough `k=4`, kiểm 4 ca biên, quét lưới 13 cấu hình | Xuất 24 dòng chuẩn `D6` (0 lỗi `jsonschema`) vào `data/D6_timing.csv` |

---

## 2. Nền tảng Toán học & Phân tích Ca biên (`signatures/nonce_theory.md`)

### 2.1 Suy ra công thức khôi phục khóa riêng `d`

Trên đường cong P-256 bậc nguyên tố $n$ với điểm sinh $G$ và khóa công khai $Q = d \cdot G$, một chữ ký ECDSA $(r, s)$ trên thông điệp $m$ được tính theo FIPS 186-5 §6.4:

$$e = \operatorname{truncate}_{\lceil \log_2 n \rceil}\big(\operatorname{SHA-256}(m)\big), \qquad r = x(k \cdot G) \bmod n, \qquad s \equiv k^{-1}(e + r \cdot d) \pmod n$$

Khi kẻ tấn công quan sát được hai chữ ký $(r, s_1)$ và $(r, s_2)$ của **cùng một khóa $d$** dùng **cùng một nonce $k$** trên hai thông điệp khác nhau ($e_1 \ne e_2$), giá trị $r$ trùng nhau vì $r$ chỉ phụ thuộc vào $k \cdot G$. Trừ hai phương trình theo modulo $n$ sẽ triệt tiêu $d$:

$$s_1 - s_2 \equiv k^{-1}(e_1 - e_2) \pmod n \implies k \equiv (e_1 - e_2)(s_1 - s_2)^{-1} \pmod n$$

Sau khi có $k$, thay ngược vào phương trình ban đầu để suy ra khóa ký bí mật $d$:

$$d \equiv (k \cdot s_1 - e_1) \cdot r^{-1} \pmod n$$

- **Độ phức tạp:** Chỉ tốn **2 phép nghịch đảo modulo** bằng thuật toán Euclid mở rộng ($O(\log n)$ phép toán số học trên $\mathbb{F}_n$, tính bằng micro-giây), hoàn toàn không giải bài toán ECDLP ($O(\sqrt{n}) \approx 2^{128}$ phép toán nhóm trên P-256).

### 2.2 Tổng hợp 4 ca biên bắt buộc xử lý (§5.1–§5.4)

| Ca biên | Điều kiện xảy ra | Tác động nếu bỏ qua | Cách xử lý trong `nonce_reuse_attacker.py` |
|---|---|---|---|
| **5.1 Trùng thông điệp (`e₁ == e₂`)** | Ký cùng thông điệp với cùng `k` | $s_1 \equiv s_2 \pmod n \implies (s_1 - s_2)^{-1}$ không tồn tại, gây crash chia cho `0` | Bỏ qua cặp có `denom == 0`, trả về `success = False` nếu mọi cặp đều suy biến |
| **5.2 Mơ hồ dấu (Low-S canonicalization)** | Thư viện/JWS chuẩn hóa $s \leftarrow \min(s, n - s)$ | Áp dụng thẳng công thức cho `d` sai dù $r$ trùng | Thử đủ **4 tổ hợp dấu** $(\pm s_i, \pm s_j) \in \{s_i, n - s_i\} \times \{s_j, n - s_j\}$ và lọc bằng $d \cdot G == Q$ |
| **5.3 Nhóm `r` lẫn nhiều khóa** | Trộn chữ ký từ nhiều `key_id` hoặc va chạm `r` | Ghép nhầm cặp khác khóa cho ra ứng viên `d` rác | Hỗ trợ `group_by_key=True` ở detector và **bắt buộc** xác minh $d \cdot G == Q$ ở attacker |
| **5.4 Chỉ có 1 chữ ký (`m = 1`)** | Chưa quan sát được lần lặp `r` nào | Không đủ phương trình tuyến tính để giải 2 ẩn $(k, d)$ | Trả `success = False` kèm thông báo lý do rõ ràng, không đoán nghiệm |

---

## 3. Thiết kế Lab Signer Dễ tổn thương (`signatures/vulnerable_signer.py`)

`vulnerable_signer.py` sử dụng **Strategy Pattern** gắn vào `BaseECDSASigner` (`signatures/base_signer.py`), giữ nguyên toàn bộ đường dẫn toán học ECDSA chuẩn (chữ ký tạo ra vẫn qua được `BaseECDSASigner.verify()`) và ép buộc guardrail `_assert_lab_key_id("LAB-")` để chặn nạp khóa production.

| Mode (`NonceClass`) | `SignerVersion` trong Schema D3 | Cơ chế mô phỏng lỗi sinh `k` | Ghi chú & Bối cảnh |
|---|---|---|---|
| **F1** `reuse_constant` | `vulnerable_constant` | Sinh hoặc cố định duy nhất một giá trị `k` cho mọi chữ ký | Demo mặc định `k = 4` theo §C.4 (tham số minh họa bằng tay, không gắn CVE; bối cảnh lịch sử: Sony PS3, 2010) |
| **F2** `reuse_restart` | `vulnerable_restart_seed` | Mỗi đợt `restart()` chọn `epoch_seed` $\in [0, 2^{\text{seed\_space\_bits}})$ rồi băm `SHA-256("restart-nonce:<epoch_seed>")` | Va chạm giữa các lần khởi động theo nguyên lý chuồng bồ câu / nghịch lý ngày sinh nhật |
| **F3** `reuse_sparse` | `vulnerable_sparse_reuse` | Với xác suất $\rho \in [0, 1]$, lấy lại ngẫu nhiên một `k` đã dùng từ pool; ngược lại sinh mới | Mô phỏng rò rỉ bộ đệm / race condition (bối cảnh: Android `SecureRandom`, 2013); số chữ ký tới lần lặp đầu tuân theo phân phối hình học $\mathbb{E} \approx 1/\rho$ |
| **F4** `low_entropy` | `vulnerable_low_entropy` | Rút `k` độc lập trong không gian hẹp $[1, 2^{\text{entropy\_bits}} - 1]$ | Bị lộ kép: trùng `r` theo đường cong sinh nhật $O(2^{\text{bits}/2})$ **và** có thể vét cạn trực tiếp tầng L4 ngay cả từ 1 chữ ký |
| **G (Control)** `random_ok` | `random_ok` | `RandomNonceStrategy` dùng CSPRNG (`secrets`) | Đối chứng âm an toàn (baseline chưa áp RFC 6979) |
| **P (Patched)** `deterministic` | `rfc6979` | `RFC6979NonceStrategy` (`signatures/rfc6979_signer.py`) | Bản vá tất định $k = f(d, H(m))$; nối sang Phase 2 |

---

## 4. Kiến trúc Phát hiện & Khôi phục (`repeated_r_detector.py` & `nonce_reuse_attacker.py`)

Hai tác vụ **phát hiện** và **khôi phục** được tách thành hai module độc lập có giao diện tương thích trực tiếp với cả đối tượng `SignatureResult` lẫn bản ghi `dict` đọc từ `data/D3_signatures.csv`:

1. **`RepeatedRDetector` (`signatures/repeated_r_detector.py`):**
   - Dùng bảng băm `r -> [signatures]` (hoặc `(key_id, r)` khi `group_by_key=True`), đạt độ phức tạp $O(1)$ amortized cho mỗi chữ ký streaming (`add()`) và $O(N)$ cho toàn batch (`detect_repeated_r()`).
   - Ghi nhận trực tiếp `sigs_to_first_repeat()` và cung cấp hàm `evaluate_against_ground_truth()` để tính `precision`, `recall`, `F1`.
2. **`recover_private_key()` (`signatures/nonce_reuse_attacker.py`):**
   - Chuẩn hóa hash đầu vào bằng `hash_hex_to_e()` (cắt bit đúng chuẩn FIPS 186-5 §6.4 để không lệch phương trình khi ký).
   - Giới hạn mẫu mỗi nhóm tối đa `max_pairs_per_group = 66` ($\binom{12}{2}$ cặp) nhằm tránh bùng nổ $O(m^2)$ khi nhóm `reuse_constant` có hàng nghìn chữ ký.
   - Chấm điểm đa số phiếu (`candidate_votes`) trên các cặp hợp lệ và **chỉ xác nhận thành công (`verified_by_public_key = True`)** khi $d \cdot G == Q$.

---

## 5. Tập dữ liệu Synthetic Corpus D3 (`data/D3_signatures.csv`)

Corpus được sinh bởi `scripts/generate_d3_corpus.py` trên đường cong **P-256** (cập nhật đồng bộ header tại commit `05fa9d3`), gồm **333 dòng** và **23 cột** khớp 100% `data/schema_definition.json` `v1.3.1` (bổ sung `curve_id`, `pub_x`, `pub_y`, `hash_alg="sha256"`, `ground_truth_k`). Không có khóa bí mật `d` hay nonce `k` nào (`ground_truth_k=null`) được lưu xuống đĩa.

| `run_id` | `nonce_class` | `signer_version` | Số chữ ký ($N$) | Số `r` phân biệt | Thông điệp phân biệt | `repeated_r=True` | Số nhóm trùng | Khôi phục `d` (`recover_private_key`) | Số cặp đã xét |
|---|---|---|---:|---:|---:|---:|---:|:---:|---:|
| `run-c-ctrl-random` | `random_ok` | `random_ok` | 50 | 50 | 50 | 0 | 0 | `False` | 0 |
| `run-c-f1-constant` | `reuse_constant` | `vulnerable_constant` | 25 | 1 | 25 | 25 | 1 | `True` | 66 |
| `run-c-f2-restart` | `reuse_restart` | `vulnerable_restart_seed` | 36 | 5 | 36 | 36 | 5 | `True` | 130 |
| `run-c-f3-sparse` | `reuse_sparse` | `vulnerable_sparse_reuse` | 70 | 55 | 70 | 27 | 12 | `True` | 18 |
| `run-c-f4-lowentropy` | `low_entropy` | `vulnerable_low_entropy` | 90 | 88 | 90 | 4 | 2 | `True` | 2 |
| `run-c-rfc6979-safe` | `deterministic` | `rfc6979` | 62 | 61 | 61 | 2 | 1 | `False` | 1 |
| **Tổng cộng** | — | — | **333** | — | — | **94** | **21** | — | **217** |

- **Điểm kiểm chứng quan trọng trên `run-c-rfc6979-safe`:** Bộ sinh cố ý chèn 2 chữ ký **trùng thông điệp** trong 62 chữ ký của signer vá RFC 6979. Kết quả cho thấy dù `repeated_r = True` (2 chữ ký có cùng `r`), do $e_1 = e_2$ (ca biên 5.1) nên `recover_private_key()` trả về `success = False` — không rò rỉ bất kỳ thông tin nào về khóa riêng.
- **Đánh giá `RepeatedRDetector` trên toàn bộ `D3_signatures.csv`:**
  - Cả hai chế độ `group_by_key=False` và `group_by_key=True` đều đạt **`precision = 1.000`, `recall = 1.000`, `F1 = 1.000`** (`TP = 94, FP = 0, FN = 0, TN = 239`), đạt tiêu chí chấp nhận ở §C.2.

---

## 6. Kết quả Kiểm thử Tự động (`signatures/test_nonce_attack.ipynb` & `data/D6_timing.csv`)

### 6.1 Walkthrough minh họa `k = 4` (Phần 1 của notebook)

Dùng `make_vulnerable_signer("reuse_constant", ..., strategy_kwargs={"k": 4})` ký 2 thông điệp `b"transfer:to=alice:amount=10"` và `b"transfer:to=mallory:amount=99999"`, hai chữ ký thu được có cùng giá trị `r = 102369864249653057322725350723741461599905180004905897298779971437827381725266`. Bộ tấn công khôi phục chính xác tuyệt đối `k_recovered = 4` và `d_recovered == d_true`.

### 6.2 Kiểm chứng 4 ca biên (Phần 2 của notebook)

| Ca biên | Kịch bản kiểm thử thực tế | Kết quả quan sát | Trạng thái |
|---|---|---|---|
| **5.1** `e₁ = e₂` | Ký `b"same-message"` 2 lần với `k=4` | `r` giống nhau, `s` giống nhau, `recover_private_key().success == False` | **PASS** |
| **5.2** Low-S flip | Chuẩn hóa `s_b_lowS = min(s_B, n - s_B)` | Kiểm tra cả hai dấu (`s2 bị lật dấu: False` trên mẫu cụ thể), thử 4 tổ hợp vẫn ra `d == d_true` | **PASS** |
| **5.3** Nhóm `r` lẫn 2 khóa | Trộn chữ ký `signerB` cùng `r` với `signer` | Lọc đúng khóa A qua `public_key` (`d == d_true`) | **PASS** |
| **5.4** Chỉ có 1 chữ ký | Truyền danh sách 1 chữ ký duy nhất | Trả `success == False`, không crash | **PASS** |

### 6.3 Quét lưới 13 cấu hình thực nghiệm (Phần 3–4 của notebook → `data/D6_timing.csv`)

Kết quả đo đạc thực nghiệm Phase 1 (24 dòng metric ghi mới ở commit `25f8e55`; ngoài ra `data/D6_timing.csv` hiện mở rộng lên tổng cộng `113` dòng khi gộp thêm dữ liệu Phase 2, Track D, kiểm thử `10^5` chữ ký và TB5, tất cả đều pass `jsonschema`):

| `nonce_class` | Tham số (`seed` / cấu hình) | $N$ (`n_sigs`) | `sigs_to_first_repeat` | `pairs_examined` | `recovery_time_ms` | `recovered_correct` |
|---|---|---:|---:|---:|---:|:---:|
| `reuse_constant` | `seed=1005` | 5 | 2 | 10 | 151.48 | `True` |
| `reuse_constant` | `seed=1020` | 20 | 2 | 66 | 822.73 | `True` |
| `reuse_constant` | `seed=1050` | 50 | 2 | 66 | 855.50 | `True` |
| `reuse_restart` | `seed_space_bits=2, seed=2002` | 28 | 2 | 132 | 1780.13 | `True` |
| `reuse_restart` | `seed_space_bits=4, seed=2004` | 28 | 2 | 26 | 606.60 | `True` |
| `reuse_restart` | `seed_space_bits=8, seed=2008` | 28 | 2 | 18 | 562.99 | `True` |
| `reuse_sparse` | `rho=0.1, seed=3010` | 60 | 5 | 6 | 165.32 | `True` |
| `reuse_sparse` | `rho=0.3, seed=3030` | 60 | 3 | 20 | 610.57 | `True` |
| `reuse_sparse` | `rho=0.6, seed=3060` | 60 | 3 | 86 | 1347.36 | `True` |
| `low_entropy` | `entropy_bits=8, seed=4008` | 80 | 12 | 21 | 251.81 | `True` |
| `low_entropy` | `entropy_bits=10, seed=4010` | 80 | 32 | 7 | 95.18 | `True` |
| `low_entropy` | `entropy_bits=14, seed=4014` | 80 | `NaN` | 0 | 0.09 | `False` |
| `random_ok` | (CSPRNG control) | 60 | `NaN` | 0 | 0.06 | `False` |

- **Tỉ lệ khôi phục thành công theo mode:** `reuse_constant = 100.0%`, `reuse_restart = 100.0%`, `reuse_sparse = 100.0%`, `low_entropy = 66.7%`, `random_ok = 0.0%`.

### 6.4 Phân tích trung thực kết quả âm & Ghi chú triển khai

1. **Kết quả âm tại `low_entropy (entropy_bits=14, N=80)`:** Với không gian $2^{14} = 16{,}384$ giá trị `k` và $N = 80$ chữ ký, số va chạm kỳ vọng theo nghịch lý ngày sinh nhật là $\approx \frac{80 \times 79}{2 \times 16384} \approx 0.193 < 1$. Vì vậy việc không bắt được cặp trùng `r` phản ánh đúng xác suất thống kê chứ không phải lỗi bộ tấn công. Đồng thời, trong thực tế mức `entropy_bits = 14` vẫn cực kỳ nguy hiểm vì attacker chỉ cần **1 chữ ký** để duyệt toàn bộ $16{,}384$ giá trị $k$ kiểm tra $x(k \cdot G) \bmod n == r$ (tầng L4).
2. **Chi phí `recovery_time_ms` (95–1780 ms):** Khi có nhiều cặp trong nhóm trùng `r` (`pairs_examined` từ `7` đến `132`), phần lớn thời gian nằm ở vòng lặp xác nhận $d \cdot G == Q$ bằng phép nhân điểm Python thuần trên P-256 (tối đa 4 ứng viên dấu/cặp). Phép giải đại số cho đúng 1 cặp chỉ mất dưới vài mili-giây.
3. **Chuẩn hóa dữ liệu xuất `D6`:** Notebook xử lý tường minh lỗi `pandas` tự suy diễn chuỗi rỗng ở cột `params` của `random_ok` thành `NaN` (float) thông qua hàm `clean_notes()`, đảm bảo mọi bản ghi tuân thủ kiểu `["string", "null"]` của `data/schema_definition.json`.

---

## 7. Đối chiếu Giả thuyết & Tiêu chí Chấp nhận (`docs/experimental_design.md` §C.1–§C.2)

| Mã | Giả thuyết / Tiêu chí | Kết quả đối chiếu Phase 1 |
|---|---|---|
| **HC1** | Hai chữ ký cùng `k`, khác thông điệp $\implies$ khôi phục `d` bằng vài phép nghịch đảo mod `n` (100% thành công khi có cặp hợp lệ) | **Đạt:** `100%` thành công trên mọi cặp hợp lệ (walkthrough `k=4`, 4 run F1–F4 trong D3, và 11/11 cấu hình có lặp `r` trong lưới D6), tất cả đều thỏa $d \cdot G == Q$ |
| **HC2** | `sigs_to_first_repeat` phụ thuộc cơ chế lỗi (`reuse_constant` = 2; `reuse_sparse` giảm theo $\rho$; `low_entropy` tăng theo `entropy_bits`) | **Đạt:** `reuse_constant` luôn = 2; `reuse_sparse` giảm từ 5 ($\rho=0.1$) xuống 3 ($\rho=0.3, 0.6$); `low_entropy` tăng từ 12 (8-bit) lên 32 (10-bit) |
| **Detector §C.2** | `RepeatedRDetector` đạt `precision = recall = 1.0` trên corpus có ground truth | **Đạt:** `precision = 1.000`, `recall = 1.000`, `F1 = 1.000` trên toàn bộ 333 chữ ký D3 |
| **HC3 & HC4** | Khai thác hệ thống JWT ES256 & re-test với bản vá RFC 6979 + key rotation | Chuyển tiếp sang **Phase 2** (`rfc6979_signer.py`, `system-demos/jwt-es256/`, `docs/track_c_phase2.md`) |

---

## 8. Giới hạn Thực nghiệm, Residual Risks & Chuyển tiếp Phase 2

1. **Giới hạn quy mô lưới quét trong `test_nonce_attack.ipynb`:** Lưới tham số được thu nhỏ ($N \le 90$, 1 lần chạy/cấu hình) so với lưới lý thuyết đầy đủ $N \in \{2, 10, \dots, 10^5\}$ với 30 seed/điểm ở §C.5 do chi phí ký ECDSA bằng Python thuần (~0.4 giây cho 50 chữ ký). Điều này đủ minh họa xu hướng định tính của các failure mode nhưng chưa thay thế phân tích phân phối CDF đầy đủ ở quy mô $N = 10^5$.
2. **Residual Risks (bắt buộc ghi nhận theo §1.4 & §C.9):**
   - `RepeatedRDetector` chỉ phát hiện **tái sử dụng nonce chính xác** (`r₁ == r₂`); các lỗi **lệch bit / thiên vị nonce (nonce bias)** không gây lặp `r` nhưng vẫn có thể bị khai thác qua Hidden Number Problem / lattice (Track E mở rộng).
   - Ngay cả khi khắc phục sinh `k` bằng CSPRNG (`random_ok`) hoặc RFC 6979, khóa riêng `d` vẫn có thể bị lộ qua **side-channel / fault attack (TB6)** hoặc **lưu trữ khóa plaintext (TB5)** (`signatures/key_storage.py`).
3. **Bước tiếp theo (Phase 2):** Triển khai và kiểm chứng bản vá **RFC 6979** trên $N \ge 10^5$ chữ ký (`signatures/rfc6979_signer.py`, `signatures/test_rfc6979.ipynb`), đo overhead hiệu năng, và kiểm chứng chuỗi tấn công + vá lỗi hoàn chỉnh trên hệ thống JWT ES256 (`system-demos/jwt-es256/` → `docs/track_c_phase2.md`).
