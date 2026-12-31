# Báo cáo Khắc phục Nonce Reuse — Track C (Phase 2)

> **Trạng thái:** COMPLETED (Phase 2 — Phát hiện lặp `r`, Mitigation RFC 6979 & Re-test) · **Đường cong mục tiêu:** NIST P-256 (`secp256r1`, khóa lab tiền tố `LAB-`)  
> **Phạm vi & Nguyên tắc (`docs/experimental_design.md` §1.5):** Kế thừa baseline dễ tổn thương từ [docs/track_c_phase1.md](track_c_phase1.md), Phase 2 triển khai và kiểm chứng lớp phát hiện `repeated_r`, bản vá sinh nonce tất định chuẩn **RFC 6979**, đối chứng phân phối/chi phí hiệu năng, và tái kiểm thử (identical re-test) trên hệ thống JWT ES256.  
> **Tài liệu liên kết:** [docs/track_c_phase1.md](track_c_phase1.md) · [docs/experimental_design.md](experimental_design.md) · [docs/threat_model.md](threat_model.md) · [signatures/nonce_theory.md](../signatures/nonce_theory.md) · [data/schema_definition.json](../data/schema_definition.json)

---

## 1. Tổng quan & Chuỗi phụ thuộc Phase 2

Mục tiêu của Phase 2 là chặn tận gốc sự sụp đổ work factor ở tầng **L3** (`docs/threat_model.md`) bằng hai cơ chế bổ trợ: **(1) phát hiện nhanh** khi khóa có dấu hiệu tái sử dụng `r` trong luồng chữ ký, và **(2) loại bỏ nguồn lỗi RNG/tái dùng `k`** bằng thuật toán sinh nonce tất định **RFC 6979**.

```mermaid
flowchart LR
    D["signatures/repeated_r_detector.py (O(N) Monitor)"] --> A["signatures/nonce_reuse_attacker.py (_group_by_r)"]
    R["signatures/rfc6979_signer.py (RFC 6979 HMAC-DRBG)"] --> G["scripts/generate_d3_corpus.py -> data/D3_signatures.csv"]
    R --> NB["signatures/test_rfc6979.ipynb -> data/D6_timing.csv"]
    R --> P["system-demos/jwt-es256/patched_app.py + test_retest.ipynb"]
    G --> D
    A --> P
    D --> RPT["docs/track_c_phase2.md"]
    NB --> RPT
    P --> RPT
```

| Thành phần Phase 2 | Vai trò | Kiểm chứng / Số liệu chính |
|---|---|---|
| `signatures/repeated_r_detector.py` | Phát hiện chữ ký trùng `r` (streaming & batch) | `precision = 1.000`, `recall = 1.000`, `F1 = 1.000` trên `D3` (333 chữ ký) |
| `signatures/rfc6979_signer.py` | Cài đặt RFC 6979 §3.2 (`HMAC-SHA256` DRBG) | Khớp `100%` KAT §A.2.5 (`"sample"`, `"test"`); `500/500` & `100,000/100,000` chữ ký khác `r` |
| `data/D3_signatures.csv` | Bổ sung `run-c-rfc6979-safe` (62 chữ ký) vào corpus `D3` (23 cột, `05fa9d3`) | Gồm 60 msg phân biệt + 2 msg trùng có ý (`repeated_r=True`, recovery=`False`) |
| `data/D5_verifier_matrix.csv` | Ma trận kiểm thử JWT ES256 verifier (FC3, 39 dòng) | `v0_vuln`: `10/13` policy match (`forged_admin` granted); `v1_patched` & `ref`: `13/13` |
| `signatures/test_rfc6979.ipynb` | Đối chứng CSPRNG vs RFC 6979 (phân phối & overhead) | Overhead hiệu chỉnh `1.0008x` (`+0.08%`) trên toàn quy trình (`97e5c59`); `20/20` tất định |
| `system-demos/jwt-es256/patched_app.py` | Tích hợp RFC 6979 + Key Rotation + Encrypted Keystore TB5 | Re-test từ chối token giả khóa cũ (`401`), `new_r_values_distinct=True`, `key_extracted=0` |

---

## 2. Module Phát hiện Trùng `r` (`signatures/repeated_r_detector.py`)

### 2.1 Kiến trúc & Tách bạch trách nhiệm

Thay vì gộp việc phát hiện vào thuật toán tấn công, `RepeatedRDetector` tách riêng tầng **giám sát/cảnh báo** khỏi tầng **khôi phục khóa**:

- **Cấu trúc bảng băm $O(1)$ amortized / $O(N)$ tổng thể:** Mỗi lần gọi `add(sig)` ánh xạ `r` (khi `group_by_key=False`) hoặc `(key_id, r)` (khi `group_by_key=True`) vào danh sách chữ ký tương ứng.
- **Hai chế độ gom nhóm rõ ràng:**
  - `group_by_key=False` (mặc định): tương thích trực tiếp với hàm `_group_by_r()` trong `signatures/nonce_reuse_attacker.py`, đồng thời phát hiện được cả sự cố nhiều khóa khác nhau dùng chung nguồn entropy lỗi (kiểu Android `SecureRandom`).
  - `group_by_key=True`: tách riêng theo từng `key_id` để tránh nhầm lẫn nếu luồng trộn nhiều khóa (ca biên 5.3 trong `signatures/nonce_theory.md`).
- **Đo trực tiếp `sigs_to_first_repeat()` & `evaluate_against_ground_truth()`:** Ghi nhận chỉ số 1-based của chữ ký đầu tiên gây va chạm `r` và tính `precision`, `recall`, `F1` đối chiếu với cột ground truth `repeated_r` trong `data/D3_signatures.csv`.

### 2.2 Kết quả tự kiểm & đánh giá trên `D3_signatures.csv`

Chạy trực tiếp `python -m signatures.repeated_r_detector` cho kết quả đạt `100%` các assertion:

| Bài kiểm thử | Cấu hình | Kết quả đo được |
|---|---|---|
| Streaming `reuse_constant` (`k=7`, 5 chữ ký) | `group_by_key=False` | Cờ va chạm `[False, True, False, False, False]`, `sigs_to_first_repeat = 2`, `n_groups_repeated = 1` |
| Negative control `random_ok` (200 chữ ký) | `group_by_key=False` | `n_groups_repeated = 0` |
| Trộn 2 `key_id` ép nhãn lẫn (`sigA1, sigA2, sigB1`) | `group_by_key=True` | `n_groups_repeated = 1` (tách đúng nhóm của khóa A) |
| Đánh giá trên toàn bộ `data/D3_signatures.csv` (333 dòng) | Cả `group_by_key=False` & `True` | **`precision = 1.000`, `recall = 1.000`, `F1 = 1.000`** (`TP=94, FP=0, FN=0, TN=239`) |

Kết quả này đáp ứng đầy đủ tiêu chí chấp nhận ở `docs/experimental_design.md` §C.2 (*"detector precision = recall = 1.0 trên corpus có ground truth"*).

---

## 3. Sinh Nonce Tất định theo RFC 6979 (`signatures/rfc6979_signer.py`)

### 3.1 Cơ chế hoạt động (RFC 6979 §2.3 & §3.2)

`RFC6979NonceStrategy` (`name = "deterministic"`, khớp `nonce_class = "deterministic"` và `signer_version = "rfc6979"` trong `data/schema_definition.json`) thay thế hoàn toàn nguồn ngẫu nhiên lúc ký bằng hàm tất định:

$$k = \operatorname{HMAC\text{-}DRBG}_{\text{SHA-256}}\big(d,\, \operatorname{bits2octets}(H(m))\big)$$

Quy trình triển khai trong `generate_k_rfc6979()` bám sát từng bước (a)–(h) của RFC 6979 §3.2:
1. Chuyển đổi chuẩn hóa `_int2octets(d, rlen)` và `_bits2octets(H(m), n)` (với `_bits2int` giữ lại đúng $q\text{len} = \lceil \log_2 n \rceil$ bit bên trái nhất của digest theo FIPS 186-5).
2. Khởi tạo $V = \texttt{0x01}^{32}$, $K = \texttt{0x00}^{32}$, cập nhật hai vòng HMAC-SHA256 với `x_bytes || h1_octets` (hỗ trợ tùy chọn `extra_entropy` theo RFC 6979 §3.6 nếu cần phòng vệ bổ sung trước fault attack).
3. Rút khối $T$ từ `HMAC(K, V)` tới khi đủ độ dài `rlen`, giải mã `k = _bits2int(T, qlen)` và lặp lại cập nhật `(K, V)` nếu $k \notin [1, n - 1]$.

Vì $k$ là hàm mật mã một chiều của cặp `(d, H(m))`:
- Hai thông điệp khác nhau ($m_1 \ne m_2 \implies H(m_1) \ne H(m_2)$) dẫn đến hai giá trị $k_1 \ne k_2$ độc lập giả ngẫu nhiên, **triệt tiêu tận gốc cả 4 lớp lỗi F1–F4** bất kể trạng thái PRNG của hệ điều hành.
- Cùng một thông điệp ($m_1 = m_2$) sinh ra đúng một chữ ký $(r, s)$ duy nhất — rơi vào ca biên `5.1` ($e_1 = e_2 \implies s_1 - s_2 \equiv 0 \pmod n$), không làm lộ khóa.

### 3.2 Xác minh Known-Answer Test (KAT) chính thức RFC 6979 Phụ lục A.2.5

Tự kiểm trực tiếp bằng `python -m signatures.rfc6979_signer` trên **NIST P-256 + SHA-256**:

1. **Khóa công khai tham chiếu:** `Q = x·G == (Ux, Uy)` khớp `True`.
2. **Vector `b"sample"`:** `k` (`0xA6E3C57D...8AAD60`), `r` (`0xEFD48B2A...AF3716`), `s` (`0xF7CB1C94...3ACDA8`) — **khớp 100%** (`k=True, r=True, s=True`).
3. **Vector `b"test"`:** `k` (`0xD16B6AE8...0008E0`), `r` (`0xF1ABB023...D38367`), `s` (`0x019F4113...6F0083`) — **khớp 100%** (`k=True, r=True, s=True`).
4. **Kiểm tra 500 thông điệp phân biệt:** `500/500` giá trị `r` phân biệt, `500/500` chữ ký vượt qua `BaseECDSASigner.verify()`, và `recover_private_key()` trả về `success = False`.

---

## 4. Cập nhật Corpus D3 với Mẫu RFC 6979 (`data/D3_signatures.csv`)

Trong `scripts/generate_d3_corpus.py`, run `run-c-rfc6979-safe` được bổ sung vào `data/D3_signatures.csv` (đồng bộ 23 cột chuẩn schema `v1.3.1`), nâng tổng corpus lên **333 chữ ký P-256 trên 6 run**. Điểm thiết kế đặc biệt của run này là cố ý kèm **2 chữ ký trùng thông điệp (`dup_msg`)** bên cạnh 60 thông điệp khác nhau:

| Nhóm run trong `D3_signatures.csv` | `nonce_class` | `N` | `uniq_r` | `uniq_msg` | `repeated_r=True` | `recover_private_key().success` | Ý nghĩa kiểm chứng |
|---|---|---:|---:|---:|---:|:---:|---|
| F1–F4 (`run-c-f1`..`run-c-f4`) | `reuse_*` / `low_entropy` | 221 | 149 | 221 | 92 (20 nhóm) | **`True`** (4/4 run) | Lỗi sinh `k`: cùng `r` + khác thông điệp $\implies$ **lộ `d`** |
| Control (`run-c-ctrl-random`) | `random_ok` | 50 | 50 | 50 | 0 (0 nhóm) | `False` | CSPRNG an toàn: không lặp `r` |
| **Patched (`run-c-rfc6979-safe`)** | **`deterministic`** | **62** | **61** | **61** | **2 (1 nhóm)** | **`False`** (`pairs=1`) | **60 msg khác nhau không lặp `r`; 2 msg trùng cho `r` giống nhưng `e₁=e₂` nên không lộ gì** |

Thiết kế này tách bạch rõ trong thực nghiệm: `repeated_r = True` **chỉ nguy hiểm khi xảy ra trên hai thông điệp khác nhau ($e_1 \ne e_2$)**; tính tất định của RFC 6979 bảo toàn tuyệt đối khóa riêng ngay cả khi ký lại cùng thông điệp.

---

## 5. So sánh Tính Ngẫu nhiên vs. Tính Tất định (`signatures/test_rfc6979.ipynb` & `data/D6_timing.csv`)

Notebook `signatures/test_rfc6979.ipynb` thực hiện đối chứng trực tiếp giữa `RandomNonceStrategy` (CSPRNG) và `RFC6979NonceStrategy` (dùng chung một khóa P-256 lab):

### 5.1 Tính tất định & Phân phối thống kê của `k`

| Khía cạnh kiểm chứng | `RandomNonceStrategy` (CSPRNG) | `RFC6979NonceStrategy` (RFC 6979) | Kết luận |
|---|---:|---:|---|
| **KAT RFC 6979 §A.2.5 (`b"sample"`)** | — | `k == expected_k` (`True`) | Cài đặt chuẩn xác |
| **Ký lại 1 thông điệp 20 lần** | **20** giá trị `k` phân biệt | **1** giá trị `k` duy nhất | Loại bỏ hoàn toàn khả năng lệch/va chạm giữa các thông điệp |
| **Phân phối `k/n` ($N=300$ msg khác nhau)** | `mean = 0.5118`, `stdev = 0.2907` | `mean = 0.4710`, `stdev = 0.2776` | Không thấy thiên lệch bất thường |
| **Tỉ lệ $k \ge n/2$ (kỳ vọng $\approx 0.5$)** | `0.517` | `0.467` | Cân đối hai nửa khoảng $[1, n-1]$ |
| **Dải `bit_length(k)`** | `[250, 256]` | `[249, 256]` | Phủ đều miền 256-bit |

*(Lưu ý phương pháp luận trong notebook: sự tương đồng phân phối thống kê trên 300 mẫu chỉ xác nhận không có độ lệch thô ở HMAC-DRBG, không thay thế định nghĩa ngẫu nhiên mật mã học vì RFC 6979 là tất định theo thiết kế.)*

### 5.2 Overhead hiệu năng (`data/D6_timing.csv`)

`data/D6_timing.csv` ghi nhận 3 đợt đo đạc `experiment="rfc6979_overhead"` ($N = 400$ chữ ký, 5 lần lặp lấy median trên P-256 Python thuần):

| Đợt đo (`git_commit`) | `random_ok` (toàn quy trình) | `rfc6979` (toàn quy trình) | Overhead toàn quy trình (`full_sign`) | `Random.generate()` vs `RFC6979.generate()` | Tỉ lệ riêng bước `generate()` |
|---|---:|---:|---:|---:|---:|
| `b62152e` (legacy `x1000`) | `17.7818 ms/sig` | `19.0264 ms/sig` | **`1.07x`** | — | **`19.988x`** |
| `25f8e55` (legacy `x1000`) | `14.7527 ms/sig` | `16.3806 ms/sig` | **`1.1103x`** | `1.38 µs` vs `32.53 µs` | **`23.4952x`** |
| `97e5c59` (`corrected_wall_time_ns`) | `10,347,372 ns` (`10.35 ms/sig`) | `10,356,104 ns` (`10.36 ms/sig`) | **`1.0008x` (+0.08%)** | — | **`8.2208x`** |

- **Giải thích kỹ thuật:** Khi đo chính xác bằng `corrected_wall_time_ns` (commit `97e5c59`), chênh lệch thời gian của RFC 6979 trên toàn quy trình ký P-256 thuần Python (`10,356,104 ns` so với `10,347,372 ns`) chỉ là **`+8.73 µs` (`+0.08%`, `1.0008x`)**, và ở phép đo quy mô $10^5$ chữ ký kết hợp OpenSSL P-256 (Mục 6.3), tốc độ trung bình đạt **`161.93 µs/chữ ký`** (`161,925 ns`). Do đó, **overhead của RFC 6979 là hoàn toàn không đáng kể trong thực tế**.
- **Ghi chú minh bạch dữ liệu cũ (§1.4):** Các dòng đo cũ (`b62152e`, `25f8e55`) nhân nhầm hệ số `1000` khi ghi `wall_time_ns` và vẫn được giữ lại làm dữ liệu lịch sử; biểu đồ và bảng tổng hợp chính trong `scripts/plot_all_charts.ipynb` lọc trực tiếp các bản ghi `corrected_wall_time_ns` chuẩn nanosecond (`10,347,372 ns` và `10,356,104 ns`).

---

## 6. Tích hợp vào Hệ thống JWT ES256 & Identical Re-test (`patched_app.py`)

Bản vá trong `system-demos/jwt-es256/patched_app.py` (kiểm chứng lại bởi `system-demos/jwt-es256/test_retest.ipynb` và `system-demos/jwt-es256/CLI-demo/artifacts/retest_evidence.json`) kết hợp 3 lớp phòng thủ theo `docs/experimental_design.md` §C.6–C.7:

1. **Sinh nonce RFC 6979 (`RFC6979_DETERMINISTIC_HMAC_SHA256`):** Hàm `rfc6979_generate_k()` trên P-256 thay thế nonce cố định của `app.py`.
2. **Key Rotation & Thu hồi khóa cũ (`kid`):** Sinh cặp khóa mới (ví dụ `active_kid = "jwt-es256-k1-1795939489-a9eebb"` trong `test_retest.ipynb`), gỡ `kid` cũ (`jwt-es256-signing-key`) khỏi `/jwks` và khước từ xác thực bằng khóa cũ.
3. **Encrypted Keystore TB5 (`signatures/key_storage.py`):** Lưu khóa ký bằng `Scrypt + AES-256-GCM` kèm AAD ràng buộc tham số đường cong và siết quyền file OS (`0600` / Windows ACL).

**Kết quả Identical Re-test quan sát được (`test_retest.ipynb` & `retest_evidence.json`):**
- Hai token mới phát hành cho `retest-alice` và `retest-bob` có `r` hoàn toàn khác nhau (`new_r_values_distinct = True`).
- Gọi `recover_private_key()` trên cặp chữ ký mới trả về **`False`** (`new_key_recovery_success = False`).
- Gửi lại JWT `role=admin` ký bằng khóa cũ đã bị lộ tới `/admin/flag` bị từ chối với HTTP **`401`** (`old_forged_admin_http_status = 401`).
- Token `role=user` hợp lệ của khóa mới bị chặn quyền admin với HTTP **`403`** (`new_user_admin_http_status = 403`).

### 6.2 Ma trận Kiểm thử Verifier D5 (`data/D5_verifier_matrix.csv` — FC3)

Dataset phụ [data/D5_verifier_matrix.csv](../data/D5_verifier_matrix.csv) do `scripts/generate_d5_corpus.py` (`SEED = 20261210`) sinh ra gồm **39 dòng** (**13 lớp token $\times$ 3 verifier**, `0` lỗi `jsonschema`) và được trực quan hóa tại `scripts/plot_all_charts.ipynb`:

| Phiên bản Verifier | Số lớp chấp nhận | Khớp Policy an toàn | Token `forged_admin_leaked_key` | Các lỗ hổng bị khai thác |
|---|---:|---:|---|---|
| `v0_vuln_jwt_app` (`app.py`) | `6/13` | **`10/13`** | `accept` (**`granted`**) | Bỏ qua kiểm tra `kid` (`missing_kid`, `unknown_kid` đều `accept`) & chấp nhận khóa đã lộ |
| `v1_patched_jwt_app` (`patched_app.py`) | `3/13` | **`13/13`** | `reject` (`denied_401`) | Chặn 100% token giả, `kid` thiếu/thu hồi/lạ, `alg=none`/`HS256`, hết hạn, `r/s=0` |
| `ref_cryptography_es256` | `3/13` | **`13/13`** | `reject` (`denied_401`) | Đồng thuận 100% với bản vá `v1_patched_jwt_app` |

*(Ghi chú trung thực về `high_s_malleable`: cả `v0`, `v1` và `cryptography` đều chấp nhận chữ ký lật dấu $(r, n-s)$ cho user bình thường do FIPS 186-5 / RFC 7518 cho phép cả hai dạng `(r, s)` và `(r, n - s)` trừ khi ép chính sách Low-S riêng.)*

### 6.3 Kiểm thử quy mô $10^5$ chữ ký RFC 6979 & Lớp Bảo vệ Lưu trữ TB5 (`scripts/run_track_c_scale_and_storage.py`)

Bổ sung đóng kín tiêu chí $\ge 10^5$ chữ ký ở §C.2 và ghi nhận định lượng lớp lưu trữ TB5 (`key_extracted`) vào `data/D6_timing.csv`:
- **`rfc6979_scale_100k` ($N = 100{,}000$ thông điệp phân biệt trên P-256):**
  - Sinh và ký `100,000` chữ ký dùng `generate_k_rfc6979()` + OpenSSL `k·G`, xác minh chéo `100/100` chữ ký mẫu bằng `cryptography`: thu được **`100,000/100,000` giá trị `r` phân biệt (`repeated_r_count = 0`)**.
  - Tốc độ trung bình toàn quy trình ký + kiểm tra: **`161.93 µs/chữ ký`** (`161,925 ns`), thời gian quét phát hiện trên `100,000` mẫu bởi `RepeatedRDetector`: **`341.25 ms`**.
- **`key_storage_access` (TB5 — `signatures/key_storage.py`):**
  - `jwt-es256` (Track C, P-256): `plaintext_storage` $\implies$ `key_extracted = 1` $\to$ `protected_storage` (`Scrypt + AES-256-GCM`) $\implies$ `key_extracted = 0`.
  - `ecdh-api` (Track D, `DEMO64`): `plaintext_storage` $\implies$ `key_extracted = 1` $\to$ `protected_storage` $\implies$ `key_extracted = 0`.

*(Chi tiết kiến trúc và kết quả System Demo 1 xem thêm tại [docs/system_demo_jwt.md](system_demo_jwt.md).)*

---

## 7. Đối chiếu Tiêu chí Chấp nhận (`docs/experimental_design.md` §C.1–§C.2)

| Tiêu chí / Giả thuyết | Ngưỡng kỳ vọng (§C.2) | Kết quả thực nghiệm quan sát | Trạng thái |
|---|---|---|---|
| **Detector `repeated_r`** | `precision = recall = 1.0` trên corpus có ground truth | `precision = 1.000`, `recall = 1.000`, `F1 = 1.000` trên `D3_signatures.csv` (333 dòng) | **PASS** |
| **KAT RFC 6979** | Khớp vector chuẩn RFC 6979 §A.2.5 | Khớp `100%` cả `"sample"` và `"test"` (`k, r, s`) | **PASS** |
| **Signer vá không lặp `r` trên thông điệp khác nhau** | `repeated_r == 0` trên $\ge 10^5$ chữ ký; recovery thất bại 100% | **`repeated_r == 0` trên `100,000` chữ ký P-256** (`run_track_c_scale_and_storage.py`), cộng `500` chữ ký Python thuần (`rfc6979_signer.py`) & `200` chữ ký đối chứng (`negative_control_test.ipynb`), `recovery = False` | **PASS** |
| **HC3 & HC4 — Rotation, Re-test & Ma trận D5** | Token khóa cũ bị từ chối 100%; token mới không khôi phục được `d` | Token giả khóa cũ nhận `401`; `D5` đạt `13/13` policy match trên `v1_patched` & `ref_cryptography` | **PASS** |
| **TB5 — Secure Storage (`§S.4`)** | `key_extracted`: `1` (plaintext) $\to$ `0` (protected) | `jwt-es256` và `ecdh-api` đều `1 -> 0` (có self-test mở khóa hợp lệ khi đủ passphrase) | **PASS** |

---

## 8. Residual Risks & Khuyến nghị Vận hành (`docs/experimental_design.md` §C.9 & §S.1)

1. **Side-channel & Fault Injection (TB6):** RFC 6979 loại bỏ lỗi RNG, nhưng tính tất định khiến nếu có lỗi phần cứng (fault injection) làm sai lệch phép nhân điểm hoặc tính `s` trên cùng một thông điệp ở hai lần ký, hai chữ ký khác nhau với cùng thông điệp/khóa vẫn có thể làm lộ `d`. Phép toán `generate_k_rfc6979` và nhân điểm trong `base_signer.py` cũng chưa constant-time (chỉ phục vụ lab). Trong thực tế nên dùng thư viện constant-time đã kiểm toán hoặc cân nhắc RFC 6979 §3.6 (`extra_entropy` / hedged deterministic ECDSA).
2. **Cache JWKS sau Key Rotation:** Dù `patched_app.py` thu hồi ngay `kid` cũ, trong kiến trúc phân tán các Resource Server có thể cache `/jwks` → bắt buộc đặt TTL JWKS ngắn hoặc cơ chế push-revocation khi xảy ra sự cố lộ khóa.
3. **Độc lập với lớp Secure Storage (TB5 — §S.1 HS3):** Bật RFC 6979 **không** bảo vệ khóa nếu file khóa lưu plaintext trên đĩa (`key_extracted = 1`); bắt buộc kết hợp `signatures/key_storage.py` (`mode="encrypted"`, không lưu passphrase cùng keystore) hoặc HSM/KMS.
4. **Giới hạn phạm vi giám sát của `RepeatedRDetector`:** Bộ phát hiện chỉ bắt được **trùng lặp chính xác `r`**; các lỗi thiên lệch bit (nonce bias, ví dụ lộ vài bit MSB/LSB của `k`) không tạo `repeated_r` và cần kỹ thuật Hidden Number Problem / lattice (Track E mở rộng).
5. **Tác động của phép ký thuần Python trong một số notebook cũ:** Thử nghiệm `test_rfc6979.ipynb` đo trên Python thuần (`10.35 ms/sig`); bản đo quy mô $10^5$ chữ ký (`161.93 µs/chữ ký`) đã sử dụng backend OpenSSL cho phép `k·G`, còn `generate_k_rfc6979` giữ nguyên cài đặt Python HMAC-SHA256 để bảo đảm tính minh bạch kiểm toán chuẩn RFC 6979.
