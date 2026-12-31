# Kịch bản Live Demo — System Demo 1 (JWT ES256) & System Demo 2 (Static-ECDH `DEMO64`)

> **Mục tiêu & Chuẩn thiết kế:** Trình diễn trực tiếp quy trình 6 bước chuẩn trong [experimental_design.md](experimental_design.md) (§1.1, §C.6, §D.1–D.9): **Vulnerable Baseline $\to$ Bằng chứng (`repeated_r` / invalid-curve residues) $\to$ Khôi phục `d` & Tác động (`admin` JWT / giải mã AES-256-GCM) $\to$ Mitigation (RFC 6979 + Key Rotation / Strict Point Validation + Encrypted Keystore) $\to$ Identical Re-test**.
>
> **Thời lượng dự kiến:** 12–15 phút (6 phút live Demo 1 CLI + 3 phút live Demo 2 ECDH notebooks + 3–4 phút TB5/overhead + Q&A).
>
> **Ranh giới đạo đức:** Mọi thao tác tuân thủ [ETHICS_DISCLOSURE.md](ETHICS_DISCLOSURE.md) — chỉ chạy trên loopback `127.0.0.1` (hoặc LAN lab cô lập) với khóa disposable.

---

## 1. Kiểm tra trước giờ trình diễn (Pre-flight Checklist, T-5 phút)

Thực hiện trên Windows PowerShell từ thư mục gốc dự án `d:\UIT\NT219\ECC-Cryptanalysis\ECC-Cryptanalysis`:

1. **Kích hoạt đúng môi trường `.venv` & kiểm tra dependency:**
   ```powershell
   .\.venv\Scripts\python.exe -m pip check
   ```
   Kỳ vọng: `No broken requirements found.` (toàn bộ 14 gói trong `requirements.txt` và `rich` trong `CLI-demo` sẵn sàng).
2. **Mở 2 cửa sổ terminal (khuyến nghị `chcp 65001` trên CMD để hiển thị bảng Unicode/Rich đẹp):**
   - **Terminal 1 (Server):** chạy từ `system-demos\jwt-es256`.
   - **Terminal 2 (Attacker / Auditor Client):** chạy từ `system-demos\jwt-es256`.
3. **Kiểm tra cổng trống (`8001`, `8002` cho Demo 1; `8003`, `8004` cho Demo 2):** bảo đảm không có tiến trình cũ đang chiếm cổng.
4. **Chuẩn bị sẵn dữ liệu dự phòng (Fallback):** Mở sẵn tab trình duyệt/VS Code tới [track_c_phase1.md](track_c_phase1.md), [track_c_phase2.md](track_c_phase2.md), [test_nonce_attack.ipynb](../signatures/test_nonce_attack.ipynb) và [test_rfc6979.ipynb](../signatures/test_rfc6979.ipynb).

---

## 2. Kịch bản Chính — Live Demo CLI 2 Terminal (~6 phút)

### Chặng 1: Khởi chạy dịch vụ JWT ES256 dễ tổn thương (~1 phút)
- **Thao tác trên Terminal 1:**
  ```powershell
  cd system-demos\jwt-es256
  ..\..\.venv\Scripts\python.exe CLI-demo\cli.py serve vulnerable --host 127.0.0.1 --port 8001
  ```
- **Lời dẫn thuyết minh:**
  - Server sử dụng đường cong chuẩn **NIST P-256 + SHA-256 (ES256, RFC 7518 §3.4)** nhưng cố tình tái sử dụng một giá trị nonce $k$ cố định cho mọi lần ký token ([app.py](../system-demos/jwt-es256/app.py)).
  - Nhấn mạnh: **P-256 không hề yếu** ($O(\sqrt{n}) \approx 2^{128}$ cho generic ECDLP); lỗ hổng nằm ở việc vi phạm tính duy nhất của nonce $k$ (tầng sụp đổ **L3**).

### Chặng 2: Thu thập 2 JWT, khôi phục khóa ký & chiếm quyền `admin` (~2 phút)
- **Thao tác trên Terminal 2:**
  ```powershell
  cd system-demos\jwt-es256
  ..\..\.venv\Scripts\python.exe CLI-demo\cli.py attack --url http://127.0.0.1:8001
  ```
- **Điểm nhấn cần chỉ trực tiếp trên màn hình Rich CLI:**
  1. **Bước 1/4:** Gọi `/auth/login` cho 2 user bình thường (`cli-alice`, `cli-bob`). Giải mã JWS dạng `R||S` (64 byte), thấy thành phần **`r` của 2 token giống hệt nhau**.
  2. **Bước 2/4:** Khôi phục tức thời $k \equiv (e_1 - e_2)(s_1 - s_2)^{-1} \pmod n$ và $d \equiv (k \cdot s_1 - e_1) \cdot r^{-1} \pmod n$ chỉ bằng **2 phép nghịch đảo modulo**, rồi xác minh bắt buộc **`d · G == Q`** đối chiếu khóa công khai từ `/jwks`.
  3. **Bước 3/4:** Tự ký JWT mới với claim `role="admin"` hoàn toàn trong RAM (không ghi `d` ra đĩa) và gửi tới `/admin/flag`.
  4. **Kết quả quan sát:** Bảng trạng thái trả HTTP **`200`**, **`ADMIN_ACCESS_GRANTED`** và flag `FLAG{ECDSA_FIXED_NONCE_FORGES_JWT_ES256}`. Bằng chứng được lưu tại `CLI-demo/artifacts/attack_evidence.json` và token cũ lưu ở `CLI-demo/artifacts/legacy_admin.jwt`.

### Chặng 3: Vá hệ thống — RFC 6979 + Key Rotation + Encrypted Keystore (~1.5 phút)
- **Thao tác trên Terminal 1:** Nhấn `Ctrl+C` để tắt server lỗi, sau đó chạy server đã vá trên cổng `8002`:
  ```powershell
  ..\..\.venv\Scripts\python.exe CLI-demo\cli.py serve patched --host 127.0.0.1 --port 8002
  ```
- **Lời dẫn thuyết minh ([patched_app.py](../system-demos/jwt-es256/patched_app.py)):**
  - Áp dụng đồng bộ 3 lớp phòng thủ:
    1. **RFC 6979 (`RFC6979_DETERMINISTIC_HMAC_SHA256`):** Gắn nonce $k = \text{HMAC-DRBG}(d, H(m))$ + chuẩn hóa Low-S.
    2. **Key Rotation & Thu hồi:** Sinh `active_kid` mới, loại `jwt-es256-signing-key` cũ khỏi `/jwks` vì khóa cũ coi như đã thỏa hiệp hoàn toàn.
    3. **Encrypted Keystore (TB5):** Khóa mới được mã hóa bằng `Scrypt + AES-256-GCM` qua [key_storage.py](../signatures/key_storage.py).

### Chặng 4: Identical Re-test trên hệ thống đã vá (~1.5 phút)
- **Thao tác trên Terminal 2:**
  ```powershell
  ..\..\.venv\Scripts\python.exe CLI-demo\cli.py retest --url http://127.0.0.1:8002
  ```
- **Kết quả quan sát (khớp `CLI-demo/artifacts/retest_evidence.json`):**
  - Hai token mới (`retest-alice`, `retest-bob`) có **`r` hoàn toàn khác nhau** (`new_r_values_distinct = true`).
  - Gọi lại chính bộ khôi phục `recover_private_key()` cho kết quả **thất bại** (`new_key_recovery_success = false`).
  - Phát lại `legacy_admin.jwt` ký bằng khóa cũ tới `/admin/flag` bị chặn với HTTP **`401`**.
  - Gửi JWT user hợp lệ mới tới `/admin/flag` bị chặn theo phân quyền RBAC với HTTP **`403`**.

---

## 3. Kịch bản System Demo 2 — Static-ECDH API (`DEMO64`, Invalid-Curve & CRT) (~3 phút)

Xem chi tiết kiến trúc và dữ liệu tại [system_demo_ecdh.md](system_demo_ecdh.md) và [track_d_phase2.md](track_d_phase2.md).

### Chặng 1: Khởi chạy Static-ECDH dễ tổn thương (`127.0.0.1:8003`)
- **Terminal 1:**
  ```powershell
  cd system-demos\ecdh-api
  ..\..\.venv\Scripts\python.exe app.py --host 127.0.0.1 --port 8003
  ```
- **Điểm nhấn:** API dùng đường cong bậc nguyên tố 64-bit **`DEMO64`** (`p = 14067813745713839777`, `a = 8228414187599353425`, `b = 3584338906111322374`, `n = 14067813751780617209`, `h = 1`) nhưng đặt `point_validation: "DISABLED_VULNERABLE"` ([app.py](../system-demos/ecdh-api/app.py)), bỏ qua `is_on_curve(x, y)`.

### Chặng 2: Thu 12 điểm invalid-curve, ghép CRT & giải mã AES-256-GCM
- **Terminal 2 / JupyterLab (kernel `ecc-cryptanalysis`):** Chạy tuần tự:
  1. [attack_client.ipynb](../system-demos/ecdh-api/attack_client.ipynb): gửi **12 điểm** invalid-curve (bậc $r_i \le 100000$, HTTP `200`), lưu phản hồi vào [collected_ecdh_responses.json](../system-demos/ecdh-api/collected_ecdh_responses.json) (không lưu khóa riêng).
  2. [recover_server_key.ipynb](../system-demos/ecdh-api/recover_server_key.ipynb): giải nhóm con nhỏ và ghép CRT đạt tích modulus $M = 5998520719157106912135$ (`72.3451` bit rò rỉ $\ge 64$ bit), xác minh `d_recovered * G == Q_pub` trong RAM và gọi `/ecdh/verify-secret` $\implies$ HTTP **`200`**, `FLAG{INVALID_CURVE_RECOVERS_STATIC_ECDH_KEY}`.
  3. [decrypt_session.ipynb](../system-demos/ecdh-api/decrypt_session.ipynb): tính lại shared secret từ `A_pub` của Alice, giải mã và giả mạo gói tin phiên **AES-256-GCM**.

### Chặng 3: Vá hệ thống (`127.0.0.1:8004`) & Identical Re-test
- Dừng `app.py`, chạy bản vá [patched_app.py](../system-demos/ecdh-api/patched_app.py) (`STRICT_ON_CURVE_AND_SUBGROUP_ENABLED`: kiểm tra miền tọa độ, `is_on_curve`, loại `O`, và `order_n * P == O`):
  ```powershell
  cd system-demos\ecdh-api
  ..\..\.venv\Scripts\python.exe patched_app.py --host 127.0.0.1 --port 8004
  ```
- Chạy [test_retest.ipynb](../system-demos/ecdh-api/test_retest.ipynb): **`12/12`** điểm invalid-curve bị từ chối với HTTP **`400`** (`0.0` bit rò rỉ, giữ nguyên `63.61` bit), 5 mẫu `small_subgroup` từ [D4_validation.csv](../data/D4_validation.csv) khớp `100%` kỳ vọng, và khóa cũ gửi tới `/ecdh/verify-secret` bị từ chối HTTP **`403`**.

---

## 4. Kịch bản Mở rộng — Demo Notebook & Chứng minh Độc lập Lớp Lưu trữ TB5 (~4 phút)

Nếu hội đồng/giảng viên muốn xem chi tiết thuật toán bên dưới CLI hoặc kiến trúc 2 tiến trình qua Jupyter Notebook:

1. **Chuỗi 4 Notebook Demo System 1 (chạy song song với server `8001` / `8002`):**
   - [get_tokens.ipynb](../system-demos/jwt-es256/get_tokens.ipynb) $\to$ [recover_key.ipynb](../system-demos/jwt-es256/recover_key.ipynb) $\to$ [forge_admin.ipynb](../system-demos/jwt-es256/forge_admin.ipynb) $\to$ [test_retest.ipynb](../system-demos/jwt-es256/test_retest.ipynb).
2. **Đánh giá Failure Modes F1–F4, Detector & Overhead RFC 6979:**
   - Mở nhanh [test_nonce_attack.ipynb](../signatures/test_nonce_attack.ipynb) (hiển thị walkthrough `k=4`, 4 ca biên gồm cả Low-S, bảng quét 13 cấu hình và `RepeatedRDetector` đạt `precision = recall = 1.000` trên 333 chữ ký [D3_signatures.csv](../data/D3_signatures.csv)).
   - Mở nhanh [test_rfc6979.ipynb](../signatures/test_rfc6979.ipynb) (hiển thị KAT RFC 6979 §A.2.5 khớp 100% và overhead hiệu chỉnh toàn quy trình ký chỉ `1.0008x` trong [D6_timing.csv](../data/D6_timing.csv)), kèm ma trận verifier FC3 trên [D5_verifier_matrix.csv](../data/D5_verifier_matrix.csv) trong [plot_all_charts.ipynb](../scripts/plot_all_charts.ipynb).
   - Chạy kiểm chứng nhanh quy mô **100,000 chữ ký RFC 6979** và đối chứng **TB5** bằng:
     ```powershell
     .\.venv\Scripts\python.exe scripts\run_track_c_scale_and_storage.py
     ```
     Kỳ vọng: `100,000` chữ ký có `distinct_r = 100,000`, `repeated_r = 0`, `key_extracted: 1 -> 0`.
3. **Minh họa tính độc lập của TB5 (`Secure Communication` $\not\Rightarrow$ `Secure Storage`):**
   ```powershell
   .\.venv\Scripts\python.exe signatures\key_storage.py
   ```
   Kỳ vọng: `SELFTEST key_storage.py: PASS` — chứng minh ngay cả khi đã vá RFC 6979, nếu khóa ký lưu plaintext trên đĩa thì vẫn bị lộ trực tiếp qua file mà không cần phá ECC.

---

## 5. Tùy chọn Demo 3 Máy trên LAN Lab

Trong kịch bản trình diễn phân tách vai trò vật lý trên LAN lab riêng (hướng dẫn đầy đủ lệnh firewall tại [CLI-demo/README.md](../system-demos/jwt-es256/CLI-demo/README.md)):
- **PC 1 (Vulnerable Issuer):** `cli.py serve vulnerable --host 0.0.0.0 --allow-lan --port 8001`
- **PC 2 (Attacker/Auditor CLI):** `cli.py attack --url http://<IP_PC1>:8001` rồi `cli.py retest --url http://<IP_PC3>:8002`
- **PC 3 (Patched Issuer):** `cli.py serve patched --host 0.0.0.0 --allow-lan --port 8002`

*(Nhắc lại: gỡ bỏ mọi firewall rule tạm thời ngay sau khi kết thúc buổi demo.)*

---

## 6. Dự phòng Hỏi–Đáp & Xử lý Sự cố (Fallback Plan)

### 5.1 Câu hỏi thường gặp từ hội đồng
1. **Vì sao attacker biết được hai token dùng chung `k` trước khi biết `k`?**
   Vì $r = x(k \cdot G) \bmod n$ chỉ phụ thuộc vào $k$ và tham số đường cong, không phụ thuộc thông điệp $m$. Quan sát thấy hai chữ ký cùng khóa có `r` trùng nhau trên 2 thông điệp khác nhau là đủ kết luận (trừ xác suất va chạm ngẫu nhiên $\approx 1/n \approx 2^{-256}$ không đáng kể trên P-256).
2. **Vì sao RFC 6979 sinh ra cùng $k$ khi ký lại đúng 1 thông điệp nhưng không bị lộ khóa?**
   Khi $m_1 = m_2 \implies e_1 = e_2 \implies s_1 = s_2$, phương trình $(1)$ và $(2)$ đồng nhất nên $(s_1 - s_2) \equiv 0 \pmod n$ không thể nghịch đảo (ca biên 5.1 đã kiểm chứng trên `run-c-rfc6979-safe` của `D3_signatures.csv`).
3. **Nếu hệ thống chỉ bật RFC 6979 mà quên xoay vòng khóa (rotation) thì điều gì xảy ra?**
   Các token tương lai an toàn, nhưng khóa cũ $d$ đã lộ từ cặp chữ ký trước đó vẫn còn hiệu lực — `legacy_admin.jwt` vẫn truy cập được `/admin/flag` với HTTP `200`! Vì vậy **C6 Mitigation bắt buộc đi kèm cả Key Rotation + Revocation**.
4. **Giới hạn quy mô và rủi ro tồn dư của Track C là gì?**
   - Hệ thống đã kiểm chứng được quy mô `100,000` chữ ký RFC 6979 bằng `generate_k_rfc6979()` kết hợp OpenSSL `k·G` ([run_track_c_scale_and_storage.py](../scripts/run_track_c_scale_and_storage.py), `repeated_r = 0`).
   - `RepeatedRDetector` chỉ bắt **trùng `r` chính xác**, không bắt lỗi thiên lệch bit nonce (nonce bias / HNP — Track E) và Python thuần chưa constant-time trước side-channel/fault (**TB6**).

### 5.2 Bảng xử lý sự cố tức thì khi Demo
| Sự cố | Cách xử lý nhanh |
|---|---|
| Cổng `8001`–`8004` đang bận | Đổi `--port` (vd `8011`/`8012` cho Demo 1, `8013`/`8014` cho Demo 2) ở cả lệnh `serve`/server và `--url` client. |
| Lỗi font Unicode trên Windows CMD | Chạy `chcp 65001` trước khi chạy CLI. |
| `retest` báo thiếu `legacy_admin.jwt` | Đảm bảo chạy bước `attack` trước (hoặc dùng artifact đã lưu sẵn trong `CLI-demo/artifacts/`). |
| Mất mạng/môi trường trục trặc khi chiếu | Dùng ngay kết quả đã lưu trong `CLI-demo/artifacts/{attack_evidence,retest_evidence}.json` và hai file báo cáo [track_c_phase1.md](track_c_phase1.md), [track_c_phase2.md](track_c_phase2.md). |

---

## 7. Dọn dẹp sau Demo & Tài liệu Chuẩn Tham chiếu

- Dừng các server Demo 1 (`app.py`, `patched_app.py` trên `8001`/`8002`) và Demo 2 (`8003`/`8004`), xóa `CLI-demo/artifacts/` nếu không lưu giữ bằng chứng lab.
- Tài liệu chuẩn đối chiếu:
  - **NIST FIPS 186-5** (Digital Signature Standard): https://doi.org/10.6028/NIST.FIPS.186-5
  - **NIST SP 800-186** (Elliptic Curve Domain Parameters): https://doi.org/10.6028/NIST.SP.800-186
  - **NIST SP 800-56A Rev.3** (Pair-Wise Key-Establishment / Point Validation): https://csrc.nist.gov/pubs/sp/800/56/a/r3/final
  - **NIST SP 800-57 Part 1, Rev. 5** (Key Management / Rotation): https://doi.org/10.6028/NIST.SP.800-57pt1r5
  - **RFC 6979** (Deterministic ECDSA): https://www.rfc-editor.org/info/rfc6979
  - **RFC 7748** (X25519 / Elliptic Curves for Security): https://www.rfc-editor.org/rfc/rfc7748
  - **RFC 7515 / RFC 7517 / RFC 7518 / RFC 7519** (JWS, JWK, JWA ES256, JWT): https://www.rfc-editor.org/info/rfc7515 · https://www.rfc-editor.org/info/rfc7517 · https://www.rfc-editor.org/info/rfc7518 · https://www.rfc-editor.org/rfc/rfc7519
