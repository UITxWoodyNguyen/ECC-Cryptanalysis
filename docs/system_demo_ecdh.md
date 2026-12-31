# Báo cáo System Demo 2 — Static-ECDH API (`DEMO64`, Invalid-Curve & CRT Solver)

> **Hệ thống mục tiêu:** Dịch vụ trao đổi khóa **Static-ECDH** trên đường cong Weierstrass bậc nguyên tố 64-bit **`DEMO64`** (`p = 14067813745713839777`, `a = 8228414187599353425`, `b = 3584338906111322374`, `order_n = 14067813751780617209` nguyên tố, `h = 1`, `G ∈ E`) trong `system-demos/ecdh-api/`.
>
> **Chuẩn & Liên kết:** [experimental_design.md](experimental_design.md) (§D.1–D.9, §S.1–S.5) · [threat_model.md](threat_model.md) (ranh giới **TB2/TB5**, tầng **L2**) · [track_d_phase2.md](track_d_phase2.md) · [invalid_curve_theory.md](../validation/invalid_curve_theory.md) · [negative_controls.md](negative_controls.md)

---

## 1. Kiến trúc System Demo 2 (2 Tiến trình Độc lập)

Hệ thống tách biệt **Server API (Loopback HTTP)** và **Client/Attacker**, gồm 2 cấu hình chạy song song:
1. **Dịch vụ Dễ tổn thương ([app.py](../system-demos/ecdh-api/app.py), cổng `8003`) vs. Bản vá ([patched_app.py](../system-demos/ecdh-api/patched_app.py), cổng `8004`):** Dùng `ThreadingHTTPServer` thuần Python xử lý `/health`, `/params`, `/ecdh/exchange` và `/ecdh/verify-secret`. Bản dễ tổn thương công bố `point_validation: "DISABLED_VULNERABLE"`, bản vá công bố `point_validation: "STRICT_ON_CURVE_AND_SUBGROUP_ENABLED"`.
2. **Luồng thực thi qua 4 notebook:**
   - [attack_client.ipynb](../system-demos/ecdh-api/attack_client.ipynb) (gửi điểm invalid-curve tới `/ecdh/exchange`) $\to$ [recover_server_key.ipynb](../system-demos/ecdh-api/recover_server_key.ipynb) (giải nhóm con nhỏ & ghép CRT, kiểm chứng `d_recovered * G == Q_pub`) $\to$ [decrypt_session.ipynb](../system-demos/ecdh-api/decrypt_session.ipynb) (kiểm chứng `/ecdh/verify-secret`, giải mã và giả mạo phiên AES-256-GCM) $\to$ [test_retest.ipynb](../system-demos/ecdh-api/test_retest.ipynb) (identical re-test trên bản vá).

---

## 2. Vulnerable Baseline (`app.py`), Tấn công Invalid-Curve & Giải mã Phiên AES-256-GCM

- **Lỗ hổng gốc trong [app.py](../system-demos/ecdh-api/app.py):**
  - `VulnerableECDHService.exchange()` chỉ tính `x = int(client_x) % p`, `y = int(client_y) % p`, **bỏ qua kiểm tra `self.curve.is_on_curve(x, y)`** và tính trực tiếp `S = self.secret_d * Point(self.curve, x, y)`.
  - Phản hồi trả về `handshake_mac` (HMAC-SHA256 của khóa phiên dẫn xuất từ `S`) và `shared_point` khi bật `expose_raw_shared_point`.
- **Bằng chứng thu thập ([collected_ecdh_responses.json](../system-demos/ecdh-api/collected_ecdh_responses.json)):**
  - Gửi **12 truy vấn** điểm invalid-curve (bậc nhóm con $r_i \le 100000$, `on_original_curve = false`, HTTP `200`).
  - Tổng hợp các đồng dư thu được cho tích modulus CRT `M = 5998520719157106912135` (**73 bit $\ge$ 64 bit**), `bits_leaked = 72.3451`, thu hẹp không gian ứng viên từ `63.61` bit về `0.0` bit (`work_reduction_factor = 12,978,229.87×`).
  - Khôi phục `d_recovered` trong RAM (không lưu khóa bí mật xuống đĩa), xác nhận `d_recovered * G == Q_pub` và kiểm chứng qua `/ecdh/verify-secret` $\implies$ HTTP **`200`**, `status = "SERVER_PRIVATE_KEY_COMPROMISED"`, `flag = "FLAG{INVALID_CURVE_RECOVERS_STATIC_ECDH_KEY}"`.
- **Ảnh hưởng lên phiên giao dịch ([decrypt_session.ipynb](../system-demos/ecdh-api/decrypt_session.ipynb)):**
  - Với phiên ECDH hợp lệ giữa Alice và server (`A_pub = a_eph * G`, mã hóa payload bằng **AES-256-GCM** với khóa `SHA256(S_x:S_y)`), kẻ tấn công chỉ cần quan sát `A_pub` để tính `S_forged = d_recovered * A_pub`, dẫn xuất đúng `K_forged == K_alice`, giải mã được toàn bộ payload của Alice và mã hóa gói tin giả mạo mà phía Alice giải mã và chấp nhận.

---

## 3. Mitigation (`patched_app.py`), Identical Re-test & Ma trận Điểm `D4`

Bản vá [patched_app.py](../system-demos/ecdh-api/patched_app.py) áp dụng hàm `validate_public_point(curve, order_n, x, y)` trước phép nhân vô hướng với `secret_d`:
1. Kiểm tra miền tọa độ `0 <= x < p` và `0 <= y < p`.
2. Kiểm tra thuộc đường cong `curve.is_on_curve(x, y)` (chặn `wrong_curve` / `twist_point`).
3. Từ chối điểm vô cực `P_client.is_infinity`.
4. Kiểm tra nhóm con `order_n * P_client == O` (chặn `small_subgroup` khi đường cong có $h > 1$).

**Kết quả Identical Re-test ([test_retest.ipynb](../system-demos/ecdh-api/test_retest.ipynb)):**
- Gửi lại bộ **12 điểm** invalid-curve từ [collected_ecdh_responses.json](../system-demos/ecdh-api/collected_ecdh_responses.json) tới `patched_app.py`: **`12/12` bị từ chối** với HTTP `400` (`status = "REJECTED"`), `bits_leaked = 0.0`, không gian khóa giữ nguyên **`63.61` bit**.
- Kiểm thử qua `validate_public_point` trên `5` mẫu `small_subgroup` ($h > 1$) từ [D4_validation.csv](../data/D4_validation.csv) đạt **100% khớp kỳ vọng**.
- Gửi lại khóa `d_old_recovered` tới `/ecdh/verify-secret` của `patched_app.py` bị từ chối với HTTP **`403`** (`INVALID_KEY`).

---

## 4. Secure Storage (TB5) & Đối chứng Âm (Negative Controls)

- **Secure Storage (TB5 — [D6_timing.csv](../data/D6_timing.csv)):** Đối chứng lưu trữ khóa trên `ecdh-api` cho thấy `plaintext_storage` (`vulnerable`) có `key_extracted = 1` (đọc trực tiếp ra $d$ thỏa $d \cdot G = Q$), trong khi `protected_storage` (`Scrypt + AES-256-GCM` + ACL chặt qua [key_storage.py](../signatures/key_storage.py)) cho `key_extracted = 0` và vượt qua tự kiểm chứng với passphrase hợp lệ.
- **Đối chứng Âm ([negative_control_test.ipynb](../scripts/negative_control_test.ipynb), [negative_controls.md](negative_controls.md)):** Thí nghiệm trên `DEMO64` là lỗi thiếu kiểm tra điểm đầu vào ở dịch vụ toy Static-ECDH, không chứng minh đường cong chuẩn bị yếu; kiểm chứng đối chứng âm trên **P-256** (bắt buộc kiểm tra `is_on_curve` + bậc nguyên tố) và **X25519** (RFC 7748 clamping, twist primality, từ chối điểm all-zero) xác nhận không rò rỉ dưới tấn công invalid-curve/small-subgroup.

---

## 5. Giới hạn & Rủi ro Tồn dư (Residual Risks)

1. **TB6 (Side-channel) & Phản hồi lỗi đồng nhất:** `app.py` và `patched_app.py` dùng phép nhân điểm Python thuần từ `curves/ecc.py` (chưa constant-time); `patched_app.py` vẫn trả thông báo lỗi chi tiết theo từng nguyên nhân từ chối và chưa có rate limit ở tầng HTTP.
2. **Phạm vi quy tắc Weierstrass:** Kiểm tra `is_on_curve` và `order_n * P == O` trong `validate_public_point` áp dụng cho đường cong Weierstrass ngắn; các scheme Montgomery/Edwards (như X25519) phải tuân theo quy tắc kiểm tra riêng theo RFC 7748.
3. **Độ phủ thống kê trong `D6_timing.csv`:** Dữ liệu Track D trong [D6_timing.csv](../data/D6_timing.csv) hiện ghi nhận một lần chạy vulnerable (`10` truy vấn, `1` lần khôi phục) và đối chứng TB5, chưa bao phủ ma trận 30 trial/cấu hình theo thiết kế thực nghiệm.
