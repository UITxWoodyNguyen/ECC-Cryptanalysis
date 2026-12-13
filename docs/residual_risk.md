# Phân tích Rủi ro Tồn dư & Các Giả định còn lại (`Residual Risks`)

> **Nguyên tắc báo cáo trung thực (`AGENTS.md` §2 & Topic 14 §13, §17 #12):** Vá một lớp lỗ hổng (RFC 6979, on-curve + subgroup validation, hoặc mã hóa keystore) **không** đồng nghĩa hệ thống đạt an toàn tuyệt đối. Tài liệu này tổng hợp toàn bộ rủi ro tồn dư của Track A, Track C, Track D, lưu trữ TB5 và đối chứng âm để làm cơ sở cho lộ trình nâng cấp sản phẩm thực tế.

---

## 1. Track A — Tham số Miền & Giới hạn Giải ECDLP

| Rủi ro / Giới hạn còn lại | Bản chất kỹ thuật | Biện pháp giảm thiểu ngoài phạm vi lab |
|---|---|---|
| **Chỉ phát hiện Anomalous (`#E=p`), chưa cài Smart's Attack solver** | `domain_checker.py` & `toy_curve_gen.py` kiểm tra và gắn cờ `#E == p` + `embedding_degree <= 50` thay vì cài đặt $p$-adic lift giải trên đường cong anomalous. | Với môi trường thật, dùng allow-list đường cong chuẩn (NIST SP 800-186 / SafeCurves) và từ chối mọi explicit parameters chưa kiểm định. |
| **Giới hạn ngoại suy work factor trên đường cong chuẩn** | Kết quả `exhaustive` có độ rộng CI 95% lớn (`[0.0365, 2.0052]`, $n=10$ trên `16–18 bit`); throughput CPU phụ thuộc phần cứng khi ngoại suy P-256/X25519. | Không dùng phép ngoại suy thay thế kiểm toán mật mã độc lập; theo dõi dài hạn mối đe dọa lượng tử (thuật toán Shor) để chuẩn bị chuyển dịch PQC. |

---

## 2. Track C & Tầng Verifier (`L3`, `L5`, `L6`, `L8`)

1. **Rủi ro Kênh kề Thời gian & Tiêm lỗi (TB6 — `CVE-2024-13176`, `CVE-2024-1544`):**
   - `RFC6979NonceStrategy` triệt tiêu hoàn toàn nguy cơ lặp `k` từ RNG kém entropy trên hai thông điệp khác nhau, nhưng **không tự loại bỏ side-channel**.
   - Nếu một lỗi phần cứng/fault xảy ra làm sai lệch phép nhân $k \cdot G$ hoặc tính $s$ khi ký lại **cùng một thông điệp**, hai chữ ký khác nhau sinh ra từ cùng `k` tất định vẫn làm lộ `d`. Phép nhân điểm Python thuần trong `signatures/base_signer.py` cũng không constant-time ở tầng vi kiến trúc (`CVE-2024-13176` trong OpenSSL minh họa rò rỉ ~300 ns ngay ở bước nghịch đảo modulo $k^{-1} \bmod n$).
   - *Hướng xử lý thực tế:* Dùng thư viện constant-time đã kiểm toán (OpenSSL $\ge 3.4.1$, BoringSSL, libsecp256k1), áp dụng scalar blinding, hoặc RFC 6979 §3.6 (*hedged deterministic ECDSA*).
2. **Độ trễ Thu hồi & Cache JWKS sau Key Rotation:**
   - Trong `system-demos/jwt-es256/patched_app.py`, khóa cũ bị xóa khỏi `/jwks` ngay tại chỗ, nhưng trong hệ thống microservice phân tán các Resource Server thường cache `/jwks`. Nếu TTL cache dài mà không có push-revocation, kẻ tấn công giữ khóa bị lộ vẫn giả mạo được token cho tới khi cache hết hạn.
3. **Biên thời hạn `exp` của JWT & Quy tắc Low-S (`L8` — phát hiện từ review `track_d_phase2.md` §9):**
   - Trong `jwt-es256/app.py` và `patched_app.py`, kiểm tra hết hạn dùng `int(payload["exp"]) < int(now)` nên tại đúng giây `now == exp` token vẫn được chấp nhận (cần thống nhất `<=` nếu yêu cầu chặt).
   - Theo ma trận `D5`, `ES256` chuẩn FIPS 186-5 / RFC 7518 vẫn chấp nhận chữ ký `high-S` $(r, n - s)$ (`high_s_malleable`, khác với Ed25519 RFC 8032 bắt buộc $0 \le S < L$ như `CVE-2026-33895`). Nếu hệ thống dùng chữ ký thô làm khóa chống replay/dedup thì cần ép thêm chính sách Low-S.
4. **Giới hạn phát hiện & Khả năng tái lập thống kê của `D3`:**
   - `RepeatedRDetector` chỉ phát hiện **trùng lặp chính xác `r`**; các lỗi thiên lệch bit nhỏ (nonce bias, như PuTTY `CVE-2024-31497`) cần kiểm tra thống kê bit hoặc lattice HNP (ngoài phạm vi Cử nhân).
   - `scripts/generate_d3_corpus.py` dùng `secrets.randbelow()` nên khi chạy lại chỉ tái lập tỷ lệ thống kê và độ chính xác `precision = recall = 1.000`, không tái lập bit-for-bit cùng giá trị `(r, s)` theo cột `seed`.

---

## 3. Track D — Validation Điểm ECDH & Hệ thống API (`L2`, `ecdh-api`)

1. **Thiếu Forward Secrecy (PFS) ở mô hình Static-ECDH:**
   - Demo 2 (`system-demos/ecdh-api/`) dùng một cặp khóa tĩnh $(d, Q_{\text{pub}})$ cố định của server. Ngay cả khi đã vá point validation, nếu khóa tĩnh bị lộ qua kênh khác (như lưu plaintext TB5), toàn bộ lịch sử lưu lượng AES-256-GCM đã ghi lại đều có thể bị giải mã hồi cứu. *Giải pháp:* Chuyển sang **Ephemeral ECDHE** (như TLS 1.3).
2. **Phản hồi lỗi không đồng nhất & Thiếu Rate Limit ở `ecdh-api/patched_app.py`:**
   - Dù abstraction [`validation/strict_validator.py`](../validation/strict_validator.py) đã có `v2_uniform_response` (gộp về 1 thông báo `error:invalid_public_key`), bản HTTP server [`patched_app.py`](../system-demos/ecdh-api/patched_app.py) vẫn trả thông báo lỗi chi tiết theo từng nguyên nhân từ chối và chưa có rate limit, đồng thời phép nhân điểm Python thuần chưa constant-time (**HD4 / TB6**).
3. **Độ phủ mẫu Track D trong `D6_timing.csv`:**
   - Dữ liệu Track D trong `D6_timing.csv` ghi nhận `1` lần chạy E2E trên `DEMO64` (`10` truy vấn) + TB5, chưa mở rộng lên ma trận 30 trial/cấu hình kèm `wall_time` phía `patched` để kiểm định phân phối độ trễ đa trial.
4. **Nghĩa vụ khi dùng X25519 (`RFC 7748`):**
   - Thư viện cấp cao `cryptography.x25519` ném `ValueError` với điểm bậc thấp, nhưng nếu ứng dụng dùng Montgomery ladder thô (`x25519_rfc7748_raw()`) mà quên bước kiểm tra shared secret toàn `0x00` (all-zero check) trước KDF, phiên giao tiếp có thể rơi về khóa đối xứng biết trước.

---

## 4. TB5 — Lưu trữ Khóa & Quản trị Bí mật

- Lớp bảo vệ `Scrypt (N=2^15, r=8, p=1) + AES-256-GCM + ACL 0600` trong [`signatures/key_storage.py`](../signatures/key_storage.py) chống đọc trộm file trực tiếp (`key_extracted: 1 -> 0`), nhưng an toàn thực tế phụ thuộc hoàn toàn vào việc **không lưu passphrase giải mã cùng máy chủ / keystore** (bắt buộc tách sang KMS/HSM hoặc Secret Manager).
- Lưu ý vận hành từ review `jwt-es256/patched_app.py` (`_load_existing_keystore()`): khi nạp sai passphrase hoặc tệp keystore hỏng, hàm hiện bỏ qua ngoại lệ và gọi `rotate_key()` tạo khóa mới thay vì fail-fast dừng dịch vụ, có thể gây mất hiệu lực hàng loạt token cũ nếu cấu hình nhầm passphrase.
