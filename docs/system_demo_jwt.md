# Báo cáo System Demo 1 — JWT ES256 (Nonce Reuse & Secure Storage TB5)

> **Hệ thống mục tiêu:** Dịch vụ cấp phát & xác thực JWT thuật toán **ES256 (NIST P-256 + SHA-256, RFC 7518 §3.4)** trong `system-demos/jwt-es256/`.
>
> **Chuẩn & Liên kết:** [experimental_design.md](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/docs/experimental_design.md) (§C.1–C.9, §S.1–S.5) · [threat_model.md](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/docs/threat_model.md) (§A.9, tầng sụp đổ **L3**, ranh giới **TB4/TB5**) · [track_c_phase1.md](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/docs/track_c_phase1.md) · [track_c_phase2.md](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/docs/track_c_phase2.md)

---

## 1. Kiến trúc System Demo 1 (2 Tiến trình Độc lập)

Hệ thống giữ kiến trúc tách biệt **Server API (Loopback HTTP)** và **Client/Attacker** (`AGENTS.md` §1 & §4), gồm 2 đường chạy song song:
1. **Dịch vụ Dễ tổn thương (`app.py`, cổng `8001`) vs. Bản vá (`patched_app.py`, cổng `8002`):** Dùng `ThreadingHTTPServer` thuần Python xử lý trực tiếp JWS `R||S` (64 byte) trên NIST P-256 để kiểm soát chính xác bước sinh nonce `k`, kiểm tra `kid` trong `/jwks` và lớp lưu trữ khóa tại chỗ.
2. **Giao diện thực thi:**
   - **Notebook từng pha:** [get_tokens.ipynb](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/system-demos/jwt-es256/get_tokens.ipynb) (C2) $\to$ [recover_key.ipynb](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/system-demos/jwt-es256/recover_key.ipynb) (C3–C4) $\to$ [forge_admin.ipynb](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/system-demos/jwt-es256/forge_admin.ipynb) (C5) $\to$ [test_retest.ipynb](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/system-demos/jwt-es256/test_retest.ipynb) (C7).
   - **Rich CLI trình diễn:** [cli.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/system-demos/jwt-es256/CLI-demo/cli.py) hỗ trợ demo 1 máy (loopback) và 3 máy LAN (`--allow-lan`), kèm kiểm tra URL chặn IP công cộng (`require_lab_url`).

---

## 2. Vulnerable Baseline (`app.py`), Tấn công Khôi phục Khóa & Giả mạo `admin`

- **Lỗ hổng gốc trong [app.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/system-demos/jwt-es256/app.py):**
  1. `VulnerableJWTES256Service.sign_es256_raw()` dùng chung **một giá trị `fixed_nonce_k`** cho mọi lần ký token (`/auth/login`).
  2. `verify_jwt()` chỉ kiểm tra `alg == "ES256"`, chữ ký `r, s` và `exp`, **bỏ qua kiểm tra `kid`**.
- **Bằng chứng thu thập ([collected_tokens.json](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/system-demos/jwt-es256/collected_tokens.json) & [attack_evidence.json](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/system-demos/jwt-es256/CLI-demo/artifacts/attack_evidence.json)):**
  - Từ 2 JWT của `alice` và `mallory`, hai thành phần `r` trùng khít (`45007991771160465399815027242781520863888777863911291601794406315176982294070`).
  - `recover_private_key()` khôi phục khóa ký trong RAM (không lưu `d` xuống file), xác nhận `d · G == Q` (`key_verified_against_jwks = true`).
  - Ký JWT giả chứa claim `role="admin"` gửi tới `/admin/flag` $\implies$ HTTP **`200`**, `status = "ADMIN_ACCESS_GRANTED"`, `flag = "FLAG{ECDSA_FIXED_NONCE_FORGES_JWT_ES256}"`.

---

## 3. Mitigation (`patched_app.py`), Identical Re-test & Ma trận Verifier `D5`

Bản vá [patched_app.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/system-demos/jwt-es256/patched_app.py) triển khai đồng bộ 3 lớp phòng thủ:
1. **RFC 6979 Deterministic Nonce (`rfc6979_generate_k`):** Sinh $k = \text{HMAC-DRBG}_{\text{SHA-256}}(d, H(m))$ + chuẩn hóa Low-S.
2. **Key Rotation & Thu hồi khóa cũ (`kid`):** Khởi tạo `active_kid` mới, gỡ `kid` cũ (`jwt-es256-signing-key`) khỏi `/jwks` và từ chối xác thực khóa cũ.
3. **Encrypted Keystore TB5:** Lưu khóa qua [key_storage.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/signatures/key_storage.py) với `mode="encrypted"` (`Scrypt + AES-256-GCM` + ACL file nghiêm ngặt).

**Kết quả Identical Re-test ([test_retest.ipynb](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/system-demos/jwt-es256/test_retest.ipynb) & [retest_evidence.json](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/system-demos/jwt-es256/CLI-demo/artifacts/retest_evidence.json)):**
- Hai token mới (`retest-alice`, `retest-bob`) có `r` khác nhau (`new_r_values_distinct = true`), `recover_private_key()` trả về `False` (`new_key_recovery_success = false`).
- Token admin ký bằng khóa cũ bị từ chối với HTTP **`401`** (`old_kid_absent_from_jwks = true`).
- Token user mới bị chặn quyền admin với HTTP **`403`** (`new_user_admin_http_status = 403`).
- Đối chiếu trên ma trận 13 lớp token [D5_verifier_matrix.csv](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/data/D5_verifier_matrix.csv) (**39 dòng**): `v0_vuln_jwt_app` chỉ khớp `10/13` policy (lọt `forged_admin_leaked_key`, `missing_kid`, `unknown_kid`), còn `v1_patched_jwt_app` và verifier tham chiếu `ref_cryptography_es256` khớp **`13/13`**.

---

## 4. Secure Storage (TB5 — `docs/experimental_design.md` §S.1–S.5)

Thực nghiệm kiểm chứng tính độc lập giữa **Secure Communication / Signing (RFC 6979)** và **Secure Storage (TB5)** qua [run_track_c_scale_and_storage.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/scripts/run_track_c_scale_and_storage.py) và [D6_timing.csv](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/data/D6_timing.csv):

| Chế độ lưu khóa (`signatures/key_storage.py`) | Cơ chế | Đọc trực tiếp file không có passphrase (`key_extracted`) | Nạp hợp lệ với passphrase đúng | Kết luận |
|---|---|---:|---|---|
| `plaintext_storage` (`vulnerable`) | JSON thô chứa `private_key.d_int`, quyền OS mặc định | **`1`** (lộ ngay $d$ thỏa $d \cdot G = Q$) | — | Ngay cả khi signer bật **RFC 6979**, lưu plaintext vẫn làm lộ hoàn toàn khóa (**HS1 & HS3**) |
| `protected_storage` (`patched`) | `Scrypt` ($N=2^{15}, r=8, p=1$) + `AES-256-GCM` (AAD gắn curve/public key) + ACL `0600` / `icacls` | **`0`** (`ValueError`, không có `private_key` trong JSON) | **`PASS`** (`d` khôi phục khớp $Q$) | Bảo vệ độc lập khóa dài hạn tại chỗ (**HS2**) |

*(Ghi chú cấu hình khi tái lập lỗi TB5 trên `app.py`: hàm khởi tạo của `VulnerableJWTES256Service` đặt tham số mặc định `keystore_mode="encrypted"`, do đó khi minh họa lỗ hổng lưu plaintext cần truyền tường minh `--keystore-mode plaintext` hoặc `keystore_mode="plaintext"`.)*

---

## 5. Giới hạn & Rủi ro Tồn dư (Residual Risks)

1. **TB6 (Side-channel & Fault Attacks):** `app.py` và `patched_app.py` dùng phép nhân điểm Python thuần từ `curves/ecc.py`, chưa constant-time ở tầng vi kiến trúc; hệ thống thực tế cần thư viện constant-time đã kiểm toán (như OpenSSL/BoringSSL qua `cryptography`) và bảo vệ fault injection (ví dụ hedged RFC 6979 §3.6).
2. **Quản trị vòng đời khóa & Cache JWKS:** Khi thu hồi khóa khẩn cấp (`revoke_key`), mọi Resource Server cache `/jwks` phải đặt TTL ngắn hoặc hỗ trợ đẩy sự kiện revocation ngay lập tức.
3. **Passphrase quản lý bên ngoài keystore:** An toàn của `protected_storage` phụ thuộc vào việc **không lưu passphrase cùng tệp keystore** (cần truyền từ biến môi trường, secrets manager hoặc HSM/KMS).
