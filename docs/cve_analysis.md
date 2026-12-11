# Báo cáo Phân tích Bằng chứng CVE ECC & Mô hình hóa Lab (`D7` / Checklist #7)

> **Ngày truy xuất nguồn chuẩn (Retrieval Date):** `2026-12-11`  
> **Dữ liệu gốc:** [`data/D7_cve_evidence.csv`](../data/D7_cve_evidence.csv) (schema [`data/schema_definition.json`](../data/schema_definition.json) `v1.3.0`)  
> **Script tạo & kiểm chứng:** [`cve-corpus/build_d7_corpus.py`](../cve-corpus/build_d7_corpus.py), [`cve-corpus/verify_cve_models.py`](../cve-corpus/verify_cve_models.py)

---

## 1. Mục tiêu, Nguyên tắc Tách bạch & Ranh giới An toàn

Báo cáo này thực hiện **Checklist #7** và yêu cầu phân tích CVE bậc Cử nhân (§14) của Topic 14: liên kết các lỗ hổng ECC thực tế theo đúng chuỗi **Affected/Fixed → Precondition → Cryptographic Root Cause → Work-Factor Collapse ($W_{\text{eff}}$) → System Impact → Mitigation** và đối chứng với các mô hình hóa có kiểm soát trong phòng lab.

Hai nguyên tắc bất biến được áp dụng xuyên suốt:
1. **Tách bạch `cna_nvd_claim` và `student_analysis`:** Trong [`data/D7_cve_evidence.csv`](../data/D7_cve_evidence.csv), khẳng định chính thức từ NVD / GHSA / Vendor Advisory được tách riêng khỏi phân tích độ sụp giảm work factor và mô hình hóa lab của nhóm.
2. **Không tấn công hay hạ cấp thư viện sản phẩm thật:** Nhóm không cài đặt các phiên bản cũ có lỗ hổng của Bouncy Castle, go-jose, OpenPGP.js, PuTTY, wolfSSL, OpenSSL, node-forge hay `cryptography`. Mọi cơ chế khai thác đều được mô hình hóa trên toy curve / dịch vụ lab cục bộ (`system-demos/ecdh-api`, `system-demos/jwt-es256`) và dữ liệu `D3–D6`; riêng `CVE-2026-26007` được đối chứng trực tiếp với phiên bản **đã vá** trong `.venv`.

---

## 2. Ma trận 8 CVE ECC Đã Xác Minh

| Mã CVE | GHSA | Gói phần mềm | `Affected Version` | `Fixed Version` | CWE | Track / Tầng | Mức độ trong Lab | Nguồn chính thống |
|---|---|---|---|---|---|:-:|---|---|
| **CVE-2015-7940** | — | Bouncy Castle Java (`bcprov`) | `<= 1.50` (`< 1.51`) | `1.51` | `CWE-310 / CWE-200` | D (`L2_validation`) | `modeled_in_lab` | https://nvd.nist.gov/vuln/detail/CVE-2015-7940 |
| **CVE-2016-9121** | — | `go-jose` (`square/go-jose`) | `< 1.0.4` | `1.0.4` | `CWE-326` | D (`L2_validation`) | `modeled_in_lab` | https://nvd.nist.gov/vuln/detail/CVE-2016-9121 |
| **CVE-2019-9155** | — | OpenPGP.js | `<= 4.2.0` (`< 4.3.0`) | `4.3.0` | `CWE-327` | D (`L2_oracle`) | `modeled_in_lab` | https://nvd.nist.gov/vuln/detail/CVE-2019-9155 |
| **CVE-2026-26007** | `GHSA-r6ph-v2qm-q3c2` | `pyca/cryptography` | `<= 46.0.4` (`< 46.0.5`) | `46.0.5` | `CWE-354` | D (`L2_subgroup`) | `modeled_and_patched_ref_verified` | https://github.com/advisories/GHSA-r6ph-v2qm-q3c2 |
| **CVE-2024-31497** | — | PuTTY *(FileZilla `<3.67.0`, WinSCP `<6.3.3`, TortoiseGit `<2.15.0.1`)* | `0.68 - 0.80` | `0.81` | `CWE-331 / CWE-340` | C (`L5_nonce_bias`) | `modeled_in_lab` | https://nvd.nist.gov/vuln/detail/CVE-2024-31497 |
| **CVE-2024-1544** | — | wolfSSL | `<= 5.6.4` (`< 5.6.6`) | `5.6.6` | `CWE-203` | C (`L5_nonce_bias`) | `analyzed_only` | https://nvd.nist.gov/vuln/detail/CVE-2024-1544 |
| **CVE-2024-13176** | — | OpenSSL | `3.0.0-3.0.15`, `3.1.0-3.1.7`, `3.2.0-3.2.3`, `3.3.0-3.3.2`, `3.4.0` | `3.0.16, 3.1.8, 3.2.4, 3.3.3, 3.4.1` | `CWE-385` | C (`L6_timing`) | `analyzed_only` | https://nvd.nist.gov/vuln/detail/CVE-2024-13176 ; https://www.openssl.org/news/vulnerabilities/ |
| **CVE-2026-33895** | `GHSA-q67f-28xg-22rw` | `node-forge` | `< 1.4.0` | `1.4.0` | `CWE-347` | C (`L8_verifier`) | `modeled_in_lab` | https://www.cve.org/CVERecord?id=CVE-2026-33895 |

---

## 3. Phân tích & Đối chứng Mô hình hóa Nhóm 1 — Track D (`ECDH` Validation & Subgroup)

### 3.1 Invalid-Curve & Adaptive Feedback Oracle (`CVE-2015-7940`, `CVE-2016-9121`, `CVE-2019-9155`)

- **CNA/NVD claim:** Các bản Bouncy Castle `< 1.51`, `go-jose < 1.0.4`, và OpenPGP.js `<= 4.2.0` đều cho phép thực hiện phép nhân vô hướng ECDH trên điểm khóa công khai do peer gửi lên mà không kiểm tra điểm đó có thuộc đúng đường cong kỳ vọng; riêng OpenPGP.js cho thấy phản hồi giải mã đóng vai trò oracle thích ứng.
- **Phân tích sụp giảm Work Factor (`Student analysis`):** Nếu bỏ qua kiểm tra phương trình đường cong $y^2 \equiv x^3 + ax + b \pmod{p}$, kẻ tấn công chọn các đường cong giả $E'(a, b')$ (giữ nguyên hệ số $a$) có chứa nhóm con bậc nhỏ $r_i$, ép server thực hiện $d \cdot P_i$ rồi khôi phục $d \bmod r_i$ và ghép bằng Định lý Thặng dư Trung Hoa (CRT), đưa bài toán từ $O(\sqrt{n})$ xuống chi phí truy vấn tuyến tính theo $\sum r_i$.
- **Bằng chứng mô hình hóa trong Lab ([`data/D4_validation.csv`](../data/D4_validation.csv) & `system-demos/ecdh-api`):**
  - Baseline `v0_none` chấp nhận **`17/17`** điểm `wrong_curve` và **`9/9`** điểm `twist_point` (tổng cộng nhận cả `63/63` điểm không hợp lệ).
  - Bản vá `v2_oncurve_subgroup` từ chối **`63/63`** điểm invalid (trong khi vẫn nhận `27/27` điểm `valid`), nhưng trả về **`4` chuỗi lỗi phân biệt** (`error:point_at_infinity`, `error:coordinate_out_of_range`, `error:not_on_curve`, `error:not_in_subgroup`).
  - Bản vá `v2_uniform_response` từ chối **`63/63`** điểm invalid nhưng chuẩn hóa về **duy nhất `1` thông báo lỗi** (`error:invalid_public_key`), đóng trực tiếp bề mặt feedback oracle kiểu `CVE-2019-9155`.

### 3.2 Small-Subgroup Check khi `h > 1` & Đối chứng Bản vá (`CVE-2026-26007` / `GHSA-r6ph-v2qm-q3c2`)

- **CNA/NVD/GHSA claim:** `pyca/cryptography <= 46.0.4` thiếu bước kiểm tra nhóm con bậc nguyên tố khi nạp public key trên các đường cong **SECT** (nhị phân, cofactor $h > 1$) qua `public_key_from_numbers()`, `load_der_public_key()`, và `load_pem_public_key()`, dẫn tới rò rỉ $d \bmod r_{\text{small}}$ ở ECDH hoặc giả mạo chữ ký ở nhóm con nhỏ trong ECDSA. Lỗi được vá ở bản **`46.0.5`**.
- **Phân tích sụp giảm Work Factor (`Student analysis`):** Chỉ kiểm tra điểm nằm trên đường cong (`on-curve`) là **chưa đủ** khi $h > 1$, vì các điểm thuộc nhóm con nhỏ hay ngoài $\langle G \rangle$ vẫn thỏa phương trình đường cong.
- **Bằng chứng mô hình hóa & Đối chứng môi trường `.venv`:**
  - Trong `D4_validation.csv`, validator chỉ kiểm tra on-curve (`v1_oncurve`) đã chặn được `17/17` `wrong_curve` và `9/9` `twist_point`, nhưng **vẫn để lọt `5/5` `small_subgroup` và `5/5` `on_curve_not_in_G` (`10/10` lọt qua)**. Validator đầy đủ `v2_oncurve_subgroup` (thực thi thêm kiểm tra $n \cdot Q = \mathcal{O}$) chặn sạch **`10/10`**.
  - Kiểm chứng môi trường `.venv` ghi nhận `cryptography` phiên bản **`50.0.2`** (`>= 46.0.5`): danh sách đường cong `SECT*` trên trường nhị phân đã bị loại bỏ hoàn toàn (`[]`), và điểm off-curve `(1, 1)` trên `SECP256R1` bị `EllipticCurvePublicNumbers.public_key()` từ chối bằng `ValueError`.

---

## 4. Phân tích & Đối chứng Mô hình hóa Nhóm 2 — Track C (`ECDSA` Nonce, Timing & Verifier)

### 4.1 Nonce Bias vs. Exact Reuse & Bắt buộc Xoay khóa (`CVE-2024-31497`)

- **CNA/NVD claim:** PuTTY `0.68 – 0.80` sinh nonce ECDSA bị lệch trên NIST P-521 (9 bit cao luôn bằng `0`), cho phép khôi phục khóa riêng sau khoảng `60` chữ ký; bản vá `0.81` sửa thuật toán sinh nonce và khuyến cáo **thu hồi/xoay toàn bộ khóa P-521** từng sử dụng.
- **Phân tích & Đối chứng trong Lab (`Demo 1 system-demos/jwt-es256`, `D3`, `D5`, `D6`):**
  - *Điểm giống và khác về mặt toán học:* Demo 1 mô hình hóa trường hợp cực đoan nhất — **trùng nonce tuyệt đối** (`k1 = k2` ⇒ `r1 = r2`) — nơi chỉ cần **`2` chữ ký** để giải đại số tức thì $k, d$, trong khi `CVE-2024-31497` là **nonce bias 9 bit** đòi hỏi **`~60` chữ ký** + quy giản dàn Hidden Number Problem (HNP).
  - *Bằng chứng mitigation trong Lab:* Bộ sinh tất định [`signatures/rfc6979_signer.py`](../signatures/rfc6979_signer.py) cho **`0` cặp lặp `r` trên `D3`** (xét các thông điệp khác nhau) và **`0` lặp `r` trên `100,000` chữ ký P-256** trong `D6_timing.csv`. Đồng thời, ma trận [`data/D5_verifier_matrix.csv`](../data/D5_verifier_matrix.csv) chứng minh tính bắt buộc của **key rotation** (cùng bài học như `CVE-2024-31497`): token giả mạo `forged_admin_leaked_key` vẫn được `v0_vuln_jwt_app` chấp nhận (`granted`) nếu không xoay khóa, và chỉ bị chặn (`reject` / `denied_401`) ở `v1_patched_jwt_app` và `ref_cryptography_es256` sau khi thu hồi `kid` rò rỉ.

### 4.2 Side-Channel Nonce Bias & Timing Residual Risk (`CVE-2024-1544`, `CVE-2024-13176`)

- **`CVE-2024-1544` (wolfSSL `<= 5.6.4`, vá ở `5.6.6`, `CWE-203`):** Vòng lặp rút gọn modulo khi tính $k = r \bmod n$ tạo sai lệch control-flow làm lộ bit cao (MSB) của nonce $k$.
- **`CVE-2024-13176` (OpenSSL `3.0.0–3.0.15`, `3.1.0–3.1.7`, `3.2.0–3.2.3`, `3.3.0–3.3.2`, `3.4.0`, `CWE-385`):** Quá trình nghịch đảo modulo $k^{-1} \bmod n$ phát sinh sai lệch thời gian khoảng `~300 ns` khi từ (word) cao nhất bằng `0`, đáng kể nhất trên P-521.
- **Ý nghĩa cho đồ án (`Student analysis`):** Hai CVE này là bằng chứng trực tiếp cho luận điểm **Residual Risk** của Track C: áp dụng RFC 6979 loại bỏ hoàn toàn rủi ro RNG kém entropy hoặc lặp nonce giữa các thông điệp khác nhau, nhưng **không tự động loại bỏ rò rỉ kênh kề thời gian/nhánh điều khiển** trong quá trình tính $k \cdot G$ và $k^{-1} \bmod n$. Nhóm ghi nhận đây là giới hạn tồn dư của cài đặt pure-Python trong lab chứ không chạy tấn công đo thời gian vào OpenSSL/wolfSSL thực tế.

### 4.3 Verifier Canonicalization Layer L8 (`CVE-2026-33895` / `GHSA-q67f-28xg-22rw`)

- **CNA/GHSA claim:** `node-forge < 1.4.0` bỏ qua kiểm tra $S < L$ trong `ed25519.verify()`, cho phép chữ ký dạng $S + L$ vượt qua bước xác thực (malleability, bypass kiểm tra tính duy nhất/chống phát lại mà không cần tìm khóa riêng $d$). Đã vá ở `1.4.0`.
- **Phân tích & Đối chứng với `D5_verifier_matrix.csv`:**
  - Tại tầng L8 (*Verifier bypass*), cả `v1_patched_jwt_app` lẫn `ref_cryptography_es256` đều từ chối các chữ ký dị dạng (`zero_r_or_s`, `truncated_signature`, `alg_none_confusion`, `alg_hs256_confusion`, `tampered_payload`).
  - Đối với lớp `high_s_malleable` ($s > n/2$), cả `v0_vuln_jwt_app`, `v1_patched_jwt_app`, và `ref_cryptography_es256` đều trả `verifier_result = accept` (`signature_canonical = false`, quyền admin vẫn bị `denied_403` vì chữ ký bằng khóa user). Điều này phản ánh đúng **sự khác biệt giữa hai chuẩn**: FIPS 186-5 / RFC 7515 (ECDSA ES256) không bắt buộc low-S về mặt toán học, trong khi RFC 8032 (Ed25519 — ngữ cảnh của `CVE-2026-33895`) bắt buộc chặt $0 \le S < L$. Nếu một ứng dụng ES256 dùng chữ ký thô làm khóa chống replay/dedup mà không ép low-S thì vẫn gặp rủi ro tương tự ở tầng ứng dụng.

---

## 5. Kết quả Kiểm chứng Tự động (`cve_verification_summary.json`)

| Nhóm kiểm chứng | Chỉ số thực tế ghi nhận | Trạng thái |
|---|---|:-:|
| **Audit schema `D7`** | `8` CVE hợp lệ (`18` cột), `6` CVE có ánh xạ mô hình lab, `0` chuỗi `TODO`/`TBD`/`cần xác minh` | `PASS` |
| **Nhóm 1 (Track D Invalid-Curve & Oracle)** | `v0_none` nhận `17/17` `wrong_curve` + `9/9` `twist_point`; `v2_oncurve_subgroup` chặn `63/63` (`4` mã lỗi); `v2_uniform_response` chặn `63/63` (`1` mã lỗi `error:invalid_public_key`) | `PASS` |
| **Nhóm 2 (Track D Subgroup & `cryptography`)** | `v1_oncurve` lọt `10/10` (`5` `small_subgroup` + `5` `on_curve_not_in_G`); `v2_oncurve_subgroup` chặn `10/10`; `.venv cryptography==50.0.2 >= 46.0.5` (`SECT=[]`, P-256 off-curve rejected) | `PASS` |
| **Nhóm 3 (Track C Nonce & Verifier)** | `D3` & `D6` ghi `0/100,000` lặp `r` với RFC 6979; `D5` chặn `forged_admin_leaked_key` sau key rotation (`denied_401`) và đối chứng minh bạch `high_s_malleable` | `PASS` |

Để tái lập toàn bộ kiểm chứng trên môi trường `.venv`:

```powershell
.\.venv\Scripts\python.exe cve-corpus\build_d7_corpus.py
.\.venv\Scripts\python.exe cve-corpus\verify_cve_models.py
.\.venv\Scripts\python.exe scripts\reproduce_all.py --skip-100k
```
