# Ghi chú Sử dụng Có trách nhiệm & Công bố Đạo đức (Responsible Use & Disclosure)

> **Phạm vi áp dụng:** Toàn bộ mã nguồn, dữ liệu thực nghiệm và hai hệ thống mô phỏng của đồ án **Topic 14: ECC Cryptanalysis & Implementation Failure Engineering** (trọng tâm **Track C — ECDSA Nonce Reuse trên JWT ES256**, cùng nguyên tắc chung cho Track A và Track D).
>
> **Liên kết nội bộ:** [experimental_design.md](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/docs/experimental_design.md) (§1.5, §C.1–C.10) · [threat_model.md](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/docs/threat_model.md) (§A.7) · [track_c_phase1.md](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/docs/track_c_phase1.md) · [track_c_phase2.md](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/docs/track_c_phase2.md)

---

## 1. Mục đích học thuật & Nguyên tắc Đạo đức (ACM Code of Ethics 2018)

Toàn bộ công cụ tái lập khai thác trong dự án này — bao gồm mô phỏng ký ECDSA cố định/lặp nonce ([vulnerable_signer.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/signatures/vulnerable_signer.py)), bộ khôi phục khóa từ chữ ký trùng `r` ([nonce_reuse_attacker.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/signatures/nonce_reuse_attacker.py)), và bộ demo giả mạo JWT ES256 ([system-demos/jwt-es256/](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/system-demos/jwt-es256/app.py)) — chỉ phục vụ mục đích **nghiên cứu học thuật, đánh giá lỗ hổng trong môi trường lab cô lập và kiểm chứng hiệu quả của bản vá phòng thủ**.

Mọi thao tác thực nghiệm và trình diễn tuân thủ các chuẩn mực trong **ACM Code of Ethics and Professional Conduct (2018)**:
- **§1.2 Tránh gây hại (*Avoid harm*):** Không sử dụng script, bộ phát hiện `repeated_r` hay công cụ khôi phục khóa chống lại dịch vụ, API, ví điện tử hoặc khóa sản xuất không thuộc quyền sở hữu/cho phép bằng văn bản của nhóm.
- **§1.3 Trung thực và đáng tin cậy (*Be honest and trustworthy*):** Báo cáo trung thực cả kết quả âm tính lẫn giới hạn hệ thống (ví dụ **NIST P-256 không bị phá về toán học**; RFC 6979 không tự chống được side-channel/fault TB6 hoặc lưu khóa plaintext TB5).
- **§2.3 Hiểu và tôn trọng quy định hiện hành:** Chỉ thử nghiệm trong phạm vi máy cục bộ hoặc mạng LAN lab cô lập do nhóm tự quản lý.
- **§2.5 Đánh giá toàn diện và nêu rõ rủi ro tồn dư:** Luôn đi kèm cặp **vulnerable baseline → bằng chứng → mitigation → identical re-test** và chỉ rõ các giả định còn lại sau khi vá.

---

## 2. Ranh giới An toàn Kỹ thuật Bắt buộc (Guardrails trong Mã nguồn)

Các nguyên tắc sử dụng có trách nhiệm không chỉ dừng ở cam kết văn bản mà đã được **cưỡng chế trực tiếp bằng mã kiểm tra** trong các module của Track C:

| Lớp kiểm soát | Cơ chế thực thi đã kiểm chứng trong code | Vị trí kiểm chứng |
|---|---|---|
| **Chỉ nhắm mục tiêu Loopback / LAN Lab** | Các notebook [get_tokens.ipynb](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/system-demos/jwt-es256/get_tokens.ipynb), [forge_admin.ipynb](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/system-demos/jwt-es256/forge_admin.ipynb), [test_retest.ipynb](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/system-demos/jwt-es256/test_retest.ipynb) kiểm tra `urlparse(BASE_URL).scheme == "http"` và `hostname in {"127.0.0.1", "localhost", "::1"}`. Riêng [cli.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/system-demos/jwt-es256/CLI-demo/cli.py) chặn mọi IP công cộng trong `require_lab_url()` và chỉ cho phép bind LAN khi truyền tường minh `--allow-lan`. | `system-demos/jwt-es256/` & `CLI-demo/cli.py` |
| **Cô lập khóa Lab (`LAB-` prefix)** | Hàm `_assert_lab_key_id()` trong [base_signer.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/signatures/base_signer.py) bắt buộc mọi `key_id` dùng với signer mô phỏng phải bắt đầu bằng `"LAB-"`, ngăn việc vô tình nạp khóa thật vào pipeline thử nghiệm. | `signatures/base_signer.py` |
| **Không lưu bí mật xuống đĩa (`D3`, `D5`, `D6`, Evidence)** | Các tệp dữ liệu và bằng chứng (`data/D3_signatures.csv`, `data/D5_verifier_matrix.csv`, `data/D6_timing.csv`, `collected_tokens.json`, `attack_evidence.json`, `retest_evidence.json`) **không** lưu `secret_d`, `d_recovered` hay `k` thật; bước kiểm chứng `d·G == Q` chỉ thực hiện trong RAM. | `data/`, `CLI-demo/artifacts/` |
| **Tách bạch đối chứng âm & đường cong chuẩn** | Theo `docs/experimental_design.md` §1.5 và [negative_controls.md](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/docs/negative_controls.md), đường cong chuẩn P-256 chỉ dùng để minh họa lỗi triển khai L3 (nonce) trong Track C hoặc làm đối chứng âm không rò rỉ — **không** tuyên bố phá được ECDLP của P-256. | `scripts/negative_control_test.ipynb` |
| **Bảo vệ khóa tại chỗ (TB5)** | Bản vá [patched_app.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/system-demos/jwt-es256/patched_app.py) sử dụng [key_storage.py](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/signatures/key_storage.py) mã hóa bằng `Scrypt + AES-256-GCM` kèm phân quyền hạn chế (`0600` / Windows ACL), không lưu passphrase cùng tệp keystore. | `signatures/key_storage.py` |

---

## 3. Quy trình Công bố Lỗ hổng Có trách nhiệm (Coordinated Vulnerability Disclosure)

Trong trường hợp nhóm nghiên cứu hoặc sinh viên sử dụng bộ phát hiện thụ động (`RepeatedRDetector` — chỉ cần quét công khai giá trị `r` trên chữ ký đã phát hành) và phát hiện một hệ thống bên ngoài có dấu hiệu tái sử dụng nonce ECDSA:

1. **Dừng kiểm thử chủ động ngay lập tức:** Khi quan sát thấy chữ ký công khai có trùng `r` trên hai thông điệp khác nhau, **tuyệt đối không** tính toán khóa riêng `d` của bên thứ ba, không tự ý ký giả mạo token/giao dịch hay thử nghiệm trái phép lên hệ thống đích.
2. **Tuân thủ quy trình Công bố Lỗ hổng Phối hợp (CVD):** Báo cáo phát hiện cho chủ sở hữu hệ thống hoặc điều phối viên bảo mật (CSIRT/CERT quốc gia như VNCERT/CC hoặc CERT/CC) theo nguyên tắc của **ISO/IEC 29147:2018** và **The CERT Guide to Coordinated Vulnerability Disclosure (CMU/SEI-2017-SR-022)**:
   - Cung cấp bằng chứng tối thiểu đủ xác minh (ví dụ cặp `(key_id / kid, r)` trùng lặp và mã nguồn hoặc mô tả phiên bản cấu hình liên quan), giữ bí mật thông tin nhạy cảm trong thời gian điều phối bản vá.
   - Thống nhất mốc thời gian khắc phục hợp lý (embargo) trước khi công bố thông tin kỹ thuật ra cộng đồng.
3. **Khuyến nghị khắc phục khẩn cấp theo chuẩn mật mã:**
   - **Thu hồi & Xoay vòng khóa ngay (Key Rotation — NIST SP 800-57 Part 1, Rev. 5):** Coi khóa ký có lặp `r` là đã bị thỏa hiệp toàn phần; gỡ `kid` cũ khỏi JWKS, phát hành khóa mới và rút ngắn TTL cache JWKS.
   - **Chuyển sang sinh nonce tất định theo RFC 6979 (FIPS 186-5):** Hoặc dùng thư viện mật mã đã kiểm toán chuẩn (OpenSSL/BoringSSL/`cryptography`) hỗ trợ constant-time và chống fault injection.

---

## 4. Vệ sinh Môi trường & Thu hồi Dữ liệu sau Thực nghiệm

Sau mỗi buổi chạy thử hoặc live demo (đặc biệt chế độ 3 máy trong LAN lab tại [CLI-demo/README.md](file:///d:/UIT/NT219/ECC-Cryptanalysis/ECC-Cryptanalysis/system-demos/jwt-es256/CLI-demo/README.md)):
1. Dừng hoàn toàn hai tiến trình server `app.py` (cổng `8001`) và `patched_app.py` (cổng `8002`) bằng `Ctrl+C`.
2. Nếu đã mở firewall tạm cho LAN lab (`netsh advfirewall` hoặc `ufw`), **gỡ bỏ ngay các rule tạm** ngay sau khi kết thúc demo.
3. Xóa các tệp token và chứng cứ tạm trong `system-demos/jwt-es256/CLI-demo/artifacts/` (`collected_tokens.json`, `legacy_admin.jwt`, `attack_evidence.json`, `retest_evidence.json`) và thư mục keystore tạm nếu không còn dùng cho kiểm tra chéo.

---

## 5. Tài liệu Chuẩn Chính thống Tham chiếu

1. **ACM** (2018). *ACM Code of Ethics and Professional Conduct*. https://www.acm.org/about-acm/acm-code-of-ethics-and-professional-conduct
2. **ISO/IEC** (2018). *ISO/IEC 29147:2018 — Information technology — Security techniques — Vulnerability disclosure*. https://www.iso.org/standard/72311.html
3. **Householder, A., Wassermann, G., Manion, A., & King, C.** (2017). *The CERT Guide to Coordinated Vulnerability Disclosure* (CMU/SEI-2017-SR-022). Software Engineering Institute / CERT Coordination Center: https://www.sei.cmu.edu · https://www.cert.org
4. **NIST** (2020). *NIST SP 800-57 Part 1, Rev. 5: Recommendation for Key Management: Part 1 – General*. https://doi.org/10.6028/NIST.SP.800-57pt1r5
5. **NIST** (2023). *FIPS 186-5: Digital Signature Standard (DSS)*. https://doi.org/10.6028/NIST.FIPS.186-5
6. **NIST** (2023). *NIST SP 800-186: Recommendations for Discrete Logarithm-based Cryptography: Elliptic Curve Domain Parameters*. https://doi.org/10.6028/NIST.SP.800-186
7. **Pornin, T.** (2013). *RFC 6979: Deterministic Usage of the Digital Signature Algorithm (DSA) and Elliptic Curve Digital Signature Algorithm (ECDSA)*. https://www.rfc-editor.org/info/rfc6979
8. **Jones, M.** (2015). *RFC 7515 (JWS), RFC 7517 (JWK), RFC 7518 (JWA), RFC 7519 (JWT)*. https://www.rfc-editor.org/info/rfc7515 · https://www.rfc-editor.org/info/rfc7517 · https://www.rfc-editor.org/info/rfc7518 · https://www.rfc-editor.org/rfc/rfc7519
