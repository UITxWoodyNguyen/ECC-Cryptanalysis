# Đánh giá Thực nghiệm Sự sụp đổ Độ phức tạp An toàn trên Mật mã Đường cong Elliptic (ECC): Tham số Yếu, Lỗi Tái sử dụng Nonce, Đường cong Không hợp lệ và Bằng chứng CVE Thực tế

**Trường:** Đại học Công nghệ Thông tin, ĐHQG-HCM (`UIT`) · **Khoa:** Mạng máy tính và Truyền thông · **Ngành:** An toàn thông tin  
**Học phần:** `NT219.R11.ANTT` — Mật mã học · **Hướng nghiên cứu:** *ECC Work-Factor Collapse: Weak Parameters, Nonce Reuse, Invalid-Curve Attacks, and CVE Evidence in Practice*  
**Giảng viên hướng dẫn:** TS. Nguyễn Ngọc Tự · **Thời gian thực hiện:** `09/2026 – 12/2026`

| STT | Thành viên | MSSV | Phạm vi đóng góp chính |
|---:|---|---|---|
| 1 | **Nguyễn Minh Thành** | `25521710` | Phân tích lỗi tái sử dụng nonce ECDSA (`F1–F4`), bộ phát hiện lặp thành phần $r$, RFC 6979 (`100.000` thông điệp), Demo 1 JWT ES256 & `D5`, lưu trữ khóa tại chỗ `TB5`, kho bằng chứng `D7`, quy trình tái lập 11 bước & đánh giá rủi ro |
| 2 | **Nguyễn Công Tuấn** | `25522012` | Lý thuyết & thực nghiệm tấn công đường cong không hợp lệ / nhóm con nhỏ, bộ kiểm tra điểm 4 cấp, bộ giải định lý thặng dư Trung Hoa (CRT) tổng quát, ma trận `D4`, Demo 2 Static-ECDH API (`DEMO64` + AES-256-GCM) |
| 3 | **Trần Gia Kiệt** | `25520960` | Số học ECC nền tảng, Exhaustive / BSGS / Pollard's Rho (chạy dài hạn 64-bit) / Pohlig–Hellman, kiểm định tham số miền, `D1`/`D2`, hồi quy bình phương tối thiểu OLS, lược đồ dữ liệu `D1–D7` & tổng hợp chỉ số thực nghiệm |

## Tóm tắt

Mật mã đường cong Elliptic (ECC) được triển khai rộng rãi nhờ kích thước khóa nhỏ nhưng vẫn duy trì mức an toàn tương đương các hệ mật mã khóa công khai truyền thống khi giả định bài toán logarit rời rạc trên đường cong Elliptic (ECDLP) giữ vững độ phức tạp $O(\sqrt{n})$. Tuy nhiên, trong thực tiễn triển khai, nhiều sai sót ở tầng tham số miền, bộ sinh số ngẫu nhiên (nonce), xác thực điểm công khai và lưu trữ khóa tại chỗ có thể làm độ phức tạp tấn công sụp đổ từ mức bất khả thi xuống mức thực thi trực tuyến chỉ trong vài giây đến vài giờ. Công trình này trình bày một khung thực nghiệm tái lập hoàn toàn gồm lõi số học dùng chung, bảy tập dữ liệu chuẩn hóa (`D1–D7`), hai dịch vụ mô phỏng mô hình hai tiến trình (dịch vụ xác thực JWT `ES256` và API trao đổi khóa `Static-ECDH`), cùng phép đối chứng âm trên hai đường cong chuẩn công nghiệp `P-256` và `X25519`. Kết quả thực nghiệm cho thấy: đường cong nhóm con trơn chịu gia tốc Pohlig–Hellman ước lượng lý thuyết từ $4.82\times$ đến $1{,}624.96\times$ (đo thực tế trên `D2`: $1.49\times\text{–}46.97\times$ phép toán), còn đường cong `64-bit` có bậc nguyên tố bị giải trực tiếp bằng Pollard's Rho phân tán sau `6,627.43 s`; hồi quy log--log theo giá trị chính xác $\ln(n_{\text{sub}})$ xác nhận hệ số góc tiệm cận lý thuyết $0.5$ cho BSGS (`0.4763`, $R^2 = 0.9898$) và Pollard's Rho (`0.4780`); lỗi tái sử dụng nonce cho phép khôi phục khóa riêng với độ chính xác tuyệt đối (`F1 = 1.000` trên `333` chữ ký) và giả mạo phiên quản trị JWT, trong khi RFC 6979 đạt `0` lần lặp thành phần $r$ trên `100.000` thông điệp phân biệt (phụ phí hiệu chỉnh `+0.084%`, tỷ lệ `1.0008×`); trên mô hình `Static-ECDH` (`DEMO64` bậc nguyên tố 64-bit), chỉ cần `12` truy vấn đường cong không hợp lệ kết hợp giải CRT để rò rỉ `72.3451` bit thông tin và khôi phục trọn vẹn khóa `64-bit` nhằm giải mã phiên `AES-256-GCM`; cuối cùng, việc gia cố lưu trữ khóa theo ranh giới tin cậy `TB5` (`Scrypt + AES-256-GCM`) loại bỏ hoàn toàn nguy cơ trích xuất khóa tại chỗ. Tất cả quy trình phòng vệ đều được kiểm định lặp lại trên cùng hạt giống ngẫu nhiên và đối chiếu với kho bằng chứng gồm 8 lỗ hổng CVE thực tế.

**Từ khóa:** *Mật mã đường cong Elliptic (ECC); Sụp đổ độ phức tạp (Work-Factor Collapse); Bài toán ECDLP; Lỗi tái sử dụng nonce ECDSA; RFC 6979; Tấn công đường cong không hợp lệ (Invalid-Curve Attack); Đối chứng âm; Bằng chứng CVE.*

---

## Mục lục

- [Chương 1 — Tổng quan (Overview)](#chương-1--tổng-quan-overview)
- [Chương 2 — Cơ sở lý thuyết & Kiến trúc đề xuất (Preliminaries & Proposed Solution)](#chương-2--cơ-sở-lý-thuyết--kiến-trúc-đề-xuất-preliminaries--proposed-solution)
- [Chương 3 — Các mô hình tấn công & Biện pháp khắc phục (Attack Models & Countermeasures)](#chương-3--các-mô-hình-tấn-công--biện-pháp-khắc-phục-attack-models--countermeasures)
- [Chương 4 — Triển khai, Kịch bản Hệ thống & Đánh giá Thực nghiệm](#chương-4--triển-khai-kịch-bản-hệ-thống--đánh-giá-thực-nghiệm)
- [Chương 5 — Rủi ro Tồn dư, Giới hạn Thực nghiệm & Lộ trình Chuyển dịch](#chương-5--rủi-ro-tồn-dư-giới-hạn-thực-nghiệm--lộ-trình-chuyển-dịch)
- [Chương 6 — Kết luận](#chương-6--kết-luận)

---

## Chương 1 — Tổng quan (Overview)

### 1.1 Bối cảnh & Sự cố Thực tế (Scenario)

Một đội ngũ kỹ sư triển khai hệ thống backend dùng mật mã đường cong elliptic (ECC) ở hai điểm cốt lõi: **xác thực API nội bộ bằng JWT ký ES256 (ECDSA trên NIST P-256)** [2] và **thiết lập kênh bí mật giữa hai service bằng ECDH trên cùng đường cong** [4]. Đội ngũ tự tin báo cáo an ninh: *"256-bit, mức an toàn generic classical $\approx 2^{128}$, không ai phá được."* Sáu tháng sau, ba sự cố nghiêm trọng liên tiếp xảy ra — và không sự cố nào liên quan đến độ dài danh nghĩa của đường cong:

1. **Tháng 5/2026 — Tái sử dụng Nonce ECDSA (Polygon MEV Searchers [18]):** Các searcher MEV trên Polygon ký giao dịch ECDSA với nonce bị tái sử dụng (nonce hằng số, tái dùng tuần tự hoặc trùng giữa các ví) do áp lực độ trễ từ cửa sổ đấu giá kín **250 ms**. Chỉ cần hai chữ ký chung $r$ trên dữ liệu on-chain công khai là giải được $k$ rồi khôi phục hoàn toàn khóa riêng $d$ bằng cài đặt Python. Thực tế 2024–2026 còn ghi nhận thêm các biến thể thiên lệch và kênh kề nonce như thiên lệch 9-bit ở PuTTY (`CVE-2024-31497` [11]), wolfSSL (`CVE-2024-1544` [13]) và rò rỉ thời gian ở OpenSSL (`CVE-2024-13176` [12]).
2. **Thiếu Kiểm tra Điểm Công khai ECDH:** Dịch vụ ECDH chấp nhận điểm khóa công khai client gửi lên mà không kiểm tra điểm đó có nằm trên đường cong hay thuộc nhóm con bậc nguyên tố hay không — lớp lỗi đã ghi nhận ở Bouncy Castle (`CVE-2015-7940` [8]), `go-jose` (`CVE-2016-9121` [9]), OpenPGP.js (`CVE-2019-9155` [10]) đối với kiểm tra điểm trên đường cong, và gần đây là `pyca/cryptography` (`CVE-2026-26007` [14]) do thiếu kiểm tra nhóm con bậc nguyên tố trên các đường cong **SECT** (cofactor $h > 1$).
3. **Tháng 10/2026 — Lỗi Sinh & Lưu trữ Khóa (eMudhra P-384 CA [21, 22]):** Trong buổi key ceremony ngày **30/04/2025**, một bước thử nghiệm key wrap/unwrap bị lỗi đã sinh thêm bộ khóa thứ hai với entropy $< 8$ bit, khiến 8 khóa riêng chứng chỉ CA trung gian trên đường cong P-384 chỉ là các số nguyên nhỏ hơn 256 (`4, 56, 66, 115, 155, 156, 230, 237`) thay vì số ngẫu nhiên 384-bit và bị khôi phục từ chứng chỉ công khai trong chưa đầy 1 giây bằng cách duyệt $2^8$ khả năng — minh họa trực tiếp rằng quản trị và lưu trữ khóa tại chỗ (`TB5`) là một trục bảo mật độc lập.

### 1.2 Khoảng trống Nghiên cứu (Research Gaps)

Các tài liệu giáo khoa thường nhấn mạnh độ khó $O(\sqrt{n})$ của ECDLP, trong khi các PoC rời rạc trên mạng chỉ minh họa một lỗ hổng đơn lẻ. Còn thiếu một khung thực nghiệm thống nhất:
- Kết nối trực tiếp **tham số miền $\to$ độ phức tạp ECDLP $\to$ lỗi triển khai (nonce, point validation, verifier) $\to$ tác động hệ thống thật**, dùng chung lõi số học và schema dữ liệu chuẩn.
- Đi kèm **đối chứng âm (Negative Controls)** trên P-256 và X25519 để tách bạch "đường cong chuẩn yếu" khỏi "cài đặt sai".
- Phân tách **3 trục bảo mật độc lập** (giao tiếp, logic mật mã, và lưu trữ khóa tại chỗ `TB5`).

### 1.3 Động lực & Mục tiêu Nghiên cứu (`O1–O6`)

| ID | Mục tiêu | Bằng chứng đạt được |
|---|---|---|
| **O1** | Đo thực nghiệm work factor ECDLP tổng quát và tác động của tham số miền yếu | `D1`, `D2` (`225` phép đo chuẩn), chạy dài hạn Pollard's Rho `64-bit`, hồi quy OLS theo giá trị chính xác $\ln(n_{\text{sub}})$, gia tốc Pohlig–Hellman ước lượng `4.82×–1,624.96×` (đo thật `D2`: `1.49×–46.97×` ops) |
| **O2** | Chứng minh & vá lỗi khôi phục khóa ECDSA khi tái sử dụng nonce | `D3` (`333` chữ ký), Bộ phát hiện lặp $r$ (`F1=1.000`), Demo 1 JWT ES256, `100,000` chữ ký RFC 6979 (`0` lặp `r`, phụ phí `+0.084%`), ma trận `D5` |
| **O3** | Chứng minh & vá lỗi Invalid-Curve / Small-Subgroup trên dịch vụ ECDH | `D4` (`360` dòng, `7` lớp điểm $\times$ `4` cấu hình kiểm tra), Bộ giải CRT, Demo 2 `DEMO64` nguyên tố 64-bit (`12` truy vấn $\to$ rò rỉ `72.3451` bit $\to$ giải mã AES-256-GCM $\to$ retest chặn `12/12`) |
| **O4** | Chứng minh lưu trữ khóa (`TB5`) là một trục bảo mật độc lập | Đối chứng lưu trữ khóa rõ (trích xuất được khóa) $\to$ `Scrypt + AES-256-GCM` (chặn trích xuất khóa) trên cả 2 demo trong `D6` |
| **O5** | Cung cấp đối chứng âm trên đường cong chuẩn P-256 và X25519 | Thực thi đối chứng âm trên P-256 (`12 PASS, 1 INFO`, Miller–Rabin 40 vòng cho `p, n`) và X25519 (vector kiểm chuẩn RFC, kiểm tra $8/8$ điểm bậc thấp cho kết quả toàn 0, ngoại suy $>10^{18}$ năm) |
| **O6** | Xây dựng quy trình tái lập tự động & kho bằng chứng CVE ECC | Lược đồ `v1.3.1` (`D1–D7`), `D7` (`8` CVE xác minh), `0` khóa thật/demo lưu đĩa, quy trình tái lập tự động 11 bước (đạt toàn bộ 11/11 bước kiểm định), môi trường container tái lập |

### 1.4 Phạm vi & Ranh giới Đạo đức Thực nghiệm

Tuân thủ quy chuẩn đạo đức nghiên cứu bảo mật ACM Code of Ethics 2018 [20] và nguyên tắc giới hạn phạm vi phòng thí nghiệm:
- **Môi trường cô lập trên địa chỉ loopback & khóa thực nghiệm dùng một lần:** Mọi hệ thống mô phỏng chỉ lắng nghe trên giao diện loopback (`127.0.0.1` / `localhost`); toàn bộ khóa ký mang nhãn định danh môi trường thử nghiệm dùng một lần; tuyệt đối không lưu khóa riêng thật/demo, khóa khôi phục hay nonce bí mật xuống tập dữ liệu hoặc tệp bằng chứng trên đĩa (chỉ giữ scalar thử nghiệm toy trong `D2`/`D2_rho_overnight` phục vụ tái xác thực ECDLP).
- **Giới hạn toy curve & Không tuyên bố phá curve chuẩn:** Các bộ khai thác ECDLP/Invalid-Curve khóa chặt ràng buộc không áp dụng trên đường cong OpenSSL chuẩn và giới hạn kích thước toy ($\le 48$-bit baseline, `64-bit` riêng cho `DEMO64`, `48–66 bit` cho Overnight Rho). Không cài đặt hay tấn công phiên bản phần mềm sản xuất thật.

---

## Chương 2 — Cơ sở lý thuyết & Kiến trúc đề xuất (Preliminaries & Proposed Solution)

### 2.1 Đường cong Elliptic trên $\mathbb{F}_p$

Trên trường hữu hạn nguyên tố $\mathbb{F}_p$ ($p > 3$), đường cong Weierstrass rút gọn $E/\mathbb{F}_p$ được định nghĩa bởi:

$$E(\mathbb{F}_p): \quad y^2 \equiv x^3 + ax + b \pmod p, \qquad \Delta = -16(4a^3 + 27b^2) \not\equiv 0 \pmod p$$

Tập điểm hợp lệ cùng điểm vô cực $\mathcal{O}$ lập thành nhóm Abel hữu hạn với bậc $\#E(\mathbb{F}_p)$ thỏa định lý Hasse: $|\#E(\mathbb{F}_p) - (p + 1)| \le 2\sqrt{p}$. Phép cộng điểm $P_1(x_1, y_1) + P_2(x_2, y_2)$ và nhân đôi $2P_1$ dùng độ dốc $\lambda$ chỉ phụ thuộc vào $a$ (không chứa $b$):

$$\lambda = \begin{cases} (y_2 - y_1)(x_2 - x_1)^{-1} \bmod p & \text{khi } P_1 \neq \pm P_2 \\ (3x_1^2 + a)(2y_1)^{-1} \bmod p & \text{khi } P_1 = P_2 \end{cases}$$

Ngược lại, **Curve25519 / X25519** dùng đường cong Montgomery $v^2 \equiv u^3 + 486662 u^2 + u \pmod{2^{255}-19}$ với cofactor $h = 8$ và quadratic twist an toàn $\#E_{\text{twist}} = 4\ell_2$ ($\ell_1, \ell_2$ nguyên tố 253-bit), tính toán trên tọa độ $x$-only bằng Montgomery ladder [5].

### 2.2 Tham số miền & Chuẩn liên quan

Bộ tham số miền $T = (p, a, b, G, n, h)$ (với $n = \text{ord}(G)$ và cofactor $h = \#E/n$) theo **NIST SP 800-186** [3] và **RFC 6090** [1] phải bảo đảm $\Delta \not\equiv 0$, $n$ nguyên tố đủ lớn (256-bit cho mức an toàn 128-bit), $h$ nhỏ ($h=1$ cho P-256), không dị thường ($\#E \neq p$ — tránh Smart's attack), và bậc nhúng $k$ lớn (tránh MOV/Frey–Rück).

### 2.3 Chữ ký số ECDSA & Nonce Tất định RFC 6979

Theo **FIPS 186-5** [2], để ký thông điệp $m$ bằng khóa riêng $d \in [1, n-1]$:
1. Tính digest cắt bit $e = \operatorname{truncate}_{\lceil\log_2 n\rceil}(H(m))$.
2. Chọn nonce bí mật $k \in [1, n-1]$, tính điểm $(x_1, y_1) = k \cdot G$ và $r = x_1 \bmod n$ ($r \neq 0$).
3. Tính $s \equiv k^{-1}(e + r \cdot d) \pmod n$ ($s \neq 0$). Verifier chấp nhận nếu $r, s \in [1, n-1]$, $u_1 = e s^{-1} \bmod n$, $u_2 = r s^{-1} \bmod n$, và $(x', y') = u_1 G + u_2 Q$ có $x' \bmod n = r$.

Để loại bỏ rủi ro RNG, **RFC 6979** [6] sinh $k$ tất định từ $(d, H(m))$ bằng $\operatorname{HMAC\text{-}DRBG}_{\text{SHA-256}}$.

### 2.4 Trao đổi khóa ECDH & Quy tắc Kiểm tra Điểm

Trong Static-Ephemeral ECDH, server giữ khóa tĩnh $(d, Q = dG)$ và nhận khóa công khai peer $P = (x, y)$ để tính điểm chung $S = d \cdot P \implies K = \text{KDF}(S)$. Theo **NIST SP 800-56A Rev.3** [4] trên Short Weierstrass:
- **Partial validation:** Kiểm tra $P \neq \mathcal{O}$, $x, y \in [0, p-1]$, và $y^2 \equiv x^3 + ax + b \pmod p$.
- **Full validation:** Bổ sung kiểm tra $n \cdot P = \mathcal{O}$ (bắt buộc khi $h > 1$ để chặn small-subgroup).
- Với **X25519 (RFC 7748 [5]):** Không áp dụng kiểm tra phương trình đường cong kiểu Weierstrass; áp dụng clamping scalar ($8 \mid k$) và bắt buộc kiểm tra từ chối shared secret toàn `0x00`.

### 2.5 Bài toán khó ECDLP & Mô hình Đe dọa (`Context → Risks → Goals`)

- **Context:** Khóa riêng ECDSA/ECDH nằm trong môi trường thực thi có 8 ranh giới tin cậy (**`TB0–TB7`**): từ chọn đường cong (`TB1`), kiểm tra điểm công khai (`TB2/TB3`), sinh nonce (`TB4`), thực thi thời gian thực (`TB6`), tới lưu trữ keystore (`TB5`).
- **Risks & Collapse Model:** Độ an toàn hiệu dụng của hệ thống không phải $O(\sqrt{n})$ cố định mà là giá trị nhỏ nhất trên cả 9 tầng tấn công (`L0–L8`):
  $$W_{\text{eff}} = \min\{ W_{\text{ECDLP}},\, W_{\text{curve}},\, W_{\text{nonce}},\, W_{\text{oracle}},\, W_{\text{side-channel}},\, W_{\text{fault}},\, W_{\text{verifier}} \}$$
  Chỉ cần một tầng sụp giảm (ví dụ `L2` invalid-curve, `L3` nonce reuse, `L5` nonce bias, `L8` verifier bypass hoặc `TB5` plaintext keystore), khóa hoặc phiên làm việc bị thỏa hiệp bất chấp P-256 mạnh về toán học.
- **Goals:** (1) Tham số miền đạt chuẩn `SP 800-186`; (2) Nonce tất định `RFC 6979` + thu hồi khóa ngay khi nghi lộ; (3) Full point/subgroup validation + phản hồi đồng nhất; (4) Mã hóa lưu trữ khóa tại chỗ `TB5`.

### 2.6 Kiến trúc Giải pháp Đề xuất (`Shared Core + 3 Nhánh Phân tích + D1–D7`)

Hệ thống sử dụng một lõi số học dùng chung cho 3 nhánh nghiên cứu song song: **(1) Phân tích ECDLP tổng quát & Tham số miền yếu**, **(2) Phân tích Lỗi Nonce ECDSA, Ma trận Verifier (`D5`) & Lưu trữ khóa (`TB5`)**, và **(3) Phân tích Invalid-Curve / Small-Subgroup trên ECDH**, kết nối qua lược đồ **`D1–D7` (`v1.3.1`)**. Quy trình triển khai theo 5 giai đoạn tuần tự (Lõi dùng chung $\to$ Cơ chế tấn công & phòng vệ $\to$ Đường cong thử nghiệm có kiểm soát $\to$ Hai hệ thống demo JWT + ECDH $\to$ Đánh giá & Báo cáo) và tuân thủ chu trình kiểm soát: **Bản dễ tổn thương $\to$ Bằng chứng định lượng $\to$ Khắc phục $\to$ Kiểm thử lặp lại trên cùng tham số**, kèm đối chứng âm xuyên suốt trên P-256 và X25519.

Để bảo đảm tính khách quan trước khi hợp nhất dữ liệu, nhóm áp dụng **đối chứng chéo theo vòng tròn** chỉ từ seed và mã nguồn (mỗi thành viên tái lập độc lập kết quả của một nhánh khác cùng phép tự xác thực `d·G == Q`) và 5 điểm giao tiếp kỹ thuật giữa các mô-đun dùng chung (tái sử dụng Pohlig–Hellman/CRT, kiểm định tham số miền, đối chứng toy curve, và quản lý lưu trữ khóa `TB5`).

```mermaid
flowchart TB
    subgraph T1["Tầng 1: Lõi Mật mã Dùng chung (Shared Cryptographic Core)"]
        C1["Số học ECC trên Fp<br/>(Cộng/nhân điểm Weierstrass, Jacobian)"]
        C2["Kiểm định Tham số & Điểm<br/>(13 tiêu chí SP 800-186, SP 800-56A, RFC 7748)"]
        C3["Bộ ký ECDSA, ECDH & Keystore TB5<br/>(Nonce strategies, Scrypt + AES-256-GCM)"]
    end

    subgraph T2["Tầng 2: Ba Nhánh Phân tích & Hai Hệ thống Demo Thực tế"]
        B1["Nhánh 1: ECDLP & Tham số yếu<br/>(Exhaustive, BSGS, Pollard Rho, Pohlig–Hellman)"]
        B2["Nhánh 2: Nonce ECDSA & Verifier<br/>(Lỗi F1–F4, Phát hiện lặp r, RFC 6979 100.000)"]
        B3["Nhánh 3: Invalid-Curve ECDH<br/>(Điểm E'(a,b') bậc nhỏ, Validator 4 cấp, CRT)"]
        E1["Đo đạc Work-Factor<br/>(Hồi quy OLS & Đường cong bậc trơn)"]
        D1["System Demo 1: JWT ES256<br/>(:8001 lỗi vs :8002 đã vá + TB5)"]
        D2["System Demo 2: Static-ECDH API<br/>(DEMO64 :8003 lỗi vs :8004 đã vá)"]
    end

    subgraph T3["Tầng 3: Dữ liệu Thống nhất, Đối chứng Âm & Tái lập"]
        DS["Hệ dữ liệu D1–D7 (v1.3.1) & Kho 8 CVE ECC"]
        NC["Đối chứng Âm: NIST P-256 & X25519<br/>(Tách lỗi triển khai khỏi bản thân đường cong)"]
        RP["Quy trình Kiểm định & Tái lập Tự động 11 bước<br/>(Xác thực d·G == Q, JSON Schema, 0 bí mật trên đĩa)"]
    end

    C1 --> B1
    C2 --> B2
    C2 --> B3
    C3 --> B2
    C3 --> B3
    B1 --> E1
    B2 --> D1
    B3 --> D2
    E1 --> DS
    D1 --> DS
    D1 --> NC
    D2 --> NC
    DS --> RP
    NC --> RP
```

---

## Chương 3 — Các mô hình tấn công & Biện pháp khắc phục (Attack Models & Countermeasures)

### 3.1 Công cụ & Môi trường Thực nghiệm

- **Ngôn ngữ & Thư viện:** Python `3.14.7`, `cryptography 50.0.2` (OpenSSL `4.0.3`), `fastecdsa 4.0.0`, `numpy 2.5.5`, `pandas 3.1.1`, `matplotlib 3.11.2`, `jsonschema 4.26.0`, `nbconvert`/`nbclient`, `rich 15.0.0`.
- **Hạ tầng:** Môi trường ảo cục bộ, container tái lập (`python:3.11-slim-bookworm`), và 2 dịch vụ HTTP loopback độc lập dùng `ThreadingHTTPServer`.

### 3.2 Giải bài toán ECDLP tổng quát & Tham số miền yếu

1. **Exhaustive Search ($O(n)$ thời gian, $O(1)$ bộ nhớ):** Duyệt tuần tự $d = 1, 2, \dots, n-1$. Chỉ dùng làm baseline trên toy curve $\le 18$ bit.
2. **Baby-Step Giant-Step — BSGS ($O(\sqrt{n})$ thời gian & bộ nhớ):** Đặt $m = \lceil\sqrt{n}\rceil$, viết $d = i \cdot m + j$ ($0 \le i, j < m$) $\implies Q - i(mG) = jG$. Lưu bảng băm $m$ bước nhỏ (*Baby Steps*) rồi dò tối đa $m$ bước lớn (*Giant Steps*).

```text
Algorithm 1: Baby-Step Giant-Step (BSGS)
Input:  Curve E, base point G of order n, public key Q = d*G
Output: Private scalar d in [0, n-1]
1: m <- ceil(sqrt(n)); table <- {}
2: P <- O
3: for j = 0 to m - 1 do
4:     table[P] <- j;  P <- P + G
5: G_step <- m * G;  R <- Q
6: for i = 0 to m - 1 do
7:     if R in table then return (i * m + table[R]) mod n
8:     R <- R - G_step          // Q - i*(m*G)
```

3. **Pollard's Rho ($O(\sqrt{\pi n/2})$ thời gian kỳ vọng, $O(1)$ bộ nhớ):** Duy trì bước đi giả ngẫu nhiên $X = kG + lQ$ phân hoạch 3 nhánh theo hoành độ $x \bmod 3$ cùng phát hiện chu trình Floyd ở pha cơ sở (hoặc *Distinguished Points* (DP) chạy song song đa luồng khi tấn công `48–64` bit). Khi $X_T = X_H$ với $l' \not\equiv l \pmod n$, giải phương trình đồng dư theo mô-đun $n$ (hoặc xử lý nhân tử chung $g = \gcd(\Delta l, n) > 1$):

```text
Algorithm 2: Pollard's Rho for ECDLP (3-Partition & Floyd Cycle Detection)
Input:  Curve E, base point G of order n, public key Q = d*G, max retries T_max
Output: Private scalar d in [0, n-1] with d*G == Q, or FAILURE
1: function STEP(X, k, l):
2:     b <- 0 if X == O else (X.x mod 3)
3:     if b == 0 then return (X + Q, k, (l + 1) mod n)
4:     if b == 1 then return (2*X, (2*k) mod n, (2*l) mod n)
5:     return (X + G, (k + 1) mod n, l)
6: for attempt = 1 to T_max do
7:     Pick random a, b in [1, n-1]; X0 <- (a*G + b*Q, a, b)
8:     (X_T, k, l) <- STEP(X0); (X_H, k', l') <- STEP(STEP(X0))
9:     while X_T != X_H do
10:        (X_T, k, l) <- STEP(X_T, k, l); (X_H, k', l') <- STEP(STEP(X_H, k', l'))
11:    dl <- (l' - l) mod n; dk <- (k - k') mod n; g <- gcd(dl, n)
12:    if dl == 0 or dk mod g != 0 then continue
13:    m <- n / g; d0 <- ((dk / g) * inv(dl / g, m)) mod m
14:    if g == 1 then return d0
15:    Find t in [0, g-1] such that (d0 + m*t)*G == Q (or recurse on subgroup g)
16:    return (d0 + m*t) mod n
17: return FAILURE
```

4. **Pohlig–Hellman + CRT (khi $n = \prod_{i=1}^k p_i^{e_i}$ có bậc trơn):** Chiếu bài toán ECDLP vào từng nhóm con bậc nhỏ $p_i$ qua phép nhân $\frac{n}{p_i^{j+1}}$, giải từng chữ số cơ số $p_i$ rồi ghép nghiệm bằng CRT. Độ phức tạp giảm từ $O(\sqrt{n})$ xuống $O(\sum e_i(\log n + \sqrt{p_i}))$.

```text
Algorithm 3: Pohlig-Hellman & CRT Reconstruction
Input:  Base point G of order n = prod(p_i^e_i), public key Q = d*G
Output: Private scalar d mod n
1: for i = 1 to k do
2:     d_i <- 0; G_i <- (n / p_i) * G
3:     for j = 0 to e_i - 1 do
4:         H_{i,j} <- (n / p_i^(j+1)) * (Q - d_i * G)
5:         Solve x_j * G_i == H_{i,j} in prime-order subgroup p_i via BSGS/Rho
6:         d_i <- d_i + x_j * p_i^j
7: return CRT({(d_i, p_i^e_i)}_{i=1..k})
```
5. **Phòng chống:** Bộ kiểm định tham số miền kiểm tra tự động 13 tiêu chí (gồm Miller–Rabin 40 vòng cho cả $p$ và $n$, `#E != p`, embedding degree $k > 50$) và đối chiếu danh sách đường cong chuẩn `SP 800-186` (`INFO` nếu là đường cong tùy biến).

### 3.3 Lỗi Nonce ECDSA (`Reuse / Bias`) & Tầng Verifier `L8`

1. **Tấn công Khôi phục Khóa từ Nonce Reuse & 4 Ca biên:**
   Với 2 chữ ký $(r, s_1), (r, s_2)$ cùng $r$ và $e_1 \neq e_2$:
   $$k \equiv (e_1 - e_2)(s_1 - s_2)^{-1} \pmod n, \qquad d \equiv (k \cdot s_1 - e_1) r^{-1} \pmod n$$
   Bộ mô phỏng ký lỗi tái hiện 4 chế độ (`F1` nonce hằng số, `F2` lặp khi khởi động lại, `F3` lặp thưa, `F4` entropy thấp), và thuật toán khôi phục xử lý đủ 4 ca biên: **(5.1)** $e_1 = e_2$ (bỏ qua chia `0`), **(5.2)** Low-S canonicalization (thử đủ 4 tổ hợp dấu $(\pm s_i, \pm s_j)$), **(5.3)** nhóm `r` lẫn khóa (lọc bằng nhóm khóa + `d*G == Q`), và **(5.4)** chỉ có 1 chữ ký.

```text
Algorithm 4: ECDSA Nonce-Reuse Key Recovery (with Low-S Sign Handling)
Input:  Public key Q, generator G of order n, signatures sharing the same r
Output: Recovered private scalar d (verified d*G == Q), or FAILURE
1: for each pair (sig_i, sig_j) in group(r) (up to max_pairs=66) do
2:     if e_i == e_j then continue                      // Edge case 5.1
3:     for s1 in {sig_i.s, n - sig_i.s}, s2 in {sig_j.s, n - sig_j.s} do  // Edge case 5.2
4:         denom <- (s1 - s2) mod n
5:         if denom == 0 then continue
6:         k <- ((e_i - e_j) * inv(denom, n)) mod n
7:         d_cand <- ((s1 * k - e_i) * inv(r, n)) mod n
8:         if d_cand * G == Q then return SUCCESS(d_cand)
9: return FAILURE
```

2. **Mở rộng sang Nonce Bias & Timing (HNP — `CVE-2024-31497`, `CVE-2024-1544`, `CVE-2024-13176`):** Khác với trùng nonce tuyệt đối (cần `2` chữ ký), thiên lệch 9 bit MSB trên P-521 ở PuTTY tạo bất đẳng thức Hidden Number Problem cho phép khôi phục $d$ sau $\approx 60$ chữ ký bằng quy giản dàn (LLL/BKZ).
3. **L8 Verifier Canonicalization (`D5`, `CVE-2026-33895`):** Khác với tấn công tìm $d$, lỗi verifier (`alg:none`, `HS256` confusion, bỏ kiểm tra `kid`, hoặc thiếu kiểm tra $S < L$ trên Ed25519) cho phép vượt qua xác thực mà không cần biết khóa bí mật.
4. **Phòng chống:** Kết hợp **`RFC6979NonceStrategy`** ($\operatorname{HMAC\text{-}DRBG}$), **Key Rotation** thu hồi `kid` cũ khỏi `/jwks`, và **Strict JWT Verifier** ghim `alg="ES256"`, kiểm tra `kid`, `exp`, `r, s ∈ [1, n-1]`.

### 3.4 Tấn công Invalid-Curve, Small-Subgroup trên ECDH & Bộ giải CRT

1. **Nguyên lý & Thuật toán Khai thác + Generalized CRT:**
   Kẻ tấn công sinh điểm $P_i \in E'(a, b'_i)$ có bậc nguyên tố nhỏ $r_i \mid \#E'(a, b'_i)$ (đã xác minh độc lập `r_i * P_i == O` và `(r_i // q) * P_i != O`), gửi $(P_i.x, P_i.y)$ tới dịch vụ Static-ECDH thiếu validate. Khi quan sát `shared_point` hoặc `handshake_mac`, giải ECDLP trên nhóm con cỡ $r_i$ tìm $d \equiv d_i \pmod{r_i}$, sau đó hợp nhất các đồng dư bằng `generalized_crt()` (hỗ trợ cả modulus không nguyên tố cùng nhau).

```text
Algorithm 5: Static-ECDH Invalid-Curve Attack with Generalized CRT
Input:  Victim ECDH oracle (with curve coeff a, modulus p, public key Q = d*G)
Output: Recovered static private scalar d
1: moduli <- []; residues <- []; M <- 1
2: while M < n_order do
3:     Sample b' != b; build E'(a, b', p) with nonsingular discriminant
4:     Pick P_i on E' of small prime-power order r_i (verify r_i*P_i == O)
5:     resp <- QueryVictimECDH(P_i.x, P_i.y)
6:     Solve small-subgroup ECDLP on <P_i> matching resp -> residue d_i mod r_i
7:     Update (residues, moduli) via generalized_crt; M <- lcm(M, r_i)
8: D_cand <- CRT_reconstruct(residues, moduli)      // Optional BSGS if M < n_order
9: Confirm D_cand * G == Q; return D_cand
```

2. **Phòng chống (Kiểm tra điểm phân tầng):** Đối chứng 4 cấp độ từ mức không kiểm tra (`V0`), chỉ kiểm tra thuộc đường cong (`V1`), kiểm tra thuộc đường cong và nhóm con (`V2a`: $n \cdot P = \mathcal{O}$), đến kiểm tra đầy đủ kèm thông báo lỗi đồng nhất (`V2b`: gộp về một thông báo từ chối duy nhất nhằm đóng kênh phản hồi oracle tương tự `CVE-2019-9155`).

### 3.5 Bảo vệ Lưu trữ Khóa tại chỗ (Ranh giới `TB5`)

Ngay cả khi đã triển khai RFC 6979 hay xác thực điểm đầy đủ, khóa bí mật lưu dưới dạng JSON văn bản rõ vẫn có thể bị trích xuất tức thì nếu tiến trình hoặc tệp cấu hình bị lộ. Bản vá theo ranh giới tin cậy `TB5` sử dụng hàm dẫn xuất khóa `Scrypt` ($N=2^{15}, r=8, p=1$) để tạo khóa 256-bit mã hóa đối xứng có xác thực `AES-256-GCM` (dữ liệu liên kết bổ sung AAD gắn chặt với định danh đường cong và khóa công khai) kết hợp siết quyền truy cập tệp (`0600` trên POSIX / `icacls` trên Windows), loại bỏ hoàn toàn khả năng trích xuất khóa tại chỗ.

---

## Chương 4 — Triển khai, Kịch bản Hệ thống & Đánh giá Thực nghiệm

### 4.1 Môi trường & Quy trình Kiểm định Tái lập Tự động

Quy trình kiểm định tự động thực thi **11 bước** xác minh: kiểm tra phụ thuộc gói $\to$ 6 bài tự kiểm thử các mô-đun mật mã $\to$ tái tạo `D5` $\to$ kiểm tra `100.000` chữ ký RFC 6979 & `TB5` (`D6`) $\to$ xây dựng & kiểm chứng mô hình hóa 8 CVE (`D7`) $\to$ tính & kiểm định hồi quy OLS $\to$ kiểm tra `0` bí mật & lược đồ JSON trên toàn bộ **`D1–D7`**. Tổng cộng **19 kịch bản thực nghiệm tương tác** đều thực thi sạch với **`0` lỗi**.

![Reproduce All 11/11 PASS](screenshots/06_reproduce_all_pass.png)

### 4.2 Thực nghiệm Generic ECDLP — Benchmark, Overnight Rho & Hồi quy OLS

Dữ liệu benchmark `D2` (`225 × 22`) trên các đường cong toy thuộc `D1` (`53 × 29`, `12–40 bit` + `P-256`, `secp256k1`) và tập chạy dài hạn Overnight (`48–66 bit`, `9.88 giờ` tìm kiếm / `10.00 giờ` gồm sinh đường cong) cho thấy:

| `n_bits` | Thuật toán | Số phép toán TB (`operations`) | Wall-time TB | Bộ nhớ đỉnh TB | Kết quả |
|---:|---|---:|---:|---:|---|
| `16-bit` (`n=5`) | Exhaustive | `27,963.0` | `0.0758 s` | `0.7 KiB` | `5/5` |
| `16-bit` (`n=10`) | BSGS | `377.6` | `0.0010 s` | `46.1 KiB` | `10/10` |
| `16-bit` (`n=10`) | Pollard's Rho | `1,251.0` | `0.0037 s` | `5.8 KiB` | `10/10` |
| `18-bit` (`n=5`) | Exhaustive | `85,228.8` | `0.2021 s` | `0.9 KiB` | `5/5` |
| `24-bit` (`n=10`) | BSGS | `4,843.0` | `0.0142 s` | `760.2 KiB` | `10/10` |
| `24-bit` (`n=10`) | Pollard's Rho | `14,011.5` | `0.0490 s` | `16.5 KiB` | `10/10` |
| `26-bit` (`n=10`) | BSGS vs Rho | `11,587.2` vs `33,306.9` | `0.0298 s` vs `0.0851 s` | `1,834.7` vs `26.4 KiB` | `10/10` |
| `32-bit` (`n=10`) | BSGS | `82,483.6` | `0.3376 s` | `13,794.4 KiB` | `10/10` |
| `40-bit` (`n=5`) | Pohlig–Hellman (smooth) | `4,457.0` | `0.0192 s` | `366.6 KiB` | `5/5` |
| `64-bit` (Dài hạn) | Pollard's Rho | `4,386,140,928` steps | `6,627.43 s` | DP phân tán | **Thành công** |
| `66-bit` (Dài hạn) | Pollard's Rho | `13,302,879,488` steps | `20,058.72 s` | DP phân tán | **Vượt ngưỡng (`False`)** |

**Hồi quy Log–Log OLS theo giá trị chính xác $\ln(n_{\text{sub}})$ (`D1–D2`):**

| Thuật toán | $n$ | Hệ số góc (Slope) | CI 95% ($t$ / $z=1.96$) | $R^2$ | Lý thuyết | Đối chiếu |
|---|---:|---:|---|---:|---:|---|
| `bsgs` | `90` | **0.4763** | `[0.4661, 0.4864]` | `0.9898` | `0.5` | **Đạt (`TOL=0.15`; `0.5` sát ngoài CI)** |
| `pollard_rho` | `60` | **0.4780** | `[0.4150, 0.5410]` | `0.7923` | `0.5` | **Phù hợp lý thuyết** |
| `exhaustive` | `10` | **1.0208** | `[0.0365, 2.0052]` | `0.4169` | `1.0` | **Phù hợp** *(dải hẹp `16–18 bit`)* |
| `pohlig_hellman` | `65` | **0.1507** | `[0.1430, 0.1584]` | `0.9589` | — | **13 curve `16–40 bit` ($q_{\max}$)** |

Trên `9` đường cong bậc trơn đối chiếu (`16, 24, 32 bit`), Pohlig–Hellman đạt speedup **ước lượng lý thuyết** **`4.82×–1,624.96×`** so với BSGS (đo thực tế trên `9` đường cong giao nhau trong `D2`: **`1.49×–46.97×` ops**, `1.21×–51.71×` wall-time).

![D1 Curves Overview](charts/d1_curves_overview.png)
![ECDLP Baseline Exhaustive vs BSGS](charts/ecdlp_bsgs.png)
![D2 ECDLP Benchmarks](charts/d2_ecdlp_benchmarks.png)
![D2 Rho Overnight](charts/d2_rho_overnight.png)
![Pohlig-Hellman Smooth Speedup](charts/pohlig_hellman_smooth.png)
![Track A OLS, Smooth & Overnight Rho](screenshots/09_track_a_smooth_overnight.png)

### 4.3 Thực nghiệm Nonce ECDSA & System Demo 1 — Dịch vụ JWT ES256 (`D3`, `D5`, `D6`)

- **Tập dữ liệu `D3` (`333` chữ ký P-256) & Bộ phát hiện lặp `r`:** Đạt **`precision = 1.000`, `recall = 1.000`, `F1 = 1.000`** (`TP=94, FP=0, FN=0, TN=239`). Đợt chạy `rfc6979` có `0` lặp `r` trên các thông điệp khác nhau; `2` chữ ký cố ý trùng thông điệp (`e1 = e2`) không thể khôi phục khóa (thất bại khôi phục khóa).
- **System Demo 1 (Mô hình 2 tiến trình — Dịch vụ Xác thực JWT ES256):**

```mermaid
flowchart LR
    CLI["Tiến trình Client / Attacker<br/>1. Lấy 2 JWT (alice, mallory)<br/>2. Giải k, d trong RAM (d·G == Q)<br/>3. Ký JWT giả role='admin'<br/>4. Identical Re-test trên :8002"]

    V["Máy chủ Dễ tổn thương (:8001)<br/>/auth/login, /jwks, /admin/flag<br/>Nonce cố định · Bỏ qua kid · Plaintext TB5"]
    P["Máy chủ Đã vá (:8002)<br/>/auth/login, /jwks, /admin/flag<br/>RFC 6979 (Low-S) · Xoay kid · Strict Verifier · Scrypt+AES-GCM"]

    CLI <-->|"2 JWT trùng r -> Token giả mạo: HTTP 200"| V
    CLI <-->|"Khóa cũ: HTTP 401 | User thường: HTTP 403"| P
```

  - *Phiên bản dễ tổn thương (`:8001`):* Thu 2 JWT (`alice`, `mallory`) có cùng `r` $\to$ khôi phục $d$ trong RAM (`d·G == Q`) $\to$ giả mạo JWT `role="admin"` vào `/admin/flag` nhận HTTP **`200`**.
  - *Bản vá & Kiểm thử lặp lại (`:8002`):* Bật RFC 6979 + xoay vòng khóa (`kid` mới) + lưu trữ khóa mã hóa `TB5`. Token mới có `r` phân biệt (không thể khôi phục khóa), token giả khóa cũ bị từ chối HTTP **`401`**, user mới vào `/admin/flag` bị chặn **`403`**.

**Chi tiết cấu hình hai máy chủ HTTP của System Demo 1 (Dịch vụ JWT `ES256`):**

| Thành phần cấu hình | Máy chủ Dễ tổn thương (`:8001`) | Máy chủ Đã vá (`:8002`) |
|---|---|---|
| **Hạ tầng mạng & Đa luồng** | `ThreadingHTTPServer`, bind `127.0.0.1:8001`, HTTP/1.1 JSON (`application/json; charset=utf-8`), tắt log mặc định | `ThreadingHTTPServer`, bind `127.0.0.1:8002`, HTTP/1.1 JSON (`application/json; charset=utf-8`), tắt log mặc định |
| **Đường cong & Chữ ký** | NIST P-256 (`secp256r1`, FIPS 186-5); JWS `ES256` 64 byte (`r\|\|s` big-endian), băm SHA-256 rút gọn theo bit bậc `n` | Cùng tham số P-256 và định dạng JWS `ES256` 64 byte; bổ sung chuẩn hóa **Low-S** ($s \le \lfloor n/2 \rfloor$) |
| **Sinh khóa & Vòng đời** | `random.Random(seed=2026)`, 1 khóa tĩnh (`kid="jwt-es256-signing-key"`), không xoay hay thu hồi khóa | CSPRNG `secrets.randbelow` ($d \in [2, n-2]$); 3 trạng thái (`active`, `verify_only`, `revoked`); TTL `3600 s`, ân hạn `900 s`; `kid` động |
| **Sinh Nonce `k`** | **Cố định** 1 giá trị `fixed_nonce_k` tái sử dụng cho mọi token; không chuẩn hóa Low-S | Tất định theo **RFC 6979** (`HMAC-DRBG` SHA-256 từ `d` và `H(m)`); không tái dùng `k` giữa các thông điệp khác nhau |
| **Điểm cuối REST API** | 5 endpoints: `GET /health`, `/jwks`, `/admin/flag`; `POST /auth/login` (chỉ cấp `role="user"`, TTL `3600 s`, `jti`), `/auth/verify` | Giữ đủ 5 endpoints + bổ sung `POST /admin/rotate-key`, `/admin/revoke-key` bảo vệ bằng `X-Admin-Rotation-Token` (24 byte URL-safe, so sánh `hmac.compare_digest`) |
| **Chính sách Verifier** | Kiểm 3 phần JWT, `alg="ES256"`, chữ ký và `exp`; **bỏ qua `kid`**, không kiểm tra trạng thái thu hồi | Bắt buộc `alg="ES256"` và `kid` tồn tại/chưa thu hồi; kiểm tra điểm công khai $Q \neq \mathcal{O}, Q \in E$; kiểm chữ ký ($1 \le s < n$) và `exp` (lưu ý chuẩn hóa Low-S áp dụng lúc ký) |
| **Lưu trữ khóa (`TB5`)** | Tùy chọn tệp đơn (`--keystore`) ở chế độ `plaintext` hoặc `encrypted` | Thư mục keystore (`--keystore-dir`; mặc định in-memory nếu không truyền), lưu từng khóa `<kid>.json`, **bắt buộc mã hóa `Scrypt + AES-256-GCM`** |

![Thực thi tấn công JWT ES256 trên cổng 8001](screenshots/01_demo1_jwt_attack.png)
![Kiểm thử lặp lại JWT ES256 sau vá trên cổng 8002](screenshots/02_demo1_jwt_retest.png)
![Phát hiện lặp r và RFC 6979](screenshots/07_track_c_detector_rfc6979.png)

- **Ma trận Verifier `D5` (`39` dòng = `13` lớp token $\times$ `3` bộ xác thực):** Phiên bản lỗi đạt `10/13` tiêu chí chính sách (lọt token admin giả mạo khóa lộ, thiếu `kid`, và `kid` lạ), còn phiên bản đã vá và bộ xác thực tham chiếu chuẩn `cryptography` đạt **`13/13`**.
- **Quy mô `100,000` chữ ký RFC 6979, Overhead & `TB5` (`D6`):**
  - Phụ phí thời gian tính toán (đo hiệu chỉnh trên cùng đường dẫn Python thuần): `10,356,104 ns` vs `10,347,372 ns` = **`1.0008×` (`+0.084%`)**.
  - `100,000` chữ ký P-256 RFC 6979 + OpenSSL `k·G`: **`100,000/100,000` giá trị `r` phân biệt (`0` lần lặp)**, độ trễ trung bình `161.93 µs/chữ ký` (đã bao gồm thao tác nạp `detector.add()` trực tuyến), thời gian quét `341.25 ms`.
  - **Lưu trữ `TB5`:** Lưu trữ văn bản rõ làm lộ khóa tức thì (khôi phục hoàn toàn khóa dịch vụ), trong khi cơ chế lưu trữ được bảo vệ `TB5` ngăn chặn hoàn toàn việc trích xuất khóa trên cả 2 hệ thống demo.

![Tổng hợp 100k RFC 6979, TB5 và D5](screenshots/08_track_c_scale_100k_tb5.png)

![D3 Nonce Reuse](charts/d3_nonce_reuse_corpus.png)
![D5 JWT Verifier Matrix](charts/d5_jwt_verifier_matrix.png)
![D6 RFC 6979 Overhead](charts/d6_rfc6979_overhead.png)
![TB5 Key Storage Access](charts/d6_07_key_storage_access_bool_as_0_1.png)
![D6 Benchmark Matrix](charts/d6_nonce_recovery_detail.png)

### 4.4 Thực nghiệm Invalid-Curve & System Demo 2 — Static-ECDH API `DEMO64` (`D4`, `D6`)

- **Ma trận `D4` (`90` điểm $\times$ `4` cấu hình kiểm tra = `360` dòng, khớp `360/360`):**
  - Mức `V0` (không kiểm tra) chấp nhận toàn bộ `63/63` điểm không hợp lệ (`17/17` sai đường cong, `9/9` điểm twist).
  - Mức `V1` (chỉ kiểm tra thuộc đường cong) chặn điểm sai đường cong/twist, nhưng **vẫn để lọt `5/5` nhóm con nhỏ + `5/5` điểm ngoài $\langle G\rangle$ (`10/10`)**.
  - Mức `V2a` (kiểm tra cả nhóm con) từ chối `63/63` với 4 mã lỗi phân biệt, còn mức `V2b` (phản hồi đồng nhất) từ chối `63/63` bằng **1 thông báo lỗi duy nhất**.
- **System Demo 2 (Mô hình 2 tiến trình — Dịch vụ Static-ECDH API trên `DEMO64`):**

```mermaid
flowchart LR
    CLI2["Tiến trình Client / Attacker<br/>1. Lấy tham số DEMO64 (/params)<br/>2. Gửi 12 điểm E'(a,b') bậc nhỏ ri<br/>3. Giải ECDLP nhóm con & ghép CRT<br/>4. Giải mã AES-256-GCM & Re-test"]

    V2["Máy chủ Dễ tổn thương (:8003)<br/>/health, /params, /ecdh/exchange, /ecdh/verify-secret<br/>Tắt kiểm tra điểm · Nhân thẳng S = d·P"]
    P2["Máy chủ Đã vá (:8004)<br/>/health, /params, /ecdh/exchange, /ecdh/verify-secret<br/>Strict Validator: [0,p), on-curve, != O, n·P == O"]

    CLI2 <-->|"12 truy vấn -> rò rỉ 72.35 bit | Xác minh khóa: HTTP 200"| V2
    CLI2 <-->|"Chặn 12/12 điểm lỗi: HTTP 400 (0 bit) | Khóa cũ: HTTP 403"| P2
```

  - *Phiên bản dễ tổn thương (`:8003` trên `DEMO64` nguyên tố 64-bit, `p = 14067813745713839777`, `n = 14067813751780617209`, `h = 1`):* Chỉ với **`12` truy vấn** invalid-curve ($r_i \le 100{,}000$), tích CRT đạt `M = 5998520719157106912135` (`73` bit), rò rỉ `72.3451` bit thông tin, thu hẹp không gian khóa từ `63.61` về `0.0` bit, khôi phục khóa riêng $d$ xác nhận `d·G == Q` (HTTP `200`, giảm khối lượng tính toán `12,978,229.87×`), giải mã và giả mạo thành công phiên **AES-256-GCM** của Alice. Thử nghiệm oracle trên 5 trường hợp ngẫu nhiên cũng đạt `5/5` (`100%`).
  - *Bản vá & Kiểm thử lặp lại (`:8004`):* Bật kiểm tra điểm đầy đủ trên cùng đường cong `DEMO64` $\implies$ **`12/12` điểm invalid cũ nhận HTTP `400` (`0.0` bit rò rỉ, giữ nguyên `63.61` bit)**, khóa cũ nhận HTTP `403`.

**Chi tiết cấu hình hai máy chủ HTTP của System Demo 2 (Dịch vụ Static-ECDH API):**

| Thành phần cấu hình | Máy chủ Dễ tổn thương (`:8003`) | Máy chủ Đã vá (`:8004`) |
|---|---|---|
| **Hạ tầng mạng & Đa luồng** | `ThreadingHTTPServer`, bind `127.0.0.1:8003`, HTTP/1.1 JSON (`application/json; charset=utf-8`), tắt log mặc định | `ThreadingHTTPServer`, bind `127.0.0.1:8004`, HTTP/1.1 JSON (`application/json; charset=utf-8`), tắt log mặc định |
| **Đường cong & Tham số** | Mặc định `DEMO64`: `p = 14067813745713839777`, `a = 8228414187599353425`, `b = 3584338906111322374`, bậc nguyên tố `n = 14067813751780617209` (`h = 1`, `k > 50`, tùy chọn `--p256`) | Cùng tham số `DEMO64` nguyên tố 64-bit (hoặc tùy chọn `--p256`); thực sự kháng Pohlig–Hellman trên đường cong `E` gốc |
| **Điểm sinh `G` & Khóa tĩnh `d`** | $G \in E$ thỏa $n \cdot G = \mathcal{O}$ (không xác thực đầu vào client); sinh khóa `d` bằng `random.Random(seed=2026)` | Dùng chung điểm sinh $G \in E$, xác thực `G` đủ 4 bước lúc khởi động (báo lỗi nếu sai); sinh $d \in [2, n-2]$ bằng CSPRNG `secrets.randbelow` |
| **Kiểm tra điểm (`/ecdh/exchange`)** | **Tắt hoàn toàn** (`DISABLED_VULNERABLE`); lấy `x, y mod p` rồi nhân trực tiếp $S = d \cdot P_{\text{client}}$ trên `E` | **Bật kiểm tra 4 bước** (`STRICT_ON_CURVE_AND_SUBGROUP_ENABLED`): $0 \le x,y < p$, $P \in E$, $P \neq \mathcal{O}$, $nP = \mathcal{O}$; chặn nếu $S = \mathcal{O}$ và đếm `invalid_points_rejected` |
| **KDF & Phản hồi JSON** | `SHA-256("sx:sy")` (hoặc `"INFINITY"`) + `HMAC-SHA256`; mặc định **lộ tọa độ thô** `shared_point` (có cờ `--oracle-only`) | Cùng KDF/MAC nhưng **ẩn hoàn toàn tọa độ `S` thô**; trả `client_point_on_curve: true`, `subgroup_verified: true` hoặc `HTTP 400 REJECTED` |
| **Điểm cuối REST API** | 4 endpoints: `GET /health`, `/params`; `POST /ecdh/exchange` (`200`), `/ecdh/verify-secret` (`200` khớp `d`, `403` sai) | Giữ đủ 4 endpoints: `POST /ecdh/exchange` trả `400` cho điểm bất hợp lệ; `/ecdh/verify-secret` trả `200`/`403` không lộ lại `recovered_d` |

![Thực thi tấn công ECDH DEMO64 và ghép CRT](screenshots/03_demo2_ecdh_attack_crt.png)
![Giải mã và giả mạo phiên AES-256-GCM trên ECDH DEMO64](screenshots/04_demo2_ecdh_decrypt_aes.png)
![Kiểm thử lặp lại ECDH DEMO64 đã vá trên cổng 8004](screenshots/05_demo2_ecdh_retest.png)

![D4 Corpus Overview](charts/d4_corpus_overview.png)
![D4 Validator Heatmap](charts/d4_validator_heatmap.png)
![CRT Recovery Progress](charts/crt_recovery_progress.png)
![D6 ECDH Demo Recovery Bits](charts/d6_01_ecdh_demo_recovery_bits.png)

### 4.5 Đối chứng âm trên Đường cong Chuẩn (`P-256` & `X25519`)

Thực thi trên hạt giống `20261208`:
- **Kiểm toán Tham số Miền (`P-256`):** Đạt **`12 PASS, 1 INFO`** (dùng Miller–Rabin 40 vòng cho cả $p$ và $n$; `INFO` do bỏ qua đếm điểm trực tiếp khi $p > 200{,}000$); cơ chế bảo vệ lõi chủ động ném ngoại lệ từ chối thực thi khi gọi bộ khai thác lên đường cong chuẩn `P-256`.
- **Ngoại suy Generic ECDLP:** Với cụm giả định $10^{12}$ ops/s, Pollard's Rho cần `1.351e+19` năm (`9.793e+08×` tuổi vũ trụ) trên P-256 và `3.379e+18` năm (`2.448e+08×`) trên X25519 ($\ell_1$ 253-bit).
- **RFC 6979 trên `P-256`:** Khớp 100% vector kiểm chuẩn RFC 6979 §A.2.5; `0/200` lặp `r`; không thể khôi phục khóa.
- **Validation ECDH (`P-256 SP 800-56A` & `X25519 RFC 7748`):** P-256 chặn `4/4` lớp điểm không hợp lệ; X25519 khớp vector RFC 7748 §6.1, twist $\ell_1, \ell_2$ nguyên tố 253-bit, và **8/8 điểm bậc thấp/không chính tắc** đều tạo khóa chia sẻ toàn bit 0 (32 byte) và bị thư viện chuẩn từ chối bằng ngoại lệ giá trị không hợp lệ.

![Đối chứng âm P-256 và X25519](screenshots/10_negative_controls_p256_x25519.png)

### 4.6 Kho Bằng chứng 8 CVE ECC & Đối chứng Bản vá (`D7`)

Tập dữ liệu `D7` (truy xuất ngày `2026-12-11`) tách riêng tuyên bố gốc từ cơ sở dữ liệu NVD/GHSA với phần phân tích sụp đổ độ phức tạp an toàn cho **8 CVE ECC** (**4 mô phỏng trực tiếp, 2 đối chiếu cơ chế, 2 phân tích lý thuyết**):

| CVE | Gói (`Affected -> Fixed`) | CWE | Tầng lỗ hổng | Ánh xạ mô hình Thực nghiệm |
|---|---|---|---|---|
| **CVE-2015-7940** [8] | Bouncy Castle Java (`<= 1.50` $\to$ `1.51`) | `CWE-310 / CWE-200` | Xác thực điểm (ECDH) | Mô hình hóa: Demo 2 (`V0` vs `V2a`) + `D4` sai đường cong (`17/17`) |
| **CVE-2016-9121** [9] | `go-jose` (`< 1.0.4` $\to$ `1.0.4`) | `CWE-326` | Xác thực điểm (ECDH) | Mô hình hóa: Demo 2 static ECDH thiếu kiểm tra cùng đường cong |
| **CVE-2019-9155** [10] | OpenPGP.js (`<= 4.2.0` $\to$ `4.3.0`) | `CWE-327` | Phản hồi Oracle (ECDH) | Mô hình hóa: Oracle phản hồi phân biệt vs thông báo lỗi đồng nhất (`V2b`) |
| **CVE-2026-26007** [14] | `pyca/cryptography` (`<= 46.0.4` $\to$ `46.0.5`) | `CWE-354` | Xác thực nhóm con (ECDH) | Mô hình hóa + đối chứng bản vá: `D4` nhóm con nhỏ (`V1` lọt `10/10` $\to$ `V2a` chặn `10/10`) + **`cryptography 50.0.2 >= 46.0.5`** (`SECT=[]`, P-256 ngoài đường cong bị chặn) |
| **CVE-2024-31497** [11] | PuTTY (`0.68–0.80` $\to$ `0.81`) | `CWE-331 / CWE-340` | Thiên lệch Nonce (ECDSA) | Mô hình hóa: đối chiếu lặp nonce vs thiên lệch 9 bit trên P-521 (`~60` chữ ký) + Demo 1 RFC 6979 & xoay vòng khóa |
| **CVE-2024-1544** [13] | wolfSSL (`<= 5.6.4` $\to$ `5.6.6`) | `CWE-203` | Thiên lệch Nonce (ECDSA) | Phân tích lý thuyết: sai lệch rút gọn modulo theo nhánh rẽ dẫn tới HNP |
| **CVE-2024-13176** [12] | OpenSSL (`3.0–3.4.0` $\to$ `3.0.16..3.4.1`) | `CWE-385` | Kênh kề định thời (ECDSA) | Phân tích lý thuyết: chênh lệch định thời ~300 ns trong $k^{-1} \bmod n$ sau RFC 6979 |
| **CVE-2026-33895** [15] | `node-forge` (`< 1.4.0` $\to$ `1.4.0`) | `CWE-347` | Chuẩn xác thực biên (EdDSA) | Mô hình hóa: đối chứng `D5` (ES256 chấp nhận chữ ký $S$ cao vs Ed25519 bắt buộc $S < L$) |

![D7 CVE Evidence Overview](charts/d7_cve_evidence_overview.png)

---

## Chương 5 — Rủi ro Tồn dư, Giới hạn Thực nghiệm & Lộ trình Chuyển dịch

### 5.1 Rủi ro Tồn dư Toàn hệ thống

1. **Kênh kề Thời gian & Fault Injection (`TB6`):** Cài đặt số học ECC bằng Python thuần chưa constant-time; `CVE-2024-13176` và fault attack trên phép nhân tất định của RFC 6979 cho thấy phải dùng thư viện constant-time đã kiểm toán (OpenSSL $\ge 3.4.1$, libsecp256k1) hoặc hedged ECDSA (RFC 6979 §3.6).
2. **Thiếu Forward Secrecy (PFS) ở Static-ECDH & Oracle phản hồi:** Demo 2 dùng khóa tĩnh và bản vá dịch vụ ECDH vẫn trả mã lỗi chi tiết theo từng nguyên nhân, chưa giới hạn tốc độ truy vấn (HTTP rate limit); cần **Ephemeral ECDHE** + phản hồi lỗi đồng nhất.
3. **Vận hành JWKS, Keystore & X25519 thô:** Cần TTL JWKS ngắn/push-revocation; lưu ý biên JWT `exp < now` và hành vi tự xoay khóa dự phòng khi sai passphrase ở bản vá JWT; tách passphrase keystore `TB5` ra KMS/HSM; và luôn kiểm tra giá trị toàn bit `0` nếu dùng Montgomery ladder thô trên X25519.

### 5.2 Thảo luận Phương pháp luận và Giới hạn Thực nghiệm

Trong phạm vi một đồ án môn học có kiểm soát biến số chặt chẽ, một số quyết định thiết kế đã được áp dụng có chủ đích kèm theo năm giới hạn thực nghiệm cụ thể sau:

1. **Phạm vi thuật toán đường cong dị thường và tấn công dàn HNP:** Ở nhánh tham số miền yếu, bộ kiểm định thực hiện phát hiện và loại bỏ đường cong dị thường ($\#E = p$) nhưng chưa cài đặt bộ giải nâng $p$-adic (thuật toán Smart). Tương tự, đối với nhóm lỗ hổng thiên lệch bit nonce (`CVE-2024-31497`, `CVE-2024-1544`), nghiên cứu dừng ở phân tích bất đẳng thức *Hidden Number Problem* (HNP) và đối chứng phòng vệ RFC 6979 mà chưa triển khai bộ giải quy giản dàn LLL/BKZ.
2. **Giới hạn cỡ khóa, cỡ mẫu thống kê và phần cứng đơn nút:** Thuật toán phá mã bị khóa chặt ở mức đường cong thử nghiệm ($\le 48$-bit cơ sở và `64-bit` cho `DEMO64`/chạy dài hạn). Phép đo Exhaustive Search chỉ thực hiện trên dải hẹp `16–18 bit` ($n=10$), khiến khoảng tin cậy 95% OLS còn rộng (`[0.0365, 2.0052]`, $R^2=0.4169$); Pollard's Rho dài hạn giải thành công `64-bit` (`6,627.43 s`) nhưng chưa hội tụ tại `66-bit` sau $13.30 \times 10^9$ bước (`20,058.72 s`) trên phần cứng đơn nút; và phần thực nghiệm HTTP trên `DEMO64` ghi nhận `1` kịch bản đầu cuối đầy đủ kết hợp `5` thử nghiệm oracle độc lập thay vì lưới đa hạt giống quy mô lớn.
3. **Đặc tính thực thi của Python thuần và kênh kề vi kiến trúc:** Lõi số học viết bằng Python thuần nhằm minh bạch hóa từng bước phép toán nên chưa đạt *constant-time* ở mức thanh ghi/bộ nhớ đệm; do đó các tấn công định thời thang nano-giây (`CVE-2024-13176`, $\approx 300\;\text{ns}$) và tiêm lỗi vật lý lên RFC 6979 chỉ đánh giá ở tầng cơ chế và rủi ro tồn dư.
4. **Cô lập kiến trúc dịch vụ mô phỏng và tái lập thống kê:** Hai dịch vụ sử dụng máy chủ HTTP đa luồng tiêu chuẩn cùng lớp JWS `R||S` trực tiếp nhằm loại bỏ tầng trừu tượng ẩn cơ chế sinh nonce và kiểm tra điểm, qua đó lược giản một số thành phần sản xuất (reverse proxy, HTTP rate limit, KMS/HSM tập trung), dù vẫn đối chiếu chéo tương thích qua `cryptography` trong `D5`. Đối chứng `TB5` cho khóa ECDH được chạy tách biệt để không nhiễu biến số với kịch bản kiểm tra điểm, và tập chữ ký ngẫu nhiên chuẩn trong `D3` sử dụng CSPRNG hệ điều hành nên tái lập ở mức chỉ số phân loại ($F_1 = 1.000$) thay vì trùng từng byte.
5. **Phạm vi họ đường cong và chuyển dịch hậu lượng tử:** Thực nghiệm tấn công tập trung vào Short Weierstrass (P-256, đường cong thử nghiệm) và đối chứng Montgomery (X25519); với họ đường cong nhị phân SECT (`CVE-2026-26007`), nghiên cứu kiểm chứng việc loại bỏ trong `cryptography 50.0.2` và mô phỏng nhóm con nhỏ trên Weierstrass, chưa đo hiệu năng trực tiếp cặp ghép song tuyến hay ML-KEM/ML-DSA.

### 5.3 Lộ trình Nâng cấp & Chuyển dịch Khuyến nghị (Migration Roadmap)

| Giai đoạn | Biện pháp nâng cấp kiến trúc khuyến nghị cho hệ thống thực tế | Chuẩn / Cơ chế khuyến nghị |
|---|---|---|
| **Ngắn hạn (Triển khai hiện tại)** | Vá toàn bộ lỗi logic mật mã & lưu trữ | RFC 6979 + Key Rotation (`kid`) + Full Point/Subgroup Check + Uniform Error + Encrypted Keystore (`Scrypt/AES-GCM` / KMS) |
| **Trung hạn (Safe Curves & PFS)** | Chuyển dịch khỏi legacy ECDSA/Static-ECDH Weierstrass | **X25519** (`RFC 7748`) cho trao đổi khóa, **Ed25519** (`RFC 8032` kiểm chặt $S < L$) cho chữ ký số, và **Ephemeral ECDHE** (TLS 1.3) |
| **Dài hạn (Post-Quantum Readiness)** | Giảm phụ thuộc hoàn toàn vào ECDLP trước máy tính lượng tử (Shor) | Triển khai mô hình lai **Hybrid Key Exchange (X25519 + ML-KEM / FIPS 203)** và chuẩn bị chữ ký hậu lượng tử **ML-DSA (FIPS 204)** |

---

## Chương 6 — Kết luận

### 6.1 Tổng kết Kết quả Thực nghiệm theo Bốn Lớp Sụp đổ

Đồ án đã xây dựng thành công một phòng thí nghiệm phân tích mật mã ECC thống nhất, tái lập được qua quy trình kiểm định tự động 11 bước trên lược đồ dữ liệu chuẩn `D1–D7` với nguyên tắc không lưu khóa bí mật xuống đĩa cứng. Tổng hợp kết quả thực nghiệm trên bốn lớp sụp đổ độ phức tạp an toàn cho thấy:

1. **Lớp ECDLP tổng quát và tham số miền yếu:** Trên `225` phép đo thuộc `D2`, hồi quy log--log theo giá trị chính xác $\ln(n_{\text{sub}})$ khớp sát cận lý thuyết $O(\sqrt{n})$ cho BSGS (`0.4763`, $R^2 = 0.9898$, đạt `TOL=0.15`) và Pollard's Rho (`0.4780`, $R^2 = 0.7923$). Trong chạy dài hạn (`9.88 giờ` tìm kiếm / `10.00 giờ` gồm sinh đường cong), Pollard's Rho giải thành công khóa `64-bit` sau `4,386,140,928` bước (`6,627.43 s`) nhưng chưa hội tụ ở `66-bit` (`20,058.72 s`); ngược lại, trên `13` đường cong bậc trơn `16–40 bit` trong `D2`, Pohlig--Hellman hạ hệ số góc xuống `0.1507` (tăng tốc đo thật `1.49×–46.97×` ops trên `9` curve `16–32 bit`; ước lượng lý thuyết `4.82×–1,624.96×`).
2. **Lớp sinh nonce ECDSA và xác thực thông điệp JWT:** Bộ phát hiện lặp thành phần $r$ đạt `precision = recall = F1 = 1.000` trên tập `D3` (`333` chữ ký). Trên System Demo 1 (`:8001`), chỉ `2` JWT trùng $r$ đủ để khôi phục trọn vẹn khóa bí mật và chiếm quyền quản trị (`HTTP 200`). Khi bật RFC 6979 kết hợp xoay vòng khóa `kid` (`:8002`), kiểm thử `100,000` chữ ký P-256 ghi nhận `0` cặp trùng lặp với phụ phí `+0.084%`, còn bộ xác thực chuẩn đáp ứng `13/13` tiêu chí chính sách trong `D5` (so với `10/13` ở bản lỗi).
3. **Lớp xác thực điểm công khai Static-ECDH:** Ma trận `D4` (`360` phép đo) chứng minh kiểm tra nông chỉ theo phương trình đường cong (`V1`) vẫn để lọt `10/10` điểm nhóm con nhỏ và ngoài $\langle G\rangle$. Trên dịch vụ Static-ECDH vận hành `DEMO64` nguyên tố 64-bit (`:8003`), chỉ `12` truy vấn đường cong không hợp lệ kết hợp CRT đã rò rỉ `72.3451` bit, khôi phục khóa tĩnh (`5/5 = 100%` ở chế độ oracle) và giải mã phiên **AES-256-GCM**; phiên bản vá (`:8004`) chặn đứng `12/12` điểm bất hợp lệ với `HTTP 400` (`0.0` bit rò rỉ, giữ nguyên `63.61` bit).
4. **Lớp lưu trữ khóa tại chỗ, đối chứng âm và bằng chứng CVE:** Đối chứng `TB5` trong `D6` khẳng định lưu trữ văn bản rõ làm lộ khóa ngay cả khi đã vá thuật toán, trong khi mã hóa `Scrypt + AES-256-GCM` chặn hoàn toàn trích xuất khóa. Bộ đối chứng âm trên `P-256` và `X25519` xác nhận độ bền vững của đường cong chuẩn (ngoại suy $> 10^{18}$ năm ở $10^{12}$ ops/s, khớp chuẩn RFC 6979 / RFC 7748, triệt tiêu `8/8` điểm bậc thấp X25519), đồng thời tập `D7` liên kết các cơ chế mô phỏng với `8` CVE thực tế giai đoạn 2015--2026.

### 6.2 Ý nghĩa Kỹ thuật và Kết luận Tổng quát

Kết quả thực nghiệm chứng minh nguyên lý nền tảng về độ an toàn hiệu dụng $W_{\text{eff}} = \min\{ W_{\text{ECDLP}},\, W_{\text{curve}},\, W_{\text{nonce}},\, W_{\text{oracle}},\, W_{\text{side-channel}},\, W_{\text{fault}},\, W_{\text{verifier}} \}$. Việc sử dụng một đường cong chuẩn 256 bit như NIST P-256 chỉ bảo đảm vế đầu tiên $W_{\text{ECDLP}} \approx 2^{128}$, hoàn toàn không đủ bảo vệ hệ thống nếu tồn tại dù chỉ một khiếm khuyết ở khâu tham số miền, bộ sinh nonce, kiểm tra điểm đầu vào, logic bộ xác thực hay lưu trữ khóa tại chỗ. Do vậy, độ an toàn thực tế của hệ thống ECC phụ thuộc vào phòng vệ đồng bộ theo chiều sâu trên toàn bộ vòng đời khóa chứ không chỉ ở kích thước khóa danh nghĩa.

### 6.3 Tài liệu Tham khảo (Ngày truy xuất: `2026-12-11`)

1. **[1]** McGrew D., Igoe K., Salter M. *RFC 6090: Fundamental Elliptic Curve Cryptography Algorithms*. IETF, 2011. https://www.rfc-editor.org/rfc/rfc6090
2. **[2]** NIST. *FIPS 186-5: Digital Signature Standard (DSS)*. 2023. https://doi.org/10.6028/NIST.FIPS.186-5
3. **[3]** NIST. *SP 800-186: Recommendations for Discrete Logarithm-based Cryptography: Elliptic Curve Domain Parameters*. 2023. https://doi.org/10.6028/NIST.SP.800-186
4. **[4]** NIST. *SP 800-56A Rev.3: Pair-Wise Key-Establishment Schemes Using Discrete Logarithm Cryptography*. 2018. https://csrc.nist.gov/pubs/sp/800/56/a/r3/final
5. **[5]** Langley A., Hamburg M., Turner S. *RFC 7748: Elliptic Curves for Security*. IETF, 2016. https://www.rfc-editor.org/rfc/rfc7748
6. **[6]** Pornin T. *RFC 6979: Deterministic Usage of DSA and ECDSA*. IETF, 2013. https://www.rfc-editor.org/rfc/rfc6979
7. **[7]** Josefsson S., Liusvaara I. *RFC 8032: Edwards-Curve Digital Signature Algorithm (EdDSA)*. IETF, 2017. https://www.rfc-editor.org/rfc/rfc8032
8. **[8]** NVD. *CVE-2015-7940* — Bouncy Castle Java (`<= 1.50` $\to$ `1.51`, `CWE-310 / CWE-200`). https://nvd.nist.gov/vuln/detail/CVE-2015-7940
9. **[9]** NVD. *CVE-2016-9121* — `go-jose` (`< 1.0.4` $\to$ `1.0.4`, `CWE-326`). https://nvd.nist.gov/vuln/detail/CVE-2016-9121
10. **[10]** NVD. *CVE-2019-9155* — OpenPGP.js (`<= 4.2.0` $\to$ `4.3.0`, `CWE-327`). https://nvd.nist.gov/vuln/detail/CVE-2019-9155
11. **[11]** NVD. *CVE-2024-31497* — PuTTY (`0.68–0.80` $\to$ `0.81`, `CWE-331 / CWE-340`). https://nvd.nist.gov/vuln/detail/CVE-2024-31497
12. **[12]** NVD & OpenSSL Security Advisory. *CVE-2024-13176* — OpenSSL (`3.0.0–3.4.0` $\to$ `3.0.16..3.4.1`, `CWE-385`). https://nvd.nist.gov/vuln/detail/CVE-2024-13176 · https://www.openssl.org/news/vulnerabilities/
13. **[13]** NVD. *CVE-2024-1544* — wolfSSL (`<= 5.6.4` $\to$ `5.6.6`, `CWE-203`). https://nvd.nist.gov/vuln/detail/CVE-2024-1544
14. **[14]** GHSA / pyca cryptography. *CVE-2026-26007* (`GHSA-r6ph-v2qm-q3c2`, `<= 46.0.4` $\to$ `46.0.5`, `CWE-354`). https://github.com/advisories/GHSA-r6ph-v2qm-q3c2
15. **[15]** CVE.org / GHSA. *CVE-2026-33895* (`GHSA-q67f-28xg-22rw`, `node-forge < 1.4.0` $\to$ `1.4.0`, `CWE-347`). https://www.cve.org/CVERecord?id=CVE-2026-33895
16. **[16]** Antipa A., Brown D., Menezes A., Struik R., Vanstone S. *Validation of Elliptic Curve Public Keys*. PKC 2003. https://doi.org/10.1007/3-540-36288-6_16
17. **[17]** Brumley B., Tuveri N. *Remote Timing Attacks are Still Practical*. ESORICS 2011. https://doi.org/10.1007/978-3-642-23822-2_20
18. **[18]** Madhwal Y. et al. *Chain Reactions: How Nonce Collisions in ECDSA Compromise Polygon MEV Searchers*. arXiv:2605.21498, 2026. https://arxiv.org/abs/2605.21498
19. **[19]** Jones M. *RFC 7515 (JWS), RFC 7517 (JWK), RFC 7518 (JWA), RFC 7519 (JWT)*. IETF, 2015. https://www.rfc-editor.org/info/rfc7515
20. **[20]** ACM. *ACM Code of Ethics and Professional Conduct* (2018) & *ISO/IEC 29147:2018*. https://www.acm.org/about-acm/acm-code-of-ethics-and-professional-conduct
21. **[21]** Mozilla Bugzilla `#2083449`. *eMudhra: Private key compromise of Intermediate (sự cố 8 khóa riêng P-384 từ key ceremony 30/04/2025)*. 2026. https://bugzilla.mozilla.org/show_bug.cgi?id=2083449
22. **[22]** Microsoft Security Response Center (MSRC). *Microsoft's response to compromised eMudhra certificate authority keys*. 26/10/2026. https://www.microsoft.com/en-us/msrc/blog/2026/10/microsoft-response-to-compromised-emudhra-certificate-authority-keys
