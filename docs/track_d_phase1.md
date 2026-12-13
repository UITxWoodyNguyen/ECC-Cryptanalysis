# T8 — Báo cáo Lý thuyết Invalid-Curve, Small-Subgroup & Validation (`Track D — Phase 1`)

> **Phạm vi:** Cơ sở toán học và phân tích ranh giới xác thực khóa công khai trên Static-ECDH trong môi trường lab (`DEMO64`, toy curves) và chuẩn đối chiếu (**NIST SP 800-56A Rev. 3**, **RFC 7748**).  
> **Tài liệu đầy đủ (chi tiết chứng minh toán học & ví dụ số `crv-00000001`):** [`validation/invalid_curve_theory.md`](../validation/invalid_curve_theory.md) · **Giai đoạn triển khai & solver CRT:** [`docs/track_d_phase2.md`](track_d_phase2.md) · **System Demo 2:** [`docs/system_demo_ecdh.md`](system_demo_ecdh.md)

---

## 1. Phân biệt Bản chất: Weak Curve vs. Invalid-Curve vs. Small-Subgroup

| Phân loại | Bản chất gốc rễ | Điểm thuộc $E(a,b)$ gốc? | Cơ chế sụp giảm work factor | Phòng chống chuẩn |
|---|---|---|---|---|
| **Weak / Unsafe Curve** *(Track A/B)* | Tham số miền $(p,a,b,G,n,h)$ yếu ngay từ khâu chọn curve (bậc trơn, anomalous `#E=p`) | Có | Pohlig–Hellman phân rã ECDLP theo ước nhỏ của $n$ | Allow-list đường cong chuẩn (NIST SP 800-186) |
| **Invalid-Curve Attack** *(Track D — `L2`)* | Server ECDH bỏ qua `is_on_curve(x, y)` trước khi tính $S = d \cdot P_{\text{peer}}$ | **Không** ($P \in E'(a, b')$) | Chọn nhiều đường cong giả $E'(a, b'_i)$ có điểm bậc nhỏ $r_i$, thu đồng dư $d \bmod r_i$ và ghép CRT | Kiểm tra miền tọa độ, $P \neq \mathcal{O}$, và $y^2 \equiv x^3 + ax + b \pmod p$ |
| **Small-Subgroup Attack** *(Track D — `L2`)* | Đường cong có cofactor $h > 1$; server kiểm `on-curve` nhưng thiếu $n \cdot P = \mathcal{O}$ | **Có** (nhưng $\notin \langle G \rangle$) | Chọn điểm $P$ có bậc $r \mid h$, làm lộ $d \bmod r$ hoặc gây thiên lệch shared secret | Full Validation ($n \cdot P = \mathcal{O}$) hoặc thiết kế Montgomery/Edwards phù hợp |

---

## 2. Cơ sở Toán học trên Short Weierstrass & Giữ cố định hệ số `a`

Với đường cong Weierstrass rút gọn $E/\mathbb{F}_p: y^2 \equiv x^3 + ax + b \pmod p$, công thức cộng hai điểm phân biệt và nhân đôi điểm lần lượt là:

$$\lambda = \begin{cases} \dfrac{y_2 - y_1}{x_2 - x_1} \pmod p & \text{nếu } P_1 \neq P_2 \\ \dfrac{3x_1^2 + a}{2y_1} \pmod p & \text{nếu } P_1 = P_2 \end{cases}$$

Cả hai công thức chỉ sử dụng hệ số $a$ và **không sử dụng $b$**. Do đó, nếu hàm nhân vô hướng của nạn nhân nhận trực tiếp tọa độ $(x, y)$ mà không kiểm tra $y^2 \equiv x^3 + ax + b \pmod p$, phép nhân $d \cdot P_i$ với một điểm trên đường cong giả $E'(a, b'_i)$ vẫn thực thi hợp lệ đúng theo luật nhóm của $E'(a, b'_i)$.

1. Kẻ tấn công chọn $k$ đường cong giả $E'(a, b'_i)$ có bậc $\#E'(a, b'_i)$ chứa các ước nhỏ đôi một nguyên tố cùng nhau $r_1, r_2, \dots, r_k$ sao cho $\prod_{i=1}^k r_i > n$.
2. Với mỗi truy vấn $P_i \in E'(a, b'_i)$ bậc $r_i$, phản hồi oracle (`handshake_mac`, giải mã AEAD hoặc `shared_point`) cho phép giải ECDLP trong nhóm nhỏ cỡ $r_i$ để thu $d_i \equiv d \pmod{r_i}$ chỉ với $O(\sqrt{r_i})$ hoặc $O(r_i)$ phép toán.
3. Ghép toàn bộ các đồng dư bằng Định lý Thặng dư Trung Hoa tổng quát (`generalized_crt` trong [`validation/crt_solver.py`](../validation/crt_solver.py)) để khôi phục $d \bmod \prod r_i$, hoặc dùng BSGS bổ trợ cho phần không gian ứng viên còn lại và tự kiểm chứng $d \cdot G == Q$.

---

## 3. Khung Kiểm thử Hình học & Quy tắc Validation Theo Giao thức

1. **Short Weierstrass (`P-256`, `DEMO64`, NIST SP 800-56A Rev. 3):** Áp dụng bộ kiểm tra phân tầng trong [`validation/strict_validator.py`](../validation/strict_validator.py) (`v0_none` → `v1_oncurve` → `v2_oncurve_subgroup` → `v2_uniform_response`), bắt buộc kiểm tra đồng thời `P ≠ O`, `0 ≤ x, y < p`, `on-curve`, `n · P = O`, và trả thông báo lỗi đồng nhất.
2. **X25519 (Montgomery x-only, $h = 8$, RFC 7748):** Không áp dụng Weierstrass `is_on_curve()` một cách máy móc; thay vào đó chuẩn hóa scalar clamping ($8 \mid k$), kiểm tra bảo mật bậc nguyên tố 253-bit trên đường cong chính và quadratic twist ($\#E = 8\ell_1, \#E_{\text{twist}} = 4\ell_2$), và bắt buộc kiểm tra **từ chối shared secret toàn byte `0x00`** theo RFC 7748 §6.1.

---

## 4. Kết quả Kiểm chứng Ban đầu (Phase 1 Notebooks)

- [`validation/test_invalid_math.ipynb`](../validation/test_invalid_math.ipynb) (13 cell, `0` lỗi) chứng minh đầy đủ cơ chế giữ nguyên `a`, gắn tọa độ thô `(x, y)` vào đường cong nạn nhân và khôi phục thành công khóa bí mật trên mô hình toy.
- [`validation/invalid_points_corpus.ipynb`](../validation/invalid_points_corpus.ipynb) sinh chuẩn hóa tập điểm 7 lớp [`data/D4_validation.csv`](../data/D4_validation.csv) (`90` điểm $\times$ `4` validator = `360` dòng, `match = 360/360`), được tổng hợp đánh giá tiếp trong [`docs/track_d_phase2.md`](track_d_phase2.md).
