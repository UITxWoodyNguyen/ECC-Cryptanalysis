# Negative Controls: chứng minh P-256 & X25519 được triển khai đúng, không rò rỉ

> [!note]
> **Topic 14 – ECC Cryptanalysis · Track A**
> Tài liệu đi kèm `scripts/negative_control_test.ipynb`.
> Kết quả đo sinh ra:
> - `data/negative_controls.csv`,
> - `docs/charts/negative_controls.png`.

## 0. Phạm vi và cách đọc tài liệu này

| Mệnh đề | Loại chứng minh | Nằm ở |
|---|---|---|
| **M1.** Không có đường tắt cấu trúc cho ECDLP trên P-256 và nhóm con nguyên tố của Curve25519 | Toán học (suy ra từ tham số) + kiểm tra số học trong notebook | §2 |
| **M2.** Phép nhân vô hướng của triển khai không rò rỉ trọng số Hamming của khóa qua thời gian | Lập luận thuật toán + kiểm định thống kê có đối chứng dương | §3, §4 |

M1 là lập luận. 
M2 là **bằng chứng thống kê** trong phạm vi một loại rò rỉ (trọng số Hamming), một nền tảng đo. Nó không phải chứng nhận constant-time (xem §6).

Phần số liệu (§5) **được điền từ file CSV do notebook sinh ra**. 

---

## 1. Thiết lập

| Tham số | NIST P-256 | Curve25519 (X25519) |
|---|---|---|
| Trường | $p = 2^{256}-2^{224}+2^{192}+2^{96}-1$ | $p = 2^{255}-19$ |
| Dạng | Weierstrass $y^2=x^3+ax+b$ | Montgomery $v^2=u^3+486662\,u^2+u$ |
| Bậc nhóm con $n$ | 256 bit, nguyên tố | $\ell = 2^{252}+27742317777372353535851937790883648493$ (253 bit) |
| Cofactor $h$ | 1 | 8 |
| Triển khai thử | OpenSSL backend (qua `curves.ecc`) | Montgomery ladder RFC 7748 (Python thuần) |

Curve25519 được ánh xạ sang dạng Weierstrass $a=\frac{3-A^2}{3},\ b=\frac{2A^3-9A}{27},\ x_w=u+\frac{A}{3}$ để dùng chung các solver `curves.*`. Notebook kiểm tra phép ánh xạ bằng cách so khớp $k\cdot G$ (Weierstrass) với đầu ra ladder X25519, và kiểm tra ladder bằng test vector RFC 7748.

---

## 2. M1: không có đường tắt cấu trúc cho ECDLP

### 2.1 Pohlig–Hellman vô hiệu

Chi phí Pohlig–Hellman là $O\!\left(\sum_i e_i(\log n + \sqrt{p_i})\right)$ với $n=\prod p_i^{e_i}$. Nếu $n$ **nguyên tố** thì chỉ có một thừa số $p_1=n,\ e_1=1$, chi phí rút về $O(\sqrt{n})$, tức không tốt hơn BSGS/ρ.

*Kiểm tra:* Bước 2 của notebook chạy Miller–Rabin trên $n$ (P-256) và $\ell$ (Curve25519). Cả hai phải nguyên tố.

### 2.2 Smart's attack vô hiệu

Tấn công đường cong bất thường (anomalous) giải ECDLP trong thời gian đa thức khi $n=p$. Với cả hai đường cong $n\neq p$. Notebook kiểm tra điều kiện này.

### 2.3 MOV / Frey–Rück vô hiệu

Các tấn công này quy ECDLP về DLP trong $\mathbb{F}_{p^k}$, với $k$ là *embedding degree* (số nguyên dương nhỏ nhất thỏa $p^k\equiv 1 \pmod n$). Chúng chỉ nguy hiểm khi $k$ nhỏ. Notebook tính $k$ trong khoảng $1\dots2000$ và yêu cầu **không tìm thấy** (nghĩa là $k>2000$, và vì $k \mid \text{ord}(p \bmod n)$ cực lớn nên DLP trên $\mathbb{F}_{p^k}$ khó hơn ECDLP gốc).

### 2.4 Chi phí tấn công tổng quát

Với nhóm bậc nguyên tố $n$, Pollard's ρ cần kỳ vọng $\sqrt{\pi n/4}$ phép toán nhóm:

$$\log_2(\text{ops}_\rho)=\tfrac12\log_2 n+\tfrac12\log_2\tfrac{\pi}{4}\approx\tfrac12\log_2 n-0.174$$

| Đường cong | $\log_2 n$ | $\log_2(\text{ops}_\rho)$ lý thuyết |
|---|---|---|
| P-256 | 256 | ≈ 127.8 |
| Curve25519 | 253 | ≈ 126.3 |

BSGS cần thêm bộ nhớ $\Theta(\sqrt n)$ ≈ $2^{126}$–$2^{128}$ phần tử, nên bất khả thi. Notebook (Bước 5) **ngoại suy thực nghiệm** từ dữ liệu D2 (12–32 bit) và kỳ vọng độ dốc ≈ 0.5, rồi so với ngưỡng quy ước $2^{80}$. Ngoại suy chỉ là kiểm tra tính nhất quán với lý thuyết ở trên, chứ không thay thế lý thuyết.

### 2.5 Đối chứng "không phải do code hỏng"

Nếu solver thất bại trên khóa 256-bit, phải loại trừ khả năng solver không chịu nổi số lớn. Bước 3 chạy chính các đường cong này với khóa bị chặn ($k<2^{12}$ cho tìm kiếm tuyến tính, $k<2^{20}$ cho BSGS) và yêu cầu **khôi phục đúng**. Bước 4 chạy solver gốc với khóa đầy đủ dưới ngân sách thời gian/RAM và yêu cầu **không khôi phục**. Hai bước cùng nhau cho thấy thất bại ở Bước 4 do kích thước tham số.

---

## 3. M2: lập luận thuật toán về timing

### 3.1 Vì sao Double-and-Add rò rỉ (positive control)

Với $L$ = độ dài bit của $k$ và $HW(k)$ = số bit 1:

$$T_{\text{D\&A}}(k)=(L-1)\,T_{\text{dbl}}+\bigl(HW(k)-1\bigr)\,T_{\text{add}}+\varepsilon$$

Thời gian là hàm affine của $HW(k)$. Hai lớp khóa cùng độ dài bit nhưng khác trọng số Hamming (notebook dùng $k_{sparse}=2^{254}+1$ với $HW=2$, $k_{dense}=2^{255}-1$ với $HW=255$) cho độ chênh kỳ vọng:

$$\Delta T=(255-2)\,T_{\text{add}}=253\,T_{\text{add}}$$

Đây là hiệu ứng rất lớn, nên **bộ đo phải phát hiện được**. Nếu không phát hiện, bộ đo kém nhạy và mọi kết luận "không rò rỉ" đều vô giá trị. Notebook coi đây là điều kiện tiên quyết (`assert`).

### 3.2 Vì sao Montgomery ladder (X25519) không rò rỉ trọng số Hamming

RFC 7748 clamp scalar: xóa bit 0–2, xóa bit 255, đặt bit 254. Do đó:

1. **Số vòng lặp cố định:** luôn 255 vòng ($t=254\ldots0$), bất kể $k$. Bit 254 luôn bằng 1 nên độ dài hiệu dụng không đổi.
2. **Chuỗi phép toán cố định:** mỗi vòng thực hiện đúng một cộng vi sai và một nhân đôi (cùng công thức, cùng số phép nhân/bình phương trường), không có nhánh theo bit $k_t$.
3. **Hoán đổi có điều kiện không nhánh:** bit khóa chỉ xuất hiện qua mặt nạ `swap * (2^256 - 1)` rồi XOR/AND. Không có `if k_t`, nên luồng điều khiển không phụ thuộc khóa.

Vậy $T_{\text{ladder}}(k)=255\,(T_{\text{diffadd}}+T_{\text{dbl}})+T_{\text{inv}}+\varepsilon$ không phụ thuộc $HW(k)$ ở cấp thuật toán.

*Lưu ý trung thực:* Python dùng số nguyên lớn có độ dài biến thiên và phép nhân của nó không được thiết kế constant-time. Vì vậy chỉ khẳng định được **không có rò rỉ cấp thuật toán**. Mọi rò rỉ vi kiến trúc còn lại nằm ngoài phạm vi (§6). Triển khai thực tế phải dùng thư viện constant-time (libsodium, OpenSSL, BoringSSL).

### 3.3 P-256 qua OpenSSL

Các triển khai P-256 tối ưu của OpenSSL được thiết kế để phép nhân vô hướng không có nhánh/truy cập bộ nhớ phụ thuộc bit bí mật (cửa sổ cố định, tra bảng constant-time). Đây là **tuyên bố thiết kế của thư viện**, phụ thuộc phiên bản và cách build. Notebook không chứng minh nó. Notebook chỉ kiểm tra thực nghiệm rằng bộ đo không thấy chênh lệch theo $HW(k)$ trên bản OpenSSL đang dùng.

---

## 4. Phương pháp kiểm định thống kê

### 4.1 Thiết kế đo

- Hai lớp khóa cùng độ dài bit, khác trọng số Hamming (§3.1). X25519 dùng `bytes(32)` và `0xFF…FF`; sau clamp lần lượt có $HW=1$ và $HW=252$.
- Mẫu **xen kẽ ngẫu nhiên** giữa hai lớp để triệt tiêu trôi tần số CPU, cache nóng/lạnh và nhiễu theo thời gian.
- Có vòng khởi động (warm-up) trước khi thu mẫu.
- Cắt đuôi ở phân vị 95% của tập gộp để loại outlier do bộ lập lịch (kỹ thuật của dudect).

### 4.2 Thống kê và ngưỡng

$$t=\frac{\bar x_{sparse}-\bar x_{dense}}{\sqrt{s^2_{sparse}/N_s+s^2_{dense}/N_d}}$$

Quy ước "rò rỉ" (cả hai điều kiện cùng đúng):

- $|t|>4.5$ (ngưỡng dudect, tương ứng mức ý nghĩa cỡ $10^{-5}$ hai phía);
- độ lệch trung vị tương đối $>2\%$ (loại hiệu ứng có ý nghĩa thống kê nhưng không đáng kể thực tế).

### 4.3 Công suất kiểm định (cần để diễn giải "không rò rỉ")

Với hiệu ứng $\delta$ và độ lệch chuẩn $\sigma$ mỗi lớp, cỡ mẫu $N$ mỗi lớp thì kỳ vọng $|t|\approx \dfrac{\delta}{\sigma}\sqrt{N/2}$. Hiệu ứng nhỏ nhất phát hiện được (ngưỡng $t=4.5$, công suất ≈ 80%):

$$\delta_{min}\approx (4.5+0.84)\,\sigma\sqrt{2/N}$$

Với $N=3000$ (OpenSSL) thì $\delta_{min}\approx 0.28\,\sigma$. Với $N=300$ (Python thuần) thì $\delta_{min}\approx 0.87\,\sigma$.

Do đó "không phát hiện" nghĩa là **không có hiệu ứng lớn hơn $\delta_{min}$** trong điều kiện đo, và không thể nói rằng hiệu ứng bằng 0. Muốn kết luận mạnh hơn, tăng $N$ hoặc dùng kiểm định tương đương (TOST) với biên $\pm\Delta$ định trước.

### 4.4 Ma trận kết quả kỳ vọng

| Đối tượng | Vai trò | Kết quả đúng |
|---|---|---|
| P-256 Double-and-Add Python thuần | Positive control | **Rò rỉ** (bộ đo nhạy) |
| P-256 OpenSSL backend | Negative control | Không rò rỉ |
| X25519 Montgomery ladder | Negative control | Không rò rỉ |

Cả ba dòng phải đúng thì phép thử mới hợp lệ. Nếu positive control không rò rỉ, phép thử vô hiệu. Nếu negative control rò rỉ, triển khai (hoặc môi trường đo) có vấn đề cần điều tra, **không được hạ ngưỡng để cho pass**.

---

## 5. Kết quả

Sinh bảng này từ file CSV của notebook (không điền tay):

```python
import pandas as pd
df = pd.read_csv("data/negative_controls.csv")
print(df.groupby("control")["passed"].agg(passed="sum", total="count"))
print(df[df.control.str.startswith("timing")][["curve", "observed", "passed"]].to_markdown(index=False))
```

| Nhóm control | Số kiểm tra | Cột `passed` cần đạt |
|---|---|---|
| `structure` (§2.1–2.3) | 6 | tất cả `True` |
| `positive_bounded` (§2.5) | 4 | tất cả `True` |
| `negative_budget` (§2.5) | 8 | tất cả `True` |
| `extrapolation` (§2.4) | 4 | tất cả `True` |
| `timing_positive` (§3.1) | 1 | `True` (có rò rỉ) |
| `timing_negative` (§3.2–3.3) | 2 | `True` (không rò rỉ) |
| `x25519_edge` (§5.1) | 4 | tất cả `True` |

Giá trị đo cụ thể (số $t$, độ lệch trung vị, trạng thái từng solver) lấy trực tiếp từ cột `observed`. Biểu đồ: `docs/charts/negative_controls.png`.

### 5.1 Ca biên X25519

| Kiểm tra | Ý nghĩa an toàn |
|---|---|
| Scalar sau clamp chia hết cho 8, bit 254 = 1, bit 255 = 0 | Triệt tiêu thành phần bậc nhỏ (cofactor 8), độ dài cố định |
| $u\in\{0,1\}$ (điểm bậc nhỏ) cho đầu ra toàn 0 | Không lộ bit khóa qua small-subgroup |
| Bit 255 của $u$ bị mặt nạ | Tuân thủ RFC 7748, không có kênh qua bit đầu vào bị bỏ qua |
| $a\cdot(b\cdot G)=b\cdot(a\cdot G)$ | Tính đúng đắn của Diffie–Hellman |

Về twist: Curve25519 được thiết kế sao cho twist cũng an toàn (cofactor twist = 4). P-256 có $h=1$ nhưng **bắt buộc kiểm tra điểm thuộc đường cong** khi nhận khóa công khai ngoài, để chống tấn công invalid-curve.

---

## 6. Giới hạn

1. **Không phải chứng nhận constant-time.** Python bigint và bộ lập lịch OS làm nhiễu phép đo. Kết quả chỉ nói về rò rỉ trọng số Hamming ở cấp thuật toán trong điều kiện đo này.
2. **Một cặp lớp khóa.** Sparse-vs-dense là trường hợp xấu nhất cho Double-and-Add, nhưng chưa phải kiểm tra "fixed vs random" đầy đủ của dudect (nên chạy thêm để quét các phụ thuộc khác).
3. **Chỉ kênh thời gian.** Chưa kiểm cache-timing, đo công suất/EM, hay thực thi suy đoán.
4. **Tuyên bố về OpenSSL phụ thuộc phiên bản/build.** Ghi lại `openssl version` và phiên bản `fastecdsa` cùng kết quả.
5. **Ngoại suy ECDLP là kiểm tra nhất quán**, chứ không phải bằng chứng độc lập. Độ an toàn dựa trên §2.1–2.4 (toán học) và trên việc chưa có tấn công tổng quát tốt hơn $\sqrt{n}$ được biết đến.
6. **Phạm vi khác:** thiên lệch/tái sử dụng nonce ECDSA là vấn đề riêng (corpus D3, `scripts/generate_d3_corpus.py`), không thuộc tài liệu này.

---

## 7. Kết luận

- **Đã chứng minh (toán học + kiểm tra số học):** P-256 và nhóm con nguyên tố của Curve25519 không có đường tắt cấu trúc cho ECDLP. Chi phí tấn công tổng quát khoảng $2^{126}$–$2^{128}$ phép toán nhóm.
- **Đã kiểm chứng bằng đối chứng:** solver hoạt động đúng trên chính các đường cong này khi khóa nhỏ, và không khôi phục được khóa đầy đủ trong ngân sách cho phép.
- **Có bằng chứng thống kê (có giới hạn):** bộ đo timing nhạy (positive control rò rỉ), và không phát hiện rò rỉ trọng số Hamming ở OpenSSL P-256 và X25519 ladder với công suất kiểm định nêu ở §4.3.

Điều **chưa** được khẳng định: tính constant-time vi kiến trúc của bất kỳ triển khai nào, và độ an toàn trước các tấn công chưa biết.

## 8. Tái lập

```bash
# 1. Sinh dữ liệu D2 (cần cho Bước 5)
jupyter nbconvert --to notebook --execute scripts/run_ecdlp_baselines.ipynb

# 2. Chạy negative controls
pip install psutil
jupyter nbconvert --to notebook --execute scripts/negative_control_test.ipynb
```