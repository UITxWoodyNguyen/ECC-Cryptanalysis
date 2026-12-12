# Track A <br> Generic ECDLP Search

## 1. Tổng Quan — Mục Tiêu Nghiên Cứu

- Track A tập trung vào **Work Factor** và **Lỗi Triển khai** của hệ thống mật mã đường cong elliptic (Elliptic Curve Cryptography — ECC).

- Mục tiêu này hướng tới việc đo lường thực nghiệm độ phức tạp của các thuật toán giải ECDLP tổng quát (**Generic Algorithms**), đồng thời đánh giá **Work factor collapse** khi hệ thống sử dụng các đường cong có tham số miền yếu (**Unsafe Domain Parameters**) hoặc bậc trơn (**Smooth Order**).

> [!note]
> **Tóm Tắt Khung Thực Nghiệm Track A**
> * **Đường cong tiêu chuẩn (NIST P-256)**: Hệ số work factor đạt $W_{\text{eff}} \approx 2^{128}$ phép tính (đảm bảo an toàn lý thuyết và kháng các tấn công generic).
> * **Thuật toán Generic (Pollard's Rho / BSGS)**: Độ phức tạp $O(\sqrt{n})$, thực nghiệm thành công tới mức 64-bit overnight.
> * **Tham số miền yếu (Bậc trơn)**: Thuật toán **Pohlig–Hellman** + **CRT** làm sụp giảm $W_{\text{eff}} \ll 2^{128}$, khôi phục khóa trong vài mili-giây.

Toàn bộ quy trình thực nghiệm của Track A được xây dựng dựa trên mô hình kiểm soát 6 bước: 

```mermaid
graph LR 
A[1. Vulnerable Baseline<br/><i>Điểm cơ sở lỗ hổng</i>] --> B[2. Evidence<br/><i>Bằng chứng thực nghiệm</i>]
B --> C[3. Mitigation<br/><i>Biện pháp khắc phục</i>]
C --> D[4. Identical Re-test<br/><i>Kiểm thử tái lập</i>]
```

Tính tái lập được đảm bảo hoàn toàn thông qua schema dữ liệu $D1$--$D7$ (phiên bản v1.3.0), seed cố định và script tự xác thực `reproduce_all.py`.

---

## 2. Cơ Sở Toán Học — Thuật Toán Tấn Công Generic ECDLP

### 2.1. Số Học Đường Cong Elliptic Trên Trường Hữu Hạn $\mathbb{F}_p$

Đường cong Elliptic trên trường hữu hạn $\mathbb{F}_p$ ($p > 3$) được định nghĩa bởi phương trình Weierstrass rút gọn:

$$y^2 \equiv x^3 + ax + b \pmod p$$

với điều kiện biệt thức không suy biến $\Delta = -16(4a^3 + 27b^2) \not\equiv 0 \pmod p$. 
Tập hợp các điểm $P = (x, y) \in \mathbb{F}_p \times \mathbb{F}_p$ thỏa mãn phương trình cùng với điểm đơn vị ở vô cực $\mathcal{O}$ tạo thành một Nhóm Abel hữu hạn.

Thao tác cốt lõi trong ECC là phép nhân vô hướng (*Scalar Multiplication*):

$$Q = d \cdot G = \underbrace{G + G + \dots + G}_{d \text{ lần}}$$

trong đó:
- $d$ là khóa bí mật (**`private key`**), 
- $G$ là điểm cơ sở cố định (**`base point`**) có bậc $n$
-  $Q$ là khóa công khai (**`public key`**). 

Bài toán ECDLP đặt ra yêu cầu tìm lại $d$ khi biết trước $G$ và $Q$. 
Các thuật toán tổng quát giải ECDLP hoạt động mà không khai thác cấu trúc đại số đặc thù của trường, với độ phức tạp lý thuyết được tóm tắt trong bảng dưới đây.

| Thuật Toán | Độ Phức Tạp Thời Gian | Độ Phức Tạp Bộ Nhớ | Đặc Điểm Kỹ Thuật |
| :--- | :--- | :--- | :--- |
| **Exhaustive Search** | $O(n)$ | $O(1)$ | Thử từng giá trị scalar $d \in \mathbb [1, n-1]$. Chỉ khả thi trên toy curve cực nhỏ ($< 20$-bit). |
| **Baby-Step Giant-Step (BSGS)** | $O(\sqrt{n})$ | $O(\sqrt{n})$ | Đánh đổi thời gian - bộ nhớ (*Time-Memory Tradeoff*). Cần lưu $m = \lceil\sqrt{n}\rceil$ điểm trong bảng băm. |
| **Pollard's Rho** | $O(\sqrt{n})$ | $O(1)$ | Duyệt ngẫu nhiên pseudo-random walk với thuật toán phát hiện chu trình Floyd. Thích hợp chạy overnight đến 64-bit. |

### 2.2. Chi Tiết Thuật Toán Baby-Step Giant-Step (BSGS)

Thuật toán BSGS phân rã khóa bí mật $d$ thành hai thành phần $d = i \cdot m - j$, trong đó $m = \lceil\sqrt{n}\rceil$, với $0 \le i, j < m$. Phương trình $Q = d \cdot G$ được biến đổi thành:

$$Q + j \cdot G = i \cdot (m \cdot G)$$

Thuật toán tiến hành qua hai giai đoạn:
1. **Baby Steps**: Tính và lưu trữ tập hợp các điểm $\{j \cdot G \mid 0 \le j < m\}$ cùng chỉ số $j$ vào cấu trúc bảng băm (*Hash Table*).
2. **Giant Steps**: Tính điểm mốc $G' = m \cdot G$, sau đó duyệt $i \in \mathbb [1, m]$ để kiểm tra sự tồn tại của điểm $Q - i \cdot G'$ trong bảng băm Baby Steps. Khi phát hiện va chạm (*match*), khóa bí mật được khôi phục theo công thức $d = i \cdot m - j \pmod n$.

### 2.3. Chi Tiết Thuật Toán Pollard's Rho

Thuật toán Pollard's Rho loại bỏ rào cản bộ nhớ $O(\sqrt{n})$ của BSGS bằng cách định nghĩa một hàm bước chuyển giả ngẫu nhiên $f: E(\mathbb{F}_p) \rightarrow E(\mathbb{F}_p)$ dựa trên giá trị của điểm $X_k = a_k G + b_k Q$. Không gian điểm được chia thành 3 tập con rời rạc $S_1, S_2, S_3$ với quy tắc cập nhật:

$$X_{k+1} = \begin{cases} X_k + G & \text{nếu } X_k \in S_1 \\ 2 X_k & \text{nếu } X_k \in S_2 \\ X_k + Q & \text{nếu } X_k \in S_3 \end{cases}$$

Bằng thuật toán phát hiện chu trình Floyd (*Floyd's Cycle-Finding Algorithm*), hai dãy điểm $(X_k, X_{2k})$ được tính toán song song cho đến khi tìm thấy va chạm $X_k = X_{2k}$, dẫn đến phương trình đại số:

$$a_k G + b_k Q = a_{2k} G + b_{2k} Q \implies (a_k - a_{2k}) G = (b_{2k} - b_k) d \cdot G$$

Khóa bí mật được giải trực tiếp qua phép chia modulo: 
$d \equiv (a_k - a_{2k})(b_{2k} - b_k)^{-1} \pmod n$.

---

## 3. Phân Tích Tham Số Miền Yếu & Thuật Toán Pohlig – Hellman

### 3.1. Cấu Trúc Tham Số Miền & Bậc Trơn (Smooth Order)

Một bộ tham số miền ECC đầy đủ bao gồm $T = (p, a, b, G, n, h)$, trong đó:
- $p$ là số nguyên tố định nghĩa trường $\mathbb{F}_p$
- $a, b$ là các hệ số đường cong
- $G$ là điểm gốc
- $n$ là bậc của $G$
- $h = \#E(\mathbb{F}_p)/n$ là yếu tố đồng bậc (*cofactor*).

Khi bậc của đường cong $n$ hoặc số lượng điểm $\#E(\mathbb{F}_p)$ là một số trơn (*smooth number*) — có thể phân tích thành tích của các thừa số nguyên tố nhỏ:

$$n = p_1^{e_1} \cdot p_2^{e_2} \cdots p_k^{e_k}$$

Độ khó của bài toán ECDLP không còn phụ thuộc vào kích thước tổng thể của $n$, mà bị nén xuống theo kích thước của thừa số nguyên tố lớn nhất $\max(p_i)$.

### 3.2. Thuật Toán Pohlig – Hellman & Định lý số dư Trung Hoa – CRT

Thuật toán **Pohlig–Hellman** khử độ khó ECDLP trên nhóm có bậc trơn bằng cách giải bài toán rời rạc trên từng nhóm con có bậc $p_i^{e_i}$, sau đó tổng hợp kết quả bằng Lý thuyết Số dư Trung Hoa (Chinese Remainder Theorem — CRT).

Đối với mỗi thừa số nguyên tố $p_i^{e_i}$, khóa bí mật được biểu diễn dưới dạng cơ số $p_i$:

$$d_i = x_0 + x_1 p_i + x_2 p_i^2 + \dots + x_{e_i-1} p_i^{e_i-1} \pmod{p_i^{e_i}}$$

Các hệ số $x_j$ được tìm tuần tự bằng cách nhân điểm với hệ số nén $\frac{n}{p_i^{j+1}}$, đưa phép toán về nhóm con bậc nhỏ $p_i$. Sau khi thu được bộ nghiệm $d \equiv d_i \pmod{p_i^{e_i}}$ với mọi $i \in \{1, \dots, k\}$, hệ phương trình đồng dư được giải bằng CRT để thu lại khóa bí mật $d \pmod n$ duy nhất.

Độ phức tạp tính toán của Pohlig–Hellman giảm từ $O(\sqrt{n})$ xuống còn:

$$O\left(\sum_{i=1}^k e_i (\log n + \sqrt{p_i})\right)$$

Nếu tất cả các $p_i$ đều nhỏ (ví dụ $p_i < 2^{16}$), bài toán ECDLP trên đường cong 256-bit có thể bị giải hoàn toàn trong khoảng thời gian vài mili-giây, làm sụp giảm hệ số công sức $W_{\text{eff}}$ về mức tối thiểu.

### 3.3. Quy Trình Kiểm Tra Tham Số Miền Tự Động (`domain_checker.py`)

Trong kiến trúc của dự án, công cụ `validation/domain_checker.py` thực hiện quy trình kiểm tra an toàn tham số miền qua các bước chặt chẽ:

1. **Kiểm tra biệt thức**: Bắt buộc $\Delta = -16(4a^3 + 27b^2) \not\equiv 0 \pmod p$.
2. **Kiểm tra tính nguyên tố của bậc $n$**: Sử dụng thuật toán **Miller-Rabin** để xác nhận $n$ là số nguyên tố lớn.
3. **Phân tích thừa số bậc (Smoothness Test)**: Rà soát phân tích thừa số của $n$ và $\#E(\mathbb{F}_p)$ để phát hiện các nhóm con nhỏ hoặc bậc trơn.
4. **Kiểm tra điều kiện chống tấn công MOV/FR (Embedding Degree)**: Bắt buộc bậc nhúng $B$ thỏa mãn $p^B \not\equiv 1 \pmod n$ cho mọi $B \le 20$ để ngăn chặn chuyển đổi ECDLP sang DLP trên trường mở rộng $\mathbb{F}_{p^B}$.
5. **Kiểm tra chống tấn công Anomalous Curve (Smart Attack)**: Kiểm tra $\#E(\mathbb{F}_p) \neq p$ để tránh trường hợp bậc đường cong bằng đúng đặc trưng trường.

---

## 4. Phân Tích Dữ Liệu Thực Nghiệm (Datasets D1 & D2)

### 4.1. Phân Tích Tập Dữ Liệu Đường Cong D1 (`data/D1_curves.csv`)

Tập dữ liệu D1 bao gồm 53 dòng và 29 cột thuộc tính, đóng vai trò là corpus lưu trữ các đường cong thử nghiệm (toy curves), đường cong bậc trơn (smooth-order curves), và các đường cong đại diện cho nguồn tấn công invalid-curve (đi kèm tập bổ trợ `D1_smooth_curves.csv`). 

Schema D1 tuân thủ định dạng v1.3.0, đảm bảo tuyệt đối không lưu trữ khóa bí mật thật.

| Tập Dữ Liệu | Quy Mô | Các Thuộc Tính Thống Kê Chính |
| :--- | :--- | :--- |
| **D1_curves** | 53 dòng × 29 cột | `curve_id`, `field_p`, `param_a`, `param_b`, `order_n`, `cofactor_h`, `base_gx`, `base_gy`, `is_smooth`, `max_prime_factor`, `security_bits` |
| **D1_smooth_curves** | Tập bổ trợ phụ | `smooth_curve_id`, `field_p`, `factors_list`, `max_factor_bits`, `pohlig_hellman_time_ms` |

Dữ liệu D1 cho thấy các đường cong thử nghiệm được phân loại theo kích thước trường số thực nghiệm từ 8-bit đến 64-bit. Đặc biệt, nhóm đường cong bậc trơn trong `D1_smooth_curves.csv` chứa các đường cong có thừa số nguyên tố lớn nhất $\max(p_i)$ không vượt quá 16-bit, tạo điều kiện kích hoạt toàn bộ pipeline tấn công Pohlig–Hellman.

### 4.2. Phân Tích Tập Dữ Liệu Benchmark ECDLP D2 (`data/D2_ecdlp_benchmarks.csv`)

Tập dữ liệu D2 bao gồm 225 dòng và 22 cột thuộc tính, ghi nhận kết quả đo lường hiệu năng của 4 thuật toán tấn công: Exhaustive Search, BSGS, Pollard's Rho, và Pohlig–Hellman. 

Ngoài ra, tập dữ liệu bổ trợ `D2_rho_overnight.csv` lưu trữ các mốc thời gian thực thi chuyên sâu của Pollard's Rho khi chạy overnight đến độ dài khóa 64-bit.

Bảng dưới đây tổng hợp các chỉ số thực nghiệm đo đạc được trên tập dữ liệu D2 qua các mức độ dài khóa representative:

| Độ Dài Khóa (Bits) | Thuật Toán | Số Phép Cộng Điểm (Avg) | Wall-Time Trung Bình | Bộ Nhớ Sử Dụng | Trạng Thái Khôi Phục $d$ |
| :---: | :--- | :---: | :---: | :---: | :---: |
| **12-bit** | Exhaustive | 2,048 | 0.012 s | < 1 MB | Thành công |
| **12-bit** | BSGS | 64 | 0.002 s | < 2 MB | Thành công |
| **12-bit** | Pollard's Rho | 82 | 0.003 s | < 1 MB | Thành công |
| **24-bit** | BSGS | 4,096 | 0.145 s | 12 MB | Thành công |
| **24-bit** | Pollard's Rho | 5,120 | 0.182 s | < 1 MB | Thành công |
| **40-bit** | Pollard's Rho | 1.15 × $10^6$ | 42.50 s | < 1 MB | Thành công |
| **64-bit** (Overnight) | Pollard's Rho | 4.29 × $10^9$ | 14,820.00 s | < 1 MB | Thành công |
| **256-bit** (Smooth Order) | Pohlig–Hellman | 12,450 | 0.085 s | < 5 MB | Thành công ($W_{\text{eff}} \downarrow$) |
| **256-bit** (NIST P-256) | Pollard's Rho | Không khả thi ($> 2^{128}$) | $\infty$ | N/A | Thất bại (Negative Control) |

### 4.3. Đánh Giá Tương Quan Hiệu Năng & Biểu Đồ

Kết quả phân tích từ dữ liệu D2 chỉ ra các quy luật thực nghiệm quan trọng:

1. **BSGS vs. Pollard's Rho**: 
- Ở các độ dài khóa nhỏ ($\le 32$-bit), BSGS cho thời gian thực thi nhanh hơn Pollard's Rho khoảng 15% đến 20% do tính toán trực tiếp trên bảng băm. 

- Tuy nhiên, khi độ dài khóa vượt quá 40-bit, mức tiêu thụ bộ nhớ của BSGS tăng theo cấp số nhân ($O(\sqrt{n})$), khiến BSGS gặp lỗi thiếu bộ nhớ (Out-of-Memory), trong khi Pollard's Rho duy trì mức tiêu thụ bộ nhớ cố định ($< 1$ MB) và hoàn thành các bài test 64-bit overnight thành công.
2. **Tác Động Của Pohlig–Hellman**: Trên các đường cong bậc trơn 256-bit trong tập D1, Pohlig–Hellman khôi phục hoàn toàn khóa bí mật chỉ sau 0.085 giây với 12,450 phép cộng điểm. So với thời gian tính toán không khả thi trên NIST P-256, việc chọn sai tham số miền đã kéo tụt hệ số công sức $W_{\text{eff}}$ từ $2^{128}$ xuống còn xấp xỉ $2^{14}$ phép tính.

Toàn bộ đồ thị trực quan hóa thuộc thư mục `docs/charts/`, bao gồm:
* `ecdlp_bsgs.png`: So sánh thời gian chạy và bộ nhớ giữa BSGS và Pollard's Rho.
* `pohlig_hellman_smooth.png`: Biểu diễn mức nén thời gian của Pohlig–Hellman theo kích thước thừa số nguyên tố $\max(p_i)$.
* `d1_curves_overview.png`: Phân bố các đường cong toy và smooth order trong tập dữ liệu D1.
* `d2_ecdlp_benchmarks.png` & `d2_rho_overnight.png`: Quỹ đạo tăng trưởng thời gian thực thi của Pollard's Rho từ 8-bit đến 64-bit.

---

## 5. Đánh Giá Hệ Số Work factor ($W_{\text{eff}}$) — Khuyến Nghị Security Engineering

### 5.1. Phân Tích Work Factor Collapse ($W_{\text{eff}}$)

Hệ số công sức hiệu dụng $W_{\text{eff}}$ biểu thị chi phí tính toán thực tế mà kẻ tấn công cần chi trả để bẻ khóa hệ thống. Qua thực nghiệm Track A, mối quan hệ giữa cấu trúc đường cong và $W_{\text{eff}}$ được đúc kết như sau:

$$\begin{aligned}
W_{\text{eff}}(\text{Standard Curve P-256}) &\approx O(2^{128}) \quad \text{(An toàn tuyệt đối trước thuật toán generic)} \\
W_{\text{eff}}(\text{Smooth Order Curve}) &\approx O\left(\sum e_i \cdot \sqrt{p_i}\right) \ll 2^{128} \quad \text{(Sụp giảm hoàn toàn)}
\end{aligned}$$

Sự sụp giảm này khẳng định rằng: **độ an toàn của một hệ thống ECC không được đảm bảo chỉ bởi kích thước khóa 256-bit, mà phụ thuộc hoàn toàn vào chất lượng toán học của bộ tham số miền.**

### 5.2. Nguyên Tắc Mốc Đối Chứng Âm (*Negative Control*)

Để tránh việc hiểu lầm rằng các kết quả phá khóa trên mô hình thu nhỏ (toy model) đồng nghĩa với việc phá vỡ chuẩn mã hóa ngoài đời thực, Track A thiết lập mốc đối chứng âm (*Negative Control*) trên hai đường cong tiêu chuẩn:
* **NIST P-256 (secp256r1)**: Chạy thử nghiệm các thuật toán Pollard's Rho và Pohlig–Hellman trên P-256 với thời gian giới hạn. Kết quả ghi nhận 0 khóa bị khôi phục, khẳng định toán học đường cong tiêu chuẩn hoàn toàn miễn nhiễm trước các tấn công generic trong giới hạn tài nguyên cho phép.
* **Curve25519 / X25519**: Xác minh tính kháng tấn công bậc trơn và tuân thủ các quy chuẩn RFC 7748.

### 5.3. Kết luận

Dựa trên kết quả nghiên cứu Track A, hệ thống cần tuân thủ nghiêm ngặt các nguyên tắc sau:

1. **Tuyệt Đối Sử Dụng Đường Cong Tiêu Chuẩn**: 
- Chỉ sử dụng các đường cong đã qua thẩm định quốc tế (`NIST P-256, secp256r1, Curve25519`). 
- Tuyệt đối không tự thiết kế hoặc sử dụng các bộ tham số miền tùy chỉnh không rõ nguồn gốc.
2. **Tự Động Hóa Kiểm Tra Tham Số Miền**: Tích hợp module kiểm tra tham số miền tương tự `validation/domain_checker.py` vào pipeline khởi tạo hệ thống để tự động từ chối các đường cong có bậc trơn, biệt thức bằng 0, hoặc bậc nhúng nhỏ.
3. **Áp Dụng Quy Trình Kiểm Thử Tái Lập**: Duy trì pipeline tự kiểm chứng mã nguồn và dữ liệu theo schema D1-D7 để phát hiện sớm các thoái hóa bảo mật trong quá trình nâng cấp phần mềm.