# Track A <br> Generic ECDLP Search

## 1. Tổng Quan — Mục Tiêu Nghiên Cứu

- Track A tập trung vào **Work Factor** và **Lỗi Triển khai** của hệ thống mật mã đường cong elliptic (Elliptic Curve Cryptography — ECC).

- Mục tiêu này hướng tới việc đo lường thực nghiệm độ phức tạp của các thuật toán giải ECDLP tổng quát (**Generic Algorithms**), đồng thời đánh giá **Work factor collapse** khi hệ thống sử dụng các đường cong có tham số miền yếu (**Unsafe Domain Parameters**) hoặc bậc trơn (**Smooth Order**).

> [!note]
> **Tóm Tắt Khung Thực Nghiệm Track A**
> * **Đường cong tiêu chuẩn (NIST P-256)**: Hệ số work factor đạt $W_{\text{eff}} \approx 2^{128}$ phép tính (đảm bảo an toàn lý thuyết và kháng các tấn công generic).
> * **Thuật toán Generic (Pollard's Rho / BSGS)**: Độ phức tạp $O(\sqrt{n})$, thực nghiệm thành công tới mức 64-bit overnight.
> * **Tham số miền yếu (Bậc trơn)**: Thuật toán **Pohlig–Hellman** + **CRT** làm sụp giảm $W_{\text{eff}} \ll 2^{128}$, khôi phục khóa trong vài mili-giây.

Toàn bộ quy trình thực nghiệm của Track A tuân theo chuỗi kiểm soát lặp lại trong thiết kế thực nghiệm (`Vulnerable Baseline → Evidence → Mitigation → Identical Re-test`):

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
| **Exhaustive Search** | $O(n)$ | $O(1)$ | Thử từng giá trị scalar $d \in [1, n-1]$. Chỉ khả thi trên toy curve cực nhỏ ($< 20$-bit). |
| **Baby-Step Giant-Step (BSGS)** | $O(\sqrt{n})$ | $O(\sqrt{n})$ | Đánh đổi thời gian - bộ nhớ (*Time-Memory Tradeoff*). Cần lưu $m = \lceil\sqrt{n}\rceil$ điểm trong bảng băm. |
| **Pollard's Rho** | $O(\sqrt{n})$ | $O(1)$ | Duyệt ngẫu nhiên pseudo-random walk với thuật toán phát hiện chu trình Floyd. Thích hợp chạy overnight đến 64-bit. |

### 2.2. Chi Tiết Thuật Toán Baby-Step Giant-Step (BSGS)

Thuật toán BSGS phân rã khóa bí mật $d$ thành hai thành phần $d = i \cdot m - j$, trong đó $m = \lceil\sqrt{n}\rceil$, với $0 \le i, j < m$. Phương trình $Q = d \cdot G$ được biến đổi thành:

$$Q + j \cdot G = i \cdot (m \cdot G)$$

Thuật toán tiến hành qua hai giai đoạn:
1. **Baby Steps**: Tính và lưu trữ tập hợp các điểm $\{j \cdot G \mid 0 \le j < m\}$ cùng chỉ số $j$ vào cấu trúc bảng băm (*Hash Table*).
2. **Giant Steps**: Tính điểm mốc $G' = m \cdot G$, sau đó duyệt $i \in [1, m]$ để kiểm tra sự tồn tại của điểm $Q - i \cdot G'$ trong bảng băm Baby Steps. Khi phát hiện va chạm (*match*), khóa bí mật được khôi phục theo công thức $d = i \cdot m - j \pmod n$.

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

Tập dữ liệu `D1` ([`data/D1_curves.csv`](../data/D1_curves.csv)) bao gồm **53 dòng và 29 cột** thuộc tính, đóng vai trò là corpus chuẩn lưu trữ các đường cong thử nghiệm (*toy curves*, `12–40 bit`), đường cong bậc trơn (*smooth-order curves*), nguồn điểm invalid-curve cho Track D và metadata đường cong chuẩn `256-bit` (`P-256`) phục vụ đối chứng âm — đi kèm tập bổ trợ [`data/D1_smooth_curves.csv`](../data/D1_smooth_curves.csv) (`9` đường cong trơn ở các kích thước `16, 24, 32 bit`) và [`data/smooth_curve_analysis.csv`](../data/smooth_curve_analysis.csv).

Schema D1 tuân thủ [`data/schema_definition.json`](../data/schema_definition.json) `v1.3.0`, đảm bảo tuyệt đối không lưu trữ khóa bí mật thật.

| Tập Dữ Liệu | Quy Mô | Các Cột Chính Theo Schema |
| :--- | :--- | :--- |
| **D1_curves** | 53 dòng × 29 cột | `curve_id`, `curve_name`, `p`, `p_bits`, `a`, `b`, `E_count`, `base_point_x`, `base_point_y`, `subgroup_n`, `n_bits`, `n_factorization`, `cofactor_h`, `largest_prime_factor_n`, `category`, `is_anomalous`, `is_supersingular`, `seed`, `git_commit` |
| **D1_smooth_curves** | 9 dòng × 25 cột | `curve_id`, `p`, `a`, `b`, `E_count`, `subgroup_n`, `n_bits`, `n_factorization`, `cofactor_h`, `largest_prime_factor_n`, `category`, `seed`, `git_commit` |
| **smooth_curve_analysis** | 9 dòng × 10 cột | `curve_id`, `n_bits`, `n`, `largest_prime_factor`, `num_distinct_primes`, `estimated_bsgs_cost`, `estimated_ph_cost`, `ph_speedup`, `smooth_bound` |

Trong `smooth_curve_analysis.csv`, 9 đường cong bậc trơn ở các mức **16, 24 và 32 bit** có thừa số nguyên tố lớn nhất `largest_prime_factor` chỉ từ `5` đến `3,079`, giúp **Pohlig–Hellman đạt speedup ước lượng `4.82×–1,624.96×`** so với chi phí BSGS toàn nhóm.

### 4.2. Phân Tích Tập Dữ Liệu Benchmark ECDLP D2 (`data/D2_ecdlp_benchmarks.csv`)

Tập dữ liệu `D2` ([`data/D2_ecdlp_benchmarks.csv`](../data/D2_ecdlp_benchmarks.csv)) bao gồm **225 dòng và 22 cột** thuộc tính, ghi nhận kết quả đo lường thực nghiệm trên toy curves của 4 thuật toán: Exhaustive Search (`16–18 bit`, `n=10`), BSGS (`16–32 bit`, `n=90`), Pollard's Rho (`16–26 bit`, `n=60`), và Pohlig–Hellman (`16–40 bit`, `n=65`).

Ngoài ra, tập dữ liệu dài hạn [`data/D2_rho_overnight.csv`](../data/D2_rho_overnight.csv) (kèm [`data/D2_rho_overnight_progress.csv`](../data/D2_rho_overnight_progress.csv) dài `9.991 giờ`) lưu trữ kết quả Pollard's Rho song song từ **48 đến 66 bit**, giải thành công tối đa tới **64 bit** và ghi nhận kết quả âm ở **66 bit**.

Bảng dưới đây tổng hợp số đo trung bình thực tế từ `D2_ecdlp_benchmarks.csv` (mỗi cấu hình `n=5` hoặc `n=10` trial) và `D2_rho_overnight.csv`:

| Độ Dài Bậc Nhóm (`n_bits`) | Thuật Toán | Số Phép Toán Nhóm (Avg) | Wall-Time Trung Bình | Bộ Nhớ Đỉnh (`memory_peak_kib`) | Trạng Thái Khôi Phục $d$ |
| :---: | :--- | :---: | :---: | :---: | :---: |
| **16-bit** (`n=5`) | Exhaustive | 27,963.0 | 0.0758 s | 0.7 KiB | Thành công (`5/5`) |
| **16-bit** (`n=10`) | BSGS | 377.6 | 0.0010 s | 46.1 KiB | Thành công (`10/10`) |
| **16-bit** (`n=10`) | Pollard's Rho | 1,251.0 | 0.0037 s | 5.8 KiB | Thành công (`10/10`) |
| **16-bit** (`n=5`) | Pohlig–Hellman | 264.8 | 0.0007 s | 5.7 KiB | Thành công (`5/5`) |
| **18-bit** (`n=5`) | Exhaustive | 85,228.8 | 0.2021 s | 0.9 KiB | Thành công (`5/5`) |
| **24-bit** (`n=10`) | BSGS | 4,843.0 | 0.0142 s | 760.2 KiB | Thành công (`10/10`) |
| **24-bit** (`n=10`) | Pollard's Rho | 14,011.5 | 0.0490 s | 16.5 KiB | Thành công (`10/10`) |
| **24-bit** (`n=5`) | Pohlig–Hellman | 640.0 | 0.0024 s | 16.3 KiB | Thành công (`5/5`) |
| **26-bit** (`n=10`) | BSGS | 11,587.2 | 0.0298 s | 1,834.7 KiB | Thành công (`10/10`) |
| **26-bit** (`n=10`) | Pollard's Rho | 33,306.9 | 0.0851 s | 26.4 KiB | Thành công (`10/10`) |
| **32-bit** (`n=10`) | BSGS | 82,483.6 | 0.3376 s | 13,794.4 KiB | Thành công (`10/10`) |
| **32-bit** (`n=5`) | Pohlig–Hellman | 1,439.6 | 0.0055 s | 64.4 KiB | Thành công (`5/5`) |
| **40-bit** (`n=5`) | Pohlig–Hellman | 4,457.0 | 0.0192 s | 366.6 KiB | Thành công (`5/5`) |
| **64-bit** (Overnight) | Pollard's Rho | 4,386,140,928 steps | 6,627.43 s | Phân tán (DP) | Thành công (`recovered=True`) |
| **66-bit** (Overnight) | Pollard's Rho | 13,302,879,488 steps | 20,058.72 s | Phân tán (DP) | Không tìm thấy sau `20,058.72 s` (`recovered=False`) |
| **256-bit** (NIST P-256) | Negative Control | Ngoại suy $O(\sqrt{n}) \approx 2^{128}$ | Không chạy solver | N/A | Miễn nhiễm (tuân thủ `AGENTS.md` §1) |

### 4.3. Hồi Quy Log–Log OLS ($\ln(\text{operations}) \text{ vs } \ln(n)$)

Kết quả chạy [`scripts/compute_track_a_regression.py`](../scripts/compute_track_a_regression.py) sử dụng đúng $\ln(\text{subgroup\_n})$ từ `D1_curves.csv` (lưu tại [`data/D2_track_a_regression_summary.csv`](../data/D2_track_a_regression_summary.csv)):

| Thuật Toán | Số điểm (`n_points`) | Slope Thực Nghiệm | Khoảng Tin Cậy 95% (Student-$t$) | $R^2$ | Slope Lý Thuyết | Đánh Giá (`TOL=0.15`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **BSGS** | 90 | **0.4763** | `[0.4661, 0.4864]` | 0.9898 | 0.5 | **PASS** |
| **Pollard's Rho** | 60 | **0.4780** | `[0.4150, 0.5410]` | 0.7923 | 0.5 | **PASS** |
| **Exhaustive** | 10 | **1.0208** | `[0.0365, 2.0052]` | 0.4169 | 1.0 | **PASS** *(dải `16–18 bit` hẹp nên CI rộng)* |
| **Pohlig–Hellman** | 65 | **0.1507** | `[0.1430, 0.1584]` | 0.9589 | — | **N/A** *(phụ thuộc độ trơn $q_{\max}$)* |

### 4.4. Đánh Giá Tương Quan Hiệu Năng & Biểu Đồ

Kết quả phân tích từ dữ liệu `D2` và bảng hồi quy cho thấy:

1. **BSGS vs. Pollard's Rho (Time–Memory Tradeoff):**
   - Với các mức $\le 26\text{-bit}$, cả BSGS và Pollard's Rho đều bám sát hệ số góc lý thuyết `0.5` ($0.4763$ và $0.4780$). Ở cùng `26-bit`, BSGS nhanh hơn về số phép toán trung bình (`11,587.2` ops / `0.0298 s` so với `33,306.9` ops / `0.0851 s`), nhưng bộ nhớ đỉnh của BSGS tăng theo $O(\sqrt{n})$ từ `46.1 KiB` (`16-bit`) lên `13,794.4 KiB` (`32-bit`), trong khi Pollard's Rho chỉ tốn `5.8–26.4 KiB` ở dải `16–26 bit`. Vì lợi thế $O(1)$ bộ nhớ này, Pollard's Rho được chọn cho đợt chạy overnight, giải tới **64-bit** trong `6,627.43 s` và dừng tại giới hạn thực nghiệm ở **66-bit** (`20,058.72 s`, không khôi phục).
2. **Tác Động Của Pohlig–Hellman trên Smooth Curves:** Trên các toy curve bậc trơn `16–40 bit` trong `D2`, Pohlig–Hellman giữ slope tăng trưởng chỉ `0.1507` và giải đường cong trơn **40-bit** chỉ trong **`0.0192 s` (`4,457` phép toán)**. Trên `smooth_curve_analysis.csv` (`16–32 bit`), mức tăng tốc đạt `4.82×–1,624.96×` so với BSGS.

Toàn bộ đồ thị trực quan hóa thuộc thư mục [`docs/charts/`](charts/), bao gồm:
* `ecdlp_bsgs.png`: So sánh phép toán, thời gian và bộ nhớ giữa Exhaustive, BSGS và Pollard's Rho.
* `pohlig_hellman_smooth.png`: Biểu diễn mức tăng tốc của Pohlig–Hellman theo kích thước thừa số nguyên tố lớn nhất $q_{\max}$.
* `d1_curves_overview.png`: Phân bố các đường cong toy và smooth-order trong `D1_curves.csv`.
* `d2_ecdlp_benchmarks.png` & `d2_rho_overnight.png`: Đường tăng trưởng thực nghiệm `D2` (`16–40 bit`) và quỹ đạo Pollard's Rho dài hạn (`48–66 bit`).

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

Để tránh hiểu lầm rằng kết quả giải ECDLP trên toy curve (`16–40 bit` và `64-bit` overnight) đồng nghĩa với việc phá vỡ chuẩn mật mã ngoài đời thực, Track A thiết lập mốc đối chứng âm (*Negative Control*) tại [`docs/negative_controls.md`](negative_controls.md) và [`scripts/negative_control_test.ipynb`](../scripts/negative_control_test.ipynb):
* **NIST P-256 (`secp256r1`):** Tuân thủ chặt quy tắc an toàn (`assert not curve.uses_openssl`), Track A **không chạy solver ECDLP lên P-256**; thay vào đó chỉ xác minh tính nguyên tố 256-bit của $p, n$ (Miller–Rabin 40 vòng), `cofactor h = 1`, phát hiện bất biến domain parameter đạt chuẩn và ngoại suy work factor generic $W_{\text{eff}} \approx O(\sqrt{n}) \approx 2^{128}$ phép toán nhóm (cùng kết quả âm 66-bit không khôi phục được trong `20,058.72 s`).
* **Curve25519 / X25519:** Xác minh scalar clamping ($8 \mid k$), tính nguyên tố bậc nhóm chính $\#E = 8\ell_1$ và twist $\#E_{\text{twist}} = 4\ell_2$, cùng kiểm tra từ chối điểm bậc thấp tạo shared secret toàn zero theo RFC 7748.

### 5.3. Kết luận

Dựa trên kết quả nghiên cứu Track A, hệ thống cần tuân thủ nghiêm ngặt các nguyên tắc sau:

1. **Tuyệt Đối Sử Dụng Đường Cong Tiêu Chuẩn**: 
- Chỉ sử dụng các đường cong đã qua thẩm định quốc tế (`NIST P-256, secp256r1, Curve25519`). 
- Tuyệt đối không tự thiết kế hoặc sử dụng các bộ tham số miền tùy chỉnh không rõ nguồn gốc.
2. **Tự Động Hóa Kiểm Tra Tham Số Miền**: Tích hợp module kiểm tra tham số miền tương tự `validation/domain_checker.py` vào pipeline khởi tạo hệ thống để tự động từ chối các đường cong có bậc trơn, biệt thức bằng 0, hoặc bậc nhúng nhỏ.
3. **Áp Dụng Quy Trình Kiểm Thử Tái Lập**: Duy trì pipeline tự kiểm chứng mã nguồn và dữ liệu theo schema D1-D7 để phát hiện sớm các thoái hóa bảo mật trong quá trình nâng cấp phần mềm.