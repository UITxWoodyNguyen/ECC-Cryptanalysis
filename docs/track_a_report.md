# Báo cáo Track A — Generic ECDLP Search

> **Phạm vi:** Track A và các hạng mục kiểm chứng hỗ trợ được liệt kê trong task tracker. Trạng thái công việc giữ theo danh sách được cung cấp; kết quả bên dưới chỉ khẳng định những gì có thể đối chiếu từ tài liệu và artifact hiện có.

## 1. Tóm tắt

Track A xây dựng và so sánh các phương pháp giải bài toán logarit rời rạc trên đường cong elliptic (ECDLP) toy: vét cạn, Baby-Step Giant-Step (BSGS), Pollard's rho và Pohlig–Hellman (PH). Mục tiêu là minh họa sự khác biệt giữa nhóm có bậc nguyên tố lớn và nhóm có bậc trơn; đây không phải là nỗ lực phá đường cong chuẩn.

Các tài liệu nền, schema, mã thuật toán và corpus D1/D2 hiện có. Phân tích đường cong cấp trơn ghi nhận speedup ước lượng của PH so với BSGS toàn nhóm trong khoảng xấp xỉ **4.82×–1,624.96×**. Kết quả Pollard's rho dài hạn đã được đưa vào workspace: trong khoảng **9 giờ 59 phút**, lần chạy giải được tới **64 bit**; lần thử 66-bit kết thúc không khôi phục được sau 20,058.72 giây. Task rà soát checklist cuối (T10) vẫn TODO.

## 2. Mô hình và phương pháp

Với điểm sinh `G` có bậc `n` và `Q = dG`, ECDLP là tìm `d` từ `G` và `Q`. Số học điểm thực hiện trên đường cong elliptic modulo số nguyên tố; bậc nhóm con, cofactor và phép nhân vô hướng là các tham số then chốt khi tạo toy curve. Cơ sở toán học được trình bày trong [`curves/math_notes.md`](../curves/math_notes.md), cùng phần đối chiếu chuẩn trong [`docs/references.md`](references.md).

| Phương pháp | Chi phí dự kiến | Vai trò trong thí nghiệm |
|---|---:|---|
| Exhaustive search | `O(n)` phép toán nhóm, `O(1)` bộ nhớ | Baseline vét cạn |
| BSGS | `O(√n)` thời gian và bộ nhớ | Generic search, thể hiện đánh đổi thời gian/bộ nhớ |
| Pollard's rho | `O(√n)` kỳ vọng, bộ nhớ thấp | Generic search memoryless; được chọn cho lần chạy dài hạn |
| Pohlig–Hellman | Phụ thuộc các thừa số nguyên tố của `n`; ghép nghiệm bằng CRT | Đo tác động của bậc nhóm trơn |

Thiết kế thí nghiệm và tiêu chí chấp nhận được ghi trong [`docs/experimental_design.md`](experimental_design.md): xác minh khóa khôi phục bằng `d'G = Q`, ghi nhận timeout và tham số chạy, so sánh số phép toán/thời gian/bộ nhớ, và phân tích slope log–log. Các tiêu chí slope trong thiết kế là mục tiêu kiểm định, không tự thân chứng minh rằng mọi tiêu chí đã đạt.

## 3. Dữ liệu và kết quả có thể đối chiếu

- **D1:** [`data/D1_curves.csv`](../data/D1_curves.csv) lưu toy curves; [`data/D1_smooth_curves.csv`](../data/D1_smooth_curves.csv) lưu curves có bậc trơn. Cấu trúc trường và quy tắc kiểm tra được định nghĩa trong [`data/schema_definition.json`](../data/schema_definition.json).
- **D2:** [`data/D2_ecdlp_benchmarks.csv`](../data/D2_ecdlp_benchmarks.csv) lưu benchmark có thuật toán, kích thước bậc, scalar thật/khôi phục, phép toán, thời gian, bộ nhớ và trạng thái timeout. Các bản ghi mẫu được đọc trong corpus có `recovered=true` và `timeout=false`; mọi kết luận tổng hợp phải dựa trên toàn bộ corpus, không suy ra từ một vài dòng.
- **PH trên nhóm trơn:** [`data/smooth_curve_analysis.csv`](../data/smooth_curve_analysis.csv) có 9 curve từ 16 đến 32 bit. Cột `ph_speedup` ghi nhận khoảng 4.82×–1,624.96× so với chi phí BSGS ước lượng; các benchmark PH/BSGS/rho được lưu tại [`data/D2_ecdlp_ph_smooth_benchmarks.csv`](../data/D2_ecdlp_ph_smooth_benchmarks.csv). Biểu đồ: [`docs/charts/pohlig_hellman_smooth.png`](charts/pohlig_hellman_smooth.png).
- **Generic search:** mã nằm tại [`curves/exhaustive_search.py`](../curves/exhaustive_search.py), [`curves/bsgs.py`](../curves/bsgs.py), [`curves/pollard_rho.py`](../curves/pollard_rho.py) và [`curves/pohlig_hellman.py`](../curves/pohlig_hellman.py). Biểu đồ benchmark hiện có: [`docs/charts/ecdlp_bsgs.png`](charts/ecdlp_bsgs.png).
- **Pollard's rho dài hạn:** [`data/D2_rho_overnight.csv`](../data/D2_rho_overnight.csv) ghi 9 lần thử tăng dần từ 48 đến 64 bit, tất cả đều `recovered=True`; lần thử tiếp theo 66-bit không khôi phục được trong **20,058.72 giây**. File [`data/D2_rho_overnight_progress.csv`](../data/D2_rho_overnight_progress.csv) có 596 mốc tiến trình, từ `2026-12-08T09:34:27Z` đến `2026-12-08T19:33:54Z` (**9.991 giờ**). Tham số đường cong và số nguyên tố `p`, `n`, điểm `G`, `Q` được kiểm tra; các dòng thành công thỏa `d_found·G = Q`, mọi dòng thỏa `n·G = O`, và kết quả thử nguyên tố cho `p`, `n` đều đạt.

### Đối chiếu schema D1/D2

Đã kiểm tra `data/schema_definition.json` (schema v1.1.0) với hai CSV chuẩn: header đúng thứ tự `row_schema.properties`; cả **53 dòng D1** và **225 dòng D2** đều hợp lệ theo row schema; khóa chính không trùng và mọi `D2.curve_id` đều tham chiếu tới D1. Tuy vậy, `docs/experimental_design.md` §A.10 ghi D2 có 53 trials, khác với 225 dòng hiện tại; cần xác nhận con số trong tài liệu thiết kế là số trial dự kiến hay một snapshot cũ. Các file `data/D2_ecdlp_ph_smooth_benchmarks.csv` và `data/D2_rho_overnight*.csv` là artifact bổ sung, không phải dataset D2 được đăng ký trong schema chuẩn.

Schema ghi validator là `scripts/validate_datasets.py`, nhưng file đó không có trong workspace. Phần kiểm tra trên bao phủ schema từng dòng, header, primary key và foreign key D1/D2; chưa chạy đầy đủ các quy tắc tính toán/liên-bản-ghi trong `validation_rules`.

Kết quả phù hợp với thông điệp toán học của Track A: exhaustive search tăng tuyến tính theo `n`, còn BSGS và Pollard's rho có work factor tổng quát cỡ `√n`; do đó, với nhóm cỡ `2^256`, ước lượng rho lý thuyết cỡ `2^128` phép toán nhóm. Đây là ước lượng work factor, không phải thời gian đo trên curve chuẩn. Bậc có cấu trúc trơn làm PH hiệu quả hơn rõ rệt; vì vậy đường cong chuẩn cần subgroup có ước nguyên tố lớn.

Workspace không có báo cáo kết quả hồi quy/slope kèm khoảng tin cậy 95% được chỉ ra trong thiết kế (`results/trackA/summary.md`). Vì vậy, báo cáo này không tuyên bố các ngưỡng slope HA1–HA3 đã được xác nhận thống kê.

## 4. Đối chứng âm và giới hạn an toàn

P-256 và X25519 chỉ được dùng làm đối chứng âm; theo [`docs/negative_controls.md`](negative_controls.md), Track A ngoại suy work factor và không chạy solver để khôi phục khóa trên đường cong chuẩn. Không có tuyên bố rằng P-256, X25519 hay bất kỳ curve chuẩn nào bị phá. Các thử nghiệm tấn công của Track A giới hạn ở toy curves theo guardrail trong thiết kế thực nghiệm.

Kết quả benchmark phụ thuộc phần cứng, runtime, cấu hình thuật toán và seed. Pollard's rho có phương sai đáng kể; cần báo cáo phân phối/thời gian chạy và không diễn giải một trial đơn lẻ thành bảo đảm hiệu năng. PH chỉ minh họa rủi ro khi bậc nhóm có cấu trúc yếu có chủ đích.
 
## 5. Danh sách task và trạng thái

### 5.1 Core Track A

| ID | Task | Artifact chính | Trạng thái |
|---|---|---|---|
| T0 | Dùng `fastecdsa`/`cryptography` làm thư viện nền cho core ECC | `curves/ecc.py` | DONE |
| T1 | Xác định tài sản hệ thống và trust boundary | `docs/threat_model_draft.md` | DONE |
| T1 | Nghiên cứu toán học ECC (`n`, `h`, scalar multiplication) | `curves/math_notes.md` | DONE |
| T1 | Rà soát NIST SP 800-186, RFC 6090, FIPS 186-5 | `docs/references.md` | DONE |
| T2 | Định nghĩa schema D1, D2, D3, D4, D6 | `data/schema_definition.json` | DONE |
| T2 | Module sinh toy elliptic curve trên `Fp` | `curves/toy_curve_gen.ipynb` | DONE |
| T3 | Sinh D1 (toy curve, bậc 16–40 bit) | `data/D1_curves.csv` | DONE |
| T3 | Cài exhaustive scalar search `O(n)` | `curves/exhaustive_search.py` | DONE |
| T3 | Cài BSGS `O(√n)` | `curves/bsgs.py` | DONE |
| T3 | Benchmark theo nhiều kích thước bit | `data/D2_ecdlp_benchmarks.csv` | DONE |
| T4 | Cài Pollard's rho `O(√n)`, memoryless | `curves/pollard_rho.py` | DONE |
| T4 | Sinh toy curve có bậc chứa thừa số nguyên tố nhỏ | `curves/gen_smooth_curves.ipynb` | DONE |
| T4 | Cài Pohlig–Hellman | `curves/pohlig_hellman.py` | DONE |
| T4 | Chạy PH trên smooth curve và so sánh chi phí | `curves/test_pohlig_hellman.ipynb`, `data/smooth_curve_analysis.csv` | DONE |
| T4 | Chạy rho qua đêm để tìm kích thước lớn nhất giải được | `data/D2_rho_overnight.csv`, `data/D2_rho_overnight_progress.csv` | DONE; tối đa 64 bit được giải |
| T4 | Hoàn thiện báo cáo Track A | `docs/track_a_report.md` | DONE |

### 5.2 Hạng mục kiểm chứng hỗ trợ

| ID | Task | Artifact chính | Trạng thái |
|---|---|---|---|
| T8 | Kiểm thử điểm invalid trên mô hình ECDH đơn giản | `validation/test_invalid_math.ipynb` | DONE |
| T9 | Giải ECDLP trên subgroup nhỏ `rᵢ` | `validation/subgroup_ecdlp.py` | DONE |
| T9 | Negative controls P-256 và X25519 | `scripts/negative_control_test.ipynb` | DONE |
| T9 | Chứng minh curve chuẩn triển khai đúng không rò rỉ | `docs/negative_controls.md` | DONE |
| T10 | Rà soát theo Final Checklist | `docs/checklist_audit.md` | TODO |

## 6. Công việc còn lại / xác minh cần thiết

1. **T10 — Final checklist audit:** hoàn thành [`docs/checklist_audit.md`](checklist_audit.md); task này vẫn TODO và không được xem là đã hoàn tất chỉ vì báo cáo Track A đã viết xong.
2. **Đối chiếu quy mô dữ liệu:** xác nhận vì sao §A.10 ghi 53 trials nhưng D2 hiện có 225 dòng; cập nhật tài liệu thiết kế hoặc ghi rõ hai con số mô tả các phạm vi khác nhau.
3. **Đăng ký schema overnight (nếu cần đưa vào corpus chuẩn):** hiện schema v1.1.0 chỉ khai báo D1/D2/D3/D4/D6; hai file rho dài hạn chưa có row schema riêng.
4. **Hoàn thiện bằng chứng thống kê:** nếu cần kết luận chính thức về HA1–HA3, cung cấp bảng hồi quy/slope và khoảng tin cậy 95% từ corpus D2 theo tiêu chí trong `docs/experimental_design.md`.

## 7. Tài liệu tham chiếu trong repository

- [`docs/experimental_design.md`](experimental_design.md) — mục tiêu, phương pháp, tiêu chí và đầu ra Track A.
- [`curves/math_notes.md`](../curves/math_notes.md) — cơ sở số học ECC và độ phức tạp ECDLP.
- [`docs/references.md`](references.md) — NIST SP 800-186, RFC 6090 và các chuẩn liên quan.
- [`docs/negative_controls.md`](negative_controls.md) — đối chứng âm P-256/X25519 và giới hạn tuyên bố.