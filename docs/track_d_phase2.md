# T9 — Báo cáo Invalid-Curve & CRT Solver

> **Phạm vi:** Thí nghiệm giáo dục trên ECDH toy/lab do dự án kiểm soát. Báo cáo này không đánh giá khả năng tấn công hệ thống bên ngoài, cũng không kết luận đường cong chuẩn bị yếu.
>
> **Cơ sở bằng chứng:** schema và CSV đang có trong repository cùng output đã lưu trong notebook; các notebook không được chạy lại trong lần viết báo cáo này.

## 1. Tóm tắt

Track D kiểm tra một lỗi ở ranh giới xác thực khóa công khai ECDH: nếu peer point không được kiểm tra trước phép nhân vô hướng với khóa tĩnh, kết quả có thể phụ thuộc vào một nhóm con nhỏ. Oracle của demo làm lộ đủ thông tin để bộ giải nhóm con và CRT ghép các residue thành ứng viên khóa; kết quả được xác minh độc lập với khóa công khai.

Kết quả hiện có cho thấy:

- D4 có 90 điểm trên bảy lớp và 360 dòng, tương ứng bốn validator cho mỗi điểm; cả 360 giá trị `match` đều đúng theo `expected_result_matrix`.
- Output notebook ghi nhận khôi phục khóa trong một demo `DEMO64`, và năm lần thử ở chế độ oracle-only; một lần retest ghi nhận 10/10 điểm invalid bị bản vá từ chối, với `bits_leaked = 0`.
- D6 hiện có 113 dòng dữ liệu (114 dòng gồm tiêu đề), gồm 91 dòng Track C và 22 metric Track D (`14` dòng `invalid_curve_query_count`, `6` dòng `ecdh_demo_recovery` ở pha `vulnerable`, và `2` dòng đối chứng lưu trữ khóa TB5 `key_storage_access` ở hai pha `vulnerable`/`patched`); đây là bằng chứng chức năng trên toy/lab, chưa phải bộ đo thống kê đầy đủ theo kế hoạch 30 trial/cấu hình.

## 2. Mục tiêu và mô hình

Thiết kế thực nghiệm nêu bốn giả thuyết: validator vắng mặt có thể để lộ thông tin khóa qua điểm bậc nhỏ (HD1/HD2); kiểm tra đường cong và nhóm con cần được phân biệt (HD3); phản hồi khác nhau có thể tạo thêm oracle (HD4). Đây là lỗi validation của peer point, không phải điểm yếu toán học của curve đang dùng.

Phân biệt hai trường hợp:

1. **Invalid-curve:** điểm thuộc một curve khác với tham số tương ứng nhưng được đưa vào phép toán của dịch vụ.
2. **Small-subgroup:** điểm vẫn nằm trên curve đích nhưng không thuộc nhóm con bậc dự kiến, thường liên quan đến cofactor `h > 1`.

Trong cả hai trường hợp, khả năng rò rỉ phụ thuộc vào validator, oracle và nhóm con; chỉ riêng một điểm thử nghiệm không chứng minh rằng một giao thức hay curve chuẩn có thể bị khai thác.

## 3. Cách triển khai và hợp đồng dữ liệu

Các thành phần được kiểm tra:

| Thành phần | Vai trò |
|---|---|
| `validation/gen_invalid_curves.py` | Tạo fixture toy và D4, kiểm tra bậc điểm trước khi ghi corpus. |
| `validation/subgroup_ecdlp.py` | Giải các bài toán nhóm con nhỏ và tổng hợp các residue phù hợp. |
| `validation/crt_solver.py` | Ghép residue bằng CRT tổng quát; xử lý modulus không nguyên tố cùng nhau, phần dư chưa đủ lớn và mơ hồ dấu. |
| `validation/strict_validator.py` | Định nghĩa `v0_none`, `v1_oncurve`, `v2_oncurve_subgroup` và `v2_uniform_response`. |
| `system-demos/ecdh-api/app.py`, `patched_app.py` | Hai cấu hình ECDH lab dùng làm baseline và đối chứng đã vá. |

Schema v1.3.0 (`D1–D7`) coi D1 là nguồn curve và D4 là ma trận `point_id × validator_version`. D4 mang ground truth (`point_class`, `on_curve`, `point_order`, `subgroup_class`), kết quả thực tế/kỳ vọng, `match`, `oracle_type`, seed và `git_commit`. Schema yêu cầu khóa ngoại curve hợp lệ, đủ validator cho từng point trong run, cùng nhất quán giữa `match` và ma trận kỳ vọng. D6 hiện đã có metric Track D; phần dưới phân biệt dữ liệu đã ghi với độ bao phủ thực nghiệm còn thiếu.

`generalized_crt` trong `crt_solver.py` hợp nhất cả các modulus không nguyên tố cùng nhau nếu các ràng buộc tương thích; trường hợp mâu thuẫn bị từ chối. Khi modulus tổng hợp chưa đủ để định danh ứng viên, module có đường hoàn tất bằng BSGS và kiểm chứng kết quả với public key. API helper cũ `recover_secret_via_crt` trong `subgroup_ecdlp.py` chọn riêng các modulus đôi một nguyên tố cùng nhau; không nên nhầm lẫn giới hạn đó với CRT tổng quát trong `crt_solver.py`.

## 4. Kết quả đã lưu

### 4.1 D1 và D4

`D1_curves.csv` có 53 curve, trong đó sáu dòng được gắn `invalid_curve_component` để cấp nguồn fixture cho `wrong_curve`/`small_subgroup`. `D4_validation.csv` có một run (`run-d4-v1`), 90 `point_id`, bốn validator và 360 dòng. Phân bố điểm là:

| Lớp điểm | Số điểm |
|---|---:|
| `valid` | 27 |
| `infinity` | 9 |
| `out_of_range` | 18 |
| `wrong_curve` | 17 |
| `twist_point` | 9 |
| `small_subgroup` | 5 |
| `on_curve_not_in_G` | 5 |

Mọi dòng D4 có `match=true`. Điều này chứng minh corpus khớp **hành vi đã định nghĩa**, không có nghĩa mọi validator đều an toàn: theo schema, `v0_none` được kỳ vọng chấp nhận tất cả lớp; `v1_oncurve` vẫn chấp nhận `small_subgroup` và `on_curve_not_in_G`; hai phiên bản v2 chấp nhận điểm hợp lệ và từ chối các lớp còn lại. Vì vậy, chỉ `match=true` không phải metric mitigation.

### 4.2 Solver và ECDH demo

Output lưu trong `validation/test_crt_recovery.ipynb` ghi nhận các kiểm tra vector CRT 32-bit, modulus không nguyên tố cùng nhau và trường hợp residue mơ hồ dấu. Cùng notebook ghi nhận một lần khôi phục trên curve toy được xác minh bằng quan hệ public key; phần oracle-only lưu kết quả 5/5 khóa thử nghiệm. `system-demos/ecdh-api/recover_server_key.ipynb` báo cáo một lần khôi phục trong cấu hình `DEMO64` và 73.9429 bit tích lũy theo metric notebook; giá trị đó là metric của harness, không phải phép đo độc lập về entropy thực tế.

Output lưu trong `system-demos/ecdh-api/test_retest.ipynb` ghi nhận 10/10 điểm invalid cũ bị bản vá từ chối (`bits_leaked = 0`) và các mẫu `small_subgroup` được từ chối. Đây là kết quả retest của fixture lab; không thay thế chuỗi trial rộng hơn theo thiết kế.

### 4.3 Metric D6

`D6_timing.csv` hiện có 113 dòng dữ liệu (114 dòng gồm tiêu đề): 91 dòng Track C và 22 dòng Track D. Track D có 14 dòng `invalid_curve_query_count` (một `oracle_queries`, ba thông tin leakage/candidate-space và 10 mẫu request latency), sáu dòng `ecdh_demo_recovery` (một recovery, pha `vulnerable`), và hai dòng đối chứng lưu trữ khóa TB5 `key_storage_access` (`vulnerable` `key_extracted=1` và `patched` `key_extracted=0`). Riêng hai experiment invalid-curve và recovery mới ghi pha `vulnerable`; chưa có metric `patched` tương ứng trong D6 để so sánh baseline với mitigation.

Schema D6 đã khai báo hai experiment Track D (`invalid_curve_query_count`, `ecdh_demo_recovery`) và các metric phù hợp như `oracle_queries`, `bits_leaked`, `candidate_space_bits_before`, `candidate_space_bits_after`, `recovery_time_ms`, `wall_time_ns` và `response_class_uniform`. Dữ liệu hiện có chứa query count, leakage, request latency và recovery time; chưa có `response_class_uniform` hay kết quả patched.

Thiết kế §D.8 còn cần log từng trial gồm `residues_found`, `recovered`, `wall_time_ms` cùng cấu hình oracle/validator. Các trường này không phải metric D6 hiện hành; giữ chúng ở log chi tiết `results/trackD/*.csv` như thiết kế quy định, rồi ghi metric chuẩn hóa vào D6. Với thời gian, dùng tên/đơn vị đã có trong schema (ví dụ `wall_time_ns`, đơn vị `ns`) hoặc cập nhật schema trước khi dùng một metric name mới. Một giá trị boolean `response_class_uniform` không thay thế được mẫu latency cần để so sánh phân phối.

## 5. Đánh giá theo tiêu chí thực nghiệm

| Tiêu chí trong `experimental_design.md` | Bằng chứng hiện có | Đánh giá |
|---|---|---|
| D4 đủ lớp điểm và khớp ma trận kỳ vọng | 90 điểm, đủ bảy lớp, 360/360 `match=true` | Đạt trên corpus hiện có. |
| Baseline vulnerable khôi phục ≥95% trial | Notebook lưu một demo và năm lần oracle-only; không có ma trận 30 trial/cấu hình | Chưa đủ để khẳng định tiêu chí thống kê. |
| Patch không rò và từ chối fixture invalid | Retest lưu 10/10 bị từ chối; D4 ghi nhận hành vi v2 đúng kỳ vọng | Có bằng chứng chức năng, chưa bao phủ đủ mọi cấu hình/trial. |
| So sánh O1/O2, response form và kích thước 24/32/40-bit | Thiết kế nêu các biến này; artifact E2E nổi bật dùng `DEMO64` | Chưa có báo cáo tổng hợp cho toàn bộ ma trận. |
| Phản hồi/độ trễ đồng nhất và rate limit | Có validator abstraction `v2_uniform_response`; notebook nêu API còn lỗi chi tiết và thiếu rate limit/độ trễ hằng | Chưa chứng minh HD4 đã được xử lý ở tầng API. |
| Ghi metric Track D vào D6 | Một vulnerable query run và một recovery run đã ghi metric chuẩn hóa; chưa có phase patched | Có dữ liệu bước đầu, nhưng chưa đạt ma trận 30 trial/cấu hình hoặc so sánh baseline/mitigation. |

## 6. Diễn giải và giới hạn

- Kiểm tra **on-curve** chặn điểm thuộc curve khác nhưng không đủ cho `h > 1`; cần xác nhận subgroup hoặc áp dụng cofactor handling phù hợp với scheme.
- Kiểm tra subgroup phải diễn ra trước khi dùng điểm peer trong phép nhân với scalar bí mật. Với giao thức thực tế, dùng thư viện đã được thẩm định và quy tắc validation đúng với curve/protocol; không áp dụng máy móc quy tắc Weierstrass cho X25519.
- `v2_uniform_response` trong validator chuẩn hóa reason trong abstraction, nhưng output của notebook chỉ xác nhận mã lỗi; không đo độ trễ. Notebook retest cũng ghi nhận `patched_app.py` còn phản hồi lỗi chi tiết và chưa có rate limit.
- Demo dùng Static-ECDH và toy curve; nó không chứng minh khả năng tấn công P-256 hay curve chuẩn nào. Static key còn làm tăng tác động nếu khóa bị lộ qua một kênh khác.
- Kết quả hiện tại dựa trên CSV và output notebook đã lưu, không phải một lần chạy độc lập mới. Các output chứa khóa lab không được chép vào báo cáo.
- Một số trạng thái tài liệu cũ vẫn còn dấu vết: checklist trong `experimental_design.md` còn ghi D4 đang chờ fixture và chỉ yêu cầu sáu lớp, trong khi CSV hiện có 360 dòng thuộc bảy lớp (còn `README.md` đã được đồng bộ đầy đủ với `D1–D7` và Track D). Báo cáo này ưu tiên đối chiếu trực tiếp dữ liệu đang có trên đĩa.

## 7. Khuyến nghị

1. Giữ kiểm tra infinity, miền tọa độ/canonical encoding, on-curve và subgroup/cofactor trước phép toán bí mật; bổ sung negative/positive controls cho từng lớp D4.
2. Hoàn tất ma trận đã đăng ký (30 trial cho mỗi cấu hình theo thiết kế), ghi seed, oracle, số query, residue/bit metric, kết quả recovery và thời gian; giữ log trial-level ở `results/trackD/` và metric chuẩn hóa ở `data/D6_timing.csv`.
3. Đo riêng tính đồng nhất phản hồi và latency trên cùng môi trường; thêm rate limit và không để lỗi HTTP tiết lộ khác biệt không cần thiết.
4. Giữ ranh giới lab: chỉ dùng toy curve, khóa disposable và dịch vụ do nhóm kiểm soát; không dùng kết quả này để tuyên bố curve chuẩn yếu.

## 8. Vị trí đặt script và kết quả

| Loại thay đổi | Vị trí phù hợp | Phân công |
|---|---|---|
| Sinh fixture, kiểm tra point/validator, solver nhóm con và CRT | `validation/` | Mở rộng các module hiện có (`gen_invalid_curves.py`, `strict_validator.py`, `subgroup_ecdlp.py`, `crt_solver.py`); không sao chép logic vào runner. |
| Kiểm thử request/response cho service ECDH lab | `system-demos/ecdh-api/` | Đặt integration test hoặc client/retest cạnh `app.py`, `patched_app.py` và các notebook hiện có. |
| Chạy ma trận nhiều cấu hình/trial, ghi metadata, tổng hợp metric | `scripts/` | Thêm một runner Track D (ví dụ `scripts/run_track_d.py`), theo mẫu script tạo dữ liệu/đo đạc hiện có; gọi lại helper trong `validation/` và service demo. |
| Kết quả mỗi trial và metric tổng hợp | `results/trackD/` và `data/D6_timing.csv` | Lưu các trường chi tiết §D.8 trong CSV trial-level; chỉ ghi các metric được schema D6 cho phép vào D6. |

Tóm lại, **đã có Track D D6 data nhưng chưa có trial-level `results/trackD` artifacts hay mẫu patched**; enum D6 cho các metric chính đã có. Ưu tiên bổ sung runner/collector và trial log trong `scripts/`/`results/trackD/`, không đặt solver mới ở đó và không nhồi các trường chưa thuộc schema vào `D6_timing.csv`.

## 9. Đối chiếu kỹ thuật các tham chiếu hệ thống và dữ liệu

1. **Kiểm tra tính toàn vẹn dữ liệu và hợp đồng schema**
   - [schema_definition.json](../data/schema_definition.json) (phiên bản `1.3.0`) quy định cấu trúc cho 7 tập dữ liệu `D1–D7` cùng khối `validation_rules` (các quy tắc `GEN-01..03`, `D1-01..10`, `D2-01..04`, `D3-01..06`, `D4-01..06`, `D6-01..03`, `D7-01..03`).
   - Phần mô tả đầu schema dẫn tới [reproduce_all.py](../scripts/reproduce_all.py), trong khi khối `validation_rules` ghi công cụ thực thi là `scripts/validate_datasets.py` (tệp này không có trong repository).
   - Hàm `validate_all_datasets` trong [reproduce_all.py](../scripts/reproduce_all.py) kiểm tra sự tồn tại, thứ tự cột khớp `row_schema.properties` cho `D1–D7`, kiểm tra không có cột bí mật (`secret_d`, `private_d`, `d_recovered`) hoặc `ground_truth_k` khác rỗng trên đĩa cho `D3`, `D5`, `D6`, `D7`, và chạy `jsonschema.Draft202012Validator` từng dòng cho `D5`, `D6`, `D7` (kèm `D7-01`..`D7-03`).
   - Các kiểm tra `jsonschema` từng dòng cho `D1–D4`, kiểm tra khóa chính/khóa ngoại liên bảng (`GEN-01`, `GEN-02`) và các quy tắc ràng buộc toán học/ma trận (`D1-01..10`, `D2-01..04`, `D3-01..06`, `D4-01..06`, `D6-01..03`) chưa được triển khai trong `validate_all_datasets`.

2. **Nạp khóa từ keystore khi khởi động dịch vụ JWT ES256**
   - Trong [patched_app.py](../system-demos/jwt-es256/patched_app.py), `_load_existing_keystore` duyệt các tệp `*.json` trong `keystore_dir` và gọi `load_private_key(fp, passphrase=self.keystore_passphrase)` bên trong khối `try ... except Exception: continue`.
   - Khi passphrase không khớp hoặc tệp khóa bị hỏng, ngoại lệ bị bỏ qua; nếu không nạp được khóa nào (`self._active_kid is None`), dịch vụ gọi `self.rotate_key(secret_d=initial_secret_d)` để tạo khóa mới thay vì báo lỗi khởi động, khiến các token ký bằng khóa cũ không còn xác thực được.

3. **Dữ liệu `wall_time_ns` của `rfc6979_overhead` trong D6 và biểu đồ**
   - [D6_timing.csv](../data/D6_timing.csv) (114 dòng, gồm tiêu đề) chứa cả các dòng lịch sử chưa hiệu chỉnh hệ số đơn vị cho `rfc6979_overhead` / `wall_time_ns` (`10,347.37`–`19,026.36 ns`, nhân `ms/sig` với `1000` thay vì `10^6`) lẫn các dòng đã hiệu chỉnh (`10,347,372 ns` cho `random_ok_corrected_ns` và `10,356,104 ns` cho `rfc6979_corrected_ns`, gắn nhãn `corrected_wall_time_ns` trong `notes`).
   - Trong [plot_all_charts.ipynb](../scripts/plot_all_charts.ipynb), phần tổng hợp biểu đồ D6, bảng thống kê chi tiết và biểu đồ `d6_rfc6979_overhead.png` đều lọc loại bỏ các dòng `rfc6979_overhead` / `wall_time_ns` không chứa `corrected_wall_time_ns` trong `notes`.

4. **Trường `seed` và khả năng tái lập corpus D3**
   - Trong [generate_d3_corpus.py](../scripts/generate_d3_corpus.py), `collect_run` sinh khóa bí mật `d_true` bằng `secrets.randbelow(2 ** 256)` và sinh nonce/chữ ký không phụ thuộc vào giá trị `seed` được ghi lại.
   - Khi ghi bản ghi CSV qua `ground_truth_rows`, trường `seed` được gán bằng `abs(hash(run_id)) % (2**31)`. Do `hash()` trong Python thay đổi theo `PYTHONHASHSEED` giữa các tiến trình và không tham gia vào quá trình sinh khóa hay thông điệp, giá trị `seed` này không tái lập được cùng tập chữ ký D3.

5. **Tài liệu mô tả Track D và cấu trúc dữ liệu**
   - [README.md](../README.md) mô tả cấu trúc các thành phần Track D (`validation/`, `system-demos/ecdh-api/`, `D4`/`D6`), hướng dẫn chạy Demo 2 ECDH trên `DEMO64` và danh mục dữ liệu `D1–D7` theo `schema_definition.json` `v1.3.0`.

6. **Kiểm tra biên thời hạn `exp` của JWT**
   - Cả [app.py](../system-demos/jwt-es256/app.py) và [patched_app.py](../system-demos/jwt-es256/patched_app.py) đều kiểm tra hết hạn token bằng biểu thức `int(payload["exp"]) < int(...)`.
   - Tại thời điểm `int(now) == int(payload["exp"])`, điều kiện `<` trả về `False`, nên token vẫn được chấp nhận tại đúng giây hết hạn `exp` thay vì bị từ chối với điều kiện `<=`.

## Nguồn trong repository

- [Experimental Design](experimental_design.md), đặc biệt phần Track D HD1–HD4, biến, tiêu chí và metric.
- [Threat Model](threat_model.md), đặc biệt TB2 và L2.
- [Schema D1/D4/D6 và `expected_result_matrix`](../data/schema_definition.json).
- [D1 curves](../data/D1_curves.csv), [D4 validation corpus](../data/D4_validation.csv), [D6 timing](../data/D6_timing.csv).
- [CRT solver](../validation/crt_solver.py), [subgroup solver](../validation/subgroup_ecdlp.py), [strict validator](../validation/strict_validator.py).
- Output thực nghiệm đã lưu: [CRT recovery notebook](../validation/test_crt_recovery.ipynb), [ECDH recovery notebook](../system-demos/ecdh-api/recover_server_key.ipynb), [ECDH retest notebook](../system-demos/ecdh-api/test_retest.ipynb).