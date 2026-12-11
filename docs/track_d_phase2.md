# T9 — Báo cáo Invalid-Curve & CRT Solver

> **Phạm vi:** Thí nghiệm giáo dục trên ECDH toy/lab do dự án kiểm soát. Báo cáo này không đánh giá khả năng tấn công hệ thống bên ngoài, cũng không kết luận đường cong chuẩn bị yếu.
>
> **Cơ sở bằng chứng:** schema và CSV đang có trong repository cùng output đã lưu trong notebook; các notebook không được chạy lại trong lần viết báo cáo này.

## 1. Tóm tắt

Track D kiểm tra một lỗi ở ranh giới xác thực khóa công khai ECDH: nếu peer point không được kiểm tra trước phép nhân vô hướng với khóa tĩnh, kết quả có thể phụ thuộc vào một nhóm con nhỏ. Oracle của demo làm lộ đủ thông tin để bộ giải nhóm con và CRT ghép các residue thành ứng viên khóa; kết quả được xác minh độc lập với khóa công khai.

Kết quả hiện có cho thấy:

- D4 có 90 điểm trên bảy lớp và 360 dòng, tương ứng bốn validator cho mỗi điểm; cả 360 giá trị `match` đều đúng theo `expected_result_matrix`.
- Output notebook ghi nhận khôi phục khóa trong một demo `DEMO64`, và năm lần thử ở chế độ oracle-only; một lần retest ghi nhận 10/10 điểm invalid bị bản vá từ chối, với `bits_leaked = 0`.
- D6 hiện có 106 dòng, gồm 20 metric Track D cho một lần chạy vulnerable (10 query, một recovery); đây là bằng chứng chức năng trên toy/lab, chưa phải bộ đo thống kê đầy đủ theo kế hoạch 30 trial/cấu hình.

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

Schema v1.1.0 coi D1 là nguồn curve và D4 là ma trận `point_id × validator_version`. D4 mang ground truth (`point_class`, `on_curve`, `point_order`, `subgroup_class`), kết quả thực tế/kỳ vọng, `match`, `oracle_type`, seed và `git_commit`. Schema yêu cầu khóa ngoại curve hợp lệ, đủ validator cho từng point trong run, cùng nhất quán giữa `match` và ma trận kỳ vọng. D6 hiện đã có metric Track D; phần dưới phân biệt dữ liệu đã ghi với độ bao phủ thực nghiệm còn thiếu.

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

`D6_timing.csv` hiện có 106 dòng: 86 dòng Track C và 20 dòng Track D. Track D có 14 dòng `invalid_curve_query_count` (một `oracle_queries`, ba thông tin leakage/candidate-space và 10 mẫu request latency) và sáu dòng `ecdh_demo_recovery` (một recovery). Cả hai experiment chỉ ghi phase `vulnerable`; chưa có metric patched để so sánh baseline với mitigation.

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
- Một số trạng thái tài liệu còn cũ: checklist trong `experimental_design.md` vẫn ghi D4 đang chờ fixture và chỉ yêu cầu sáu lớp, trong khi CSV hiện có 360 dòng thuộc bảy lớp; `README.md` cũng còn mô tả một số tệp demo/D4 rỗng. Báo cáo này ưu tiên dữ liệu đang có và không sửa trạng thái ngoài phạm vi.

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

## 9. Re-audit (2026-12-10)

**What this repo does:** The project studies ECC algorithm behavior and implementation failures using toy curves, data-generating scripts, notebooks, and local JWT/ECDH demos. I assumed one researcher runs the scripts and notebooks locally; the services are lab demos, not production services.

**Must fix**

1. **Dataset-wide validation is missing** (`data/schema_definition.json:L6,L811-L816`; `scripts/validate_datasets.py` is absent)
   - **What this is:** The schema marks cross-row and foreign-key checks as implemented and points to a dataset validator.
   - **Problem:** There is no validator at that path. A row can pass JSON Schema while reusing a `metric_id` or referring to a missing D1/D4 record, so those declared checks are not enforced by a repository command.
   - **Fix:** Add the referenced validator for the rules marked implemented, or correct those implementation claims and provide a smaller validator before treating CSVs as verified.
   - **If we skip it:** Invalid links and duplicate IDs can silently enter the research datasets.

**Should fix**

2. **A bad key file is silently ignored on restart** (`system-demos/jwt-es256/patched_app.py:L143-L165`)
   - **What this is:** Startup loads encrypted signing keys from the configured keystore.
   - **Problem:** If the passphrase is wrong or a key file is corrupt, the broad catch skips it; if all files fail, startup creates a fresh key. Previously issued JWTs then stop verifying without a clear startup error.
   - **Fix:** Fail startup with the file and cause when a configured key cannot be loaded; only create a new key when the keystore is genuinely empty.
   - **If we skip it:** A routine restart can unexpectedly invalidate tokens and hide a broken or misconfigured keystore.

3. **The main RFC timing chart mixes corrected and 1,000x-small historical rows** (`data/D6_timing.csv:L26,L82-L87`; `scripts/plot_all_charts.ipynb:L1332-L1336`)
   - **What this is:** The original chart groups D6 by unit, metric, and phase, then takes a median.
   - **Problem:** Historical rows contain about `10,347 ns` while corrected rows for the same measurement are `10,347,372 ns`; the aggregate groups both and hides the corrected scale. A separate corrected-only chart exists, but the main D6 chart is still misleading for RFC wall time.
   - **Fix:** Exclude rows without the `corrected_wall_time_ns` marker from the RFC wall-time aggregate, while retaining them in the CSV as history.
   - **If we skip it:** Readers can report RFC signing time about three orders of magnitude too low.

4. **D3 seed metadata cannot reproduce generated rows** (`scripts/generate_d3_corpus.py:L83-L85,L115-L128,L168-L170`)
   - **What this is:** The corpus writer stores a `seed` value on each generated signature row.
   - **Problem:** That value is Python's process-randomized `hash(run_id)`, while the key and messages use `secrets` and are not generated from it. Re-running the same run ID cannot recreate the data from the recorded seed.
   - **Fix:** Use one explicit seed to generate key, messages, and nonce strategy and record it; otherwise write null for the seed and say the corpus is not replayable.
   - **If we skip it:** The CSV claims reproducibility metadata that cannot reproduce its signatures.

5. **The README says populated Track D files are empty** (`README.md:L22,L108`)
   - **What this is:** The README describes project status and the ECDH demo layout.
   - **Problem:** It says ECDH files and D4 data are empty, but the repository contains both ECDH services/notebooks and 360 D4 rows. This contradicts the current files and this report.
   - **Fix:** Update the status text to distinguish implemented demo code and existing fixtures from the still-incomplete trial matrix.
   - **If we skip it:** Contributors may mistake completed implementation and data for missing work.

6. **JWT expiry accepts a token at its exact `exp` second** (`system-demos/jwt-es256/app.py:L185`; `system-demos/jwt-es256/patched_app.py:L368-L369`)
   - **What this is:** Both services check the JWT expiration claim before returning claims.
   - **Problem:** The code rejects only when `exp < now`; when `exp == now`, the token is accepted even though the claim requires the current time to be before expiration.
   - **Fix:** Reject when `exp <= now`, and add a boundary test with `now` exactly equal to `exp`.
   - **If we skip it:** An expired token remains accepted for the boundary second.

**Verification:** D6 has 106 rows, 106 unique IDs, and all 106 rows pass the D6 JSON Schema after parsing CSV numeric fields; D4 has 360 rows. `python -m validation.strict_validator --selftest` and `python signatures/key_storage.py` pass.

**Verdict:** Track D now has valid initial D6 measurements, but dataset-wide validation and trial/mitigation coverage are still incomplete; fix the missing validator and misleading RFC aggregate first.

**Not checked:** I did not run the full notebook suite, Docker build, or the long-running rho experiment. I read the main service, key-storage, signer, CRT/validator, and data-writer paths; I did not review every notebook output or every curve algorithm line by line.

## Nguồn trong repository

- [Experimental Design](experimental_design.md), đặc biệt phần Track D HD1–HD4, biến, tiêu chí và metric.
- [Threat Model](threat_model.md), đặc biệt TB2 và L2.
- [Schema D1/D4/D6 và `expected_result_matrix`](../data/schema_definition.json).
- [D1 curves](../data/D1_curves.csv), [D4 validation corpus](../data/D4_validation.csv), [D6 timing](../data/D6_timing.csv).
- [CRT solver](../validation/crt_solver.py), [subgroup solver](../validation/subgroup_ecdlp.py), [strict validator](../validation/strict_validator.py).
- Output thực nghiệm đã lưu: [CRT recovery notebook](../validation/test_crt_recovery.ipynb), [ECDH recovery notebook](../system-demos/ecdh-api/recover_server_key.ipynb), [ECDH retest notebook](../system-demos/ecdh-api/test_retest.ipynb).