# ECC Cryptanalysis: Work Factor và Lỗi Triển khai (NT219 — Topic 14)

Dự án môn **NT219 – Mật mã học** nghiên cứu khoảng cách giữa độ an toàn toán học của mật mã đường cong elliptic (ECC) và độ an toàn khi triển khai hệ thống. Một đường cong chuẩn như NIST P-256 có độ khó ECDLP tổng quát khoảng 128 bit, nhưng sai sót ở cấu trúc tham số miền, sinh nonce ECDSA, kiểm tra điểm công khai ECDH, canonicalization ở verifier, hoặc lưu trữ khóa có thể làm sụp giảm *effective work factor* ($W_{\text{eff}}$) xuống mức giải được tức thì mà không cần phá bản thân đường cong chuẩn.

Toàn bộ thí nghiệm được thiết kế theo mô hình **6 bước có kiểm soát**: **Vulnerable Baseline → Evidence → Mitigation → Identical Re-test** (cùng seed, corpus, kịch bản), kết hợp giữa nhóm/toy curve, **2 hệ thống demo cục bộ (JWT ES256 & ECDH API)**, **đối chứng âm trên đường cong chuẩn (P-256 & X25519)**, và **kho bằng chứng CVE ECC (`D7`)**.

---

## Mục tiêu nghiên cứu (O1–O6)

- **O1:** Đo lường thực nghiệm độ phức tạp ECDLP tổng quát (Exhaustive, BSGS, Pollard's rho tới 64-bit) và mức sụp giảm do tham số miền yếu (Pohlig–Hellman trên bậc trơn).
- **O2:** Chứng minh và vá lỗi khôi phục khóa riêng ECDSA khi tái sử dụng nonce `k`, trên cả corpus tổng hợp lẫn dịch vụ JWT ES256 thực tế.
- **O3:** Chứng minh và vá lỗi invalid-curve / small-subgroup trên dịch vụ ECDH khi thiếu kiểm tra điểm công khai (thu residue, ghép nghiệm CRT, kiểm tra chặt on-curve + subgroup + phản hồi đồng nhất).
- **O4:** Chứng minh lưu trữ khóa là một trục bảo mật độc lập (TB5: `plaintext` bị lộ ngay cả khi đã vá nonce/validation → `protected` mã hóa + phân quyền chặn rò rỉ).
- **O5:** Cung cấp đối chứng âm trên **P-256** (ECDSA/ECDH) và **X25519** (RFC 7748 clamping, twist primality, all-zero rejection) để khẳng định đường cong chuẩn không bị phá từ các thí nghiệm toy.
- **O6:** Xây dựng pipeline thực nghiệm tái lập hoàn toàn bằng schema `D1–D7` ([schema_definition.json](data/schema_definition.json) `v1.3.1`), seed cố định, tự xác thực `d·G == Q`, và script tự kiểm chứng [reproduce_all.py](scripts/reproduce_all.py).

---

## Các Track & Kho Bằng chứng

| Hạng mục | Nội dung chính | Thành phần chính trong repository |
| --- | --- | --- |
| **Track A — Generic Search & Unsafe Curves** | Số học ECC, sinh toy/smooth curve, Exhaustive, BSGS, Pollard's rho (gồm overnight tới 64-bit), Pohlig–Hellman, hồi quy log–log OLS và kiểm tra tham số miền | `curves/`, `validation/domain_checker.py`, `scripts/compute_track_a_regression.py`, `D1`/`D2` (`D2_track_a_regression_summary.csv`), [track_a_report.md](docs/track_a_report.md) |
| **Track C — ECDSA Nonce Reuse & JWT ES256** | 4 chế độ lỗi nonce, khôi phục `d` từ cặp trùng `r`, detector `precision=1.000 / recall=1.000`, bản vá RFC 6979 (`0/100,000` lặp `r`), ma trận verifier `D5`, Demo 1 JWT ES256 và TB5 Key Storage | `signatures/`, `system-demos/jwt-es256/`, `D3`/`D5`/`D6`, [track_c_phase1.md](docs/track_c_phase1.md), [track_c_phase2.md](docs/track_c_phase2.md), [system_demo_jwt.md](docs/system_demo_jwt.md) |
| **Track D — Invalid-Curve & ECDH API** | Sinh điểm invalid/twist/small-subgroup xác minh bậc độc lập, giải nhóm con nhỏ + CRT tổng quát, 4 mức validator (`v0_none`..`v2_uniform_response`), Demo 2 ECDH API (`DEMO64`) | `validation/`, `system-demos/ecdh-api/`, `D4`/`D6`, [invalid_curve_theory.md](validation/invalid_curve_theory.md), [track_d_phase2.md](docs/track_d_phase2.md) |
| **Negative Controls (O5)** | Kiểm chứng P-256 và X25519 không rò rỉ dưới tấn công toy/invalid-curve và đáp ứng chuẩn RFC 7748 / SP 800-186 | [negative_control_test.ipynb](scripts/negative_control_test.ipynb), [negative_controls.md](docs/negative_controls.md) |
| **Checklist #7 — CVE Evidence Corpus (`D7`)** | Kho 8 CVE ECC đã xác minh (`NVD/GHSA`), tách bạch `cna_nvd_claim` vs `student_analysis`, đối chứng mô hình hóa Demo 1/Demo 2 & `.venv cryptography >= 46.0.5` | `cve-corpus/`, `data/D7_cve_evidence.csv`, [cve-corpus/README.md](cve-corpus/README.md), [cve_analysis.md](docs/cve_analysis.md) |

---

## Cấu trúc thư mục

```text
curves/                  Số học ECC, sinh toy/smooth curve, Exhaustive/BSGS/Rho/Pohlig-Hellman & notebooks
signatures/              ECDSA signer, nonce failures, RFC 6979, repeated-r detector, nonce-reuse recovery, key storage
validation/              Domain checker, invalid/small-subgroup generator, subgroup ECDLP, CRT solver & validator v0..v2
system-demos/
  jwt-es256/             Demo 1: JWT ES256 HTTP API (app.py, patched_app.py), CLI-demo & 4 notebooks
  ecdh-api/              Demo 2: ECDH DEMO64 HTTP API (app.py, patched_app.py) & 4 notebooks
cve-corpus/              Builder & verifier cho D7 (build_d7_corpus.py, verify_cve_models.py, cve_verification_summary.json)
data/                    Schema v1.3.1 (schema_definition.json), bộ dữ liệu chuẩn D1–D7 & kết quả overnight Rho
scripts/                 reproduce_all.{py,sh}, compute_track_a_regression.py, corpus generators, 100k+TB5 runner, negative_control_test.ipynb, plot_all_charts.ipynb
docs/                    Thiết kế thực nghiệm, threat model, references, báo cáo các track, demo script, ethics & docs/charts/*.png
Dockerfile               Container Python 3.11 + libgmp-dev + JupyterLab chạy tách biệt môi trường lab
requirements.txt         Dependency Python đã ghim lower bound (vượt qua `pip check`)
venv-config.md           Hướng dẫn tạo `.venv` và đăng ký Jupyter kernel `ecc-cryptanalysis` (Windows/Ubuntu)
```

---

## Cài đặt môi trường & Chạy kiểm chứng tự động

Yêu cầu Python **3.11 trở lên** (đã kiểm chứng trên `.venv` Python 3.14.7 + `cryptography 50.0.2`). Xem hướng dẫn chi tiết thiết lập `.venv` và kernel `ecc-cryptanalysis` (`Python (.venv - ECC-Cryptanalysis)`) tại [venv-config.md](venv-config.md).

```powershell
# 1. Cài đặt dependency trong .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip check

# 2. Chạy pipeline kiểm chứng tự động toàn bộ mã nguồn lõi, CVE & schema D1–D7
.\.venv\Scripts\python.exe scripts\reproduce_all.py --skip-100k

# (Tùy chọn chạy đầy đủ cả 100,000 chữ ký RFC 6979 + kiểm chứng lưu trữ TB5)
.\.venv\Scripts\python.exe scripts\reproduce_all.py
```

Hoặc trên Linux/macOS/Docker ([Dockerfile](Dockerfile), [reproduce_all.sh](scripts/reproduce_all.sh)):

```bash
bash scripts/reproduce_all.sh --skip-100k
# Hoặc chạy JupyterLab bằng Docker:
docker build -t ecc-cryptanalysis .
docker run --rm -p 8888:8888 ecc-cryptanalysis
```

---

## Chạy 2 System Demos (Loopback-only, 2 tiến trình)

> **Ranh giới an toàn:** Mọi server và notebook client chỉ được phép giao tiếp qua loopback HTTP (`127.0.0.1` / `localhost`), sử dụng khóa lab dùng một lần trên môi trường cục bộ; tuyệt đối không dùng khóa production hay gửi request tới hệ thống bên ngoài.

### Demo 1 — JWT ES256 (Track C: Nonce Reuse → Key Recovery → Forge Admin → Key Rotation)

Mở 2 terminal cùng kích hoạt `.venv`. Hướng dẫn chi tiết CLI nằm trong [CLI demo README](system-demos/jwt-es256/CLI-demo/README.md).

**Terminal 1 — chạy server dễ tổn thương (`127.0.0.1:8001`):**
```powershell
cd system-demos\jwt-es256
..\..\.venv\Scripts\python.exe app.py --host 127.0.0.1 --port 8001
```

**Terminal 2 — tấn công thu thập token, khôi phục khóa và giả mạo JWT admin:**
```powershell
cd system-demos\jwt-es256
..\..\.venv\Scripts\python.exe CLI-demo\cli.py attack --url http://127.0.0.1:8001
```

Sau đó dừng server ở Terminal 1 (`Ctrl+C`), bật bản vá ở cổng `8002` và chạy re-test trong Terminal 2:
```powershell
# Terminal 1
..\..\.venv\Scripts\python.exe CLI-demo\cli.py serve patched --host 127.0.0.1 --port 8002

# Terminal 2
..\..\.venv\Scripts\python.exe CLI-demo\cli.py retest --url http://127.0.0.1:8002
```
Hoặc chạy tuần tự qua 4 notebook: `get_tokens.ipynb` → `recover_key.ipynb` → `forge_admin.ipynb` → `test_retest.ipynb` trên kernel `ecc-cryptanalysis`.

### Demo 2 — ECDH API trên `DEMO64` (Track D: Invalid-Curve → CRT → Giải mã → Point Validation)

**Terminal 1 — server dễ tổn thương (`127.0.0.1:8003`):**
```powershell
cd system-demos\ecdh-api
..\..\.venv\Scripts\python.exe app.py --host 127.0.0.1 --port 8003
```
**Terminal 2 / JupyterLab:** Chạy tuần tự `attack_client.ipynb` → `recover_server_key.ipynb` → `decrypt_session.ipynb`.

Sau đó dừng `app.py`, bật bản vá chặt (`on-curve` + `n*P == O`) tại cổng `8004` rồi chạy `test_retest.ipynb`:
```powershell
cd system-demos\ecdh-api
..\..\.venv\Scripts\python.exe patched_app.py --host 127.0.0.1 --port 8004
```

---

## Bộ dữ liệu `D1–D7` & Biểu đồ (`docs/charts/`)

Mọi tập dữ liệu tuân thủ [schema_definition.json](data/schema_definition.json) (`v1.3.1`), không lưu khóa bí mật thật (`secret_d`, `d_recovered`, hay `ground_truth_k`) trên đĩa:

| Dataset | File CSV | Quy mô | Nội dung |
| --- | --- | --- | --- |
| **D1** | [data/D1_curves.csv](data/D1_curves.csv) | 53 dòng × 29 cột | Corpus đường cong toy, smooth-order & invalid-curve source (kèm `D1_smooth_curves.csv`) |
| **D2** | [data/D2_ecdlp_benchmarks.csv](data/D2_ecdlp_benchmarks.csv) | 225 dòng × 22 cột | Benchmark Exhaustive, BSGS, Pollard's rho, Pohlig–Hellman (kèm `D2_rho_overnight.csv` và [D2_track_a_regression_summary.csv](data/D2_track_a_regression_summary.csv)) |
| **D3** | [data/D3_signatures.csv](data/D3_signatures.csv) | 333 dòng × 23 cột | Corpus chữ ký ECDSA (các chế độ lỗi nonce vs `random_ok` vs `rfc6979`) |
| **D4** | [data/D4_validation.csv](data/D4_validation.csv) | 360 dòng × 19 cột | Ma trận 90 điểm (7 lớp) × 4 phiên bản validator (`match = 360/360`) |
| **D5** | [data/D5_verifier_matrix.csv](data/D5_verifier_matrix.csv) | 39 dòng × 16 cột | Ma trận đối chứng 13 lớp token JWT ES256 × 3 verifier (`v0`, `v1`, `cryptography`) |
| **D6** | [data/D6_timing.csv](data/D6_timing.csv) | 113 dòng × 17 cột | Chỉ số tổng hợp Track C & D (wall-time, RFC 6979 overhead, 100k scale, TB5 storage, ECDH recovery) |
| **D7** | [data/D7_cve_evidence.csv](data/D7_cve_evidence.csv) | 8 dòng × 18 cột | Kho bằng chứng 8 CVE ECC đã xác minh (`retrieval_date: 2026-12-11`), tách bạch claim/analysis |

Để tái tạo toàn bộ biểu đồ inline và xuất ảnh PNG (`dpi=200`) vào `docs/charts/`, mở và chạy toàn bộ [scripts/plot_all_charts.ipynb](scripts/plot_all_charts.ipynb). Hiện có **27 ảnh PNG** trong `docs/charts/` (đồng bộ 27/27 sang `report/charts/`, gồm 15 biểu đồ nhúng trong báo cáo):
- Track A/B (5): `d1_curves_overview.png`, `ecdlp_bsgs.png`, `d2_ecdlp_benchmarks.png`, `d2_rho_overnight.png`, `pohlig_hellman_smooth.png`.
- Track C / D5 / D6 (12): `d3_nonce_reuse_corpus.png`, `d5_jwt_verifier_matrix.png`, `d6_07_key_storage_access_bool_as_0_1.png`, `d6_08_nonce_recovery_count.png`, `d6_09_nonce_recovery_ms.png`, `d6_10_rfc6979_overhead_ms.png`, `d6_11_rfc6979_overhead_ratio.png`, `d6_12_rfc6979_scale_100k_count.png`, `d6_13_rfc6979_scale_100k_ms.png`, `d6_14_rfc6979_scale_100k_s.png`, `d6_nonce_recovery_detail.png`, `d6_rfc6979_overhead.png`.
- Track D / ECDH / CVE (10): `d4_corpus_overview.png`, `crt_recovery_progress.png`, `d4_validator_heatmap.png`, `d6_01_ecdh_demo_recovery_bits.png`, `d6_02_ecdh_demo_recovery_cycles.png`, `d6_03_ecdh_demo_recovery_ms.png`, `d6_04_invalid_curve_query_count_bits.png`, `d6_05_invalid_curve_query_count_count.png`, `d6_06_invalid_curve_query_count_ms.png`, `d7_cve_evidence_overview.png`.

---

## Trạng thái hiện tại & Tài liệu tham khảo

- **Đã hoàn tất & kiểm chứng:** Toàn bộ mã nguồn lõi (`curves/`, `signatures/`, `validation/`), 2 dịch vụ demo (`jwt-es256/`, `ecdh-api/`), 19/19 notebooks (`0` lỗi, `0` cell chưa chạy), `cve-corpus/`, bộ dữ liệu chuẩn `D1–D7` (`v1.3.1`), 27 biểu đồ `docs/charts/*.png` (đồng bộ `report/charts/`), negative controls (`P-256`, `X25519`), pipeline tự kiểm chứng `scripts/reproduce_all.py` (`11/11 PASS`), toàn bộ tài liệu tổng hợp/vận hành (`docs/Final_Master_Report.md`, `docs/metrics_report.md`, `docs/residual_risk.md`, `docs/RUNBOOK.md`, `docs/checklist_audit.md`, `docs/track_d_phase1.md`, `docs/demo_script.md`), nguồn LaTeX [report/report.tex](report/report.tex) và bản PDF đã biên dịch [docs/Final_Report_ECC.pdf](docs/Final_Report_ECC.pdf) (31 trang, ~2.9 MB).
- **Còn chờ hoàn thiện riêng:** Slide thuyết trình [docs/Presentation_Slides.pptx](docs/Presentation_Slides.pptx).

**Tài liệu kỹ thuật chính:**
- Thiết kế & chuẩn: [docs/experimental_design.md](docs/experimental_design.md) · [docs/threat_model.md](docs/threat_model.md) · [docs/references.md](docs/references.md) · [docs/negative_controls.md](docs/negative_controls.md) · [docs/cve_analysis.md](docs/cve_analysis.md)
- Cơ sở toán học: [curves/math_notes.md](curves/math_notes.md) · [signatures/nonce_theory.md](signatures/nonce_theory.md) · [validation/invalid_curve_theory.md](validation/invalid_curve_theory.md)
- Báo cáo theo Track & Demo: [docs/track_a_report.md](docs/track_a_report.md) · [docs/track_c_phase1.md](docs/track_c_phase1.md) · [docs/track_c_phase2.md](docs/track_c_phase2.md) · [docs/system_demo_jwt.md](docs/system_demo_jwt.md) · [docs/track_d_phase2.md](docs/track_d_phase2.md) · [docs/system_demo_ecdh.md](docs/system_demo_ecdh.md)
- Vận hành & Đạo đức thực nghiệm: [docs/demo_script.md](docs/demo_script.md) · [docs/ETHICS_DISCLOSURE.md](docs/ETHICS_DISCLOSURE.md)
