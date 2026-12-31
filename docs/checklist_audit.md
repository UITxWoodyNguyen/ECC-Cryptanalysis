# Bảng Tự kiểm duyệt Cuối kỳ — Topic 14 Final Checklist (`T10`)

> **Phạm vi đối chiếu:** Đề tài gốc **Topic 14 (§14 bậc Cử nhân, §16 Deliverables, §17 Final Checklist 12 mục)** và **Proposal** của nhóm 3 thành viên (Track A — Trần Gia Kiệt, Track C — Nguyễn Minh Thành, Track D — Nguyễn Công Tuấn).

---

## 1. Kiểm duyệt Đủ 12/12 Mục Final Checklist (Topic 14 §17)

| # | Tiêu chí §17 Final Checklist | Trạng thái | Bằng chứng xác minh trong Repository |
|:-:|---|:-:|---|
| **1** | *System assets, trust boundaries and cryptographic functions are explicitly identified.* | **ĐẠT** | [`docs/threat_model.md`](threat_model.md) (`A01–A25`, `TB0–TB7`, `L0–L8`), [`docs/threat_model_draft.md`](threat_model_draft.md), [`docs/experimental_design.md`](experimental_design.md) |
| **2** | *Brute force, generic ECDLP and implementation work-factor collapse are clearly distinguished.* | **ĐẠT** | Phân biệt $O(n)$ vs $O(\sqrt{n})$ vs $W_{\text{eff}}$ collapse tại [`docs/track_a_report.md`](track_a_report.md), [`docs/track_c_phase1.md`](track_c_phase1.md), [`validation/invalid_curve_theory.md`](../validation/invalid_curve_theory.md), [`docs/Final_Master_Report.md`](Final_Master_Report.md) |
| **3** | *Full-strength standard curves are not claimed broken based on toy/reduced experiments.* | **ĐẠT** | [`docs/negative_controls.md`](negative_controls.md), [`scripts/negative_control_test.ipynb`](../scripts/negative_control_test.ipynb), guardrail `assert not curve.uses_openssl` trong mã nguồn |
| **4** | *Unsafe-curve analysis includes group order, largest prime factor/cofactor and relevant structure.* | **ĐẠT** | [`data/D1_curves.csv`](../data/D1_curves.csv) (`53×29`), [`data/D1_smooth_curves.csv`](../data/D1_smooth_curves.csv), [`data/smooth_curve_analysis.csv`](../data/smooth_curve_analysis.csv) (ước lượng `4.82×–1,624.96×`; đo thật `D2`: `1.49×–46.97×` ops), [`validation/domain_checker.py`](../validation/domain_checker.py) |
| **5** | *Invalid-curve is separated from weak-curve selection; point/subgroup validation rules are justified per protocol.* | **ĐẠT** | [`docs/track_d_phase1.md`](track_d_phase1.md), [`validation/invalid_curve_theory.md`](../validation/invalid_curve_theory.md), [`docs/track_d_phase2.md`](track_d_phase2.md) (SP 800-56A Weierstrass vs RFC 7748 X25519) |
| **6** | *ECDSA nonce reuse/bias/partial leakage is analyzed mathematically and tied to a real system scenario.* | **ĐẠT** | [`signatures/nonce_theory.md`](../signatures/nonce_theory.md), [`docs/track_c_phase1.md`](track_c_phase1.md), [`docs/system_demo_jwt.md`](system_demo_jwt.md) (JWT ES256 giả mạo `admin` + key rotation) |
| **7** | *At least one CVE-based case is reproduced or modeled with correct affected/fixed versions and preconditions.* | **ĐẠT** | [`data/D7_cve_evidence.csv`](../data/D7_cve_evidence.csv) (`8` CVE xác minh, `6` mô hình hóa lab), [`cve-corpus/verify_cve_models.py`](../cve-corpus/verify_cve_models.py) (`CVE-2026-26007` đối chứng `.venv cryptography 50.0.2`), [`docs/cve_analysis.md`](cve_analysis.md) |
| **8** | *JWT/token/signature verification tests include strict algorithm/key/curve and canonical encoding checks where relevant.* | **ĐẠT** | [`data/D5_verifier_matrix.csv`](../data/D5_verifier_matrix.csv) (`39` dòng = `13` lớp token × `3` verifier, `13/13` policy match ở `v1_patched` & `ref_cryptography`) |
| **9** | *All experiments have a vulnerable baseline, controlled evidence, mitigation and identical re-test.* | **ĐẠT** | Track C (`jwt-es256` + `100k` RFC 6979), Track D (`ecdh-api` `DEMO64` + `D4`), TB5 Storage (`plaintext -> protected` trong `D6`) |
| **10** | *CPU cycles/query/signature/trace counts are reported where meaningful; performance data is reproducible.* | **ĐẠT** | [`docs/metrics_report.md`](metrics_report.md), [`data/D2_ecdlp_benchmarks.csv`](../data/D2_ecdlp_benchmarks.csv) (`225/225` có `cpu_cycles`), [`data/D2_track_a_regression_summary.csv`](../data/D2_track_a_regression_summary.csv), [`data/D6_timing.csv`](../data/D6_timing.csv), [`scripts/reproduce_all.py`](../scripts/reproduce_all.py) |
| **11** | *No production private key, credential, public blockchain exploit or unauthorized target is used.* | **ĐẠT** | Loopback-only guardrails, `LAB-` key prefix, kiểm tra tự động `0` secret trong `D1–D7`, [`docs/ETHICS_DISCLOSURE.md`](ETHICS_DISCLOSURE.md) |
| **12** | *Undergraduate/graduate scope requirements are met and residual assumptions are documented.* | **ĐẠT** | Vượt chuẩn Cử nhân §14 (`4` track thực tế, `2` system demo, `8` CVE xác minh), [`docs/residual_risk.md`](residual_risk.md), [`docs/Final_Master_Report.md`](Final_Master_Report.md) |

---

## 2. Kiểm duyệt Phạm vi Cử nhân (§14) & Sản phẩm Bàn giao (§16)

| Yêu cầu (§14 / §16) | Ngưỡng bắt buộc (Cử nhân) | Thực tế đạt được | Trạng thái |
|---|---|---|:-:|
| **Toán học ECC & ECDLP** | Exhaustive, BSGS/Rho, Pohlig–Hellman cơ bản | Exhaustive, BSGS, Rho (gồm `64-bit` overnight & `66-bit` limit), Pohlig–Hellman (ước lượng `4.82×–1,624.96×`, đo thật `D2`: `1.49×–46.97×` ops), hồi quy OLS `exact_ln_subgroup_n` | **ĐẠT (vượt mức)** |
| **Số Track triển khai** | Tối thiểu `3` track | Đủ **Track A + Track B (smooth) + Track C + Track D** + ma trận verifier `D5` (Track G) + TB5 | **ĐẠT (vượt mức)** |
| **System Contexts** | Tối thiểu `1` ngữ cảnh | **2 hệ thống demo hoàn chỉnh**: `system-demos/jwt-es256/` (kèm Rich CLI) & `system-demos/ecdh-api/` (`DEMO64` + AES-256-GCM) | **ĐẠT (vượt mức)** |
| **Phân tích CVE** | Tối thiểu `4` ECC CVE đúng affected/fixed | **8 CVE ECC đã xác minh** (`D7`), `4` mô phỏng trực tiếp + `2` đối chiếu cơ chế + `2` lý thuyết, kiểm chứng `cryptography >= 46.0.5` | **ĐẠT (vượt mức)** |
| **Datasets & Reproducibility** | `D1–D7` không lộ secret + script tái lập + note đạo đức | Đủ `D1–D7` chuẩn schema `v1.3.1`, `27` PNG charts (`15` biểu đồ nhúng trong báo cáo), `19/19` notebooks (`0` lỗi, `0` cell chưa chạy), `reproduce_all.py` (`11/11 PASS`), `Dockerfile`, `ETHICS_DISCLOSURE.md` | **ĐẠT** |
| **Báo cáo & Trình bày** | Final report, Runbook, Demo script, PDF & Slides | `docs/Final_Master_Report.md`, `report/report.tex`, `docs/Final_Report_ECC.pdf` (`38` trang, `3,695,908` B), `report/slides_ecc_cryptanalysis.pdf` (`31` trang, `2,142,352` B), `RUNBOOK.md`, `demo_script.md` (Demo 1 & 2) | **ĐẠT** |
