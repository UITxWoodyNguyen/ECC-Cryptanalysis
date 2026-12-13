# RUNBOOK — Hướng dẫn Thiết lập Môi trường, Tái lập Thực nghiệm & Vận hành Demo

> **Tài liệu liên quan:** [`venv-config.md`](../venv-config.md) · [`README.md`](../README.md) · [`docs/demo_script.md`](demo_script.md) · [`docs/ETHICS_DISCLOSURE.md`](ETHICS_DISCLOSURE.md)

---

## 1. Yêu cầu Hệ thống & Cài đặt Môi trường

- **Hệ điều hành:** Windows 10/11 (PowerShell 5.1) hoặc Linux/WSL2 / Docker.
- **Python:** Python `>= 3.11` (đã kiểm chứng trên `.venv` Python `3.14.7`, OpenSSL `4.0.3`, `cryptography 50.0.2`).
- **Tạo `.venv` và đăng ký Jupyter kernel `ecc-cryptanalysis`:** Xem hướng dẫn từng bước cho Windows & Ubuntu tại [`venv-config.md`](../venv-config.md).

```powershell
# Kiểm tra / cài đặt toàn bộ dependency trong .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
```

Hoặc dựng container cô lập từ [`Dockerfile`](../Dockerfile):

```bash
docker build -t ecc-cryptanalysis .
docker run --rm -p 8888:8888 ecc-cryptanalysis
```

---

## 2. Chạy Quy trình Tái lập & Kiểm chứng Tự động (`reproduce_all.py`)

Pipeline chuẩn gồm **11 bước** kiểm tra toàn bộ module Track A/C/D, ma trận `D5`, kho bằng chứng CVE `D7`, mô hình hóa CVE, hồi quy OLS Track A và audit schema `D1–D7` (`0` khóa bí mật trên đĩa):

```powershell
# Chạy kiểm chứng nhanh (~25-30s, dùng lại dữ liệu 100k + TB5 đã ghi ở D6):
.\.venv\Scripts\python.exe scripts\reproduce_all.py --skip-100k

# Chạy đầy đủ cả bước ký 100,000 chữ ký RFC 6979 trên P-256 + kiểm chứng TB5:
.\.venv\Scripts\python.exe scripts\reproduce_all.py
```

Trên Linux / macOS / WSL2:
```bash
bash scripts/reproduce_all.sh --skip-100k
```

### Các lệnh tái tạo riêng từng thành phần
- **Sinh lại `D7_cve_evidence.csv` & kiểm chứng ánh xạ CVE:**
  ```powershell
  .\.venv\Scripts\python.exe cve-corpus\build_d7_corpus.py
  .\.venv\Scripts\python.exe cve-corpus\verify_cve_models.py
  ```
- **Tính lại bảng hồi quy OLS Track A (`D2_track_a_regression_summary.csv`):**
  ```powershell
  .\.venv\Scripts\python.exe scripts\compute_track_a_regression.py
  ```
- **Xuất lại toàn bộ biểu đồ inline & 10 PNG mới vào `docs/charts/`:**
  ```powershell
  .\.venv\Scripts\python.exe -m jupyter nbconvert --to notebook --execute --inplace --ExecutePreprocessor.kernel_name=ecc-cryptanalysis scripts\plot_all_charts.ipynb
  ```

---

## 3. Vận hành 2 System Demos (Mô hình 2 Tiến trình, Loopback-Only)

> **Ranh giới an toàn:** Mọi server demo chỉ bind trên `127.0.0.1` / `localhost` (riêng CLI Demo 1 chỉ cho phép LAN lab khi truyền tường minh `--allow-lan` kèm IP riêng tư), sử dụng khóa lab dùng một lần.

### 3.1 System Demo 1 — JWT ES256 (Track C)

| Pha | Terminal 1 (Server) | Terminal 2 (Client / Attack / Retest) |
|---|---|---|
| **Baseline lỗi (`:8001`)** | `cd system-demos\jwt-es256` ; `..\..\.venv\Scripts\python.exe app.py --host 127.0.0.1 --port 8001` | `cd system-demos\jwt-es256` ; `..\..\.venv\Scripts\python.exe CLI-demo\cli.py attack --url http://127.0.0.1:8001` |
| **Bản vá (`:8002`)** | Dừng `app.py` (`Ctrl+C`), chạy: `..\..\.venv\Scripts\python.exe CLI-demo\cli.py serve patched --host 127.0.0.1 --port 8002` | `..\..\.venv\Scripts\python.exe CLI-demo\cli.py retest --url http://127.0.0.1:8002` |
| **Hoặc bằng Notebooks** | Server giữ nguyên như trên | Mở JupyterLab (kernel `ecc-cryptanalysis`) chạy tuần tự: `get_tokens.ipynb` → `recover_key.ipynb` → `forge_admin.ipynb` → `test_retest.ipynb` |

### 3.2 System Demo 2 — ECDH API `DEMO64` (Track D)

| Pha | Terminal 1 (Server) | Terminal 2 (JupyterLab — kernel `ecc-cryptanalysis`) |
|---|---|---|
| **Baseline lỗi (`:8003`)** | `cd system-demos\ecdh-api` ; `..\..\.venv\Scripts\python.exe app.py --host 127.0.0.1 --port 8003` | Chạy tuần tự: `attack_client.ipynb` → `recover_server_key.ipynb` → `decrypt_session.ipynb` |
| **Bản vá (`:8004`)** | Dừng `app.py` (`Ctrl+C`), chạy: `..\..\.venv\Scripts\python.exe patched_app.py --host 127.0.0.1 --port 8004` | Chạy `test_retest.ipynb` (xác nhận `10/10` invalid point nhận HTTP `400`, `bits_leaked = 0.0`, khóa cũ nhận `403`) |

---

## 4. Vệ sinh Môi trường sau Thực nghiệm

1. Nhấn `Ctrl+C` dừng toàn bộ server `app.py` / `patched_app.py`.
2. Gỡ bỏ rule firewall tạm nếu đã mở khi trình diễn LAN lab (`CLI-demo/README.md`).
3. Dọn artifact tạm trong `system-demos/jwt-es256/CLI-demo/artifacts/` và keystore tạm nếu không dùng kiểm tra chéo; tuyệt đối không commit khóa lab hoặc secret thật lên Git.
