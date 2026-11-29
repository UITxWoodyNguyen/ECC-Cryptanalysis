# ECC Cryptanalysis: Work Factor và lỗi triển khai

Dự án môn **NT219 – Mật mã học** nghiên cứu khoảng cách giữa độ an toàn toán học của mật mã đường cong elliptic (ECC) và độ an toàn của cách triển khai. Một đường cong P-256 có thể có work factor generic khoảng 128 bit, nhưng lỗi ở tham số, nonce, kiểm tra điểm hoặc lưu trữ khóa có thể làm mất an toàn hệ thống mà không cần phá đường cong.

Đề tài kết hợp thực nghiệm trên nhóm/toy curve với hai kịch bản hệ thống: ký JWT bằng ECDSA ES256 và trao đổi khóa bằng ECDH. Chi tiết thiết kế nằm trong [docs/experimental_design.md](docs/experimental_design.md); README này mô tả cấu trúc và cách chạy của mã nguồn hiện có.

## Mục tiêu nghiên cứu

- Đo work factor của các thuật toán giải ECDLP tổng quát và đánh giá tác động của bậc nhóm có cấu trúc yếu.
- Minh họa và khắc phục khôi phục khóa ECDSA khi nonce `k` bị tái sử dụng, gồm demo JWT ES256.
- Nghiên cứu lỗi invalid-curve/small-subgroup khi dịch vụ ECDH thiếu kiểm tra điểm công khai.
- Tách biệt an toàn của thuật toán, giao thức và lưu trữ khóa; kiểm tra tác động của biện pháp bảo vệ khóa.
- Dùng đường cong chuẩn làm đối chứng âm để phân biệt lỗi triển khai với lỗi của đường cong.
- Ghi lại thí nghiệm bằng seed, schema và bước tự xác minh để hỗ trợ tái lập.

## Các track

| Track | Nội dung | Thành phần trong repository |
| --- | --- | --- |
| **A — ECDLP và tham số** | Exhaustive search, BSGS, Pollard rho, Pohlig–Hellman và phân tích đường cong toy | `curves/`, notebook Track A, corpus D1/D2 và biểu đồ trong `docs/charts/` |
| **C — ECDSA nonce reuse** | Phát hiện chữ ký trùng `r`, khôi phục khóa, tác động lên JWT ES256; đối chiếu signer RFC 6979 và key storage | `signatures/`, `system-demos/jwt-es256/`, D3/D6 và notebook demo |
| **D — ECDH validation** | Invalid-curve/small-subgroup, point validation và khôi phục bằng CRT | Có thư mục và một số mô-đun validation; một số tệp demo/D4 hiện còn rỗng, xem trạng thái bên dưới |

Các thí nghiệm theo chuỗi: **baseline dễ tổn thương → thu bằng chứng → mitigation → retest giống kịch bản ban đầu**. Đây là nguyên tắc thiết kế của dự án, không phải giả định rằng mọi track đã hoàn thiện.

## Cấu trúc thư mục

```text
curves/                  Số học ECC, toy-curve generator, ECDLP algorithms và notebook
signatures/              ECDSA signer, nonce strategies, detector, recovery, key storage
validation/              Kiểm tra domain/điểm và công cụ liên quan đến CRT
system-demos/
  jwt-es256/             Server vulnerable/patched, notebook và CLI demo JWT
  ecdh-api/              Vị trí dự kiến cho demo ECDH
data/                    Corpus D1–D6, schema và kết quả CSV
scripts/                 Sinh dữ liệu, đo đạc và hỗ trợ phân tích
docs/                    Thiết kế, lý thuyết, báo cáo và biểu đồ
requirements.txt         Dependency Python của dự án
venv-config.md           Hướng dẫn `.venv` và Jupyter kernel cho Windows/Ubuntu
```

## Bắt đầu

Yêu cầu Python **3.11 trở lên**. Tạo `.venv`, cài dependency và đăng ký kernel notebook theo [venv-config.md](venv-config.md). Từ thư mục gốc dự án:

```text
python -m pip install -r requirements.txt
```

Sau khi kích hoạt `.venv`, mở JupyterLab:

```text
python -m jupyter lab
```

Trong notebook, chọn kernel **Python (.venv - ECC-Cryptanalysis)**. Hướng dẫn chi tiết tạo/kích hoạt môi trường trên Windows CMD và Ubuntu có trong [venv-config.md](venv-config.md).

## Chạy demo JWT ES256

Đường dẫn nhanh nhất là [CLI-demo](system-demos/jwt-es256/CLI-demo/README.md). CLI dùng Rich và chạy toàn bộ chuỗi trên một máy qua loopback `127.0.0.1`.

Từ thư mục gốc, mở hai terminal. Kích hoạt `.venv` trong cả hai.

**Terminal 1 — server dễ tổn thương:**

```text
cd system-demos/jwt-es256
python app.py --host 127.0.0.1 --port 8001
```

**Terminal 2 — thu thập token, khôi phục khóa, ký JWT admin và truy cập endpoint lab:**

```text
cd system-demos/jwt-es256
python CLI-demo/cli.py attack --url http://127.0.0.1:8001
```

Sau khi hoàn tất, dừng server bằng **Ctrl+C** ở Terminal 1 rồi chạy bản vá:

```text
python CLI-demo/cli.py serve patched --host 127.0.0.1 --port 8002
```

Trong Terminal 2, chạy retest:

```text
python CLI-demo/cli.py retest --url http://127.0.0.1:8002
```

Kết quả kỳ vọng: JWT admin ký bằng khóa cũ bị từ chối (HTTP 401), bộ khôi phục không tìm được khóa từ chữ ký mới, và JWT `role=user` không được vào endpoint admin (HTTP 403). Artifact lab nằm trong `system-demos/jwt-es256/CLI-demo/artifacts/` và được Git bỏ qua.

Có thể chạy từng phần bằng notebook trong `system-demos/jwt-es256/`: `get_tokens.ipynb` → `recover_key.ipynb` → `forge_admin.ipynb` → `test_retest.ipynb`. Xem hướng dẫn chạy notebook trong [CLI demo README](system-demos/jwt-es256/CLI-demo/README.md) và cấu hình kernel ở [venv-config.md](venv-config.md).

> Demo cố ý mô phỏng signer có lỗi và chỉ dành cho môi trường lab do nhóm kiểm soát, với khóa disposable. Không dùng khóa production, không gửi request tới hệ thống bên ngoài và không chạy trên public chain.

## Dữ liệu và tái lập

- [data/schema_definition.json](data/schema_definition.json) mô tả schema dữ liệu.
- `data/D1_*.csv` chứa corpus đường cong/toy-curve; `D2_ecdlp_benchmarks.csv` chứa kết quả benchmark ECDLP.
- `data/D3_signatures.csv` chứa corpus chữ ký; `data/D6_timing.csv` chứa số liệu timing hiện có.
- Notebook và script sinh dữ liệu/đo đạc nằm trong `curves/`, `signatures/` và `scripts/`.
- Dùng cùng seed và tham số để tái lập kết quả; kiểm tra khóa khôi phục bằng `d·G == Q` khi bài toán áp dụng.

Kết quả thời gian phụ thuộc phần cứng và môi trường. Với toy curve, các phép đo dùng để so sánh xu hướng/thuật toán; không ngoại suy một lần chạy thành bằng chứng phá được đường cong chuẩn.

## Trạng thái hiện tại

README phản ánh snapshot mã nguồn hiện có, không chỉ danh sách đầu ra trong proposal. Track A và demo JWT Track C có mã nguồn, notebook và dữ liệu. Các phần ECDH Track D chưa hoàn chỉnh trong snapshot này: các tệp dưới `system-demos/ecdh-api/` và nhiều tệp validation liên quan đang rỗng; `data/D4_validation.csv`, `Dockerfile`, một số script báo cáo/negative-control và một số báo cáo tổng hợp cũng còn rỗng. Vì vậy chưa nên xem Track D, pipeline Docker hay toàn bộ checklist proposal là hoàn tất.

## Tham khảo trong repository

- Thiết kế thực nghiệm: [docs/experimental_design.md](docs/experimental_design.md)
- Ghi chú toán học: [curves/math_notes.md](curves/math_notes.md)
- Lý thuyết nonce reuse: [signatures/nonce_theory.md](signatures/nonce_theory.md)
- Báo cáo tổng hợp (nếu đã được điền): `docs/Final_Master_Report.md`
