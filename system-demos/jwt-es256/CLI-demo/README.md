# Demo JWT ES256 bằng CLI trên một máy

Thư mục này cung cấp giao diện dòng lệnh Python dùng thư viện **Rich** để chạy lại các bước trong notebook của `system-demos/jwt-es256/`:

1. Thu thập hai JWT từ server lab dễ tổn thương.
2. Phát hiện `r` trùng, khôi phục khóa lab `d`, rồi xác minh `d·G = Q`.
3. Ký JWT có `role=admin` và truy cập endpoint lab.
4. Chạy retest trên server đã vá: không còn `r` trùng, không khôi phục được khóa, JWT cũ bị từ chối.

> **Chỉ dùng trong lab cục bộ với khóa disposable.** Hướng dẫn này bind server vào `127.0.0.1`; không cần mở cổng mạng hay firewall. CLI cũng chặn URL đích công khai.

## Yêu cầu

- Python 3.11 trở lên.
- Dự án đã có `.venv` theo [`../../../venv-config.md`](../../../venv-config.md).
- Cài dependency của CLI, gồm Rich, từ thư mục gốc `ECC-Cryptanalysis/`.

### Windows Command Prompt (CMD)

```cmd
cd /d C:\path\to\ECC-Cryptanalysis
chcp 65001
.venv\Scripts\activate.bat
python -m pip install -r system-demos\jwt-es256\CLI-demo\requirements.txt
cd system-demos\jwt-es256
```

Thay `C:\path\to\ECC-Cryptanalysis` bằng đường dẫn thật của dự án.

### Ubuntu

```bash
cd /path/to/ECC-Cryptanalysis
source .venv/bin/activate
python -m pip install -r system-demos/jwt-es256/CLI-demo/requirements.txt
cd system-demos/jwt-es256
```

## Chạy demo lần lượt

Mở **hai cửa sổ terminal trên cùng máy**. Terminal 1 sẽ giữ server chạy; Terminal 2 chạy các lệnh client. Trong Terminal 2, kích hoạt cùng `.venv` và vào thư mục demo.

Windows CMD:

```cmd
cd /d C:\path\to\ECC-Cryptanalysis
chcp 65001
.venv\Scripts\activate.bat
cd system-demos\jwt-es256
```

Ubuntu:

```bash
cd /path/to/ECC-Cryptanalysis
source .venv/bin/activate
cd system-demos/jwt-es256
```

Artifact được lưu tại `CLI-demo/artifacts/` để Terminal 2 dùng lại khi retest.

### Bước 1: chạy server dễ tổn thương

Trong **Terminal 1**, từ thư mục `system-demos/jwt-es256`:

```text
python CLI-demo/cli.py serve vulnerable --host 127.0.0.1 --port 8001
```

Trên Windows CMD có thể dùng dấu `\`:

```cmd
python CLI-demo\cli.py serve vulnerable --host 127.0.0.1 --port 8001
```

Để terminal này mở trong suốt bước tấn công mô phỏng.

### Bước 2: thu thập JWT, khôi phục khóa và truy cập admin

Trong **Terminal 2**, vào cùng thư mục `system-demos/jwt-es256`, kích hoạt `.venv` nếu chưa kích hoạt, rồi chạy:

```text
python CLI-demo/cli.py attack --url http://127.0.0.1:8001
```

Kết quả mong đợi là HTTP **200** và `ADMIN_ACCESS_GRANTED`. CLI tạo các tệp cục bộ:

- `CLI-demo/artifacts/collected_tokens.json`: hai JWT lab và thông tin khóa công khai.
- `CLI-demo/artifacts/legacy_admin.jwt`: JWT admin ngắn hạn dùng trong retest.
- `CLI-demo/artifacts/attack_evidence.json`: kết quả tấn công, không chứa khóa riêng `d`.

### Bước 3: dừng server dễ tổn thương, khởi chạy server đã vá

Quay lại **Terminal 1**, nhấn **Ctrl+C** để dừng server cũ. Sau đó chạy:

```text
python CLI-demo/cli.py serve patched --host 127.0.0.1 --port 8002
```

Server vá khởi tạo khóa mới và chỉ công bố khóa mới trong JWKS, mô phỏng rotation/thu hồi khóa cũ theo C6–C7 trong `docs/experimental_design.md`. Để server tiếp tục chạy.

### Bước 4: retest trên hệ thống đã vá

Trong **Terminal 2**, chạy:

```text
python CLI-demo/cli.py retest --url http://127.0.0.1:8002
```

CLI dùng lại JWT admin cũ đã lưu ở bước 2. Kết quả mong đợi:

| Kiểm tra | Kết quả |
| --- | --- |
| `r` của hai JWT mới | Không trùng |
| Khôi phục khóa từ hai chữ ký mới | Thất bại như dự kiến |
| JWT admin ký bằng khóa cũ | Bị từ chối, HTTP **401** |
| JWT user mới gọi endpoint admin | Bị chặn theo quyền, HTTP **403** |

Báo cáo retest được lưu tại `CLI-demo/artifacts/retest_evidence.json`.

### Bước 5: dừng server và dọn dữ liệu lab

Nhấn **Ctrl+C** trong Terminal 1. Khi không cần giữ bằng chứng nữa, xóa thư mục `CLI-demo/artifacts/`; thư mục này chứa token lab và được Git bỏ qua.

## Sự cố thường gặp

- **Connection refused/timeout:** kiểm tra server đang chạy đúng cổng và URL dùng `127.0.0.1`.
- **Không thấy `r` trùng ở bước attack:** đảm bảo Terminal 1 chạy `vulnerable`, không phải `patched`.
- **Retest báo thiếu token cũ:** chạy xong `attack` trước và không xóa `CLI-demo/artifacts/legacy_admin.jwt`.
- **Không thấy Rich hoặc lỗi import:** kích hoạt `.venv`, sau đó cài lại `python -m pip install -r CLI-demo/requirements.txt` từ thư mục `system-demos/jwt-es256` (hoặc dùng đường dẫn đầy đủ ở phần cài đặt).
- **Port đang được sử dụng:** dừng tiến trình cũ hoặc chọn port khác; nếu đổi port, dùng cùng port trong lệnh server và URL client.
