# Demo JWT ES256 bằng CLI trên một hoặc ba máy

Thư mục này cung cấp giao diện dòng lệnh Python dùng thư viện **Rich** để chạy lại các bước trong notebook của `system-demos/jwt-es256/`:

1. Thu thập hai JWT từ server lab dễ tổn thương.
2. Phát hiện `r` trùng, khôi phục khóa lab `d`, rồi xác minh `d·G = Q`.
3. Ký JWT có `role=admin` và truy cập endpoint lab.
4. Chạy retest trên server đã vá: không còn `r` trùng, không khôi phục được khóa, JWT cũ bị từ chối.

> **Chỉ dùng trong lab với khóa disposable.** Demo một máy bind vào `127.0.0.1`, không cần mở cổng mạng. Demo ba máy chỉ dùng trên LAN lab riêng; CLI chặn URL đích công khai.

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

## Chạy demo trên ba máy trong LAN lab

Trong cấu hình này, PC 1 chạy server dễ tổn thương, PC 2 chạy CLI client xuyên suốt cả hai pha, PC 3 chạy server đã vá. Cả ba máy cần cùng một bản dự án, Python 3.11+ và `.venv` đã cài dependency như phần Yêu cầu. Giữ thư mục `CLI-demo/artifacts/` trên PC 2 giữa hai pha; không cần chép token sang server.

| Máy | Vai trò | Cổng TCP |
| --- | --- | --- |
| PC 1 | Server dễ tổn thương | 8001 |
| PC 2 | Thu thập token, khôi phục/forge, rồi retest | Kết nối tới PC 1 và PC 3 |
| PC 3 | Server đã vá, dùng khóa mới | 8002 |

### 1. Lấy địa chỉ LAN và chuẩn bị firewall

Trên PC 1 và PC 3, lấy địa chỉ IPv4 riêng trong LAN bằng `ipconfig` (Windows) hoặc `hostname -I` (Ubuntu). Ví dụ bên dưới dùng PC 1 là `192.168.1.21`, PC 3 là `192.168.1.23`; thay bằng địa chỉ thật của bạn.

Chỉ mở TCP 8001 trên PC 1 và TCP 8002 trên PC 3 cho máy trong mạng lab. Trên Windows CMD chạy với quyền Administrator:

```cmd
netsh advfirewall firewall add rule name="ECC JWT Lab 8001" dir=in action=allow protocol=TCP localport=8001 remoteip=LocalSubnet
```

Chạy tương tự trên PC 3 với `localport=8002` và tên rule khác. Trên Ubuntu với UFW, thay `192.168.1.0/24` bằng CIDR thật của LAN:

```bash
sudo ufw allow from 192.168.1.0/24 to any port 8001 proto tcp
```

Trên PC 3 dùng port `8002`. Sau buổi demo, xóa rule trên Windows CMD:

```cmd
netsh advfirewall firewall delete rule name="ECC JWT Lab 8001"
netsh advfirewall firewall delete rule name="ECC JWT Lab 8002"
```

Trên Ubuntu, thay CIDR nếu cần rồi xóa rule tương ứng:

```bash
sudo ufw delete allow from 192.168.1.0/24 to any port 8001 proto tcp
sudo ufw delete allow from 192.168.1.0/24 to any port 8002 proto tcp
```

### 2. PC 1: khởi chạy server dễ tổn thương

Từ thư mục `system-demos/jwt-es256`, kích hoạt `.venv` rồi chạy:

```text
python CLI-demo/cli.py serve vulnerable --host 0.0.0.0 --allow-lan --port 8001
```

Để server hoạt động. `0.0.0.0` cho phép nhận kết nối qua LAN; `--allow-lan` là cờ xác nhận rõ ràng cho chế độ này.

### 3. PC 2: chạy pha vulnerable

Từ thư mục `system-demos/jwt-es256` trên PC 2, kích hoạt `.venv` và thay địa chỉ bằng IP riêng của PC 1:

```text
python CLI-demo/cli.py attack --url http://192.168.1.21:8001
```

Kết quả mong đợi là HTTP 200 và `ADMIN_ACCESS_GRANTED`. PC 2 lưu corpus, JWT admin cũ và evidence trong `CLI-demo/artifacts/`.

### 4. PC 3: khởi chạy server đã vá

Trên PC 3, từ cùng thư mục demo, kích hoạt `.venv` và chạy:

```text
python CLI-demo/cli.py serve patched --host 0.0.0.0 --allow-lan --port 8002
```

Server vá khởi tạo khóa mới và không công bố `kid` cũ trong JWKS. Có thể để server PC 1 và PC 3 chạy đồng thời.

### 5. PC 2: chạy retest lên PC 3

Trên chính PC 2 đã chạy lệnh `attack`, chạy:

```text
python CLI-demo/cli.py retest --url http://192.168.1.23:8002
```

Kết quả mong đợi: `r` mới không trùng, recovery thất bại, JWT admin cũ nhận HTTP **401**, JWT user mới nhận HTTP **403**. Báo cáo retest được ghi vào `CLI-demo/artifacts/retest_evidence.json` trên PC 2.

### 6. Dừng dịch vụ

Nhấn **Ctrl+C** trên PC 1 và PC 3. Gỡ các firewall rule tạm và xóa `CLI-demo/artifacts/` trên PC 2 khi không cần giữ bằng chứng lab.

## Sự cố thường gặp

- **Connection refused/timeout:** kiểm tra server đang chạy đúng cổng; dùng `127.0.0.1` cho demo một máy hoặc IP riêng của server cho demo ba máy, đồng thời kiểm tra firewall.
- **Không thấy `r` trùng ở bước attack:** đảm bảo Terminal 1 chạy `vulnerable`, không phải `patched`.
- **Retest báo thiếu token cũ:** chạy xong `attack` trước và không xóa `CLI-demo/artifacts/legacy_admin.jwt`.
- **Không thấy Rich hoặc lỗi import:** kích hoạt `.venv`, sau đó cài lại `python -m pip install -r CLI-demo/requirements.txt` từ thư mục `system-demos/jwt-es256` (hoặc dùng đường dẫn đầy đủ ở phần cài đặt).
- **Port đang được sử dụng:** dừng tiến trình cũ hoặc chọn port khác; nếu đổi port, dùng cùng port trong lệnh server và URL client.
