# Cấu hình môi trường Python cho dự án

Hướng dẫn này tạo môi trường ảo `.venv` tại thư mục gốc dự án `ECC-Cryptanalysis/` (thư mục chứa `curves/`, `signatures/`, `system-demos/` và `requirements.txt`). Python yêu cầu phiên bản **3.11 trở lên**. Các gói trong `requirements.txt` gồm thư viện ECC/crypto, các gói notebook và công cụ đo bộ nhớ.

## Windows (Command Prompt / cmd.exe)

Mở **Command Prompt** tại thư mục dự án. Nếu đang ở thư mục cha, đi vào thư mục dự án:

```cmd
cd /d ECC-Cryptanalysis
```

Tạo và kích hoạt môi trường, sau đó cài dependency:

```cmd
py -3.11 -m venv .venv
.venv\Scripts\activate.bat
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Ubuntu

Mở terminal tại thư mục dự án (nếu đang ở thư mục cha, chạy `cd ECC-Cryptanalysis`). Cài hỗ trợ venv nếu máy chưa có, rồi tạo môi trường:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Nếu bản Python mặc định thấp hơn 3.11, cài Python 3.11+ và gói venv tương ứng (ví dụ `python3.11-venv`), rồi thay `python3` trong lệnh tạo môi trường thành `python3.11`.

## Đăng ký `.venv` làm kernel notebook

Khi `.venv` đã kích hoạt và đã cài `requirements.txt`, đăng ký kernel:

```bash
python -m ipykernel install --user --name ecc-cryptanalysis --display-name "Python (.venv - ECC-Cryptanalysis)"
```

Lệnh trên dùng được trong Command Prompt và Ubuntu. Mở JupyterLab bằng Python của môi trường ảo:

```bash
python -m jupyter lab
```

Chọn kernel **Python (.venv - ECC-Cryptanalysis)** nếu Jupyter chưa tự chọn. Notebook `system-demos/jwt-es256/recover_key.ipynb` đã khai báo kernel này. Với notebook khác, chọn kernel này qua menu **Kernel → Change Kernel** một lần; Jupyter sẽ lưu lựa chọn cho notebook đó.

Để các đường dẫn tương đối của demo JWT trỏ đúng đến corpus, khởi chạy Jupyter từ thư mục demo:

```bash
cd system-demos/jwt-es256
python -m jupyter lab
```

Mở `get_tokens.ipynb` để lấy token từ server lab đang chạy, hoặc mở `recover_key.ipynb` để đọc `collected_tokens.json` đã lưu. Khi chạy cell trong `get_tokens.ipynb`, server phải được chạy riêng trong terminal thứ hai:

```bash
python app.py --port 8001
```

Nếu dùng lệnh server ở phía trên, chạy từ thư mục `system-demos/jwt-es256` như hướng dẫn.

## Kiểm tra và tắt môi trường

Trong notebook, chạy cell sau để xác nhận kernel đang dùng Python ở `.venv`:

```python
import sys
print(sys.executable)
```

Đường dẫn được in ra phải chứa `.venv`. Khi xong, quay lại terminal và chạy `deactivate`. Có thể bỏ đăng ký kernel khi không cần nữa bằng `python -m jupyter kernelspec uninstall ecc-cryptanalysis` (sau đó xác nhận trong prompt).
