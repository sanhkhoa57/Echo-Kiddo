# EC - Echo Kiddo

> **"Công cụ đồng hành, không phải phần mềm theo dõi lén"**  
> *A Transparent Companion, Not Stalkerware*  
> Nền tảng: **Windows 10 / 11 (x64)** kết hợp máy chủ quản trị tập trung **FastAPI + SQLite WAL**.

---

## 1. Giới Thiệu Dự Án

**EC - Echo Kiddo** là giải pháp toàn diện giúp phụ huynh và trẻ em cùng đồng hành, thiết lập thói quen sử dụng máy tính cân bằng, lành mạnh và an toàn:
- **Minh bạch theo thiết kế (No Stealth Mode)**: Khay hệ thống `EC Tray` luôn hiển thị thời gian còn lại. Nếu khay hệ thống không hiển thị được sau 3 lần thử, `EC Service` tự động chuyển sang chế độ an toàn `UNPROTECTED_HALT` để không bao giờ hoạt động như phần mềm theo dõi lén.
- **Tối thiểu hóa dữ liệu (Lược đồ sự kiện 7 trường F3)**: Chỉ lưu đúng 7 trường nghiệp vụ (`ts, device_id, child_id, type, subject, duration_sec, policy_id`). Trường `subject` chỉ lưu tên file thực thi hoặc tên miền cấp hai eTLD+1 (từ chối hoàn toàn đường dẫn URL chi tiết).
- **Tuyệt đối không chụp màn hình / không DOM extension**: Tôn trọng quyền riêng tư của trẻ theo **Nghị định 13/2023/NĐ-CP** và **Luật Trẻ em 2016**.
- **An toàn hệ thống (Snapshot & Clean Rollback)**: Toàn bộ can thiệp mạng (`127.0.0.1:53`) và Registry trình duyệt (`DnsOverHttpsMode=off`) đều chụp Snapshot vào `agent.db` và được hoàn trả sạch 100% khi dừng hoặc gỡ cài đặt.

---

## 2. Cấu Trúc Mã Nguồn

Tuân thủ nghiêm ngặt Mục 2 của `docs/technical-specification.md`:

```text
./
├── agent/                       # EC Agent trên Windows 10/11 x64
│   ├── cleanup/                 # Công cụ khôi phục sạch 100% (ogk_cleanup.py)
│   ├── core/                    # Bộ đếm giờ, App Controller, Event Buffer, SQLite
│   ├── dns/                     # DNS Proxy Server (UDP/TCP), Domain Engine, Suffix Trie
│   ├── ipc/                     # Named Pipe (\\.\pipe\OGKServicePipe), IpcEnvelope
│   ├── platform/                # Network Guard (netsh), Browser Policy (DoH), Bypass Detector
│   ├── service/                 # Windows Service (LocalSystem), SessionAgentLauncher (WTS)
│   ├── sync/                    # Server Client (HTTPS Cert Pinning, WebSocket Command Hub)
│   └── ui/                      # Khay hệ thống pystray + Tkinter UI
├── server/                      # EC Server (FastAPI + SQLite WAL)
│   ├── auth/                    # Argon2id, JWT, Anti-IDOR, CSRF Token
│   ├── models/                  # SQLAlchemy 2.0 ORM (10 bảng CSDL)
│   ├── migrations/              # Alembic (0001–0004) + alembic.ini
│   ├── routers/                 # REST API v1 (Auth, Enroll, Policy, Events, Commands, Reports, Audit)
│   ├── schemas/                 # Pydantic v2 schemas với validator eTLD+1 nghiêm ngặt
│   ├── seeds/                   # Danh mục 235 tên miền an toàn mẫu (domain_catalog.json)
│   └── services/                # Policy Signer (HMAC), Realtime WebSocket Command Hub
├── dashboard/                   # Web Dashboard (Jinja2 + HTML/CSS + Vanilla JS, responsive mobile)
│   └── templates/               # Giao diện Phụ huynh, "Hôm nay em đã dùng gì", Audit Trail
├── demo/                        # Kịch bản Demo & Seeder dữ liệu mẫu (seed_demo.py)
├── docs/                        # Tài liệu đặc tả: Kiến trúc, Chức năng, Kỹ thuật, Privacy, Threat Model
└── tests/                       # Kiểm thử tự động (unit và tích hợp đầu-cuối)
```

---

## 3. Hướng Dẫn Cài Đặt Hoàn Chỉnh Trong $\le 15$ Phút

### 3.1. Yêu Cầu Môi Trường
- **Hệ điều hành**: Windows 10 hoặc Windows 11 (64-bit).
- **Ngôn ngữ**: Python 3.11+ x64.
- **Quyền**: Administrator (khi đăng ký Windows Service hoặc cấu hình card mạng).

### 3.2. Cài Đặt Môi Trường Ảo & Thư Viện (3 phút)
Mở PowerShell (Run as Administrator):

```powershell
# 1. Điều hướng vào thư mục gốc của dự án
cd <duong-dan-thu-muc-du-an>

# 2. Tạo và kích hoạt môi trường ảo Python
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Nâng cấp pip và cài đặt toàn bộ thư viện
pip install --upgrade pip
pip install -r server/requirements.txt
pip install -r agent/requirements.txt
```

### 3.3. Khởi Tạo Dữ Liệu Mẫu Demo (1 phút)
Chạy script seeder để tự động tạo tài khoản Phụ huynh, hồ sơ Bé Minh, thiết bị Windows 11, ma trận lịch tuần 7x48 và khoảng 100 sự kiện hoạt động trong 7 ngày gần nhất (chạy lại script sẽ tự làm mới dữ liệu cũ hơn 12 giờ):

```powershell
python demo/seed_demo.py
```

*Thông tin đăng nhập demo:*
- **URL Dashboard**: `http://127.0.0.1:8000/login`
- **Email**: `parent@ogk.local`
- **Mật khẩu**: `AdminPassword123!`

### 3.3b. Migration CSDL (Alembic)
Tạo/nâng cấp schema chính thức của server (chạy từ thư mục gốc dự án):

```powershell
$env:PYTHONPATH = "."
alembic -c server/alembic.ini upgrade head     # tạo/nâng cấp bảng
alembic -c server/alembic.ini downgrade base   # hoàn tác (chỉ dùng khi thử nghiệm)
```

Khi đổi model, dùng `alembic -c server/alembic.ini revision --autogenerate -m "mô tả"`. Server tự tạo bảng khi khởi động để chạy demo. Khi nâng cấp database đã được bản cũ tự tạo, `upgrade head` kiểm tra schema hiện có trước khi ghi revision và bổ sung các bảng còn thiếu. Nếu schema khác dự kiến, lệnh dừng để có thể kiểm tra dữ liệu trước khi tiếp tục.

### 3.4. Khởi Chạy Nhanh Cho Phòng Lab & Đánh Giá (All-in-One Lab Hub)
Để thiết lập chứng chỉ bảo mật TLS tự ký (Self-Signed Cert với SAN `localhost`, `127.0.0.1`, LAN IP), trích xuất SHA-256 Fingerprint phục vụ Certificate Pinning và khởi chạy nhanh mọi dịch vụ:

```powershell
# Cách 1: Sử dụng PowerShell Launcher
.\scripts\run_dev.ps1 setup       # Sinh chứng chỉ TLS + nạp CSDL mẫu
.\scripts\run_dev.ps1 server      # Khởi động Server qua HTTPS trên 0.0.0.0:8000
.\scripts\run_dev.ps1 agent       # Khởi động Agent có Certificate Pinning
.\scripts\run_dev.ps1 tray        # Khởi động Tray UI hiển thị trực quan
.\scripts\run_dev.ps1 all         # Tự động setup + chạy toàn bộ kiểm thử + benchmark M4

# Cách 2: Sử dụng Python trực tiếp
python scripts/setup_lab.py
```

---

## 4. Vận Hành Hệ Thống

### 4.1. Khởi Động Máy Chủ EC Server (Terminal 1)
```powershell
.\.venv\Scripts\Activate.ps1
uvicorn server.main:app --host 127.0.0.1 --port 8000 --reload
```
Truy cập trình duyệt:
- Bảng điều khiển phụ huynh: `http://127.0.0.1:8000/dashboard`
- Màn hình minh bạch của trẻ ("Hôm nay em đã dùng gì"): `http://127.0.0.1:8000/child-view`. Phụ huynh bấm **"Giao máy cho con xem"** để chuyển trình duyệt sang vai trò `child-view` (chỉ đọc báo cáo và nhật ký của đúng một bé; phiên phụ huynh bị đăng xuất).
- Nhật ký kiểm toán minh bạch (Audit Trail): `http://127.0.0.1:8000/audit/view`
- Tài liệu tương tác API Swagger: `http://127.0.0.1:8000/docs`

### 4.2. Khởi Động EC Agent (Terminal 2)
```powershell
.\.venv\Scripts\Activate.ps1
python agent/service/win_service.py run
```
*Hoặc khởi chạy riêng lẻ giao diện Khay hệ thống:*
```powershell
python agent/ui/tray_app.py
```

### 4.3. Bộ Cài Windows `EchoKiddoSetup.exe`
```powershell
.\scripts\build_exe.ps1     # -> release\EchoKiddoSetup.exe
```
- Build 2 giai đoạn: ứng dụng được cài là bản **onedir** (`EchoKiddo.exe` + `_internal\`), nên agent và Khay khởi động khoảng 0,5 giây thay vì khoảng 2,8 giây giải nén mỗi lần như bản one-file. `EchoKiddoSetup.exe` là bản one-file có manifest `requireAdministrator`: Windows hỏi UAC một lần, trình cài không phải giải nén rồi tự khởi động lại.
- Trình cài có ô **Thư mục cài đặt** và nút **Duyệt…** (mặc định `C:\Program Files\EchoKiddo`). Trình cài từ chối ổ mạng, gốc ổ đĩa, thư mục trong hồ sơ người dùng, Temp, ProgramData, liên kết symlink/junction và thư mục đang chứa tệp khác. Thư mục cài được đặt ACL chỉ cho SYSTEM và Administrators ghi, trước khi chép tệp; nếu áp ACL cho thư mục hoặc tệp con thất bại, trình cài dừng trước khi đăng ký tác vụ hay khởi chạy agent và xóa thư mục staging tạm.
- Có thanh tiến trình và danh sách 7 bước: kiểm tra, ghép đôi, dừng bản cũ, sao chép, đăng ký tự khởi động, khởi chạy, kết nối Dashboard. Trình cài chỉ báo xong khi agent xác nhận biểu tượng Khay đã hiện và heartbeat đầu tiên tới được Dashboard (thông điệp IPC chỉ-đọc `GET_AGENT_HEALTH`).
- Khi máy khởi động lại mà máy chủ chưa kết nối được, agent tiếp tục từ mốc giờ tin cậy gần nhất. Khoảng thời gian tắt máy chưa xác minh được nên chưa tính vào ngưỡng 7 ngày offline. Khi kết nối lại, agent dùng giờ máy chủ để cập nhật lịch và hạn mức.
- Đường dẫn đã chọn được ghi vào mục **Apps & features** (minh bạch, không ẩn). Tác vụ `EchoKiddoAgent`, lối tắt trên Public Desktop/Start Menu và lệnh gỡ đều dùng đúng đường dẫn đó. Trình cài cũng từ chối thư mục mà thư mục cha cho tài khoản thường quyền xoá hoặc đổi tên (ví dụ `C:\msys64\EchoKiddo`), vì khi đó trẻ có thể tráo `EchoKiddo.exe`.
- Tác vụ `EchoKiddoAgent` chạy dưới **LocalSystem** (Session 0), kích hoạt khi khởi động máy và khi đăng nhập, như dịch vụ trong thiết kế. Nhờ vậy tài khoản Standard User riêng của trẻ cũng được bảo vệ, và agent mở Khay vào phiên đang dùng qua `WTSQueryUserToken`/`CreateProcessAsUser`. Tác vụ không bị dừng sau 72 giờ (mặc định của `schtasks`), tự chạy lại khi lỗi và chạy ở mức ưu tiên bình thường. Named pipe IPC có DACL riêng: người dùng tương tác được đọc và ghi, nhưng không được tạo instance giả của pipe.
- Gỡ cài đặt xoá tác vụ trước rồi mới dừng agent, để agent không tự bật lại sau khi DNS đã được trả. Nếu khôi phục DNS hoặc trình duyệt thất bại, `agent.db` (bản snapshot gốc duy nhất), lối tắt Cài đặt & Kết nối và thư mục cài được giữ lại để chạy lại.
- **Mã PIN phụ huynh:** đặt ở Dashboard → tab **Thiết bị** → **Mã PIN phụ huynh** (4 đến 32 ký tự). Máy chủ và máy của con chỉ lưu bản băm Argon2id. Máy của con nhận mã trong vòng 60 giây. Mã này cần để thoát Khay ("Thoát (cần bố mẹ)"), để gỡ cài đặt (nút **Gỡ cài đặt** trong trình cài, cửa sổ **Cài đặt & Kết nối**, Apps & features), và để mở khóa tạm 15 phút khi mất mạng. Nhập sai 5 lần thì khóa 1 phút. Khi gỡ, sự kiện gỡ cài đặt được gửi lên Dashboard trước khi agent dừng. Máy chưa nhận PIN (chưa ghép đôi hoặc bố mẹ chưa đặt) chỉ hỏi xác nhận, để vẫn gỡ được.
- Log của bản build: agent ghi vào `%ProgramData%\OGK\logs\agent.log` (chỉ SYSTEM và Administrators đọc được), Khay ghi vào `%LOCALAPPDATA%\EchoKiddo\tray.log`. Log chỉ có mức INFO: tên exe và trạng thái kết nối, không có tên miền trẻ truy cập.
- **Mở lại cửa sổ Cài đặt & Kết nối sau khi cài:** (1) menu chuột phải biểu tượng Khay → **Cài đặt & kết nối (cần bố mẹ)** (Windows hỏi UAC); (2) lối tắt **Echo Kiddo - Cài đặt & Kết nối** ngoài Desktop và trong Start Menu → Echo Kiddo; (3) Apps & features → Echo Kiddo → **Modify** (lệnh `EchoKiddo.exe setup`). Cửa sổ có thẻ trạng thái làm mới mỗi 2,5 giây: đã kết nối / đang chạy nhưng offline / agent chưa chạy / chưa ghép đôi / bố mẹ đã gỡ thiết bị, kèm tên máy chủ, 6 ký tự cuối của mã thiết bị và lần đồng bộ gần nhất (không hiện token, khoá chính sách hay bản băm PIN). Nút **Lưu & kết nối lại** ghép đôi bằng mã mới mà không chép lại tệp: ghép trong lúc agent cũ còn chạy (cần DNS của nó), dừng agent cũ, ghi lại toàn bộ danh tính mới rồi khởi động agent. Ghép đôi lại máy đã ghép cần mã PIN phụ huynh (lệnh `enroll` cũng cần `--pin`); đổi sang server khác bắt buộc có mã ghép đôi mới, để token cũ không bao giờ bị gửi tới server lạ. Trẻ xem được trạng thái không cần quyền quản trị qua mục **Trạng thái kết nối** trên Khay. Hủy ghép đôi do bố mẹ làm trên Dashboard (gỡ thiết bị): agent nhận 403 và thả mọi giới hạn.
- **Chỉ một biểu tượng Khay:** chỉ agent mới mở Khay; Khay giữ mutex `Local\EchoKiddoTray` và agent giữ mutex `Global\EchoKiddoAgent`. Khi cài lại hoặc gỡ, trình cài dừng agent trước, rồi báo Khay tự đóng qua sự kiện `Local\EchoKiddoTrayQuit` để icon được gỡ đúng cách, không còn icon "ma" bên cạnh icon mới.

### 4.4. Gỡ Cài Đặt & Khôi Phục Sạch 100% (Clean Rollback)
Để hoàn trả lại cấu hình mạng và Registry của hệ thống 100% nguyên vẹn như ban đầu:
```powershell
python agent/cleanup/ogk_cleanup.py --pin 1234
```
*(Hoặc dùng tham số `--force` trong kịch bản kiểm thử tự động).*

---

## 5. Chạy Kiểm Thử & Đo Lường Hiệu Năng (M4)

### 5.1. Chạy Toàn Bộ Test Suite
```powershell
pytest -v
```
Bộ kiểm thử bao gồm:
- **Unit Tests**: Mã hóa Argon2id, chống IDOR, xác thực chữ ký HMAC-SHA256, kiểm tra ma trận 7x48, đồng hồ đơn điệu `time.monotonic()`, phát hiện chỉnh lùi giờ, Suffix Trie $O(k)$, cache DNS TTL.
- **6 Kịch bản Tích hợp End-to-End**:
  1. Quy trình Ghép đôi thiết bị (Nghị định 13/2023).
  2. Lệnh khẩn tức thời qua WebSocket (`LOCK_NOW`, `UNLOCK`, `ADD_TIME_15M`).
  3. Hết hạn mức, cửa sổ ân hạn 60 giây và xin thêm giờ.
  4. Lọc DNS, cưỡng chế SafeSearch và chống đổi DNS thủ công.
  5. Xóa sạch dữ liệu của trẻ và khôi phục hệ thống sạch 100%.
  6. Phụ huynh bấm **Gỡ thiết bị**: Agent nhận 403, bỏ ghép đôi, gỡ khóa và trả DNS/trình duyệt về như cũ, kể cả sau khi khởi động lại.

### 5.2. Đo Lường Hiệu Năng M4 (>= 30 Mẫu Liên Tục)
```powershell
python tests/benchmark_m4.py
```
Kết quả đo lường tự động lưu tại `docs/benchmark_m4_results.md` (số liệu thay đổi theo máy, xem file để có số mới nhất):
- CPU và RAM lúc rảnh và lúc cao điểm.
- Độ trễ DNS p50/p95 **không có Agent** (UDP thẳng tới 1.1.1.1) so với **có Agent** (qua DNS Proxy: cache miss, cache hit, sinkhole), đo trên mạng thật. Đặt `OGK_BENCH_OFFLINE=1` nếu máy không có Internet.
- Độ trễ đầu-cuối Dashboard → Server → WebSocket → Agent cho chính sách mới (ngưỡng 60 s) và lệnh khẩn `LOCK_NOW` (ngưỡng 5 s).

Sau khi chạy benchmark, sinh lại tài liệu nộp bài:
```powershell
python scripts/gen_baocao_mang.py   # docs/BaoCaoKyThuatMang.pdf (bảng M4 đọc từ benchmark_m4_results.md)
python scripts/gen_baocao.py        # docs/BaoCao.docx (mở bằng Word, chuột phải vào mục lục > Update Field)
```

### 5.3. Ghim Chứng Chỉ & Mã Hóa Dữ Liệu Agent
- `scripts/setup_lab.py` in ra `OGK_PINNED_CERT_FINGERPRINT`. Đặt biến này trước khi chạy Agent; Agent từ chối kết nối HTTPS/WSS nếu chứng chỉ máy chủ không khớp.
- Token và khóa HMAC trong `agent.db` được mã hóa AES-256-GCM. Khóa lấy từ `OGK_AGENT_DATA_KEY` (base64 của 32 byte) hoặc tự sinh lần đầu trong `agent.key` bọc bằng DPAPI.

---

## 6. Tài Liệu Kèm Theo
- [Chính sách & Minh bạch Quyền Riêng tư](docs/PRIVACY.md) (kèm phiên bản dành riêng cho trẻ em).
- [Mô hình Mối đe dọa STRIDE](docs/THREATMODEL.md) (phân tích chi tiết 8 mối đe dọa trọng tâm).
- [Báo cáo Hiệu năng M4](docs/benchmark_m4_results.md).
- [Tuyên bố Sử dụng Trợ lý AI](docs/AI_USAGE.md).
