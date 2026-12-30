# Lecture 10 — Secure Group Multicast & ABAC Policy Simulator

---

## (A) Thông tin trường, học phần và sinh viên

| Mục | Thông tin |
| :--- | :--- |
| **Trường / Đơn vị** | Khoa Công nghệ Thông tin 2, Học viện Công nghệ Bưu chính Viễn thông - Phân viện Thành phố Hồ Chí Minh (PTITHCM) |
| **Học phần** | **INT1405 — Hệ thống Phân tán** (*Distributed Systems*) |
| **Giảng viên** | Lê Hà Thanh (`lehathanh@ptithcm.edu.vn`) |
| **Mã sinh viên** | **N23DCCN150** |
| **Họ và tên** | **Nguyễn Quốc Dương** |
| **Email trường cung cấp** | `n23dccn150@student.ptithcm.edu.vn` |
| **GitHub** | `duongnqq` (email trường khai báo tại mục này theo quy định nộp bài) |
| **Học kỳ** | Học kỳ 1, Năm học 2026–2027 |

---

## (B) Mô tả bài tập, cài đặt, thực thi và minh chứng

### 1. Thông tin mô tả bài tập (nguyên văn theo đề bài đã giao)

- **Chương / Bài giảng:** **Lecture 10 — Security Mechanisms, Management, and Practice** (`lect10_security_mechanisms.pdf`, Slides 36–40; Tanenbaum & van Steen, 2nd Edition, Chapter 9 & 12 extensions)

| Hạng mục | Nội dung đề bài |
| :--- | :--- |
| **Lecture** | Lecture 10 |
| **Lab Title** | **Secure Group Multicast & ABAC Policy Simulator** |
| **Language / Stack** | Python, Java, or Go (Sockets + AES-GCM) — *Bài làm sử dụng Python 3 (TCP Sockets + `cryptography` AES-256-GCM + Flask Dashboard)* |
| **Description** | **Key Controller managing LKH binary tree across 8 multicast clients (O(log N) Join/Leave), AES-256-GCM, and ABAC engine.** |
| **Deliverables** | Key Server & client code, forward/backward secrecy verification trace, design report. |
| **Total Weight / Score** | 100.0% / 10 điểm |

**Tiêu chí chấm điểm (Grading Rubric — Slide 40):**
- **LKH Binary Tree & Rekeying Logic (35%):** Implements `O(log N)` Join (Forward Secrecy) and Leave (Backward Secrecy) rekeying.
- **AES Multicast Encryption & Decryption (30%):** Encrypts multicast payloads using AES-256-GCM with active root group key.
- **ABAC Policy Engine Evaluation (25%):** Enforces Subject, Action, and Time attributes before dispatching messages.
- **Code Structure & Design Report (10%):** Clean socket/tree implementation and verification checklist report.

**Yêu cầu hệ thống & kiến trúc bắt buộc (Slides 36–38):**
1. **Key System Requirements (Slide 36):**
   - Implement LKH Binary Key Tree for dynamic group rekeying (`Join`/`Leave`).
   - Encrypt multicast payloads using `AES-256-GCM` with root group key (`K_0`).
   - Implement ABAC Policy Engine verifying `Subject`, `Action`, and `Time` attributes.
   - Log console traces showing `O(log N)` rekey message exchanges.
2. **Server & Client Architecture (Slide 37):**
   - Key Server process hosts LKH Binary Tree in memory (`d = 2, N = 8, h = log2(8) = 3`), tracks Member IDs, Leaf Positions, and Node KEKs, and exposes Socket API for Member Join, Leave, and Multicast Message Dispatch.
   - Group Client process connects via TCP socket, stores local key array (Leaf Key + Path KEKs + Root Group Key = `h + 1 = 4` keys), listens for multicast rekey messages, and updates local key holdings dynamically.
3. **LKH Rekey Message Format & ABAC Rule (Slide 38):**
   - Header: `MSG_TYPE (JOIN/LEAVE)`, `REKEY_NODE_ID`.
   - Payload: Encrypted array of `{Node_ID, New_KEK}` blocks encrypted under old keys (`JOIN`: `h = 3` blocks) or child keys (`LEAVE`: `d * h = 2 * 3 = 6` blocks).
   - ABAC Policy Rule: `ALLOW IF Client.Role == 'Publisher' AND Time >= 08:00 AND Time <= 18:00` (DENY otherwise).

**Mẫu Console Trace Log & Verification Checklist (Slide 39):**
```text
[KEY_SERVER] LKH Binary Tree Initialized (N=8 Members, Height h=3).
[CLIENT_3] Joining Group... LKH Rekey Sent: 3 Encrypted Blocks.
[KEY_SERVER] Multicast Dispatch: AES-256 Payload Encrypted under Root Key K_0.
[CLIENT_7] Leaving Group... Executing Backward Secrecy Rekey.
[KEY_SERVER] Generated 6 Rekey Blocks (d*h = 2*3). Revoked Client_7.
[CLIENT_1] Received Rekey Msg -> Updated Path Keys to Root Key K_0_New.
[ABAC_ENGINE] Policy Evaluation PASSED -> Multicast Delivered.
```
- **Verification Checklist:**
  - Verify departing members cannot decrypt new multicast messages (*Backward Secrecy*).
  - Verify new joining members cannot decrypt past recorded messages (*Forward Secrecy*).

---

### 2. Cấu trúc thư mục repository

```text
INT1405-Lab10-Secure-Group-Multicast-ABAC/
├── crypto_utils.py              # Mã hóa & giải mã AEAD AES-256-GCM (IV 12B, Tag 16B)
├── lkh_tree.py                  # Cây khóa nhị phân LKH (d=2, N=8, h=3) & Dynamic Rekeying
├── abac_engine.py               # Bộ máy đánh giá chính sách ABAC (Subject, Action, Time)
├── server.py                    # Tiến trình Key Server (TCP Socket Server, LKH Controller)
├── client.py                    # Tiến trình Group Client (TCP Socket, giữ h+1 = 4 khóa)
├── simulation.py                # Kịch bản mô phỏng end-to-end qua TCP & Verification Checklist
├── test_lab10.py                # Bộ kiểm thử tự động 9 test cases (pytest)
├── requirements.txt             # Thư viện cần cài đặt (cryptography, Flask, flask-cors, pytest)
├── REPORT.md                    # Báo cáo thiết kế kỹ thuật, phân tích an toàn & Rubric
├── README.md                    # Thông tin (A)/(B), hướng dẫn cài đặt, chạy và ảnh minh chứng
├── .gitignore
├── dashboard/                   # Web Dashboard trực quan hóa thời gian thực (Flask + SVG)
│   ├── app.py
│   ├── templates/
│   │   └── index.html
│   └── static/
│       ├── css/style.css
│       └── js/dashboard.js
├── trace_logs/
│   ├── simulation_trace.log     # Trace log chạy simulation.py (khớp Slide 39)
│   └── pytest_trace.log         # Kết quả chạy pytest (9 passed)
└── screenshots/
    ├── 01_simulation_trace_part1.png   # Kết quả simulation.py (phần 1: LKH init, STEP 0–4)
    ├── 02_simulation_trace_part2.png   # Kết quả simulation.py (phần 2: Verification Checklist 4/4)
    ├── 03_multi_terminal_sockets.png   # Chạy tách 3 cửa sổ terminal qua TCP Socket
    └── 04_pytest_results.png           # Kết quả kiểm thử pytest (9 passed in 0.49s)
```

> Báo cáo thiết kế chi tiết cây LKH, giao thức mật mã AES-256-GCM, quy tắc ABAC và đánh giá theo thang điểm xem tại [`REPORT.md`](REPORT.md).

---

### 3. Hướng dẫn cài đặt và thực thi chương trình

#### 3.1. Yêu cầu môi trường & Cài đặt
- **Python 3.10+** (đã kiểm thử trên **Python 3.14.0**, Windows 10/11).
- Cài đặt các thư viện phụ thuộc:

```bash
git clone https://github.com/duongnqq/INT1405-Lab10-Secure-Group-Multicast-ABAC.git
cd INT1405-Lab10-Secure-Group-Multicast-ABAC
python -m pip install -r requirements.txt
```

#### 3.2. Cách thực thi (chạy) chương trình

**Cách 1 — Chạy mô phỏng end-to-end qua TCP Socket (khuyên dùng):**
```bash
python simulation.py
```
Khởi chạy `KeyServer` (`127.0.0.1:9876`) và 8 tiến trình logic `GroupClient` giao tiếp qua TCP socket:
- Ghi nhận 1 thông điệp lịch sử trước khi `CLIENT_3` gia nhập.
- `CLIENT_3` JOIN (`3` khối Rekey — Forward Secrecy).
- `CLIENT_1` (`Publisher`, `10:30`) gửi bản tin AES-256-GCM dưới khóa gốc `K_0`.
- `CLIENT_7` LEAVE (`6` khối Rekey `d*h = 2*3` — Backward Secrecy).
- `CLIENT_1` (`Publisher`, `14:15`) gửi bản tin AES-256-GCM dưới khóa gốc `K_0_New`.
- Chạy đầy đủ 4 mục kiểm chứng: Backward Secrecy, Forward Secrecy, ABAC Role Denial (`CLIENT_2` Subscriber), ABAC Time Denial (`CLIENT_1` @ `22:30`).

**Cách 2 — Chạy bộ kiểm thử tự động (9 test cases):**
```bash
pytest -v test_lab10.py
```

**Cách 3 — Chạy thủ công tách nhiều cửa sổ Terminal qua TCP Socket:**
- **Terminal 1 (Key Server):**
  ```bash
  python server.py --port 9999
  ```
- **Terminal 2 (`CLIENT_1` — Publisher):**
  ```bash
  python client.py --id CLIENT_1 --role Publisher --port 9999
  ```
- **Terminal 3 (`CLIENT_3` — Dynamic JOIN):**
  ```bash
  python client.py --id CLIENT_3 --role Subscriber --action join --port 9999
  ```
- **Terminal 4 (`CLIENT_7` — thành viên rời nhóm sau đó):**
  ```bash
  python client.py --id CLIENT_7 --role Subscriber --port 9999
  ```
  *(Có thể dùng thêm lệnh gửi bản tin / kiểm thử ABAC: `python client.py --id CLIENT_2 --role Subscriber --action publish --time 10:30 --payload "Test" --port 9999` hoặc `python client.py --id CLIENT_1 --role Publisher --action publish --time 22:30 --payload "Late" --port 9999`.)*

**Cách 4 — Khởi chạy Web Dashboard trực quan (tùy chọn bổ sung):**
```bash
python dashboard/app.py
```
Mở trình duyệt tại: `http://127.0.0.1:5000` để quan sát sơ đồ cây LKH 15 nút (SVG), bấm thử `Join CLIENT_3` (3 blocks), `Revoke CLIENT_7` (6 blocks), kiểm tra ABAC ALLOW/DENY + ma trận giải mã 8 thành viên, và chạy `Run Automated Verification Suite`.

---

### 4. Kết quả Trace Log mẫu

Trích từ [`trace_logs/simulation_trace.log`](trace_logs/simulation_trace.log):

```text
[KEY_SERVER] LKH Binary Tree Initialized (N=8 Members, Height h=3).
[KEY_SERVER] TCP Socket Server listening on 127.0.0.1:9876
[SETUP] Connected 7 initial members over TCP (each holds h+1 = 4 path keys; CLIENT_3 slot reserved for dynamic JOIN).

--- STEP 0: HISTORICAL MULTICAST RECORDED (BEFORE CLIENT_3 JOINS) ---
[ABAC_ENGINE] Policy Evaluation PASSED -> Multicast Delivered.
[KEY_SERVER] Multicast Dispatch: AES-256 Payload Encrypted under Root Key K_0.
  -> Historical packet recorded (Nonce=8a394f337488bcdfa464989f, CT_len=82B).

--- STEP 1: CLIENT_3 JOINS THE GROUP (FORWARD SECRECY) ---
[CLIENT_3] Joining Group... LKH Rekey Sent: 3 Encrypted Blocks.
[CLIENT_1] Received Rekey Msg -> Updated Path Keys to Root Key K_0_New.
...

--- STEP 2: MULTICAST DISPATCH UNDER ROOT KEY K_0 ---
[ABAC_ENGINE] Policy Evaluation PASSED -> Multicast Delivered.
[KEY_SERVER] Multicast Dispatch: AES-256 Payload Encrypted under Root Key K_0.

--- STEP 3: CLIENT_7 LEAVES THE GROUP (BACKWARD SECRECY) ---
[CLIENT_7] Leaving Group... Executing Backward Secrecy Rekey.
[KEY_SERVER] Generated 6 Rekey Blocks (d*h = 2*3). Revoked CLIENT_7.
[CLIENT_1] Received Rekey Msg -> Updated Path Keys to Root Key K_0_New.
...

--- STEP 4: MULTICAST DISPATCH UNDER NEW ROOT KEY K_0_NEW ---
[ABAC_ENGINE] Policy Evaluation PASSED -> Multicast Delivered.
[KEY_SERVER] Multicast Dispatch: AES-256 Payload Encrypted under Root Key K_0.

================================================================================
                     VERIFICATION CHECKLIST (SLIDE 39)
================================================================================
[CHECKLIST ITEM 1] Departing member cannot decrypt new multicast (Backward Secrecy)
  -> RESULT: PASSED! CLIENT_7 decryption FAILED (InvalidTag / stale K_0).
     All 7 remaining active members decrypted K_0_New payload successfully.

[CHECKLIST ITEM 2] New joining member cannot decrypt past messages (Forward Secrecy)
  -> RESULT: PASSED! CLIENT_3 decryption FAILED (InvalidTag / no historical K_0).
     CLIENT_3 received only freshly rotated path keys upon joining.

[CHECKLIST ITEM 3] ABAC Policy Enforcement: Role Violation (Subscriber -> PUBLISH)
[ABAC_ENGINE] Policy Evaluation DENIED -> Role violation: Client 'CLIENT_2' has role 'Subscriber', but 'Publisher' is required.
  -> RESULT: PASSED! Key Server ABAC correctly DENIED access over TCP.

[CHECKLIST ITEM 4] ABAC Policy Enforcement: Time Violation (Publisher @ 22:30)
[ABAC_ENGINE] Policy Evaluation DENIED -> Time boundary violation: Request time 22:30 is outside working hours (08:00 - 18:00).
  -> RESULT: PASSED! Key Server ABAC correctly DENIED access over TCP.
```

Kết quả `pytest` lưu tại [`trace_logs/pytest_trace.log`](trace_logs/pytest_trace.log): **`9 passed in 0.62s`**.

---

### 5. Ảnh chụp màn hình minh chứng

#### 5.1. Chạy mô phỏng end-to-end (`python simulation.py`) — Phần 1: Khởi tạo LKH, JOIN (3 blocks) & LEAVE (6 blocks)
Minh chứng cây LKH (`N=8, h=3`), TCP Socket Server (`127.0.0.1:9876`), ghi nhận gói tin lịch sử trước khi `CLIENT_3` gia nhập (`Nonce=ae8e51b0266c668a35cfb833, CT_len=82B`), `CLIENT_3` JOIN phát `3` khối Rekey, `CLIENT_7` LEAVE phát `6` khối Rekey (`d*h = 2*3`), và các đợt phát sóng AES-256-GCM:

![Chạy mô phỏng simulation.py - phần 1](screenshots/01_simulation_trace_part1.png)

#### 5.2. Chạy mô phỏng end-to-end (`python simulation.py`) — Phần 2: Verification Checklist (Slide 39) & ABAC Enforcement
Minh chứng đầy đủ **4/4** mục kiểm tra **PASSED (100%)**: Backward Secrecy (`CLIENT_7` báo `InvalidTag`, 7 thành viên còn lại giải mã thành công), Forward Secrecy (`CLIENT_3` báo `InvalidTag` với tin nhắn lịch sử), ABAC chặn vai trò `Subscriber` (`CLIENT_2`), và ABAC chặn ngoài giờ hành chính (`CLIENT_1` lúc `22:30`):

![Chạy mô phỏng simulation.py - phần 2](screenshots/02_simulation_trace_part2.png)

#### 5.3. Chạy tách riêng 3 cửa sổ terminal qua TCP Socket (`server.py` & `client.py`)
Minh chứng mô hình Client–Server thực tế trên 3 tiến trình độc lập qua cổng TCP `9999`:
- **Terminal trái (`CLIENT_1`, Publisher):** được cấp 4 khóa `[8, 4, 2, 1]` (khóa gốc ban đầu `6932a3...26fb59`), sau khi `CLIENT_3` gia nhập đã tự động nhận Rekey và cập nhật lên khóa gốc mới (`Updated Path Keys to Root Key K_0_New.`).
- **Terminal giữa (`CLIENT_3`, dynamic JOIN):** được cấp 4 khóa `[10, 5, 2, 1]` với khóa gốc mới (`84f94f...f6b8e5`).
- **Terminal phải (`Key Server`):** khởi tạo cây LKH `N=8, h=3` và lắng nghe tại `127.0.0.1:9999`.

![Chạy tách 3 cửa sổ terminal qua TCP Socket](screenshots/03_multi_terminal_sockets.png)

#### 5.4. Kết quả bộ kiểm thử tự động (`pytest -v test_lab10.py`)
Toàn bộ **9/9** test cases kiểm thử AES-256-GCM, cấu trúc cây LKH, Forward Secrecy (`JOIN`), Backward Secrecy (`LEAVE`), xoay khóa lá khi rejoin, quy tắc ABAC (biên `08:00`, `18:00`, ngoài giờ, sai vai trò, sai hành động) và API Dashboard đều **PASSED** (`0.49s`):

![Kết quả kiểm thử pytest](screenshots/04_pytest_results.png)

> *Ghi chú: Đề bài Lecture 10 (Slides 36–40) chỉ yêu cầu mã nguồn TCP Socket, Console Trace Log, Verification Checklist và báo cáo thiết kế (không bắt buộc giao diện Dashboard). Thư mục `dashboard/` là phần mở rộng minh họa trực quan bổ sung.*
