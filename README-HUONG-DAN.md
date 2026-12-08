# SignBoot 12.4.3 — Hướng dẫn

## v12.4.3 xoa 7 file cu sot trong repo + sua test mdns cho dung may CI (08/12)
## v12.4.2 them nut Sao chep log trong web (08/12)
## v12.4.1 sua loi CI: tu cai cryptography truoc khi selftest (08/12)
## v12.4 sửa cổng Pair-Verify không thấy + kẹt màn hình nhập PIN (12:16–12:19, 08/12)

- **Lỗi chính — cổng 49152 không thấy ngay sau khi ghép nối xong:** máy thật ghép nối xong, tới bước xác nhận lại thì báo \"Không tìm thấy cổng RPPairing trên 10.7.0.1\" và cả lượt chạy thất bại. Nguyên nhân: iOS mở cổng nghe RPPairing chậm sau khi Pair-Setup xong, mà v12.3 gõ 49152 đúng 1 lần không thấy là quét ngay các cổng khác (không bao giờ gõ lại 49152) rồi thất bại sau 20 giây. Giờ sau khi ghép nối xong, luồng **chờ và gõ lại cổng 49152 mỗi 2 giây trong tối đa 60 giây** (có log tiến độ ra terminal + nhật ký web, không im lặng), chỉ khi hết 60 giây mới quét các cổng khác rồi mới báo lỗi rõ.
- **Bước 1 kiểm tra VPN nói dối:** trước đây bước 1 chỉ trả True/False chung — chỉ cổng lockdownd 62078 mở mà 49152 đóng thì bước 1 vẫn \"qua\", tới bước 3 mới chết. Giờ bước 1 báo rõ cổng nào mở (RPPairing 49152 / lockdownd 62078), và khi chỉ 62078 mở thì hiện cảnh báo cụ thể ngay từ đầu.
- **Kẹt màn hình nhập PIN (12:19):** user nhập xong 6 số mà màn hình PIN không nhúc nhích. Tìm ra 2 lỗi: (1) điện thoại có thể mở kết nối mới cho M3/M5 và bắt tay lại trước — trước đây tool diệt kết nối vì \"expected M1 after handshake\", điện thoại đợi M4 mãi. Giờ sau handshake chấp nhận cả M1, M3 và M5. (2) Chạy lại khi đã có file pairing thì tool vẫn quảng bá identity Pair-Setup mới — máy lại hiện mục Pair mới, user bấm vào nhập PIN cho một lượt ghép nối mà luồng chính không cần, luồng chính thất bại và thoát giữa chừng thì điện thoại kẹt ở màn hình PIN. Giờ đã có pairing thì không quảng bá Pair-Setup mới nữa, luồng đi thẳng tới chờ cổng + Pair-Verify. Đường M3→M4→M6 đã rà soát: M4 gửi ngay sau khi kiểm tra xong (không có ghi file/tạo khóa ở giữa), M6 gửi trước khi ghi file pairing.
- **Test mới:** cổng 49152 mở muộn 10 giây sau ghép nối — luồng chờ và tìm thấy; chỉ 62078 mở mà 49152 không mở — hiện cảnh báo cụ thể; chạy lại khi đã có file pairing — bỏ qua Pair-Setup (không PIN mới), đi thẳng Pair-Verify; M3/M5 sau handshake trên kết nối mới — xử lý đúng, không diệt kết nối.
- **Chưa test trên iPhone thật — Pair-Verify trở đi vẫn chỉ mock-proven.** Chạy thử: kiểm tra LocalDevVPN đang Connect, rồi chạy lại lệnh 1 dòng (không cần hủy ghép nối, không cần xóa thư mục, không cần nhập PIN mới — file pairing vẫn còn).

# SignBoot 12.3 — Hướng dẫn

## v12.3 sửa kẹt sau khi ghép nối xong (12:04, 08/12)

- **Lỗi chính — Pair-Setup xong mà luồng đứng im:** máy thật ghép nối xong lúc 12:03:11 ("pairing saved") nhưng tới 12:03:38 web vẫn hiện "Ghép nối iPhone (Pair-Setup)", không load gì nữa. Có 3 lỗi chồng nhau, đã sửa hết:
  - `set_paired()` đổi `step=3` nhưng KHÔNG đổi `step_title`, dòng quảng bá cũ cũng giữ nguyên — web mãi hiện tiêu đề Pair-Setup. Giờ `set_paired()` đổi luôn tiêu đề thành "Đã ghép nối — đang xác nhận lại…" và xóa dòng quảng bá cũ.
  - `_run_flow` chỉ nhảy bước 3 SAU KHI cả `_lockdown_once` (tìm cổng + Pair-Verify + TLS + CDTunnel) trả về. Giờ có callback `on_paired`: web nhảy bước 3 NGAY khi đã có pairing, trước khi tìm cổng.
  - `find_rppairing_port()` quét thầm lặng tới **90 giây** (16.383 cổng) mà không in một dòng nào nếu cổng 49152 đóng — đúng khoảng im lặng em thấy. Giờ quét tối đa 20 giây, log to từng giai đoạn (thử cổng 49152, đang quét đã thử N cổng, quét xong), và nếu 49152 im lặng hẳn (VPN có vấn đề) thì dừng ngay với hướng dẫn kiểm tra VPN thay vì quét vô ích.
- **Lỗi rõ thay vì treo:** timeout khi đọc RPPairing (30 giây) giờ thành lỗi tiếng Việt rõ ràng, không còn traceback thô; lỗi không tìm thấy cổng cũng nói rõ 3 điểm cần kiểm tra (LocalDevVPN, Wi-Fi, Chế độ nhà phát triển) và nhắc file pairing vẫn còn, không cần Pair lại.
- **Test mới (chạy qua TCP thật, không còn socketpair):** máy giả RPPairing trên 127.0.0.1:49152 trả lời knock + Pair-Verify M1–M3 — tìm cổng + Pair-Verify < 2 giây; M2 báo lỗi thì hiện lỗi rõ trong < 5 giây; quét không thấy máy thì hết trong hạn + có log bắt đầu/kết thúc; `on_paired` chạy trước `_lockdown_once`.
- **Chưa test trên iPhone thật — Pair-Verify trở đi vẫn chỉ mock-proven.** Chạy thử từ đầu: xóa `Documents/.signboot`, chạy lệnh 1 dòng, mở Cài đặt > Chế độ nhà phát triển và đợi mục Pair hiện (không cần bấm nút web trước), rồi bấm Pair — lần này sau khi ghép nối xong, web phải nhảy sang "Đã ghép nối — đang xác nhận lại…" trong 1–2 giây.

## v12.2 sửa hết lỗi để chạy lại từ đầu (10:16, 08/12)

- **Hết thời gian chờ thì tiếp tục, không chạy lại từ đầu:** chờ nhập liệu hết 15 phút (Apple ID, 2FA, P12, UDID, IPA) hoặc hết 5 phút chờ nút "Bắt đầu ghép nối" thì tool lưu `resume.json` (bước đang chạy + UDID + email, không lưu mật khẩu) rồi dừng — file pairing (`pairing.plist` + `rppairing.json`) KHÔNG mất. Chạy lại `signboot` là tiếp tục: có pairing rồi thì bỏ qua ghép nối, vào thẳng bước đang dở. Hết 5 phút chờ quyền Mạng cục bộ thì KHÔNG tự chạy tiếp — phải bấm nút rồi chạy lại.
- **Hủy được giữa chừng:** gõ `quit` trong cửa sổ a-Shell (hoặc API `/api/cancel`) để dừng luồng đang chạy; iOS dừng app giữa chừng thì log ghi rõ "iOS đã dừng app … giây" và lần chờ sau đó báo luôn là đường hầm/phiên có thể đã đứt.
- **Trang web khóa lại:** chỉ nghe `127.0.0.1`, mọi đường dẫn đều có key 128-bit của lần chạy (`http://127.0.0.1:18080/<key>/`), kiểm tra Host/Origin, gửi CSP; tab cũ mở bằng key cũ sẽ không vào được server mới — đóng tab cũ, mở URL mới terminal in ra. Đổi cổng (18080 bận) cũng báo to để biết tab cũ đã chết.
- **Nhật ký lưu file:** mọi log vào `siboot.log` trong thư mục signboot (xem 400 dòng cuối ở `/api/log`), log trong bộ nhớ giữ 400 dòng.
- **Ghép nối:** mã PIN sai 3 lần thì dừng cả lượt (chạy lại lấy identity mới); M5 giải mã lỗi thì bỏ phiên, PIN mới ở lần M1 tới; pairing lưu dạng `pairing.plist` chuẩn (kèm `peer_*`: tên/model/UDID máy, identifier lấy từ OPACK `accountID`).
- **PiP:** `play()` gọi ngay trong lần bấm nút (như siboot `startPip`), `keepPlaying` chỉ phát khi đang ở PiP theo `webkitPresentationMode` — trước đây PiP webkit không bao giờ phát vì `document.pictureInPictureElement` mãi null.

- **Máy không thấy mục Pair (lỗi chính):** v12.1 chỉ bắt đầu quảng bá mDNS SAU KHI bấm nút trên web — mở Cài đặt trước thì không có gì để Pair. v12.2 quảng bá NGAY TỪ LÚC MỞ TOOL (listener + quảng bá chạy nền trước cả khi bấm nút); nút chỉ để mở PiP + xác nhận quyền Mạng cục bộ.
- **Quảng bá viết lại theo siboot:** Wi-Fi lấy từ `ifconfig` (en0, loại utun/10.7.x), không còn đoán IP qua đường ra Internet; gói tin đúng dạng siboot (PTR + SRV + TXT + A, không thêm bản ghi thừa); 3 đường độc lập (unicast IP Wi-Fi, broadcast subnet, IPv6 link-local); trả lời cả câu hỏi PTR của máy; goodbye cho lần chạy trước; treo máy thì mở lại socket; lỗi nào cũng ghi to ra terminal + nhật ký web, không chết im.
- **install.sh từng SÓT sb_cert.py:** bản mới tải đủ 18 file; `--selftest` giờ kiểm tra danh sách file (install.sh phải khớp đúng signboot/*.py trừ mock) nên lỗi sót file sẽ bị bắt ngay lúc test, không đợi tới bước 6.
- **Pair-Verify sửa khóa chính:** khóa mã hóa kênh chính lấy từ shared secret X25519 (muối 64 byte 0), không lấy từ khóa mã hóa Pair-Verify nữa — không thì createListener không giải mã được.
- **GSA/Anisette/Portal viết lại theo siboot:** SRP đọc đúng salt/protocol/iterations, giải mã spd lấy token Xcode thật, anisette v3 đúng chuẩn, App ID dùng đúng bundle id, dùng lại key + chứng chỉ cũ thay vì đốt slot.
- Trang web không còn hiện số bước (chỉ đúng quy trình); trạng thái quảng bá hiện ở dòng thông tin máy chủ.
- **Chưa test trên iPhone thật — Pair-Verify trở đi vẫn chỉ mock-proven.** Chạy thử từ đầu: xóa `Documents/.signboot`, chạy lệnh 1 dòng, mở Cài đặt > Chế độ nhà phát triển và đợi mục Pair hiện (không cần bấm nút web trước), rồi bấm Pair.

## v12.1 sửa lỗi treo web (09:58, 08/12)

- **Nguyên nhân gốc:** `tick()` trong trang web chỉ hẹn lại khi fetch LỖI — fetch `/api/status` thành công 1 lần là poll dừng vĩnh viễn, trang kẹt ở "Đang chuẩn bị…" mãi. Đã sửa: hẹn lại ở cả đường thành công lẫn thất bại (như siboot `poll()`).
- **PiP không bao giờ mở:** v12.0 kiểm tra `readyState<2` rồi bỏ qua PiP, mà video chưa phát thì không bao giờ có frame. Đã sửa theo siboot `toPip`: xin PiP trước trên video đang tạm dừng (`webkitSetPresentationMode` trước, API chuẩn sau), rồi mới `play()` khi đã vào PiP; `keepPlaying` chỉ phát khi đang ở PiP.
- Trang không còn fetch cross-origin sang IP Wi-Fi (kích hoạt Mạng cục bộ bằng gói UDP từ Python trước khi mở trang, như siboot); bộ đếm khung PiP sửa để canvas vẽ lại 1 khung/giây lúc chờ.
- Server đã kiểm chứng không phải nguyên nhân: `/api/status` x10 đồng thời chậm nhất 0,33s, POST bắt đầu 0,055s trong lúc luồng đang bận.
- **Bỏ hẳn chỉ báo 7 bước trên web** (theo ý em: web của siboot không hiện Bước 1, Bước 2 — chỉ đúng quy trình). Trang chỉ còn: tiêu đề, 1 dòng trạng thái đang làm gì, mã PIN lớn khi có, 1 nút bắt đầu, và form nhập khi tới bước đó. Bước vẫn chạy trong Python/terminal, chỉ không hiện số bước trên trang; nhật ký hiện trên web cũng lược "Bước X/7:".

## SignBoot là gì?

SignBoot là tool **riêng của SignDev**, chạy trên chính iPhone của bạn, để **cài
SignDev lần đầu** mà không cần máy tính, không cần siboot, zsign, ESign hay
SideStore. Tool tự ghép nối iPhone với chính nó qua LocalDevVPN, tạo chứng
chỉ miễn phí từ Apple ID của bạn, ký file IPA SignDev rồi cài thẳng lên máy.

## Cần gì trước khi chạy?

- iPhone chạy **iOS 27**, đã bật **Developer Mode** (Chế độ nhà phát triển)
  trong Cài đặt > Quyền riêng tư & Bảo mật, và đã khởi động lại máy.
- App **LocalDevVPN** đã cài, mở lên bấm **Connect** (hiện Connected).
- Đang dùng **Wi-Fi** (không dùng 4G/5G).
- a-Shell được cấp quyền **Local Network** (Cài đặt > Quyền riêng tư & Bảo mật
  > Mạng cục bộ > bật a-Shell).
- Một **Apple ID phụ** (không phải Apple ID chính) để tạo chứng chỉ miễn phí
  7 ngày — chứng chỉ miễn phí chỉ ký được tối đa 3 app.

## Cài đặt (1 dòng)

Mở a-Shell rồi dán:

```sh
curl -fsSL https://raw.githubusercontent.com/aenkahonguyen-bot/SignBoot/main/install.sh | sh
```

## Test lại từ đầu (máy sạch)

```sh
rm -rf ~/Documents/.signboot
curl -fsSL https://raw.githubusercontent.com/aenkahonguyen-bot/SignBoot/main/install.sh | sh
```

Rồi mở link trang web mà terminal in ra, bấm **Bắt đầu**.

## 7 bước chạy

1. Bật LocalDevVPN, mở trang web của tool, bấm **Bắt đầu ghép nối**.
2. Sang Cài đặt bấm **Pair**, nhập mật khẩu máy, rồi nhập mã PIN 6 số hiện trên PiP/trang web.
3. Tool lấy UDID của máy (nếu không lấy được thì nhập tay).
4. Nhập Apple ID phụ + mật khẩu (chỉ gửi cho Apple, không lưu lại).
5. Nhập mã 2FA nếu Apple hỏi.
6. Tool tự tạo chứng chỉ, ký file IPA SignDev.
7. Cài SignDev lên máy — xong, mở SignDev dùng như app thường.

## Hết thời gian chờ thì tiếp tục thế nào (resume)

- Chờ nhập Apple ID / 2FA / P12 / UDID / IPA hết 15 phút, hoặc chờ nút "Bắt đầu ghép nối" hết 5 phút: tool dừng lại và lưu `resume.json` trong `~/Documents/.signboot/` (bước đang chạy, UDID, email — không lưu mật khẩu). **File pairing không mất.**
- Chạy lại `signboot` (hoặc `python3 signboot.py`): terminal báo "Lần trước dừng ở bước X" — nếu máy đã Pair rồi thì tool bỏ qua ghép nối và vào thẳng bước đang dở (nhập lại Apple ID/mật khẩu vì mật khẩu không được lưu).
- Xong hết 7 bước thì `resume.json` tự xóa.
- Muốn xem lại log lần chạy trước: mở `siboot.log` trong cùng thư mục, hoặc xem 400 dòng cuối trên trang web (`/api/log`).

## Lưu ý thật

- **Chưa test end-to-end trên iPhone thật** — Pair-Verify trở đi mới kiểm
  chứng bằng máy giả (mock). Ghép nối Pair-Setup đã chạy được trên máy thật.
- Chứng chỉ miễn phí hết hạn sau **7 ngày** — chạy lại tool để gia hạn.
- Nếu gặp lỗi, chụp **log terminal** gửi lại, đừng tự sửa gì thêm trước khi
  có log thật.
