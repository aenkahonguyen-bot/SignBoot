# v11.4 — Nghiên cứu hết file siboot, sửa toàn bộ chuỗi chạy từ đầu tới cuối (07:11, 2026-12-08)

## Có gì mới trong v11.4 (2026-12-08) — Web treo toàn bộ + làm lại toàn bộ chuỗi theo siboot

- **BÁO LỖI MÁY THẬT (07:08):** user mở web UI v11.3, bấm nút "Bắt đầu ghép nối" thì **toàn bộ trang treo, không thấy phản hồi gì**. Bản sửa v11.3 (nút phản hồi ngay, fetch timeout 5s, PiP bất đồng bộ) KHÔNG sửa được. User yêu cầu: nghiên cứu lại file của siboot rồi làm sao cho chạy được không lỗi như nó (07:10), rồi nghiên cứu HẾT file của nó, làm hết tất cả các bước chạy file từ đầu tới cuối cho hoạt động được 100% (07:11).
- **NGHIÊN CỨU SIBOOT (github.com/FrizzleM/siboot v2.1.1, chỉ đọc — KHÔNG copy code, 100% code SignBoot viết lại):** đọc hết `install.sh`, `main.py`, `app.py`, `web.py` + `web.html`, `ashell.py`, `held.py`, `pairing/` (announcer, host, flow, identity, mdns, ways, netinfo, srp, tlv8, opack, siphash), `device/` (rppairing, session, tls_psk, xpc, services, jit), `apple/` (anisette, gsa, portal), `sign/`. Kết quả so sánh trực tiếp (xem chi tiết trong code, mỗi chỗ đều ghi `v11.4 (theo siboot ...)`):
  - **Web/server (`web.py`/`main.py`):** siboot dùng `ThreadingHTTPServer`, `protocol_version = "HTTP/1.0"` (đóng kết nối mỗi lần trả lời, không keep-alive), handler `timeout = 15`; mọi việc dài chạy ở thread daemon riêng qua `spawn_task`, POST trả `{"ok": true}` ngay; `/api/state` đọc dict chung có lock; trang poll thích ứng (600ms khi bận, 1500ms khi yên, 5000ms khi ẩn); `Web.watch` tự poll chính mình mỗi 3s, 2 lần không trả lời thì tạo lại listener cùng cổng; cổng + key lưu file `running` để trang cũ tìm được lần chạy sau. SignBoot v11.3 đã đúng phần lớn (ThreadingHTTPServer + flow ở thread chính + POST trả ngay) nhưng sai: HTTP/1.1 keep-alive, `setInterval(tick,1000)` cố định, không có file `running`/watch.
  - **PiP (`web.html`):** siboot canvas **640×352** (không phải 1280×720), `captureStream(8)` (không phải 15), vẽ 1 khung/giây lúc chờ, 4 khung/giây khi ở PiP; `startPip`: `pipDraw()` rồi `toPip()` rồi `play()`; `toPip` thử `webkitSetPresentationMode('picture-in-picture')` **TRƯỚC**, `requestPictureInPicture()` sau. SignBoot v11.3 làm ngược (API chuẩn trước) + canvas 1280×720 vẽ 4 khung/giây liên tục + `captureStream(15)` — nặng gấp ~16–30 lần, đúng nguyên nhân chính gây treo trang trên WKWebView.
  - **Pair-Verify (`device/rppairing.py`, wire 19):** siboot gửi pairingData LONG trong `message.plain._0.event._0.pairingData._0.data` với `kind: verifyManualPairing` + `startNewSession`, handshake có `handshake` + `attemptPairVerify: true`, M3 TLV theo thứ tự IDENTIFIER rồi SIGNATURE, `createListener` kèm `"key": base64(psk)`, mọi tin đều có `originatedBy: "host"` + 1 `sequenceNumber` chung tăng mỗi lần gửi. SignBoot v11.3 sai HẾT các chỗ này (root-event, thiếu handshake wrapper, M3 ngược thứ tự, thiếu key, không có sequenceNumber) — mock cũ chấp nhận dạng sai nên không phát hiện ra.
  - **Sau đường hầm (`device/session.py`, `xpc.py`, `services.py`):** siboot gửi CDTunnel handshake (`{"mtu": 16000, "type": "clientHandshakeRequest"}` + magic `CDTunnel`) TRƯỚC mọi gói IPv6, lấy cổng RSD từ câu trả lời, làm RemoteXPC handshake (HTTP/2 + XPC, UUID host CỐ ĐỊNH, `MessagingProtocolVersion: 7`), lấy bản dịch vụ, mở dịch vụ theo TÊN RSD, mỗi dịch vụ bắt đầu bằng RSDCheckin, lockdownd GetValue gửi thẳng sau StartService — **không có** lockdownd Pair/ValidatePair/StartSession bằng chứng chỉ host, không mở SSL bằng openssl. SignBoot v11.3 dùng luồng cũ trước iOS 17 (TCP thẳng tới 62078 + lockdownd Pair bằng chứng chỉ openssl) và KHÔNG BAO GIỜ gửi CDTunnel handshake — máy thật sẽ không định tuyến gói IPv6 nào.
  - **TLS-PSK (`device/tls_psk.py`):** siboot chào 2 suite 0x00AF + 0x008C, identity RỖNG (`\0\0`), PRF theo từng suite. SignBoot cũ bắt identity không rỗng + chỉ chào 0x00AF.
  - **AFC (`device/services.py`):** header **40 byte** (không phải 32), FileOpen gửi mode (u64) TRƯỚC đường dẫn, FileClose = **0x14** (không phải 0x13), ghi từng chunk 1 MiB. SignBoot cũ sai cả 3 chỗ.
  - **GSA (`apple/gsa.py`):** siboot lấy URL bag trước, dùng `X-Apple-App-Info: com.apple.gs.xcode.auth`, SRP `s2k`/`s2k_fo` (PBKDF2 theo số vòng server gửi), `spd` là plist mã AES-CBC. SignBoot giữ dạng AltKit cũ nhưng sửa 1 lỗi thật: `_srp_m1` tạo `a` khác với `a` lúc init nên M1 không bao giờ khớp B của Apple.
  - **Portal (`apple/portal.py`):** siboot dùng endpoint QH65B2 plist (`listTeams`, `listDevices`/`addDevice`, `listAllDevelopmentCerts`/`submitDevelopmentCSR`, `listAppIds`/`addAppId`, `downloadTeamProvisioningProfile`) với `X-Apple-GS-Token` + `X-Apple-I-Identity-Id`. SignBoot cũ dùng `/services/v1/*` JSON kiểu App Store Connect API (cần JWT) — Apple gần như chắc chắn từ chối.
  - **Cài đặt (`install.sh`):** siboot tải zip có kiểm SHA256, kiểm tra `TERM_PROGRAM == a-Shell`, `SIBOOT_NO_START=1` chỉ cài không chạy.
- **SỬA trong v11.4 (code 100% của SignDev, viết lại theo phương pháp đã học):**
  - `sb_webui.py`: canvas 640×352, `captureStream(8)`, chỉ vẽ PIN + vòng nhấp nháy qua `pipDraw()` (1 khung/giây lúc chờ), PiP webkit-first, HTTP/1.0, handler timeout 15, poll thích ứng 600/1500/5000ms, file `running` + chặn chạy 2 bản (báo to URL bản cũ, không rơi về luồng terminal) + watch thread tự tạo lại listener, test mới: server thật + luồng chạy giả bận vẫn trả `/api/status` <1s (x10 đồng thời) + POST <1s.
  - `sb_rppairing.py` + `sb_tlspsk.py` + `sb_cdtunnel.py` + `sb_rsd.py` (MỚI) + `sb_pairing.py` + `sb_installer.py` + `sb_gsa.py` + `sb_portal.py`: toàn bộ chuỗi Pair-Verify → TLS → CDTunnel → RSD → GetValue → AFC → InstallationProxy theo đúng dạng siboot (xem từng file).
  - `signboot.py`: `_run_flow` nối lại theo API RSD (`pair()` → `(udid, record)`, `start_session()` → RSDSession, `query_device_info(session)`, `install_signed_ipa(session, ipa, bundle)`); `main()` chặn chạy bản thứ 2.
  - `install.sh`: thêm `sb_rsd.py` vào danh sách tải. Phiên bản 11.4.0 mọi nơi.
- **KIỂM TRA (offline, chưa test máy thật):** `--diag` 25/25, mock 23/23 (thêm test 23: chuỗi đầy đủ Pair-Setup → Pair-Verify → TLS → CDTunnel → RSD → GetValue → Apple ID mock → chứng chỉ mock → ký mock → cài AFC+proxy trong 1 lần chạy), `sb_rsd` 4/4, TLS 10/10, CDTunnel 14 kiểm tra, `py_compile` + `sh -n` + YAML OK, kiểm tra mọi `getElementById` đều có trong HTML (43 id, 42 tham chiếu, không thiếu, không trùng).
- **CHƯA TEST trên iPhone thật — Pair-Verify trở đi vẫn chỉ mock-proven.** Lần test tới: xóa `Documents/.signboot`, chạy lệnh 1 dòng, bấm "Bắt đầu ghép nối" — trang PHẢI phản hồi ngay (không treo), ghép xong rồi đi tiếp tới UDID. Nếu Pair-Verify/TLS/CDTunnel/RSD lỗi trên máy thật thì chụp log terminal gửi lại (đừng tự sửa gì thêm trước khi có log thật).
- **GIỮ NGUYÊN:** step nhảy lên 3 ngay tại M6, no-store cache, hiện cổng + giờ server, SRP 1 dạng duy nhất (đã chứng minh ghép được lần 1 trên máy thật 06:03 08/12), kích hoạt popup Mạng cục bộ bằng gói hỏi mDNS, quảng bá mù, khôi phục sau ngủ, M5 chỉ cảnh báo, PiP nét, web gọn, không thêm nút mới; mock vẫn chỉ ở repo để CI chạy test (đẩy đủ 23 file gồm `sb_mockdevice.py` + `sb_rsd.py` lên git).

---

# v11.3 — Sửa nút "Bắt đầu ghép nối" bấm không phản hồi, trang treo luôn (06:50, 2026-12-08)

## Có gì mới trong v11.3 (2026-12-08) — Bấm nút bắt đầu thì không thấy phản hồi, trang treo

- **BÁO LỖI MÁY THẬT (06:50):** user mở web UI v11.2, bấm nút "Bắt đầu ghép nối" thì không thấy phản hồi gì, trang treo luôn. Không có log terminal hay ảnh chụp kèm theo — chẩn đoán từ code.
- **NGUYÊN NHÂN GỐC (3 lớp, đều ở trang web):**
  1. **Nút bị disable vĩnh viễn nếu fetch không trả lời:** `post()` disable nút rồi chỉ mở lại khi fetch xong — mà `fetch` KHÔNG có timeout. Nếu trang đang coi là tab web CŨ (server cũ bị iOS tạm dừng/treo, đúng lỗi cổng v11.2: server mới nhảy sang 18081–18089 còn tab cũ vẫn trỏ 18080) thì fetch treo mãi, nút xám mãi, không có thông báo nào (`msgEl=null` nên không hiện lỗi). `tick()` cũng fetch `/api/status` không timeout — fetch treo thì `_fails` không tăng, banner mất kết nối không bao giờ hiện, trang đứng im như treo.
  2. **PiP chạy TRƯỚC khi POST, có thể mở fullscreen:** `enterPipOnce()` chạy đồng bộ trước POST; `keepPlaying()` gọi `v.play()` ngay sau khi xin PiP — nếu PiP chưa vào kịp, `play()` mở FULLSCREEN (WKWebView không có `allowsInlineMediaPlayback`, đúng lỗi v9.0) làm user tưởng trang treo. Promise của `requestPictureInPicture()` không có `.catch` nên lỗi không được xử lý.
  3. **Main thread nặng:** vẽ lại canvas 1280×720 mỗi 100ms + encode stream 15fps có thể làm đầy main thread WKWebView, bấm nút không phản hồi kịp.
- **SỬA (`sb_webui.py`, chỉ trang web + test) — KHÔNG THÊM NÚT MỚI (user 06:56: "Fix lỗi luôn chứ làm nút gì nữa"):**
  - Nút phản hồi NGAY: bấm là đổi chữ thành "Đang bắt đầu…" + disable TRƯỚC mọi việc PiP/audio; PiP + âm thanh chỉ best-effort trong chính gesture (lỗi thì bỏ qua, không chặn POST).
  - Mọi fetch có timeout cứng 5 giây (`fetchTimeout` + `AbortController`): `post()`, `tick()`, và 2 fetch kích hoạt Mạng cục bộ lúc mở trang. Hết giờ thì nút mở lại + hiện lỗi rõ "Không liên lạc được với tool (hết 5 giây chờ) — tải lại trang"; `tick()` treo thì banner mất kết nối hiện sau 3 lần lỗi (trước đây không bao giờ hiện vì fetch treo không tính là lỗi).
  - Chống bấm trùng: nếu luồng đã bắt đầu (`need_permission=false` ở tick gần nhất) hoặc đã gửi rồi thì không POST lại; POST lỗi/timeout thì cho bấm lại.
  - **NGUYÊN NHÂN GỐC CÓ THỂ NẰM Ở PiP:** `webkitSetPresentationMode` là gọi NATIVE ĐỒNG BỘ — nếu video chưa có frame sẵn (captureStream chưa chạy) thì iOS có thể treo luôn quá trình chuyển PiP / mở fullscreen đen, không ném lỗi JS nào để bắt. Sửa: thử API CHUẨN `requestPictureInPicture()` TRƯỚC (trả promise bất đồng bộ, có `.catch`, không chặn main thread), chỉ dùng `webkitSetPresentationMode` (legacy, đồng bộ) khi máy không có API chuẩn; nếu video chưa có frame hiện tại (`readyState<2`) thì BỎ QUA PiP lần bấm này — luồng chính vẫn chạy, PiP mở lại sau bằng link "Bật lại PiP" đã có từ trước. Bỏ `keepPlaying()` đồng bộ ngay sau khi xin PiP — phát lại chỉ khi ĐÃ Ở PiP (sự kiện `enterpictureinpicture` + vòng lặp `replayIfPip()` mỗi 1 giây đã có).
  - Nút **"Làm mới" của v11.2 đã BỎ** — nó thừa vì `tick()` đã tự chạy mỗi 1 giây + fetch lại ngay khi quay lại trang; banner mất kết nối giờ bảo "tải lại trang" thay vì bảo bấm nút. Không thêm bất kỳ nút hay thành phần giao diện mới nào khác.
  - Canvas vẽ lại 250ms thay vì 100ms (vẫn đủ cho vòng nhấp nháy 2 giây + shimmer 4 giây; stream vẫn 15fps nhờ frame lặp lại) để nhẹ main thread WKWebView.
  - `tick()` bọc try/catch quanh phần cập nhật DOM + lưu trạng thái cuối (`_lastStatus`) để nút kiểm tra luồng đã bắt đầu chưa; mọi API gọi bằng đường dẫn tương đối (cùng cổng với trang, không hardcode 18080).
- **GIỮ NGUYÊN từ v11.2:** step nhảy lên 3 ngay tại M6, no-store cache, hiện cổng + giờ server, SRP 1 dạng duy nhất, kích hoạt popup Mạng cục bộ bằng gói hỏi mDNS, quảng bá mù, khôi phục sau ngủ, M5 chỉ cảnh báo, PiP nét 1280×720, web gọn; mock vẫn chỉ ở repo để CI chạy test (đẩy đủ 23 file gồm `sb_mockdevice.py` lên git như v11.1).
- **CHƯA TEST end-to-end trên iPhone thật** — chỉ kiểm tra offline (mock 22/22 + `--diag` 25/25 + `--selftest` exit 0 + test mới: nút phản hồi ngay + fetch timeout 5s + PiP API chuẩn trước + bỏ qua PiP nếu video chưa sẵn sàng + không thêm nút mới (bỏ nút Làm mới) + canvas 250ms + tick try/catch + API tương đối + POST /api/permission-ok x2 trả ok ngay <2s). Lần test tới trên máy thật: xóa `Documents/.signboot`, chạy lệnh 1 dòng, bấm nút "Bắt đầu ghép nối" — lần này nút PHẢI đổi chữ "Đang bắt đầu…" ngay khi bấm, dù PiP có lỗi hay server có chậm thì sau tối đa 5 giây cũng phải có phản hồi (chạy tiếp hoặc báo lỗi rõ); nếu vẫn treo thì chụp trang + log terminal gửi lại.

---

# v11.2 — Sửa trang web kẹt ở bước 2 sau khi ghép nối xong (06:03–06:10, 2026-12-08)

## Có gì mới trong v11.2 (2026-12-08) — Ghép nối THÀNH CÔNG nhưng trang web vẫn đứng yên bước 2

- **BẰNG CHỨNG MÁY THẬT (IMG_6159 + IMG_6162):** Pair-Setup ghép **thành công ngay lần 1** với dạng SRP duy nhất v11.0/v11.1 — log terminal 06:03:21–22 ghi rõ gửi M6 (TLV 361 byte, envelope 670 byte, seq 3), lưu `rppairing.json` (mode 0600), "✓ Đã ghép nối xong — đang mở Pair-Verify", gửi goodbye mDNS, "RPPairing: cổng chuẩn 49152 mở...". Nhưng trang web trong a-Shell vẫn hiện bước 2 (mã PIN 6 gạch) dù user đã làm mới trang.
- **NGUYÊN NHÂN GỐC (2 lớp):**
  1. **Server:** `set_paired()` (sb_webui.py) chỉ xóa PIN + đặt `paired=True`, KHÔNG đổi `step` — step vẫn ở 2 cho tới khi `_rppairing_lockdown_once()` chạy tới `_set_step(3)`. Nếu Pair-Verify chậm hoặc trang không fetch kịp thì user thấy trang đứng yên bước 2 mãi dù ghép đã xong (đúng lỗi v9.8 từng sửa nhưng chỉ sửa nửa chừng).
  2. **Trang web / tab cũ:** `start_webui()` âm thầm nhảy sang cổng 18081–18089 khi 18080 bị 1 bản SignBoot cũ giữ — user có thể đang coi tab web CŨ (state cũ: bước 2, PIN gạch — đúng log 05:57:49 trong IMG_6159 chỉ có kết nối thăm dò 127.0.0.1 của chính tool) trong khi bản mới ghép xong ở cổng khác; không có gì cho user biết mình đang coi đúng server nào. Thêm nữa `tick()` nuốt im mọi lỗi fetch (`.catch(function(){})`), không có chỉ báo trang cũ/mất kết nối, và HTML không có `Cache-Control` nên tải lại vẫn có thể ra trang cache.
- **SỬA:**
  - `sb_webui.py` (`set_paired()`): đẩy `step` lên **3 ngay tại M6**, trước khi Pair-Verify bắt đầu.
  - `sb_webui.py` (`status()` + `start_webui()`): `/api/status` trả thêm `server_port` + `server_started_at`; trang hiện "Máy chủ cổng XXXX • chạy từ HH:MM:SS" để biết đang coi đúng server không; nếu cổng 18080 bị bản cũ giữ thì terminal báo TO cảnh báo tắt bản cũ.
  - `sb_webui.py` (`_send_html`): thêm `Cache-Control: no-store, no-cache, must-revalidate` + `Pragma: no-cache` — tải lại trang không bao giờ ra bản cache.
  - Trang web: thêm nút **"Làm mới"** (fetch ngay), dòng **"Cập nhật lần cuối HH:MM:SS"**, banner **"Trang mất kết nối với tool — bấm Làm mới"** khi fetch lỗi 3 lần liên tiếp, fetch lại NGAY khi quay lại trang (`visibilitychange` / `pageshow` / `focus` — WKWebView ngừng timer/fetch lúc user sang Cài đặt), và thẻ PIN ẩn khi `paired=true` (không chỉ khi PIN rỗng).
- **GIỮ NGUYÊN từ v11.1:** SRP 1 dạng duy nhất, kích hoạt popup Mạng cục bộ bằng gói hỏi mDNS, quảng bá mù, khôi phục sau ngủ, M5 chỉ cảnh báo, identity mới mỗi lần, tự khôi phục file cũ, PiP nét 1280×720, web gọn; mock vẫn chỉ ở repo để CI chạy test (đẩy đủ 23 file gồm `sb_mockdevice.py` lên git như v11.1).
- **CHƯA TEST end-to-end trên iPhone thật** — chỉ kiểm tra offline (mock 22/22 + `--diag` 25/25 + `--selftest` exit 0 + test mới: sau `run_pair_setup_host` trọn M1–M6 thì `/api/status` bước=3 + paired=true + pin='' ngay lập tức; test web UI: set_paired đẩy bước lên 3 + status có cổng/giờ server + nút Làm mới + banner mất kết nối + HTML no-store). Lần test tới trên máy thật: xóa `Documents/.signboot`, chạy lệnh 1 dòng, bấm 1 nút "Bắt đầu ghép nối", sang Cài đặt bấm Pair, nhập mật khẩu máy rồi nhập PIN trên PiP — lần này sau khi ghép xong trang PHẢI nhảy lên bước 3 ngay (kèm dòng "Cập nhật lần cuối" + cổng server để đối chiếu); nếu vẫn đứng bước 2 thì chụp trang (kèm dòng cập nhật/cổng server) gửi lại.

---

# v11.1 — Sửa lỗi CI: repo thiếu sb_mockdevice.py nên build fail (05:18, 2026-12-08)

## Có gì mới trong v11.1 (2026-12-08) — Build GitHub Actions fail vì repo LỆCH PHIÊN BẢN mock/host

- **NGUYÊN NHÂN GỐC (không phải lỗi toán SRP):** bản v11.0 đẩy lên git (commit 1ed97383) gồm 22 file — **THIẾU `signboot/sb_mockdevice.py`** (vì install.sh không tải mock nên tưởng không cần đẩy). Nhưng workflow trên GitHub (bản cũ v2, chạy `python3 signboot.py --selftest`) vẫn chạy test mock từ repo → repo chạy **mock v10.0 (mặc định k=g1) với host v11.0 (gửi B bằng k=g384, chỉ chấp nhận dạng siboot-single)**. Mock tính M3 bằng k=g1 → S khác host → host từ chối M3 → gửi M4-lỗi (State=4 + Error 0x02, KHÔNG có proof) → mock cũ đọc nhầm thành "M4: proof của host khớp dạng KHÔNG dạng nào". Bằng chứng: CI fail đúng dòng 1089 của mock v10.0 (dòng assert test 1), trong khi signboot.py dòng 291 đúng bản v11.0; chạy lại tại chỗ với mock v11.0 thì 22/22 đạt, kiểm tra toán SRP thuần 200/200 đạt — toán không sai, chỉ sai phiên bản file trên repo.
- **SỬA:**
  - **BẮT BUỘC khi đẩy v11.1 lên git: đẩy CẢ `signboot/sb_mockdevice.py` (23 file, không được bỏ file này).** Mock chỉ ở trong repo để CI chạy test, install.sh vẫn KHÔNG tải nó về máy khách, zip release vẫn loại nó — chỉ khác là file này phải có trong repo, cùng phiên bản với host.
  - `sb_mockdevice.py` (`recv_validate_m4`): M4-lỗi giờ được nhận diện riêng — verdict "M4 LOI 0x02 — host TU CHOI M3", không còn báo nhầm thành "proof khớp dạng KHÔNG dạng nào" nữa.
  - `signboot.py` (`--selftest`): thêm chốt chặn trước khi chạy test mock — so sánh dạng k mặc định của mock (`_mock_srp_client`, k_g_form) với dạng k mặc định của host (`_make_session_ctx`, k_form); lệch nhau thì dừng ngay với thông báo rõ "Mock/Host LỆCH DẠNG SRP — up file sb_mockdevice.py CÙNG PHIÊN BẢN với host lên repo", thay vì chạy test rồi fail khó hiểu ở M4.
  - install.sh: ghi rõ mock PHẢI CÓ trong repo GitHub (cùng phiên bản với host) — chỉ không ship trong gói cài, không phải không đẩy lên git.
- **CHƯA TEST end-to-end trên iPhone thật** — chỉ kiểm tra offline (mock 22/22 + `--diag` 25/25 + `--selftest` exit 0 + kiểm tra toán SRP thuần 200/200 + chốt chặn lệch phiên bản đã thử âm: đổi mock về k=g1 thì dừng ngay với thông báo rõ). Lần test tới trên máy thật vẫn như v11.0: xóa `Documents/.signboot`, chạy lệnh 1 dòng, bấm 1 nút "Bắt đầu ghép nối", sang Cài đặt bấm Pair, nhập mật khẩu máy rồi nhập PIN trên PiP — kỳ vọng ghép ngay lần 1.

---

# signboot 11.0 — Làm lại theo cách siboot (chỉ học ý tưởng, 100% code của mình) + lược bỏ đồ thừa + PiP nét

## Có gì mới trong v11.0 (2026-12-07) — 4 cách làm của siboot + gọn lại + PiP nét + 1 lần bấm là xong

- **1. SRP CHỈ 1 DẠNG DUY NHẤT (siboot-single):** bỏ 16 biến thể kiểm chứng M3 + xoay 4 tổ hợp (tên "Pair-Setup"/UUID host × k=g1/g384) — v9.7 ghép được sau 3–4 lần thử chính vì phải xoay tới đúng tổ hợp. Giờ M2 dùng ngay dạng đã chứng minh của siboot: tên luôn "Pair-Setup", k = H(N tối giản || g đệm 384 byte), u = H(A đệm || B đệm), K = H(S tối giản), M1 = H(H(N) xor H(g 1 byte) | H("Pair-Setup") | salt | A tối giản | B nhận được | K), M2 = H(A tối giản | M1 | K), B tạo lại tới khi đúng 384 byte. Chỉ giữ 1 dạng dự phòng ("Pair-Setup", k=g1) dùng khi dạng chính thất bại 2 lần liên tiếp — và log ghi rõ dạng nào khớp.
- **2. KÍCH HOẠT POPUP MẠNG CỤC BỘ BẰNG 1 GÓI HỎI mDNS:** trước lần ghép đầu, gửi 1 gói câu hỏi (PTR `_remotepairing._tcp.local`) bằng UDP tới IP Wi-Fi của chính máy:5353 — đây là cách iOS hiện popup "Cho phép a-Shell tìm thiết bị trên mạng cục bộ?". Thay cách cũ duyệt + TCP. Trang web nói rõ: nếu trước đây đã bấm TỪ CHỐI thì bật tay ở Cài đặt > Quyền riêng tư & Bảo mật > Mạng cục bộ > a-Shell.
- **3. QUẢNG BÁ MÙ (blind-send):** gửi quảng bá mDNS trên cả 2 đường cùng lúc (unicast IP Wi-Fi:5353 + broadcast subnet:5353) mỗi 1 giây trong 30 giây đầu rồi mỗi 3 giây, KHÔNG chờ nghe câu hỏi trước; listener chỉ là dự phòng. Giữ: 1 socket bind 0.0.0.0:5353, bản ghi A = IP Wi-Fi hiện tại dựng lại trước mỗi lần gửi, goodbye TTL=0 gửi 2 lần từ port 5353 khi dừng.
- **4. KHÔI PHỤC SAU KHI NGỦ:** watchdog phát hiện a-Shell bị tạm dừng (khoảng tick > 3,5 giây) thì tạo lại TẤT CẢ socket (mDNS + listener) giữ NGUYÊN identity + tên host + cổng listener nếu còn trống, rồi quảng bá nhanh lại (1 giây trong 30 giây). Giữ PiP + âm thanh im lặng + watchdog 3 giây.
- **GIỮ NGUYÊN từ v10.0:** M5 không khớp thì chỉ cảnh báo, vẫn gửi M6 + lưu file (siboot cũng không kiểm chứng M5); identity mới mỗi lần chạy; tự khôi phục file cũ (v9.9) + quảng bá lại vô hạn (v10.0); handshake kiểu BariStore (forRequestIdentifier=0, không echo correlationIdentifier); khung M1→M2 lồng trong event; M3 chấp nhận trên mọi kết nối.
- **LƯỢC BỎ (đồ thừa):** mock iPhone (`sb_mockdevice.py`, ~2500 dòng) chỉ còn trong repo, KHÔNG ship trong gói cài (cả install.sh lẫn zip release); nút "Chẩn đoán (mock)" + endpoint `/api/diag` trên web đã bỏ (chẩn đoán mock vẫn chạy offline bằng `python3 signboot.py --diag` trong repo); phát âm thanh im lặng bằng `afplay` đã bỏ (a-Shell không có afplay — đã chứng minh 2 lần), chỉ giữ vòng lặp `<audio>` WAV im lặng trong trang PiP/web; trang keepalive.html riêng không ghi nữa khi web UI đang chạy (web UI CHÍNH LÀ trang PiP) — chỉ giữ cho chế độ `--cli`; bỏ đích IPv6 trong quảng bá mDNS (chưa chứng minh, chỉ giữ unicast Wi-Fi + broadcast subnet); quét cổng Pair-Verify thu hẹp 49152–65535 → chỉ 49152–49156 (49152 trước); hex gói tin dài không in ra màn hình nữa — mặc định mỗi bước chỉ log 1 dòng ngắn, hex đầy đủ chỉ có trong file pairing.log (bật lại bằng `--debug`).
- **PiP NÉT (khiếu nại "pip mờ vãi ò"):** canvas PiP tăng 320×180 → **1280×720**, nền gradient xanh SignDev (vẽ 1 lần rồi blit lại mỗi khung cho nhẹ), mã PIN chữ đậm **200px**, dòng trạng thái 36px, vòng sáng bo tròn nhấp nháy quanh PIN (chu kỳ 2 giây) + dải sáng trượt chéo (shimmer, ~4 giây) vẽ ngay trên canvas — trông như video động, KHÔNG file ảnh/video ngoài, chạy offline. Vẽ lại 100ms, `captureStream(15)` — 15 khung/giây, đủ nét mà không nặng a-Shell. Vẫn giữ: mở PiP TRƯỚC rồi mới play(), không autoplay, vòng lặp `<audio>` im lặng.
- **WEB GỌN LẠI (rờm rà quá):** trang chỉ còn — 1 nút lớn "Bắt đầu ghép nối", chỉ số 7 bước + 1 dòng trạng thái, mã PIN to khi có PIN, và form CHỈ hiện đúng bước cần (Apple ID ở bước 5, 2FA, P12, UDID, IPA). Đã bỏ: thẻ "Đã bấm Pair chưa?" + nút xác nhận Pair (luồng không chờ nó từ v9.8 — code chết), nút "Tải log ghép nối" + thẻ log dài, mọi đoạn văn dài, thẻ chẩn đoán (đã bỏ trước). Log 1 dòng/bước nằm trong mục "Nhật ký" đóng sẵn (bấm mới mở); log gói tin đầy đủ chỉ còn trong file pairing.log. Sửa luôn lỗi tiềm ẩn của việc gộp PiP vào nút đầu: canvas/video/audio giờ nằm NGOÀI thẻ PIN (thẻ PIN ẩn cho tới khi có PIN) — video không còn nằm trong cây display:none khi xin PiP ở lần bấm đầu.
- **1 LẦN BẤM LÀ XONG (giống siboot):** iOS bắt buộc phải có gesture bấm nút mới cho mở PiP — siboot cũng vậy, khác ở chỗ nó gộp PiP vào nút bấm sẵn có nên không có bước PiP riêng. Giờ nút **"Bắt đầu ghép nối"** (nút đầu tiên, luồng chính đã chờ sẵn tối đa 300 giây) vừa xác nhận quyền Mạng cục bộ, vừa bật âm thanh im lặng + mở PiP trong cùng 1 lần bấm, rồi chạy tiếp luôn. Nút PiP cũ chỉ còn là link nhỏ "Bật lại PiP" để mở lại khi cần, không phải bước bắt buộc. Trang web tự mở bằng internalbrowser ngay cuối lệnh cài (đã có từ v8, giữ nguyên).
- **CHƯA TEST end-to-end trên iPhone thật** — chỉ kiểm tra offline (mock nghiêm ngặt 22/22 + `--diag` 25/25 + test mới: ghép lần đầu đúng ngay lần 1 với dạng SRP duy nhất; hủy ghép rồi ghép lại cũng lần 1; ngủ giả lập (tick gap) thì socket tạo lại cùng identity/cổng, quảng bá tiếp, ghép vẫn xong). **Nói thật:** v11.0 chưa hề chạy trên máy thật — v10.0 cũng chưa được test lại sau khi hủy ghép nối. Lần test tới: xóa `Documents/.signboot` rồi chạy lệnh 1 dòng, trang web tự mở, bấm 1 nút "Bắt đầu ghép nối" (PiP tự bật), sang Cài đặt bấm Pair, nhập mật khẩu máy rồi nhập PIN trên PiP — kỳ vọng ghép được NGAY LẦN 1 thay vì 3–4 lần như v9.7; nếu vẫn dừng thì log + chỉ số bước sẽ ghi rõ dừng ở bước nào.

---

## Có gì mới trong v10.0 (2026-12-07) — v9.7 ghép được mà v9.8/v9.9 lại hỏng: tìm ra đúng chỗ hồi quy và sửa

- **HỒI QUY TÌM RA (diff v9.7 → v9.9):** Pair-Setup lõi (quảng bá, listener, M1–M6, xoay tổ hợp SRP) KHÔNG đổi. Chỉ có 1 thay đổi chạm tới Pair-Setup là **v9.8 thêm `_M5BadSignature`: chữ ký M5 không khớp bất kỳ material nào trong 3 dạng thì DỪNG CẢ LUỒNG + không lưu file**. Nhưng log thật 20:53:30 (v9.7) đã ghi "Chữ ký M5 KHÔNG khớp material giả định — vẫn tiếp tục" và chính lần đó ghép NỐI THÀNH CÔNG (Settings hiện SignBoot đã ghép nối). Lý do: M3 đã khớp nghĩa là khóa phiên K ĐÚNG (M3 là proof trên K — K sai thì không biến thể SRP nào khớp); chữ ký M5 chỉ sai khi MATERIAL GIẢ ĐỊNH của host sai, không phải K sai. Máy thật ký M5 bằng dạng thứ 4 chưa biết, nên v9.8/v9.9 cứ nhập đúng PIN là chết ở M5, 2 lần là tool tắt, quảng bá dừng, mục Pair chỉ xoay (IMG_6139 + xác nhận 21:58: PIN hiện mỗi lần, nhập vào, ghép lần nào cũng không được, cuối cùng PIN biến mất hẳn).
- **v10.0: HỒI QUY VỀ CÁCH v9.7 — M5 không khớp thì CHỈ CẢNH BÁO + ghi lại các trường thô (để tìm dạng thứ 4 sau) + VẪN GỬI M6 + LƯU FILE; Pair-Verify sau mới là bài test thật file có dùng được không.** Giữ lại phần tốt của v9.8: thử cả 3 material và ghi rõ dạng nào khớp; giữ tự chạy tiếp sau Pair-Setup (v9.8) và tự khôi phục file cũ (v9.9). Hai thay đổi v9.8/v9.9 còn lại được chứng minh KHÔNG phải nguyên nhân: bỏ chờ nút 300 giây chỉ ảnh hưởng SAU khi ghép xong; `set_paired()` xóa PIN chỉ là state trong bộ nhớ của 1 lần chạy, lần chạy mới tạo lại từ đầu.
- **QUẢNG BÁ LẠI VÔ HẠN (yêu cầu 21:58a):** v9.9 dừng tool sau khi Pair-Setup lỗi 2 lần liên tiếp — v10.0 bỏ giới hạn này: lỗi thì ghi rõ lần thử + lỗi cuối lên web, nghỉ 2 giây, quảng bá lại với identity mới, vô hạn, cho tới khi 1 lần ghép được (muốn dừng thì dừng tool bằng tay). Khôi phục stale tối đa 3 lần (trước đây 1) rồi mới báo lỗi đã chẩn đoán.
- **MỖI LẦN CHẠY LÀ IDENTITY MỚI:** UUID + tên host mDNS (`signboot-<8 hex đầu UUID>.local`) mới hoàn toàn mỗi lần chạy Pair-Setup, ghi rõ vào log — máy không nhận ra host cũ vừa hủy ghép nối. Identity này không lưu trước ở đâu (chỉ lưu vào `rppairing.json` SAU M6) nên xóa file cũ cũng không làm mất nó.
- **IP WI-FI ĐÚNG:** `detect_wifi_ip()` bỏ qua 10.7.0.0/24 (subnet LocalDevVPN — dùng IP đó làm bản ghi A thì iPhone nối tới chính VPN, không bao giờ tới được listener); không có IP Wi-Fi thì gói mDNS trả None và bỏ qua lần gửi đó thay vì rơi về 10.7.0.1; gói quảng bá được dựng lại trước mỗi lần gửi nên bản ghi A luôn là IP Wi-Fi hiện tại (log thật: 192.168.1.4 → 192.168.1.23); goodbye (TTL=0) gửi từ port 5353 TRƯỚC khi dừng thread để iOS xóa mục Pair cũ.
- **TRANG WEB NÓI RÕ THAY VÌ XOAY IM LẶNG:** 30 giây quảng bá mà không có M1 thì hiện "Chưa thấy máy nối tới — kiểm tra: 1) LocalDevVPN đã bật chưa 2) Wi-Fi còn nối không 3) bấm lại Pair with SignBoot"; đã thất bại M3 ≥ 3 lần và 60 giây không có M1 thì hiện "Máy tạm không phản hồi sau nhiều lần thử — đợi 1 phút rồi bấm Pair lại". Mỗi lần M3 thất bại đều ghi vào log: tổng số lần + tổ hợp SRP đang dùng + lịch sử tổ hợp, để lần sau đọc log là thấy vòng xoay tổ hợp có tới đúng tổ hợp không.
- **CHƯA TEST end-to-end trên iPhone thật** — chỉ kiểm tra offline (mock nghiêm ngặt 20/20 + `--diag` 25/25 + test trọn luồng mới: file cũ → Broken pipe → sao lưu + xóa → Pair-Setup mới với M5 material lạ → vẫn lưu file → Pair-Verify mới → lockdownd QueryType; và test ghép lại 2 lần liên tiếp với identity + tên host + PIN mới). **Nói thật:** v10.0 sửa đúng chỗ hồi quy đã làm hỏng việc ghép lại (IMG_6139). Lần test tới trên máy thật sẽ biết ngay: bấm Pair, nhập PIN, lần này phải qua được M5 tới bước 3/7 thay vì chết ở M5 như v9.8/v9.9; nếu vẫn dừng thì log + chỉ số bước sẽ ghi rõ dừng ở bước nào.

---

## Có gì mới trong v9.9 (2026-12-07) — Lỡ gỡ ghép nối trong Cài đặt thì tool tự ghép lại, không cần xóa file hay chạy lại

- **Lỗi gặp ở v9.8 (test thật, IMG_6138, ~21:26):** user gỡ ghép nối SignBoot trong Cài đặt để chạy lại từ đầu, nhưng file `rppairing.json` cũ vẫn còn nên v9.8 BỎ QUA Pair-Setup, nhảy thẳng sang bước 3/7 Pair-Verify với file cũ. Máy đã hủy ghép nối nên đóng kết nối giữa lúc Pair-Verify (`RPPairing gui that bai (dong ket noi: [Errno 32] Broken pipe)`) và tool dừng ở lỗi chết với checklist 4 điểm chung chung — user phải tự xóa file rồi chạy lại.
- **v9.9: TỰ KHÔI PHỤC — Pair-Verify lỗi vì máy đóng kết nối giữa chừng thì tool HIỆN RÕ "File ghép nối cũ không còn dùng được (máy đã hủy ghép nối) — đang ghép nối lại từ đầu...", SAO LƯU file cũ sang `rppairing.json.bak.<ngày-giờ>` (quyền 0600, giữ lại để đối chiếu) rồi XÓA file gốc, TỰ QUAY LẠI bước 2/7 Pair-Setup (quảng bá lại, hiện lại thẻ PIN + PiP) — KHÔNG cần user xóa gì hay chạy lại tool.** Chỉ khi Pair-Setup tự nó lỗi 2 lần liên tiếp mới hiện lỗi 4 điểm.
- **Phân biệt rõ nguyên nhân:** không nối được ngay từ đầu (connection refused / timeout / không tìm được cổng RPPairing) thì báo riêng "LocalDevVPN chưa bật..." — KHÔNG xóa file ghép nối (bật VPN rồi chạy lại là dùng tiếp file cũ); chỉ lỗi "đóng kết nối giữa lúc Pair-Verify" mới là file cũ hết hiệu lực.
- **Luồng mới cho user:** lỡ gỡ ghép nối rồi cứ chạy lại tool như bình thường — tool tự ghép lại từ đầu, không cần xóa file nào.
- **CHƯA TEST end-to-end trên iPhone thật** — chỉ kiểm tra offline (mock nghiêm ngặt 18/18 + `--diag` 25/25 + test trọn luồng mới: file ghép nối cũ → Pair-Verify bị đóng kết nối → tool tự sao lưu + xóa file cũ → Pair-Setup mới (PIN mới) → Pair-Verify mới → createListener → TLS-PSK → CDTunnel → lockdownd QueryType trong 1 lần chạy với mock, và test VPN tắt thì báo rõ "LocalDevVPN chưa bật" mà KHÔNG xóa file). **Nói thật:** v9.9 sửa đúng chỗ dừng chết sau khi gỡ ghép nối (IMG_6138). Các bước sau Pair-Verify (TLS-PSK, CDTunnel, Apple ID, chứng chỉ, ký, cài) vẫn CHƯA từng chạy trên iPhone thật — lần test tới sẽ biết ngay: gỡ ghép nối rồi chạy lại mà trang web tự quay về bước 2/7 rồi nhảy sang bước 3/7 là đã qua chỗ kẹt cũ; nếu dừng ở bước nào thì log + chỉ số bước sẽ ghi rõ bước đó.

# signboot 9.8 — Tự chạy tiếp sau Pair-Setup + sửa chữ ký M5 + chỉ số bước mới

## Có gì mới trong v9.8 (2026-12-07) — Ghép nối được rồi nhưng không thấy gì nữa

- **Tiến bộ ở v9.7 (test thật, IMG_6134, 20:53):** sau 3–4 lần bấm Pair, Cài đặt hiện **SignBoot** là thiết bị đã ghép nối (Tên kiểu máy Mac17,7, Số sê-ri AAAAAAAAAAAA, Sử dụng sau cùng 7/12/26) — **Pair-Setup ĐÃ XONG trên iPhone thật**, file `rppairing.json` đã lưu. Nhưng sau đó **không thấy gì nữa**: PiP vẫn hiện mã PIN cũ 223707 + "SignBoot đang chờ…", trang web đứng yên ở bước 2/7, không có bước 3/7, không có form Apple ID.
- **Lỗi gốc 1 — Đợi nút "Tôi đã bấm Pair xong" tới 300 giây:** `sb_pairing.pair()` sau khi nối lockdownd xong lại đợi user bấm nút xác nhận Pair trên trang web — nhưng user đã bấm Pair trong Cài đặt từ bước Pair-Setup rồi nên nút đó không bao giờ được bấm, cả luồng đứng im 5 phút. Thậm chí thứ tự còn ngược: yêu cầu Pair của lockdownd MỚI là thứ hiện hộp "Tin cậy máy tính này?" trên máy — đợi bấm Tin cậy TRƯỚC KHI gửi yêu cầu thì hộp đó không bao giờ hiện. **v9.8: XÓA hẳn chỗ đợi nút đó — gửi yêu cầu Pair ngay**, hộp Tin cậy (nếu có) hiện trên máy, user bấm Tin cậy TRÊN MÁY, máy đã tin cậy rồi thì trả về ngay. Không cần bấm thêm nút nào trên trang web nữa.
- **Lỗi gốc 2 — Không cập nhật bước sau Pair-Setup:** chi số bước đứng yên ở 2/7 trong suốt Pair-Verify → TLS-PSK → CDTunnel → lấy UDID nên user tưởng tool chết. **v9.8: chỉ số bước mới — [1/7] LocalDevVPN, [2/7] Pair-Setup, [3/7] Pair-Verify → TLS → CDTunnel, [4/7] lấy UDID, [5/7] Apple ID, [6/7] chứng chỉ + profile, [7/7] ký + cài.** Ngay khi Pair-Setup xong, thẻ mã PIN biến mất khỏi trang web (không còn hiện mã PIN cũ), nút xác nhận Pair biến mất, PiP hiện "ĐÃ GHÉP NỐI / XONG" thay cho mã PIN cũ.
- **Lỗi gốc 3 — Chữ ký M5 không khớp material giả định (log 20:53:30):** log ghi "! Chu ky M5 cua may KHONG khop material gia dinh — van tiep tuc, se biet o Pair-Verify sau neu sai". Nguyên nhân: code cũ giả định máy ký `dev_pub || ident || A(384 byte SRP)` — máy thật KHÔNG ký dạng đó. HAP spec: máy ký `dev_pub || ident || dev_pub` (khóa lâu dài của chính máy ở cả 2 đầu); dạng Pair-Verify M2 là `dev_pub || ident || host_pub`. **v9.8: thử CẢ 3 dạng, ghi rõ dạng nào khớp; nếu KHÔNG dạng nào khớp thì DỪNG LUỒNG, hiện lỗi rõ "Chữ ký M5 không khớp — khóa phiên có thể sai, cần ghép lại" trên trang web, KHÔNG lưu file ghép nối xấu** (file xấu sẽ làm Pair-Verify sau này lỗi khó hiểu). Lưu ý: Method=3f trong TLV M5 chỉ là giá trị mặc định `b"?"` (M5 không có TLV Method) — không phải lỗi.
- **Luồng mới cho user:** xóa `.signboot` cũ → chạy 1 lệnh → bấm CHO PHÉP ở popup mạng cục bộ → bấm PiP → Cài đặt > Chế độ nhà phát triển > "Pair with signboot" → nhập mật khẩu máy → nhập mã PIN 6 số → **sau khi ghép xong, KHÔNG cần bấm thêm gì: trang web tự chuyển sang bước 3/7 rồi 4/7, rồi hiện form Apple ID ở bước 5/7** (nếu iOS hỏi "Tin cậy máy tính này?" thì bấm Tin cậy trên máy).
- **CHƯA TEST end-to-end trên iPhone thật** — chỉ kiểm tra offline (mock nghiêm ngặt 16/16 + `--diag` 25/25 + test trọn luồng mới: Pair-Setup → Pair-Verify → createListener → TLS-PSK → CDTunnel → lockdownd QueryType trong 1 lần chạy với MockRPPairingServer + test M5 chữ ký sai thì dừng luồng, không lưu file xấu). **Nói thật:** v9.8 sửa đúng chỗ dừng sau Pair-Setup (nút đợi 300 giây + không cập nhật bước) và chỗ M5. Các bước sau Pair-Setup (Pair-Verify, TLS-PSK, CDTunnel, Apple ID, chứng chỉ, ký, cài) vẫn CHƯA từng chạy trên iPhone thật — lần test tới sẽ biết ngay: ghép xong mà trang web tự nhảy sang bước 3/7 là đã qua chỗ kẹt cũ; nếu dừng ở bước nào thì log + chi số bước sẽ ghi rõ bước đó.

# signboot 9.7 — M3 thử 16 biến thể SRP + đổi tổ hợp SRP qua các lần Pair

## Có gì mới trong v9.7 (2026-12-07) — Log gói tin đầy đủ chứng minh M3 luôn sai proof, kể cả 8 biến thể v9.6

- **Log thật v9.6 (20:31, file pairing.log user gửi):** M1 tới → M2 gửi (734 byte, PIN hiện, ô nhập PIN hiện) → M3 tới (842–847 byte, seq 2, `startNewSession: false`, data bắt đầu `BgEDA/...` = TLV State=3, A 384B, M 64B) → host trả về khung 194 byte `BgEEBwEC` = TLV State=4 + Error 0x02 (M4 LỖI) **mọi lần chạy**. Tức là proof M3 sai với CẢ 8 biến thể v9.6 — padding u/K/M KHÔNG phải nguyên nhân.
- **Nghi phạm mới 1 — H(g):** 8 biến thể v9.6 không bao chiều `H(g)` trong `H(N) xor H(g)` của M — g có thể hash dạng 1 byte (RFC 5054) hoặc pad 384 byte (HAP-spec: mọi giá trị SRP cố định 384 byte). Nếu máy hash g dạng 384 byte thì M sai **100% mọi lần chạy** (không phải 1/256 như A/B pad) — đúng mẫu log thật. **v9.7: host thử 16 tổ hợp (8 cũ × H(g) dạng g1/g384) ngay trên máy, biến thể nào khớp thì dùng session_key đó đi tiếp, ghi rõ tên biến thể vào log (1 dòng).**
- **Nghi phạm mới 2 — Định danh SRP + dạng k:** định danh `I` trong `x = H(salt || H(I || ":" || PIN))` và dạng `k = H(N || g)` đều ảnh hưởng `v`/`B` gửi ở M2 nên **không thể thử ở M3** (toán SRP: S của máy tính bằng B đã gửi — đổi định danh/k ở M3 thì S không bao giờ khớp). **v9.7: host đổi TỔ HỢP SRP qua các lần Pair** — thứ tự: `("Pair-Setup", k=g1)` → `("Pair-Setup", k=g384)` → `(UUID host, k=g1)` → `(UUID host, k=g384)` → quay lại đầu. **Chỉ đổi tổ hợp sau 2 lần M3 thất bại LIÊN TIẾP với cùng tổ hợp** — vì host không phân biệt được "nhập sai PIN" với "tổ hợp sai": đổi ngay sau 1 lần thất bại sẽ làm lần nhập ĐÚNG kế cũng thất bại (B ở M2 đã đổi) và user phải Pair tới 5 lần mới quay lại tổ hợp đúng (đúng lỗi test (9) đã bắt được). UDID máy không có trong danh sách (chỉ biết ở M5, sau M3) và tên hiển thị máy ("iPhone của Hoang Da") không phải định danh giao thức.
- **KHÔNG ĐỔI `originatedBy` trên frame host (đính chính):** frame M4 lỗi của host ghi `"originatedBy": "device"` là ĐÚNG — log thật chứng minh frame của MÁY ghi `"originatedBy": "host"` (handshake, M1, M3 ở 20:15:21), còn frame host ghi `"device"` (BariStore §6: trong ghép nối tay, iPhone đóng vai "host" của giao thức, tool đóng vai "device"). M2 với `originatedBy="device"` đã được máy chấp nhận (ô nhập PIN hiện ra ở v9.4–v9.6) — đổi sang `"host"` sẽ làm hỏng M2 đang chạy được.
- **Luồng mới cho user:** xóa `.signboot` cũ → chạy 1 lệnh → bấm CHO PHÉP ở popup mạng cục bộ (hoặc bật tay trong Cài đặt > Mạng cục bộ) → bấm PiP → Cài đặt > Chế độ nhà phát triển > "Pair with signboot" → nhập mật khẩu máy → nhập mã PIN 6 số. **Nếu vẫn báo "Connection was invalidated": bấm Pair lại với mã PIN mới** — nhập sai PIN 1 lần không sao (tổ hợp giữ nguyên, nhập đúng PIN mới là qua); nếu tổ hợp SRP sai thì sau 2 lần thất bại liên tiếp host tự đổi tổ hợp mới (tối đa 8 lần Pair thì thử hết 4 tổ hợp rồi quay lại đầu); log sẽ ghi rõ tổ hợp nào đã khớp khi qua được M3.
- **CHƯA TEST end-to-end trên iPhone thật** — chỉ kiểm tra offline (mock nghiêm ngặt 14/14 + `--diag` 25/25 + frame thật "AAEABgEB"/"czrEP8" + log pairing.log thật 20:31). **Nói thật:** v9.7 sửa đúng 2 nghi phạm còn lại sau khi log chứng minh padding không phải nguyên nhân (H(g) + định danh/k). Lần test tới sẽ biết ngay: nhập PIN xong mà qua được (không báo lỗi nữa) là đã qua M3; log sẽ ghi rõ biến thể SRP và tổ hợp nào đã khớp.

# signboot 9.6 — M3 thử 8 biến thể SRP + kích hoạt popup Mạng cục bộ mạnh hơn

## Có gì mới trong v9.6 (2026-12-07) — Nhập PIN đúng vẫn báo "Connection was invalidated" + popup Mạng cục bộ không bao giờ hiện

- **Tiến bộ ở v9.5 (test thật, IMG_6130, 20:15):** PiP hiện PIN 280725, máy HIỆN ô nhập PIN 6 số, nhập PIN xong iOS vẫn báo "Không thể ghép đôi với 'SignBoot' — Internal logic error: Connection was invalidated" (giống hệt v9.4, đã thử mấy lần).
- **Lỗi gốc 1 — Proof M3 chỉ tính theo 1 dạng mã hóa (NGHI PHẠM CHÍNH):** host tính proof M3 bằng 1 dạng duy nhất (u = H(A pad384 || B pad384), K = SHA512(S tối thiểu), M dùng A/B tối thiểu) theo BariStore mục 6 — nhưng HAP spec / máy thật có thể dùng dạng KHÁC (A/B/K pad 384, hoặc u dùng A/B tối thiểu). Mock dùng CHUNG code `srp_client_*` với host nên giả định sai không bao giờ bị phát hiện (đúng bài học nhóm SRP 2048-bit ở v8.7). **v9.6: host THỬ CẢ 8 TỔ HỢP (u pad/tối thiểu × K pad/tối thiểu × M pad/tối thiểu) ngay trên máy — không cần thêm vòng đi lại với iPhone — biến thể nào khớp thì dùng session_key của biến thể đó đi tiếp (M4/M5/M6), ghi rõ tên biến thể vào log (1 dòng).** Mock giờ tính SRP bằng code RIÊNG trong `sb_mockdevice.py` (`_mock_srp_client`, không dùng `srp_client_*` nữa) và có thể gửi M3 theo từng biến thể (minimal/padded/min-u/min-u-pad) để test. Nếu cả 8 biến thể đều không khớp thì vẫn gửi M4 lỗi + PIN mới như v9.5 (không đóng im lặng).
- **Lỗi gốc 2 — Kích hoạt popup Mạng cục bộ v9.4/v9.5 KHÔNG tạo được lưu lượng thật:** (a) UDP broadcast tới `.255:5353` bị Errno 13 trong a-Shell nên gửi không đi; (b) TCP connect tới (IP Wi-Fi, 49152) — KHÔNG có gì nghe ở 49152 trước khi Pair-Setup mở listener nên connect thất bại, không có lưu lượng mạng cục bộ thật nào cả. **v9.6: browse Bonjour THẬT — gửi query PTR `_services._dns-sd._udp.local` tới IP Wi-Fi:5353 bằng unicast (đường a-Shell gửi được, v7.5) + lắng nghe trả lời 2 giây — và TCP connect tới (IP Wi-Fi, cổng web UI — web UI đang nghe ở 0.0.0.0) — cả 2 đều TRƯỚC KHI mở trang web.** Trang web hiện thêm cảnh báo: **iOS CHỈ HỎI 1 LẦN — nếu trước đây đã bấm TỪ CHỐI thì popup sẽ KHÔNG bao giờ hiện lại nữa, phải bật tay trong Cài đặt > Quyền riêng tư & Bảo mật > Mạng cục bộ > bật a-Shell**; server đếm số lần trang fetch `/api/ping` tới được và hiện lên trang để biết yêu cầu có tới thật không.
- **Luồng mới cho user:** xóa `.signboot` cũ → chạy 1 lệnh → **thấy popup mạng cục bộ thì bấm CHO PHÉP** (nếu không thấy popup thì kiểm tra Cài đặt > Quyền riêng tư & Bảo mật > Mạng cục bộ > a-Shell — có thể đã bị từ chối từ trước) → bấm **"Đã cho phép"** trên trang → bấm PiP → Cài đặt > Chế độ nhà phát triển > "Pair with signboot" → nhập mật khẩu máy → nhập mã PIN 6 số.
- **CHƯA TEST end-to-end trên iPhone thật** — chỉ kiểm tra offline (mock nghiêm ngặt + `--diag` 25/25 + frame thật "AAEABgEB"/"czrEP8"). **Nói thật:** v9.6 sửa đúng 2 nghi phạm còn lại sau v9.5 (dạng mã hóa SRP của M3 + popup Mạng cục bộ). Lần test tới sẽ biết ngay: nhập PIN xong mà qua được (không báo "Connection was invalidated" nữa) là đã qua M3; log sẽ ghi rõ biến thể SRP nào đã khớp.

# signboot 9.5 — M3 đã tới nhưng kết nối bị vô hiệu sau khi nhập PIN

## Có gì mới trong v9.5 (2026-12-07) — Ô nhập PIN đã hiện, nhập PIN xong báo "Connection was invalidated"

- **Tiến bộ ở v9.4 (test thật, IMG_6128, 20:01):** PiP hiện PIN 643056, máy HIỆN ô nhập PIN 6 số, user nhập PIN xong iOS báo "Không thể ghép đôi với 'SignBoot' — Internal logic error: Connection was invalidated". Tức là đã tới M3 rồi kết nối mới chết — lỗi nằm ở đường M3, không phải M1/M2 nữa.
- **Lỗi gốc 1 — M3 chỉ được nhận trên ĐÚNG kết nối gửi M2:** máy thật đã chứng minh nó mở kết nối mới giữa chừng (log v9.2: đóng #1 sau handshake, mở #2). Nếu máy gửi M3 trên kết nối MỚI, code cũ thấy frame không phải handshake thì báo "máy không gửi handshake" rồi ĐÓNG kết nối — iOS báo "Connection was invalidated". **v9.5: M3 (State=3) và M5 (State=5) được nhận trên BẤT KỲ kết nối nào trong cùng lần chạy** khi đang đợi bước đó (SRP ctx dùng chung, chiếm bước nguyên tử dưới lock), M4/M6 gửi ngay trên chính kết nối M3/M5 tới (seq riêng đếm từ 0).
- **Lỗi gốc 2 — Gửi lại M2 sau 5 giây (BỎ HẲN):** user đọc PIN trên PiP rồi nhập vào máy LUÔN mất hơn 5 giây, nên lần gửi lại này chạy ở gần MỌI lần test thật. Nó ăn 1 số sequence (M4 sau đó thành seq 3 thay vì 2) và đưa máy vào trạng thái sai (máy đợi M3 thì nhận thêm 1 M2). **v9.5: KHÔNG gửi lại M2 nữa; chờ M3 trọn 120 giây kể từ M2.** M1 lặp lại trong lúc đợi M3 thì gửi lại M2 CŨ (cùng salt/B/PIN).
- **Lỗi gốc 3 — Proof M3 sai thì đóng im lặng:** code cũ raise lỗi rồi đóng kết nối, không gửi gì — máy chỉ thấy kết nối chết nên báo "Connection was invalidated". **v9.5: proof sai thì gửi M4 dạng lỗi (State=4 + TLV_ERROR 0x02), ghi 1 dòng lý do, đánh dấu PIN sai, đưa về đợi M1 mới — bấm Pair lại thì M1 kế cấp PIN MỚI, thử lại mà KHÔNG cần chạy lại tool.**
- **Chưa làm được:** chưa test end-to-end trên iPhone thật. Toán học SRP (u, K, proof M) giữ nguyên theo BariStore mục 6 — mock dùng chung code nên không tự chứng minh được phía máy thật; nếu M3 vẫn báo proof sai trên máy thật (log ghi rõ 4 byte đầu của proof tính được/nhận được), nghi phạm tiếp theo là dạng u/K của máy khác (pad thay vì tối thiểu) — sẽ sửa khi có bằng chứng log.

# signboot 9.4 — M2 đúng khung + xin quyền Mạng cục bộ trước khi Pair

## Có gì mới trong v9.4 (2026-12-07) — PIN đã hiện trên PiP nhưng ô nhập PIN không hiện

- **Lỗi gốc 1 — M2 gửi sai khung (từ test thật v9.3, IMG_6125):** bấm Pair xong PIN ĐÃ hiện trên PiP (M1 đọc được, M2 đã tạo) nhưng máy KHÔNG BAO GIỜ hiện ô nhập PIN 6 số. Nguyên nhân: v9.3 gửi M2 dạng `{"event": ...}` Ở MỨC GỐC, trong khi M1 thật của máy (IMG_6122) LỒNG trong `message.plain._0.event` — và phản hồi handshake được máy chấp nhận vì nó lồng trong `message.plain._0.response`. Máy chỉ đọc pairingData bên trong `message.plain._0.event` nên M2 ở mức gốc bị bỏ qua hoàn toàn. **v9.4: M2/M4/M6 gửi đúng khung `message.plain._0.event` như chính máy gửi M1** (`sb_pairsetup.py` `_send_pairing_tlv`). Mock nghiêm ngặt giờ CHỈ chấp nhận dạng lồng này (M2/M4/M6 dạng event mức gốc bị từ chối) để test bắt được lỗi này.
- **Lỗi gốc 2 — M3 chờ quá ngắn, M2 chỉ gửi 1 lần:** v9.3 chờ M3 có 30 giây (user chưa kịp đọc PIN trên PiP rồi nhập vào máy), M2 chỉ gửi đúng 1 lần. **v9.4: M3 chờ tới 120 giây; 5 giây đầu không thấy M3 thì gửi LẠI M2 CŨ 1 lần (cùng salt/B/PIN, không tạo mới) rồi chờ tiếp.** Kết nối vẫn mở trong lúc chờ M3, không đóng sau khi gửi M2.
- **Quyền Mạng cục bộ — kích hoạt popup như siboot (IMG_6125):** siboot kích hoạt được popup iOS "Cho phép 'a-Shell mini' tìm các thiết bị trên mạng cục bộ?" khi chuẩn bị qua trình duyệt; signboot chưa bao giờ kích hoạt được vì server web chỉ nghe 127.0.0.1 (loopback — iOS MIỄN quyền Mạng cục bộ cho loopback) nên không có lần truy cập mạng cục bộ nào. **v9.4: server web bind 0.0.0.0 (nghe cả IP Wi-Fi), trang vừa mở lên là fetch ngay tới `http://<IP-Wi-Fi>:port/api/ping` để iOS hiện popup xin quyền** (`sb_webui.py`, kèm CORS cho fetch cross-origin). Trang có thẻ **"BƯỚC 0 — Cho phép mạng cục bộ"** chữ to: "Bấm CHO PHÉP ở popup mạng cục bộ, rồi mới bấm Pair" + nút **"Đã cho phép — Bắt đầu ghép nối"**; luồng chính CHỜ nút này (tối đa 300 giây) rồi mới ghép nối. Python cũng kích hoạt 1 lần từ phía mình (UDP broadcast + TCP tới IP Wi-Fi, `signboot.py` `_trigger_local_network_prompt`). Nếu không thấy popup: vào Cài đặt > Quyền riêng tư & Bảo mật > Mạng cục bộ > bật a-Shell. Lưu ý thật: bind 0.0.0.0 nghĩa là trang web + file pairing.log (chỉ có salt/B công khai, KHÔNG có PIN/mật khẩu) mở được từ cùng Wi-Fi trong lúc tool chạy; server tắt ngay khi tool kết thúc.
- **Luồng mới cho user:** xóa `.signboot` cũ → chạy 1 lệnh → trang web mở → **thấy popup mạng cục bộ thì bấm CHO PHÉP → bấm "Đã cho phép" trên trang** → bấm PiP → Cài đặt > Chế độ nhà phát triển > "Pair with signboot" → nhập mật khẩu máy → **ô nhập PIN 6 số hiện ra** → nhập PIN trên PiP/web.
- **CHƯA TEST end-to-end trên iPhone thật** — chỉ kiểm tra offline (mock nghiêm ngặt + `--diag` + frame thật "AAEABgEB"/"czrEP8"). **Nói thật:** v9.4 sửa đúng 2 chỗ khiến ô nhập PIN không hiện (khung M2 + quyền Mạng cục bộ). Lần test tới sẽ biết ngay: ô nhập PIN hiện ra sau khi bấm Pair là đã qua M2.

# signboot 9.3 — M1 ĐÃ TỚI, M2 PHẢI ĐI: viết lại đường Pair-Setup M1→M6 cho chạy được trên iPhone thật (từ frame thật, IMG_6122, 2026-12-07 19:09)

## Có gì mới trong v9.3 (2026-12-07) — sửa gốc để chạy, không thêm log đi tìm lỗi

- **Lỗi gốc (từ file `pairing.log` thật, không phải đoán):** iPhone thật ĐÃ gửi M1 lúc 19:09:39, cùng kết nối #1, cùng giây với handshake — nhưng code không bao giờ gửi M2. Nguyên nhân: M1 của máy thật LỒNG trong tin plain — `{"message":{"plain":{"_0":{"event":{"_0":{"pairingData":{"_0":{"kind":"setupManualPairing","startNewSession":true,"sendingHost":"iPhone cua Hoang Da","data":"AAEABgEB"}}}}}}}}` — trong khi parser cũ chỉ tìm pairingData ở 3 chỗ cố định, không chỗ nào khớp dạng lồng này, nên trả None, báo lỗi "đợi pairingData", đóng kết nối. Mock cũ chỉ gửi M1 dạng event ở mức gốc nên test không bao giờ bắt được lỗi này — mock chỉ là công cụ test, máy thật mới là đích.
- **Parser viết lại (`sb_pairsetup.py`, `_pairing_data_dict` mới + `_pairing_tlv_from_envelope` viết lại):** quét ĐỆ QUY tìm khóa `pairingData` ở bất kỳ độ sâu nào trong envelope (event ở mức gốc, event lồng trong plain, plain trực tiếp), bóc các lớp `_0`, lấy `data` (base64 hoặc bytes). "AAEABgEB" giải ra đúng TLV Method=0, State=1.
- **Đường Pair-Setup M1→M6 viết lại gọn (`_try_session`):** 1 đường thẳng duy nhất — handshake → M1 → M2 (salt 16B + B 384B) → M3 kiểm tra proof → M4 → M5 giải mã → M6 → lưu file ghép nối. Bỏ hết đồ thừa trong đường này: bỏ thread nhịp tim chờ M1 (chờ 120s bằng recv thường là đủ, mỗi kết nối đã chạy thread riêng), bỏ ghi log từng bước ra 2 nơi, bỏ các chú thích lịch sử dài. M1 hợp lệ LUÔN có 1 lần gửi M2 — nếu tạo salt/B hoặc gửi lỗi thì thử lại 1 lần với salt/B mới (cùng PIN) rồi mới báo lỗi. PIN cấp ở M1, hiện lên web/PiP để nhập.
- **Mock giờ gửi đúng khung thật (`sb_mockdevice.py`):** M1/M3/M5 của mock giờ gửi dạng event lồng trong plain như iPhone thật (kèm kind/startNewSession true/sendingHost) — `--diag` giờ kiểm tra đúng cái máy thật gửi.
- **Test mới (dựa trên FRAME THẬT, không phải frame mock tự chế):** (a) fake device gửi đúng handshake thật (correlationIdentifier "czrEP8") rồi gửi M1 bằng đúng chuỗi base64 trong log thật ("AAEABgEB") dạng lồng event-trong-plain — host PHẢI gửi M2 (State=2, salt 16B, B 384B tối thiểu) trên CÙNG kết nối; (b) trọn M1–M6 với M3/M5 cùng dạng lồng như máy thật; (c) `--diag` vẫn 24/24 (mock đã đổi sang khung thật).
- **CHƯA TEST end-to-end trên iPhone thật** — chỉ kiểm tra offline với frame thật đã ghi được. **Nói thật:** v9.3 sửa đúng chỗ khiến M1 tới rồi mà M2 không gửi, và đường M1→M6 đã viết lại gọn để chạy qua được hết — lần test tới trên máy thật sẽ biết ngay: ô nhập PIN hiện ra sau khi bấm Pair là đã qua M2, nhập PIN đúng là qua M3–M6.

# signboot 9.2 — sửa triệt để lỗi kẹt ở M1 (theo yêu cầu "Sửa triệt để lỗi M1 đi anh :))")

## Có gì mới trong v9.2 (2026-12-07) — không đoán thêm trường nào nữa, sửa 6 chỗ cấu trúc khiến M1 không bao giờ tới được

- **Log gói tin ra FILE `pairing.log` (Documents/.signboot/pairing.log):** mọi byte gửi/nhận trên listener Pair-Setup đều ghi ra file này (timestamp, hướng SEND/RECV, kết nối #N, số byte, 200 byte đầu hex + chữ in được) — file còn nguyên cả khi tool tắt, không cần copy log trên màn hình. Web UI có nút **"Tải log ghép nối"** tải file này về; lúc chạy tool cũng in đường dẫn file ra log. Nếu v9.2 vẫn kẹt ở M1, gửi file này là biết chính xác máy đã gửi gì (hay không gửi gì) trước khi đóng.
- **Phản hồi handshake gửi TRƯỚC, ghi log SAU (triệt để):** v8.9/v9.0 đã gửi trước khi ghi log dài, nhưng `_recv_envelope` vẫn ghi log raw + quét đệ quy tìm identifier TRƯỚC khi gửi. v9.2 đọc frame ở chế độ im lặng (chỉ ghi ra FILE, nhanh) → phân tích tối thiểu → gửi phản hồi NGAY → rồi mới ghi log đầy đủ (raw hex, toàn bộ request/response JSON, thời gian xử lý ms). Giữa lúc nhận xong request và lúc gửi xong response không còn xử lý nào khác ngoài xây dict response.
- **M1 trên BẤT KỲ kết nối nào, kể cả gửi thẳng không handshake lại:** máy có thể đóng kết nối #1 sau khi nhập passcode rồi gửi M1 THẲNG trên kết nối #2 (không handshake lại) — host đọc frame đầu rồi phân biệt: handshake thì xử lý như cũ, M1 thẳng thì chấp nhận chỉ khi đã có handshake trước đó trong cùng lần chạy (ctx SRP dùng chung, PIN + salt/B cấp/cập nhật nguyên tử dưới 1 lock RLock nên 2 kết nối M1 cùng lúc không cấp 2 PIN khác nhau hay ghi đè salt/B của nhau). Log ghi rõ "M1 ở kết nối #N (handshake ở kết nối #M)". M1 thẳng mà chưa từng handshake thì bị từ chối (sai giao thức).
- **Accept nhanh + backlog lớn:** accept poll 0.5s → 0.05s, backlog 16 → 64, thread-per-connection đã kiểm tra lại — kết nối #2 (sau passcode) được accept gần như ngay lập tức.
- **SRP tính trước:** hằng số k (SHA512 trên N 3072-bit) tính 1 lần lúc chạy và cache; thời gian tạo salt/B ở mỗi M1 được đo bằng ms, cảnh báo nếu >500ms.
- **Nhịp tim chờ M1:** vẫn chờ 120 giây, nhưng cứ 10 giây ghi 1 dòng "vẫn chờ M1 ... giây — kết nối còn mở/đã đóng" (kiểm tra bằng MSG_PEEK, không tiêu thụ dữ liệu) để thấy kết nối còn sống hay đã chết trong lúc nhập passcode.
- **Test mới:** (a) mock handshake ở kết nối #1, đóng, gửi M1 ở kết nối #2 → host tới M2 cùng PIN/ctx dùng chung; (b) mock gửi M1 trễ 20 giây trên cùng kết nối → host tới M2; (c) file pairing.log có đủ SEND/RECV + hex + kết nối #1/#2; (d) GET /api/pairing-log tải được file; `--diag` vẫn 24/24.
- **CHƯA TEST end-to-end trên iPhone thật** — chỉ kiểm tra offline. **Nói thật:** v9.2 sửa mọi chỗ cấu trúc có thể khiến M1 không tới được mà không cần đoán thêm trường nào. Nếu máy thật vẫn kẹt ở M1, file pairing.log lần này sẽ cho biết chính xác: máy có gửi M1 không, gửi ở kết nối nào, đóng lúc nào — thay vì chỉ đoán. Nếu log cho thấy handshake xong mà máy không gửi gì rồi đóng, và watchdog gap max lớn (>3.5 giây), thì a-Shell bị iOS tạm dừng dù đã PiP + âm thanh im lặng đúng chuẩn, và không có code Python nào trong a-Shell sửa được bước đó.

# signboot 9.1 — web UI không còn chết khi user rời trang sang Cài đặt

## Có gì mới trong v9.1 (2026-12-07) — sửa lỗi sập tool ở IMG_6120 (chạy v9.0, 18:31)

- **Lỗi:** user rời trang web sang Cài đặt để bấm "Pair with signboot" → trình duyệt nội bộ đóng kết nối HTTP giữa lúc server đang đọc dòng request → `ConnectionResetError: [Errno 54] Connection reset by peer` ném ra từ `rfile.readline` trong `handle_one_request`, `ThreadingHTTPServer` mặc định in TOÀN BỘ traceback ra terminal rồi tool tắt hẳn (prompt `[Documents]$` trở lại) — đúng lúc iPhone gửi M1 thì tool đã tắt.
- **Sửa:** web UI dùng server riêng `_ResilientHTTPServer` — `handle_error()` chỉ ghi 1 dòng ngắn khi client ngắt đột ngột (`ConnectionResetError` / `BrokenPipeError` / `ConnectionAbortedError`), không bao giờ in traceback; mọi request được bọc trong `handle()` nên RST giữa lúc đọc request hay ghi response chỉ đóng kết nối đó, server vẫn phục vụ request sau. `serve_forever` chạy trong thread có bảo vệ, chết thì thử khởi động lại 1 lần rồi ghi log.
- **Cùng lỗi, kiểm tra hết codebase:** `sb_pairsetup` (recv/sendall RST → `_PeerClosed` 1 dòng, chờ kết nối tiếp theo), `sb_rppairing` (→ `SignBootError` 1 dòng), `sb_cdtunnel` (→ `CDTunnelError` 1 dòng), `sb_mdns` (lỗi nghe query ghi 1 dòng thay vì `break` im lặng), `sb_tlspsk` đã đúng từ trước (không sửa). Web UI không mở được thì `main()` chạy luồng terminal thay thế thay vì dừng tool; lỗi không ngờ ở `main()` ghi 1 dòng lên cả terminal lẫn trang web, không in traceback.
- **Test mới:** web UI chịu 3 lần RST liên tiếp (đọc dở request line / đóng ngay không gửi gì / RST trước khi đọc response) — không traceback, vẫn phục vụ request sau; Pair-Setup mock TCP RST giữa handshake — host ghi 1 dòng, chờ tiếp; `--diag` vẫn 24/24.
- **CHƯA TEST end-to-end trên iPhone thật** — chỉ kiểm tra offline. **Nói thật:** v9.1 chỉ sửa lỗi tool tự tắt khi user rời trang; nó KHÔNG sửa được chỗ kẹt M1 (PIN 6 số vẫn chưa bao giờ hiện trên máy thật). Nếu v9.1 vẫn kẹt ở M1, lần này tool ít nhất không tắt giữa chừng nên log sẽ còn nguyên để chụp.

# signboot 9.0 — vì sao ô nhập mã PIN 6 số không bao giờ hiện

## Có gì mới trong v9.0 (2026-12-07) — nghiên cứu lại đúng chỗ kẹt: handshake xong, mật khẩu máy xong, mà PIN không hiện

- **Ô nhập PIN chỉ hiện SAU KHI máy nhận được M2 hợp lệ** (BariStore §1: bấm Pair → kết nối → handshake → M1 (máy) → tạo mã → M2 (salt, B) → user nhập mã). Mật khẩu máy (passcode) user nhập GIỮA handshake và M1 — kết nối TCP phải sống sót trong lúc chờ user nhập passcode (vài giây đến vài chục giây). Mọi log thật v8.1–v8.9 đều kẹt đúng chỗ này: handshake xong, máy đóng trước M1.
- **Chu kỳ kết nối sau passcode (BariStore §6):** máy chủ động, MỘT kết nối duy nhất: handshake → M1 trên CÙNG kết nối, host KHÔNG gửi thêm frame nào giữa handshake và M1. Log thật thì máy đóng kết nối #1 sau handshake, có thể mở kết nối #2 sau khi nhập passcode xong. Code đã chịu được mẫu này từ v8.7 (thread mỗi kết nối + test 6 mock), nhưng khi kết nối đóng sau handshake chỉ ghi "ĐÓNG TRƯỚC M1" chung chung. v9.0 phân biệt riêng: trả sentinel `closed-after-handshake` (không phải lỗi, PIN/SRP không đổi) + **quảng bá gấp (burst) 3 lần** để mục "Pair with signboot" luôn tươi cho lần nối lại, và **ghi log theo từng kết nối #N**: handshake ở kết nối #N nào, M1 ở kết nối #N nào, bao nhiêu giây từ lúc gửi phản hồi handshake tới lúc M1 đến / tới lúc máy đóng.
- **LỖI THẬT TÌM ĐƯỢC Ở v9.0 — `autoplay`:** cả 2 thẻ `<video>` (web UI + keepalive.html) đều có thuộc tính `autoplay` — BariStore §9 mục 1 CẤM DỨT: "No autoplay attribute, no play() outside the Start tap" vì WKWebView của a-Shell không set `allowsInlineMediaPlayback` nên MỖI `play()` ngoài gesture bấm nút đều mở FULLSCREEN player trên iPhone, làm PiP tắt (đúng triệu chứng "PiP tự động ngắt" ở v8.2). v9.0 bỏ `autoplay`; chỉ phát lại khi ĐANG Ở PiP (pause / ẩn-hiện trang / mỗi 1 giây trong PiP), còn `play()` trong gesture bấm nút PiP giữ nguyên (PiP trước, `play()` sau).
- **Phản hồi handshake QUAY VỀ DẠNG BARISTORE (như v8.6):** chỉ dạng này có bằng chứng ghép nối thật (12 lần, iPhone 14 / iOS 27.2.1): `forRequestIdentifier=0` SỐ NGUYÊN, KHÔNG `correlationIdentifier`. Tổ hợp v8.9 (0 + echo corr) là phỏng đoán chưa bao giờ được chứng minh trên máy thật, và lần chạy v8.9 cũng thất bại — dừng đoán thêm. Mock nghiêm ngặt đổi theo: từ chối dạng echo v8.9.
- **Accept loop kiểm tra lại:** đã thread-per-connection từ v8.7 — v9.0 bỏ luôn `done.wait(0.05)` sau mỗi accept và tăng backlog 8 → 16, để kết nối #2 (sau passcode) được xử lý ngay cả khi kết nối #1 vẫn đang chờ M1 120 giây.
- **Test mới (7):** mock handshake xong, chờ 20 giây (mô phỏng nhập passcode) rồi gửi M1 trên CÙNG kết nối — host phải tới được M2. Test (6) cũ vẫn giữ: kết nối #1 đóng trước M1, kết nối #2 M1 chậm 15 giây — host tới được M2.
- **CHƯA TEST end-to-end trên iPhone thật** — chỉ kiểm tra offline (mock nghiêm ngặt 7/7 + `--diag` 24/24). **Nói thật:** nếu v9.0 vẫn kẹt ở M1, lần này log ghi rõ từng kết nối #N + số giây handshake→M1/đóng — chụp 2 dòng đó gửi là biết ngay là do phản hồi bị bỏ (đóng <2 giây), do user nhập passcode chậm (đóng sau vài giây, rồi nối lại), hay do a-Shell bị tạm dừng (watchdog gap max lớn). Nếu gap max lớn (>3.5 giây) thì a-Shell bị iOS tạm dừng dù đã PiP + âm thanh im lặng đúng chuẩn, và không có code Python nào trong a-Shell sửa được bước đó.

# signboot 8.9 — kiểm tra giả thuyết: vì sao sửa cả chục lần vẫn kẹt ở M1

## Có gì mới trong v8.9 (2026-12-07) — chẩn đoán ĐẠT 24/24 mà máy thật vẫn kẹt ở M1 qua v8.1–v8.8

- **Kiểm tra giả thuyết bằng log thật + đọc code (không đoán thêm trường):**
  - Sai định dạng handshake / SRP / TXT / authTag → **BÁC BỎ**: chẩn đoán mock ĐẠT 24/24, handshake hoàn tất trên máy thật, mock nghiêm ngặt kiểm tra từng trường; nhóm SRP sai cũng đã sửa ở v8.7 và M1 tới trước SRP nên không liên quan.
  - Cổng SRV / A record sai → **BÁC BỎ**: máy NỐI ĐƯỢC tới listener (log thấy kết nối từ 192.168.1.4).
  - `attemptPairVerify=true` → **BÁC BỎ** ở lần chạy v8.7 (17:17): không thấy dòng dừng chạy, vẫn chờ M1.
  - a-Shell bị tạm dừng → **VẪN CÓ THỂ**: chưa bao giờ thấy dòng "watchdog bị trễ" hay "thời gian xử lý handshake" trong ảnh log (chỉ gửi đuôi log); v8.9 đưa 2 số này lên **dòng trạng thái 30 giây** để lần tới chụp là biết ngay.
  - Máy đòi echo `correlationIdentifier` trong phản hồi handshake → **TỔ HỢP CHƯA BAO GIỜ THỬ**: v8.4 echo CHUỖI vào `forRequestIdentifier`, v8.6 bỏ hẳn trường — cả 2 đều thất bại. v8.9 gửi `forRequestIdentifier=0` (SỐ NGUYÊN) + `correlationIdentifier` echo `{"value": ...}` (RemoteXPC ghép phản hồi với request bằng correlationIdentifier).
  - M1 chỉ chờ 10 giây (v8.5) trong khi user phải nhập mật khẩu máy (passcode) trước khi máy gửi M1 → **VẪN CÓ THỂ**: v8.9 cho M1 tới **120 giây** (thread-per-connection nên chờ lâu không chặn listener).
  - Âm thanh im lặng bằng WebAudio (không phải `<audio>`) → **LỆCH VỚI CÁCH CHỨNG MINH** của BariStore §9: v8.9 thêm phần tử `<audio>` lặp file WAV im lặng 1 giây (8kHz, 16-bit mono, tạo ngay trong JS), bật trong lần bấm nút PiP.
  - Giữa handshake và M1 host KHÔNG gửi thêm frame nào (BariStore §6: M1 do máy gửi ngay sau phản hồi handshake, cùng kết nối) — nếu máy đóng thì là do phản hồi bị bỏ hoặc a-Shell trễ; v8.9 **gửi phản hồi TRƯỚC, ghi log đầy đủ SAU**.
- **Mock nghiêm ngặt cập nhật:** chỉ gửi M1 khi phản hồi handshake có đủ `forRequestIdentifier=0` số nguyên + `correlationIdentifier` echo; thêm test âm v8.6 (không echo → không M1) và test (6): kết nối #1 handshake xong đóng trước M1, kết nối #2 handshake xong chờ 15 giây (nhập passcode) mới gửi M1 — host phải sống sót và tới được M2.
- **CHƯA TEST end-to-end trên iPhone thật** — chỉ kiểm tra offline (mock nghiêm ngặt 6/6 + `--diag` 24/24). **Nói thật:** nếu v8.9 vẫn kẹt ở M1, dòng trạng thái 30 giây giờ hiện luôn `handshake xử lý: X ms, attemptPairVerify: ..., watchdog gap max: Y giây` — chụp dòng đó gửi là biết chắc là do tạm dừng hay do phản hồi bị bỏ. Nếu gap max lớn (>3.5 giây) thì a-Shell bị iOS tạm dừng dù đã PiP + âm thanh im lặng, và không có code Python nào trong a-Shell sửa được bước đó.

# signboot 8.8 — làm theo CÁCH SIBOOT từ đầu đến cuối (nghiên cứu lại toàn bộ)

## Có gì mới trong v8.8 (2026-12-07) — chẩn đoán ĐẠT 24/24 mà máy thật vẫn kẹt ở M1, nên nghiên cứu lại cách siboot làm rồi làm theo

- **Bằng chứng (IMG_6114, 17:17):** chẩn đoán mock ĐẠT 24/24 (M2 salt 16 byte, B 384 byte tối thiểu bit_length 3072, PIN đọc được từ web/pin.json), nhưng máy thật vẫn kẹt ở M1 — log 17:16:45–17:17:15: 1 kết nối, bước xa nhất M1, query mDNS: 1. Tin host gửi đã đúng theo mock, nên chỗ khác phải nằm ở cách chạy trên máy thật: thời gian, giữ sống, mDNS, PiP, hoặc thứ tự thao tác.
- **Nghiên cứu siboot (chỉ đọc tài liệu công khai, KHÔNG copy code):** BariStore `docs/pairing.md` §1–12 (chạy thật 12 lần, iPhone 14 / iOS 27.2.1) + siboot `ashell/README.md` + Zeus guide. Lưu ý thật: siboot a-Shell 2.0–2.1 mới test trên Mac, phần PiP pairing trong a-Shell trên iPhone của siboot ghi rõ là "chưa chạy thử" — nên phần lớn cách làm lấy từ BariStore, là engine siboot chạy trên.
- **S1 — PIN chỉ tạo ở M1:** siboot KHÔNG sinh PIN từ đầu; PiP lúc đầu chỉ hiện "WAITING FOR SETTINGS", mã 6 số chỉ hiện sau khi máy gửi M1 (sai mã thì lần thử sau cấp mã mới, tối đa 3 lần). v8.7 đã có hàm cấp PIN ở M1 nhưng hàm chạy chính vẫn sinh PIN sẵn từ đầu. v8.8: ctx PIN=None, PIN thật chỉ được tạo + đăng lên PiP/web ngay khi máy gửi M1, trước khi gửi M2.
- **S2 — PiP đúng cách siboot (BariStore §9):** vẽ canvas bằng `setInterval` 250ms (không dùng `requestAnimationFrame` — rAF dừng khi trang xuống nền), `captureStream(8)`, video ở hộp 2×2 px opacity 0.02 (KHÔNG BAO GIỜ `display:none` — WebKit dừng frame nếu ẩn hẳn), 1 pixel đổi màu mỗi lần vẽ để stream luôn gửi frame mới, bấm PiP TRƯỚC rồi `play()` SAU (ngược lại mở fullscreen), phát lại khi video bị pause / khi trang ẩn-hiện / mỗi 1 giây trong lúc ở PiP, xin lại PiP nếu lỡ mở fullscreen. Áp dụng cả cho trang web chính và trang `keepalive.html` (luồng terminal).
- **S3 — mDNS theo nhịp siboot:** quảng bá mỗi 1 giây trong 30 giây đầu, rồi mỗi 3 giây (trước đây 1 giây mãi); goodbye TTL=0 gửi 2 lần lúc dừng.
- **S4 — Cổng listener luôn ngẫu nhiên 49200–61199** (trước đây thử 49153 cố định trước — 49153 là cổng RPPairing của máy).
- **S5 — Query kích hoạt Local Network:** gửi 1 query mDNS tới IP Wi-Fi của chính máy trước khi ghép nối lần đầu, để iOS hỏi cấp quyền Mạng cục bộ cho a-Shell lúc a-Shell đang ở trước màn hình; 20 giây không có query nào tới thì cảnh báo quyền có thể bị từ chối.
- **S6 — Watchdog tự hỏi listener:** mỗi ~30 giây TCP-connect tới 127.0.0.1:cổng-listener, lỗi thì warn rõ (socket chết / a-Shell bị tạm dừng). Kết nối probe này hiện trong log dạng "kết nối THĂM DÒ".
- **CHƯA TEST end-to-end trên iPhone thật** — chỉ kiểm tra offline (mock nghiêm ngặt full M1–M6 + PIN-o-M1 + `--diag` 24/24). **Nói thật:** đường prefix 128-bit ngẫu nhiên cho web UI của siboot CHƯA làm (chỉ liên quan bảo mật, không ảnh hưởng stall M1); và nếu a-Shell vẫn bị iOS tạm dừng giữa handshake và phản hồi dù đã PiP đúng cách, thì không có code Python nào trong a-Shell sửa được. Chạy thử: bấm nút "Chạy chẩn đoán (mock)" trước — nếu ĐẠT thì chạy ghép nối thật, PiP hiện "ĐANG CHỜ..." rồi mới hiện mã sau khi máy gửi M1.

# signboot 8.7 — sửa lỗi CHUYÊN SÂU: đào lại toàn bộ luồng Pair-Setup từ tài liệu, sửa 10 chỗ lệch

## Có gì mới trong v8.7 (2026-12-07) — sửa mãi không xong, làm một lần chuyên sâu thay vì đoán từng trường

- **Cách làm:** đối chiếu TOÀN BỘ luồng host với BariStore `docs/pairing.md` §1–§11 + jkcoxson RPPairing spec + go-ios rppair Respond + rPlayHub + pymobiledevice3, tìm ra 10 chỗ lệch (không chỉ phản hồi handshake). Lỗi lớn nhất là **nhóm SRP SAI HOÀN TOÀN**: hằng số N trong code là nhóm 2048-bit (RFC 5054 §2.3), trong khi Pair-Setup HAP dùng nhóm 3072-bit (§2.4) — k/v/B/S/K/proof đều tính mod N sai, B gửi đi chỉ có 256 byte thật + 128 byte 0 ở đầu, nên proof M3 KHÔNG BAO GIỜ khớp dù PIN đúng. Lỗi này bị che bởi stall ở M1/M2 (chưa bao giờ tới M3) và tự test cũ chỉ đối chiếu server/client CÙNG N sai nên vẫn "pass". v8.7 thay bằng N 3072-bit đúng (768 ký tự hex, safe prime, kiểm tra Miller-Rabin trong tự test).
- **9 chỗ còn lại:** (1) mỗi kết nối chạy 1 thread riêng — kết nối chết không chặn kết nối thật sau trong backlog; (2) `attemptPairVerify=true` thì DỪNG NGAY (host pairable không làm pair-verify được), chạy lại = identity + tên host mới; (3) b là 32 byte ngẫu nhiên, thử lại tới khi B đầy 384 byte tối thiểu; (4) proof M1 dùng A/B dạng tối thiểu (M4 giữ pad-A theo chuẩn HAP); (5) khôi phục quảng bá bc-subnet + `SO_BROADCAST`, đường lỗi tắt vĩnh viễn sau 1 lần thử thay vì spam; (6) giải OPACK back-reference trong Info M5 (máy gửi con trỏ khi name == model); (7) PIN sai thì M1 kế cấp PIN MỚI + đăng lại lên PiP/web; (8) cổng 49153 bận thì đổi sang cổng ngẫu nhiên 49200–61199; (9) tên host đổi theo identity mỗi lần chạy (`signboot-<8 hex>.local`).
- **Mock iPhone nghiêm ngặt mới (`sb_mockdevice.py`):** gửi handshake thật, TỪ CHỐI phản hồi nếu BẤT KỲ trường nào khác dạng BariStore (ghi rõ trường nào), chỉ gửi M1 sau khi phản hồi hợp lệ, kiểm tra M2 (salt 16 byte, B 384 byte tối thiểu), tính SRP client độc lập với PIN đọc từ nơi user thấy (web/pin.json), đóng kết nối nếu host chậm trả handshake quá 5 giây, gửi M5 có back-reference. Chạy full M1–M6 với host thật trong tự test + 2 test âm (host sai dạng v8.5, host chậm 6 giây).
- **Chẩn đoán `--diag`:** `python3 signboot.py --diag` (hoặc nút "Chạy chẩn đoán (mock)" trên trang web) chạy riêng handshake + M1 + M2 với mock và in từng bước ĐẠT/LỖI — lần tới máy thật lỗi thì so với lần chạy local đã biết đúng này.
- **install.sh:** thư mục cài đặt LUÔN là `~/Documents/.signboot` (a-Shell không cho ghi ở gốc container `$HOME`), in 1 dòng duy nhất `Thu muc cai dat: ...` — bỏ dòng `(~/.signboot khong ghi duoc, doi sang ...)` gây hiểu lầm. Dòng đó chỉ nghĩa là: `$HOME` (gốc container, ví dụ `/private/var/mobile/Containers/Data/Application/<UUID>/`) không ghi được trong a-Shell nên script tự đổi sang `Documents/.signboot` — file vẫn về đúng chỗ, không có gì hỏng.
- **CHƯA TEST end-to-end trên iPhone thật** — chỉ kiểm tra offline (mock nghiêm ngặt full M1–M6 + `--diag` + toàn bộ tự test). **Nói thật:** nếu a-Shell bị iOS tạm dừng giữa handshake và phản hồi (máy chỉ chờ vài giây) mà PiP + âm thanh im lặng vẫn không giữ được app sống, thì không có code Python nào trong a-Shell sửa được — lúc đó đường còn lại là chạy signboot trong môi trường khác giữ sống tốt hơn. Nếu chạy v8.7 mà vẫn không tới ô nhập PIN: bấm nút "Chạy chẩn đoán (mock)" trên trang web trước — nếu chẩn đoán ĐẠT mà máy thật vẫn lỗi, gửi ảnh log có dòng `TOAN BO request cua may` + `thoi gian xu ly handshake` + kết quả chẩn đoán.

# signboot 8.6 — sửa phản hồi handshake về ĐÚNG DẠNG BariStore (từng byte)

## Có gì mới trong v8.6 (2026-12-07) — v8.5 vẫn kẹt, kiểm tra từng byte phản hồi handshake

- **Bằng chứng trên iPhone thật (IMG_6113, chạy v8.5, 16:38):** log ghi "✓ Handshake xong (wireProtocolVersion 26, echo identifier='NhWoMU' từ handshake._0.correlationIdentifier) — máy bắt đầu Pair-Setup", rồi máy ĐÓNG TRƯỚC M1, lỗi đọc header RPPairing nhận 0/11 byte, 2 kết nối, bước xa nhất M1, query mDNS: 3. Vẫn không thấy ô nhập mã PIN.
- **Kiểm tra từng trường phản hồi v8.5 với BariStore `docs/pairing.md` mục 6 (đã chạy thật 12 lần, iPhone 14 / iOS 27.2.1):** KHỚP — wrapper `message.plain._0.response`, `_1`/`_0`, wire 26, min 8, đủ 5 trường deviceOptions, peerDeviceInfo (udid `""`, identifier UUID, name SignBoot, model Mac17,7), `originatedBy="device"` (frame của máy nói `"host"` — lệch nhau là ĐÚNG), sequenceNumber 0. SAI — đúng 2 chỗ, cả 2 đều do v8.4 thêm vào: (1) `forRequestIdentifier` v8.5 echo CHUỖI `"NhWoMU"`; BariStore gửi SỐ NGUYÊN `0`. Trong RemoteXPC, `forRequestIdentifier` là id số của request (mặc định 0 khi request không mang requestIdentifier); `correlationIdentifier {"value":"nVnsUG"}` trong HandshakeRequest là token tương quan phiên, KHÔNG phải requestIdentifier. (2) Trường `correlationIdentifier {"value": ...}` THÊM trong response — BariStore KHÔNG có; bộ giải mã nghiêm của máy có thể từ chối response có trường lạ.
- **v8.6 sửa:** phản hồi trả về ĐÚNG DẠNG BariStore (`forRequestIdentifier=0` số nguyên, KHÔNG có trường `correlationIdentifier`); `correlationIdentifier` của máy chỉ để GHI LOG, không echo nữa. JSON gửi đi chuyển sang dạng gọn (không khoảng trắng) như Rust/idevice. Thêm log TOÀN BỘ request của máy + TOÀN BỘ response sẽ gửi (JSON gọn, 1 dòng) + thời gian xử lý handshake (ms) — lần tới chụp log sẽ thấy `attemptPairVerify` của máy là gì và phản hồi có tới kịp không.
- **CHƯA TEST end-to-end trên iPhone thật** — chỉ kiểm tra offline (mock nghiêm theo BariStore: chỉ gửi M1 khi phản hồi khớp từng trường; mock từ chối dạng v8.5). **Nói thật:** v8.3 đã trả đúng dạng BariStore (0, không correlationIdentifier) mà máy VẪN đóng — nên sửa nội dung response có thể CHƯA ĐỦ; 2 nghi phạm còn lại là (a) a-Shell bị tạm dừng giữa lúc nhận handshake và gửi phản hồi (máy chỉ chờ vài giây rồi đóng — log thời gian ms ở v8.6 sẽ chứng minh), (b) `attemptPairVerify=true` trong request của máy (giá trị này chưa bao giờ được ghi đầy đủ — log toàn bộ request ở v8.6 sẽ lộ ra). Nếu chạy v8.6 mà vẫn không tới ô nhập PIN, gửi ảnh log có dòng `TOAN BO request cua may` + `TOAN BO response se gui` + `thoi gian xu ly handshake`.

# signboot 8.5 — sửa để tới được ô nhập mã PIN (chuỗi handshake → M1 → M2)

## Có gì mới trong v8.5 (2026-12-07) — mục tiêu duy nhất: sau mật khẩu máy, iOS phải hiện ô nhập mã PIN 6 số

- **Bằng chứng trên iPhone thật (IMG_6108, chạy v8.4, 16:13:44):** mDNS trả lời OK (618 byte tới 192.168.1.4:5353), "Pair with signboot" hiện, nhập mật khẩu máy xong cứ xoay mãi, không tới ô nhập PIN, user tắt app. Log: 1 kết nối tới từ 192.168.1.4:49437, lỗi ở bước M1 — "Máy đóng kết nối giữa chừng khi đang đọc header RPPairing (11 byte) (nhận được 0/11 byte)".
- **Ai nói trước — ĐÃ XÁC MINH, không phải đoán:** MÁY nói trước (chứng minh bằng log thật IMG_6101: máy gửi handshake request với `originatedBy: "host"`, rồi mới tới M1; và BariStore `docs/pairing.md` mục 1: tap → máy nối tới SRV port → handshake từ máy → M1 từ máy → M2 từ host). v8.5 KHÔNG thêm frame host-nói-trước nào.
- **Nghi ngờ chính — a-Shell bị iOS tạm dừng đúng lúc ghép nối:** máy gửi handshake xong chỉ chờ phản hồi vài giây; nếu a-Shell đang bị tạm dừng lúc đó thì phản hồi tới trễ, máy đóng luôn, host tỉnh lại sau mới đọc được handshake đã nằm sẵn trong bộ đệm kernel, gửi phản hồi vào kết nối chết, rồi đợi M1 nhận 0 byte — đúng y log IMG_6108. Bằng chứng sẽ là dòng log `keepalive: watchdog bi tre` và `header toi ... giay SAU khi accept` (v8.5 ghi cả 2). Để chống tạm dừng, v8.5 thêm **âm thanh im lặng lặp trong trang web** (bật cùng lúc bấm nút PiP — đúng gesture trình duyệt yêu cầu): theo BariStore, chỉ âm thanh im lặng lặp + PiP mới giữ được a-Shell chạy nền sau Cài đặt; `afplay` trên Python thì a-Shell không có (log v8.4 đã báo lỗi), nên chuyển sang WebAudio trong trang web. Âm lượng 0.0001: không nghe được nhưng phiên âm thanh vẫn mở.
- **Phân biệt kết nối thăm dò với lần ghép nối thật:** iOS có thể mở kết nối thử tới cổng listener rồi đóng ngay không gửi gì (0 byte). Trước đây nó bị tính là "lỗi ở bước M1" và làm loãng log. v8.5: 0 byte trước khi nhận được frame nào thì chỉ ghi `ket noi THAM DO`, đếm riêng (`tham do 0 byte: N` trong dòng trạng thái 30 giây), KHÔNG tính là lần thử lỗi, KHÔNG đổi PIN/SRP, KHÔNG đặt bước xa nhất thành M1. Chỉ khi đã nhận được frame (handshake xong) rồi máy mới đóng thì mới báo "máy đã gửi handshake xong rồi ĐÓNG TRƯỚC M1" kèm hướng kiểm tra.
- **Accept nhanh + frame đầu chờ ngắn hơn:** listener poll 5 giây → 0,5 giây (kết nối tới là đọc ngay); frame đầu (handshake + M1) chỉ chờ tối đa 10 giây thay vì 30 giây — máy gửi handshake ngay khi nối, chờ 30 giây trên kết nối chết chỉ làm kết nối thật sau phải xếp hàng trong backlog. M3/M5 (đợi user nhập PIN) vẫn 30 giây. Log ghi rõ thời gian từ accept tới khi header tới, và hex của byte đã nhận được khi máy đóng giữa chừng (để thấy máy gửi TLS ClientHello `16 03...`, JSON, hay không gì).
- **CHƯA TEST end-to-end trên iPhone thật** — chỉ kiểm tra offline (mock: kết nối thăm dò 0 byte → `probe` + SRP không đổi; mock gửi TLS ClientHello → báo magic sai có hex; mock gửi đúng handshake có correlationIdentifier → M1–M6 trọn). Nếu chạy v8.5 mà vẫn không tới ô nhập PIN, gửi ảnh log có dòng `header toi ... giay SAU khi accept` + `keepalive: watchdog bi tre` + `ket noi THAM DO` / `DONG TRUOC M1` để biết đúng nguyên nhân: a-Shell bị tạm dừng, hay phản hồi handshake vẫn bị máy bỏ qua.
- **Nói thật — chỗ nào v8.5 vẫn chưa chắc làm được:** nếu nguyên nhân thật là a-Shell bị tạm dừng mà cả PiP + âm thanh im lặng trong trang web vẫn không giữ được app sống (iOS 27 có thể vẫn tạm dừng WKWebView/a-Shell khi sang Cài đặt), thì không có code Python nào trong a-Shell sửa được — lúc đó đường còn lại là chạy signboot trong môi trường khác giữ sống tốt hơn (ví dụ siboot chạy WebAssembly trong rootshell, hoặc Shortcuts mở a-Shell lại). v8.5 đã làm hết những gì làm được trong a-Shell: PiP + âm thanh im lặng + watchdog + log chẩn đoán.

# signboot 8.4 — sửa theo LOG THẬT: correlationIdentifier + mDNS nhiều question

## Có gì mới trong v8.4 (2026-12-07) — v8.3 vẫn kẹt, log thật cho thấy giả thuyết v8.3 SAI

- **Bằng chứng trên iPhone thật (IMG_6100/IMG_6101, chạy v8.3, 15:14):** vẫn chỉ tới bước nhập mật khẩu máy, không tới ô nhập mã PIN. Log lúc 15:14:34 ghi đúng tin handshake máy gửi: `{"originatedBy":"host","sequenceNumber":0,"message":{"plain":{"_0":{"request":{"_0":{"handshake":{"_0":{"correlationIdentifier":{"value":"nVnsUG"},"wireProtocolVersion":26,"hostOptions":{...}}}}}}}}}` và dòng `requestIdentifier (muc envelope)=None`.
- **Lỗi #1 — correlationIdentifier (nghi ngờ chính):** KHÔNG có `requestIdentifier` ở mức envelope như v8.3 tưởng. Identifier thật là `correlationIdentifier.value` (`"nVnsUG"`) NẰM TRONG `handshake._0`. v8.3 luôn trả `forRequestIdentifier: 0` nên máy bỏ qua phản hồi handshake, không bao giờ gửi M1. v8.4 đọc `correlationIdentifier.value` trong `handshake._0` (cả dạng `{"value": ...}` lẫn chuỗi trần, cả `requestIdentifier` ở mọi vị trí khác làm dự phòng), echo lại CẢ 2 dạng ở phản hồi (`forRequestIdentifier` + `correlationIdentifier {"value": ...}`), ghi log rõ giá trị + lấy từ đâu. `attemptPairVerify=true` giờ chỉ cảnh báo, không dừng chạy nữa.
- **Lỗi #2 — mDNS query 631 byte giải không được (15:14:18):** parser cũ chỉ đọc 1 question, và gói response/announcement của mDNSResponder (có QR bit) cũng bị nhầm thành query rồi trả lời bừa bằng gói mặc định. v8.4: parse TẤT CẢ question trong 1 gói (có hỗ trợ con trỏ nén), phân biệt response/query bằng QR bit (response thì BỎ QUA, không trả lời), log `query hoi: <tên + loại>` khi giải được, log header + lý do + hex 100 byte đầu khi giải không được, trả lời echo TẤT CẢ question, gói giải không được vẫn lấy id từ header để trả lời.
- **Giữ nguyên:** mọi sửa chữa v8.2 + v8.3 (envelope originatedBy/seq, pairingData dạng dict, udid="", K tối thiểu, sequenceNumber đếm lại từ 0 mỗi kết nối, mDNS join multicast để nghe), giao diện web, chờ 600 giây, thử lại khi kết nối rác/im lặng.
- **CHƯA TEST end-to-end trên iPhone thật** — chỉ kiểm tra offline (mock gửi đúng tin handshake thật từ log + mock gửi query mDNS nhiều question); nếu chạy v8.4 mà vẫn lỗi, gửi ảnh log có dòng `Pair-Setup handshake: identifier cua may = ...` + `mDNS query: id=..., query hoi: ...` để sửa tiếp.

# signboot 8.3 — sửa 2 lỗi handshake còn lại sau v8.2 (requestIdentifier + sequenceNumber)

## Có gì mới trong v8.3 (2026-12-07) — kiểm tra lại sau khi v8.2 VẪN KẸT

- **Bằng chứng trên iPhone thật (IMG_6096, chạy v8.2):** mDNS đã OK (query 15, trả lời 15), "Pair with signboot" hiện trong Cài đặt, nhập mật khẩu máy xong cứ xoay mãi, không tới ô nhập mã PIN; quay về a-Shell thì PiP tự ngắt. Log web lúc 14:48: đã chờ 87/600 giây, kết nối đã thấy: 2, bước xa nhất: M1.
- **Lỗi #1 — requestIdentifier (nghi ngờ chính):** theo RemoteXPC, `requestIdentifier` nằm ở MỨC ENVELOPE (anh em với `"message"`), không nằm trong `plain._0`. v8.2 chỉ tìm trong `plain._0` nên luôn trả `forRequestIdentifier: 0` — máy có thể bỏ qua phản hồi handshake nên không bao giờ gửi M1. v8.3 đọc requestIdentifier ở mức envelope trước, rồi mới tới plain._0, và ghi log rõ số đó lấy từ đâu.
- **Lỗi #2 — sequenceNumber không đếm lại từ 0:** bộ đếm lấy theo `id(conn)` và không bao giờ xóa — Python có thể tái dùng id của socket cũ cho socket mới, làm phản hồi handshake của kết nối thứ 2 bắt đầu từ seq=1 thay vì 0, máy bỏ qua luôn. v8.3 xóa bộ đếm ở đầu mỗi phiên và sau khi đóng kết nối, ghi log "sequenceNumber đếm lại từ 0 cho kết nối mới".
- **Log RAW frame:** mỗi frame nhận được giờ ghi cả hex 200 byte đầu + chữ in được + các trường mức envelope (`originatedBy`, `sequenceNumber`, `requestIdentifier`) — lần tới chụp log sẽ thấy máy gửi đúng hình dạng nào.
- **PiP tự ngắt khi quay về a-Shell:** không có code nào tắt PiP — đó là hành vi của iOS, không sửa được bằng code. Bù lại trang web giờ hiện MÃ PIN TO bất cứ lúc nào có PIN (trước đây chỉ hiện ở bước 2), kèm dòng nhắc "Nếu cửa sổ PiP tự tắt khi quay về a-Shell thì đọc mã ngay tại đây".
- **Giữ nguyên:** mọi sửa chữa v8.2 (envelope originatedBy/seq, pairingData dạng dict, udid="", K tối thiểu, mDNS join multicast để nghe), giao diện web, chờ 600 giây, thử lại khi kết nối rác/im lặng.
- **CHƯA TEST end-to-end trên iPhone thật** — chỉ kiểm tra offline; nếu chạy v8.3 mà vẫn lỗi, gửi ảnh log có dòng `Pair-Setup: nhan envelope ... raw dau (hex)` + `requestIdentifier cua may = ...` để sửa tiếp.

# signboot 8.2 — sửa lỗi khung handshake Pair-Setup (envelope + pairingData + K + mDNS nghe)

## Có gì mới trong v8.2 (2026-12-07) — nghiên cứu sâu BariStore docs/pairing.md §6 + jkcoxson RPPairing spec

- **Bằng chứng trên iPhone thật (IMG_6093, chạy v7.7; và IMG_6095, chạy v8.1):** iPhone kết nối được tới listener, handshake xong (wireProtocolVersion 26), rồi **máy đóng kết nối giữa chừng khi bắt đầu Pair-Setup** — trong Cài đặt cứ xoay mãi sau khi nhập mật khẩu máy, không bao giờ tới bước nhập mã PIN 6 số. v8.1 ghi log: 4 kết nối tới, bước xa nhất chỉ tới M1, query mDNS: 0 (trang Cài đặt chưa mở lúc đó).
- **Sửa ở `signboot/sb_pairsetup.py` (nghi ngờ #1 — khung envelope):** MỌI frame host gửi giờ mang `originatedBy: "device"` + `sequenceNumber` đếm từ 0 theo từng kết nối (sửa 1 chỗ duy nhất `_send_envelope`, mọi đường gửi đều đi qua đó). Trước đây frame không có 2 trường này nên máy có thể bỏ qua hoàn toàn phản hồi handshake.
- **Sửa ở `signboot/sb_pairsetup.py` (nghi ngờ #2 — dạng pairingData):** `pairingData` giờ là `{"_0": {"data": "<b64 TLV8>", "startNewSession": false, "kind": "setupManualPairing"}}` thay vì chuỗi base64 trần. Khi đọc vẫn chấp nhận cả dạng cũ (tương thích ngược).
- **Sửa ở `signboot/sb_pairsetup.py` (nghi ngờ #3 — udid):** handshake `peerDeviceInfo.udid` giờ là `""` (v7.6 để udid = identifier là sai định dạng).
- **Sửa SRP:** K = SHA512(S dạng byte tối thiểu, không pad 384 byte) — cả phía server (`sb_pairsetup`) lẫn client (`sb_rppairing`); salt/B được tạo lại mới ở MỖI M1 mới (PIN giữ nguyên vì đã hiện trên PiP/web UI).
- **Sửa ở `signboot/sb_mdns.py`:** JOIN nhóm multicast `224.0.0.251` CHỈ ĐỂ NGHE query (gửi multicast vẫn bị chặn, gửi vẫn CHỈ unicast tới IP Wi-Fi của chính máy). Ghi log rõ join được hay không.
- **Sửa ở `signboot/sb_keepalive.py`:** watchdog ghi log nếu bị trễ >3,5 giây giữa 2 lần kiểm tra (bằng chứng a-Shell bị iOS tạm dừng); thêm thử phát âm thanh im lặng lặp lại bằng `afplay -v 0` (best-effort — nếu a-Shell không có afplay thì ghi log rồi bỏ, không crash; PiP + watchdog vẫn là đường giữ sống chính).
- **Giữ nguyên:** giao diện web v8 (tiếng Việt, màu xanh SignDev), mDNS unicast gửi, fallback cryptography 3.4.8, chờ 600 giây với log trạng thái mỗi 30 giây, thử lại khi kết nối rác/im lặng.
- **CHƯA TEST end-to-end trên iPhone thật** — chỉ kiểm tra offline; các bước sau Pair-Setup vẫn là phần chưa qua trên máy thật như các bản trước. Nếu chạy v8.2 mà vẫn lỗi, gửi ảnh log có dòng `Pair-Setup: gui envelope ... seq=...` + `Pair-Setup: nhan TLV ...` để sửa tiếp.

# signboot 8.1 — giao diện web tiếng Việt, chạy 1 lệnh là xong

## Có gì mới trong v8.1 (2026-12-07) — sửa hết lỗi sâu, từ Pair-Setup tới lúc cài xong

- **Yêu cầu của user (~13:08):** \"Anh sửa hết lỗi sâu sâu luôn đi\" — rà soát toàn bộ chuỗi chưa từng test trên iPhone thật, sửa cái nào chứng minh được là sai theo tài liệu công khai, còn cái nào không kiểm chứng offline được thì nói thật trong README này.
- **Bằng chứng trên iPhone thật (IMG_6093, chạy v7.7, Wi-Fi 192.168.1.4):** mDNS quảng bá unicast tới `192.168.1.4:5353` OK, \"✓ iPhone da ket noi tu 192.168.1.4\", \"✓ Handshake xong (wireProtocolVersion 26)\", rồi THẤT BẠI: \"May dong ket noi giua chung\" ngay khi bắt đầu Pair-Setup — máy không bao giờ tới bước nhập mã PIN 6 số, trong Cài đặt cứ xoay mãi sau khi nhập mật khẩu máy.
- **Sửa ở `signboot/sb_pairsetup.py` (lỗi chặn hiện tại):**
  - **M1 chấp nhận cả 2 dạng:** máy có thể gửi `pairingData` dạng `message.plain` chứ không chỉ `event` (client v5 đọc M2/M4 bằng `recv_plain` nên máy cũng có thể gửi dạng này) — v8 chỉ chấp nhận `event` nên báo lỗi rồi tự đóng kết nối. v8.1 chấp nhận cả hai, ghi log rõ dạng nào tới.
  - **Handshake echo `requestIdentifier`:** v8 trả cứng `forRequestIdentifier: 0`; v8.1 đọc identifier trong request của máy (nếu có) và echo lại, đồng thời log máy hỏi `wireProtocolVersion` nào.
  - **1 kết nối lỗi không giết cả luồng:** tách `_try_session()` (1 kết nối) khỏi `_wait_for_session()` (vòng accept) — kết nối rác, máy đóng giữa chừng, gửi sai dạng, hết thời gian 1 tin nhắn đều chỉ bị đóng rồi chờ tiếp; mDNS + keepalive vẫn chạy trong lúc chờ. Tổng thời gian chờ tăng 300 → **600 giây**, log trạng thái mỗi 30 giây (đã chờ bao lâu, đã thấy mấy kết nối, bước xa nhất, lỗi gần nhất).
  - **Hết thời gian theo từng tin nhắn (30 giây)** thay vì treo 120 giây; log mọi kết nối TCP (IP:port + giờ) kể cả khi nó đóng ngay không gửi gì; log số byte + State từng bước M1–M6 (không ghi mã PIN vào log). Listener backlog tăng 1 → 8. Lúc khởi động log rõ 3 giá trị phải khớp: listener `0.0.0.0:49153`, SRV port `49153`, bản ghi A = IP Wi-Fi (cảnh báo to nếu không xác định được IP Wi-Fi).
- **Sửa ở `signboot/sb_tlspsk.py` (lỗi nặng, sai theo RFC 4279 mục 2):** premaster secret phải là `len(psk) || 0*len(psk) || len(psk) || psk` (other_secret là chuỗi 0 dài bằng PSK) — code cũ gửi `len=0 || rỗng || len(psk) || psk` (36 byte thay vì 68 byte) nên master secret tính sai, server RSD sẽ báo Finished không khớp và đóng handshake. Đã sửa + test assert đúng hình dạng premaster. Ngoài ra: record version `0x0301`/`0x0302` ở header vẫn được chấp nhận (chỉ báo lỗi nếu không phải 0x0301–0x0303), và `TimeoutError` không còn bị bọc thành lỗi chung (để CDTunnel thử lại SYN được).
- **Sửa ở `signboot/sb_cdtunnel.py` + `sb_rppairing.py` (đường hầm):** thêm `CDTunnel` (multiplexer) — 1 kết nối TLS-PSK duy nhất chở nhiều kết nối TCP ảo (lockdownd + AFC + InstallationProxy), gói tin về được đem đúng stream theo cổng đích thay vì bị stream khác ăn mất (code cũ: 2 stream đọc chung 1 TLS stream sẽ ăn gói của nhau). `connect()` thử lại cả khi gặp gói lỗi/TLS đóng (trước đây chỉ thử lại khi hết thời gian), và trả lại timeout thật cho socket (trước đây `_TLSStreamAdapter.settimeout` trả `None` âm thầm nên handshake không bao giờ hết thời gian đúng 2 giây). `rppairing_lockdown()` giờ tạo mux ngay sau TLS-PSK và gắn vào socket lockdownd trả về.
- **Sửa ở `signboot/sb_rppairing.py` (Pair-Verify + PSK):** bỏ đường rơi về \"dùng PSK đã lưu\" khi Pair-Verify lỗi — PSK cũ không thay thế được Pair-Verify trên kết nối mới (máy chưa hoàn tất Pair-Verify thì không có cipher phiên để đọc createListener mã hóa), rơi về chỉ làm lỗi sau khó hiểu hơn; giờ Pair-Verify lỗi thì báo lỗi thật ở đúng bước đó. PSK vẫn = shared secret X25519 của lần Pair-Verify vừa chạy, lưu ngay sau M4 như cũ. Thêm log từng bước M1–M4 + createListener + TLS-PSK (ghi rõ dùng socket TCP MỚI tới cổng listener, không dùng lại socket RPPairing).
- **Sửa ở `signboot/sb_installer.py` + `sb_pairing.py` (mở cổng dịch vụ):** `_connect_service()` giờ mở dịch vụ QUA ĐƯỜNG HẦM trước (`open_service_stream()`: stream TCP ảo mới trên mux tới `::1:port`) — trên iOS 17+ cổng dịch vụ chỉ nói được bên trong đường hầm. Chỉ khi phiên không có tunnel mới rơi về usbmuxd Connect / TCP thẳng (đường cũ, chưa kiểm chứng trên iOS 27) và ghi warn rõ. Sửa luôn thông báo sai ở `pair()`: bước Pair-Setup + mã PIN đã xong trong `connect_lockdown()`, bước lockdownd Pair sau đó chỉ còn bấm \"Tin cậy\" nếu iOS hỏi — không còn bảo user bấm \"Pair with signboot\" + nhập mã 6 số lần nữa.
- **Sửa ở `signboot/sb_gsa.py` (2FA):** `verify_2fa()` giờ gửi kèm `X-Apple-ID-Session-Id` + `scnt` lấy từ phản hồi GSA init/complete (idmsa bắt buộc có 2 header này; code cũ gửi mã mà không kèm nên Apple có thể trả 401). Lỗi HTTP của GSA giờ kèm thân body (chứa mã lỗi `ec` của Apple) thay vì chỉ mã HTTP.
- **Sửa ở `signboot/sb_signer.py` (ký IPA):** `.xcent` giờ ghi TRỰC TIẾP dict entitlements (code cũ bọc thêm 1 lớp `{"Entitlements": {...}}` nên iOS đọc file sẽ thấy app không có quyền nào, kể cả `application-identifier`). `_parse_fat()` đọc đúng cả FAT little-endian (CIGAM) — trước đây đọc cả 2 dạng bằng big-endian nên file CIGAM bị sai offset/size. Đã kiểm chứng: `openssl cms -sign` mặc định ĐÃ tạo chữ ký tách riêng (detached, eContent ABSENT) nên KHÔNG thêm `-nodetach` (flag này có nghĩa ngược lại: nhúng content vào CMS) — có test assert kèm theo.
- **Sửa nhỏ ở `signboot/sb_crypto.py`:** Miller-Rabin dùng `secrets` thay vì `random` cho cơ số thử.
- **CHƯA TEST end-to-end trên iPhone thật — vẫn chỉ kiểm tra offline** (xem \"Tu test\" ở cuối file). Đặc biệt chưa kiểm chứng được trên máy thật: (1) máy có chấp nhận phản hồi handshake sau khi echo requestIdentifier không (nếu vẫn đóng, log v8.1 sẽ cho thấy máy gửi requestIdentifier nào + dừng ở bước nào); (2) PSK identity cho TLS có đúng là identifier của host không (tài liệu công khai không nói rõ 100%); (3) RSD có ở `::1:62078` trong đường hầm không; (4) portal v1 / anisette v3 có còn đúng endpoint/field không (Apple có thể đổi bất cứ lúc nào — lỗi sẽ hiện rõ mã HTTP + body). Nếu chạy v8.1 mà vẫn lỗi, gửi ảnh đoạn log có dòng `TCP: ket noi #...`, `Pair-Setup handshake: ...`, `Pair-Setup: nhan TLV ...` để sửa tiếp.
- **Luồng mới:** như v8, nhưng thời gian chờ Pair là 600 giây và máy được thử nối lại nhiều lần trong cùng 1 lần chạy: bấm \"Pair with signboot\" → nhập mật khẩu máy → nhập mã PIN trên PiP → nếu máy xoay rồi quay lại, cứ bấm Pair lần nữa trong lúc tool vẫn đang chờ (không cần chạy lại tool).

## Có gì mới trong v8 (2026-12-07) — giao diện web đẹp, tiếng Việt, lái toàn bộ luồng

- **Yêu cầu của user (12:59–13:01):** chạy 1 lệnh là mở trình duyệt có giao diện, qua đó bật PiP để ghép nối, ghép nối xong quay về trình duyệt đó thì nó tự chạy tiếp tới bước nhập Apple ID và các bước sau — và "làm trình duyệt có giao diện UI đẹp đẹp xíu nhen với hiển thị bằng tiếng việt".
- **Mới ở `signboot/sb_webui.py` (chỉ dùng Python stdlib, không thêm thư viện):** server web nhỏ chỉ nghe `127.0.0.1` (chỉ chính máy này mở được), cổng 18080 (bận thì đổi cổng kế tiếp), chạy ở thread riêng; luồng 7 bước chạy ở thread chính, mọi câu nhập đều đợi trên trang web thay vì gõ terminal.
- **Giao diện (toàn tiếng Việt, chỉ giữ từ kỹ thuật bắt buộc như Apple ID, PIN, Wi-Fi):** màu xanh SignDev (#015C92, #2D82B5, #88CDF6, #BCE6FF), nền gradient xanh nhạt, thẻ trắng bo tròn 20px, thanh tiến độ + chỉ báo Bước 1..7, mã PIN 6 số to 64px, nút to, bố cục mobile cho màn hình iPhone. Trang tự cập nhật mỗi 1 giây: bước hiện tại, nhật ký chạy, mã PIN, và chỉ hiện form khi tới bước cần — form Apple ID (email + mật khẩu), form mã 2FA 6 số, form mật khẩu P12, form UDID, form đường dẫn IPA, nút "Tôi đã bấm Pair xong", nút "Thử tiếp / Dừng lại".
- **PiP:** chính trang web là trang PiP — canvas vẽ mã PIN to + nút "Bật Picture-in-Picture" (kỹ thuật captureStream như keepalive.html). Bấm 1 nút là cửa sổ PiP hiện mã PIN nổi trên Cài đặt; ghép nối xong quay về trang web, nó tự chạy tiếp. Khi web UI đang bật, `sb_pairsetup` không mở thêm keepalive.html nữa (mở trang khác sẽ làm mất trang web), chỉ ghi pin.json dự phòng.
- **Bảo mật:** mật khẩu Apple ID / mã 2FA / mật khẩu P12 chỉ giữ trong bộ nhớ để đăng nhập với Apple, KHÔNG BAO GIỜ ghi log, không ghi file, không trả về trong `/api/status` (đã có test chứng minh mật khẩu không lọt ra status/log). Sau khi dùng xong thì xóa khỏi bộ nhớ ngay.
- **Giữ nguyên mọi thứ đã chạy được trên iPhone thật:** mDNS unicast chỉ tới IP Wi-Fi của chính máy (không broadcast), chung 1 socket bind 0.0.0.0:5353, fallback cryptography 3.4.8, kiểm tra VPN chỉ bằng TCP connect (không gửi QueryType), hỏi y/N an toàn với EOF. Thêm `--cli` để chạy lại luồng terminal cũ khi cần debug.
- **Luồng mới:** dán lệnh 1 dòng → trang web tự mở → bấm 1 nút PiP → sang Cài đặt > Chế độ nhà phát triển, bấm "Pair with signboot" (nhập mật khẩu máy trước, rồi mới nhập mã PIN trên PiP), quay về trang web bấm "Tôi đã bấm Pair xong" → trang web tự chạy tiếp: nhập Apple ID phụ + mã 2FA trên web → tạo chứng chỉ/profile → ký IPA → cài SignDev.
- **CHƯA TEST end-to-end trên iPhone thật** — đây là thay đổi lớn (viết lại luồng nhập liệu), chỉ kiểm tra offline; các bước sau Pair-Setup (tunnel, Apple ID, chứng chỉ, ký, cài) vẫn là phần chưa qua trên máy thật như các bản trước.

# signboot 7.7 — tool riêng của SignDev, chỉ để cài SignDev lần đầu

## Có gì mới trong v7.7 (2026-12-07) — sửa broadcast Permission denied + không có query nào tới (IMG_6088)

- **Bằng chứng trên iPhone thật (v7.6, 12:15:27):** quảng bá unicast tới `192.168.0.117:5353` thì gửi được ("tu port 5353: co"), nhưng gửi tới broadcast `192.168.0.255:5353` thì **`[Errno 13] Permission denied` lặp lại mỗi giây**; và **không có dòng `mDNS query:` nào cả** — khác hẳn v7.4 (IMG_6081) khi query tới mỗi giây. Tool chạy hết ~300 giây rồi dừng trong im lặng.
- **Kết luận 2 điểm:** (1) Broadcast subnet là nhiễu vô ích — iOS chặn gửi broadcast từ a-Shell, không giúp iPhone thấy host; (2) Không có query tới nghĩa là trang Cài đặt > Chế độ nhà phát triển **không mở trong lúc tool chạy** (query chỉ tới khi trang đó đang mở), hoặc listener không nhận được — cần log rõ để phân biệt.
- **Sửa ở `signboot/sb_mdns.py`:**
  - **XÓA HOÀN TOÀN đích broadcast subnet** — chỉ gửi unicast tới IP Wi-Fi của chính máy (đường duy nhất đã chứng minh được ở v7.4). Không thử broadcast nữa, không còn lỗi Permission denied mỗi giây.
  - **Bo đếm query/response** (`queries_received`, `responses_sent`) trên advertiser.
  - **Heartbeat "chưa nhận được query":** nếu 30 giây không có query nào, log 1 lần: "Chưa nhận được query nào trong 30 giây — hãy mở Cài đặt > Chế độ nhà phát triển để iPhone hỏi tìm host".
  - Listener dùng chung 1 socket bind `0.0.0.0:5353` như v7.6 (giữ nguyên — gói vẫn đi từ port 5353).
- **Sửa ở `signboot/sb_pairsetup.py`:** không `accept()` chặn 300 giây trong im lặng nữa — chờ theo từng khoảng 5 giây, **cứ 30 giây log 1 dòng trạng thái** (đã chờ bao lâu, query đã nhận: mấy, trả lời đã gửi: mấy). Hết 300 giây thì báo timeout rõ.
- **Luồng mới — QUAN TRỌNG:** dán lệnh 1 dòng → tool tự mở trang PiP → bấm 1 nút PiP → **mở Cài đặt > Chế độ nhà phát triển NGAY LÚC ĐÓ và để trang đó mở** (query chỉ tới khi trang đang mở, và cửa sổ PiP hiện mã PIN nổi trên trang đó). Chờ trong trang đó, bấm "Pair with signboot" khi nó hiện, nhập mã PIN trên PiP. Nếu log cứ báo "chưa nhận được query nào trong 30 giây" thì nghĩa là trang Cài đặt chưa mở.
- **CHƯA TEST trên iPhone thật** — chỉ kiểm tra offline; "Pair with signboot" có hiện hay không vẫn chỉ biết khi chạy trên máy thật với trang Cài đặt đang mở.

## Có gì mới trong v7.6 (2026-12-07) — sửa "Pair with signboot" không hiện trong Cài đặt

- **Hiện tượng (test trên iPhone thật, IMG_6081 + IMG_6082):** PiP hiện mã PIN to (547546) trên trang Chế độ nhà phát triển, mục "Các thiết bị khác" cứ xoay mãi, **không có mục "Pair with signboot" nào hiện ra**. Trước đó mDNS unicast đã nhận được query từ 192.168.0.117 mỗi giây và trả lời được — đường truyền OK, iPhone CÓ hỏi, nhưng không liệt kê host. Lỗi ở **nội dung gói trả lời**, không phải ở đường truyền.
- **Nguyên nhân chính (nghi ngờ mạnh nhất, có bằng chứng):** v7.5 gửi mọi gói mDNS (quảng bá + trả lời query) bằng **socket mới mở mỗi lần**, nên gói tin đi từ **port ngẫu nhiên, không phải 5353**. RFC 6762 bắt buộc response mDNS phải gửi **từ port 5353**; iOS bỏ qua gói trả lời không đến từ 5353. Đúng với hiện tượng: máy hỏi lại mỗi giây (không nhận được câu trả lời hợp lệ) và mục "Các thiết bị khác" xoay mãi.
- **Sửa ở `signboot/sb_mdns.py`:**
  - **Chung 1 socket bind 0.0.0.0:5353** cho cả nghe query lẫn gửi (quảng bá + trả lời + goodbye): mọi gói giờ đi **từ port 5353**. Nếu bind không được thì vẫn gửi bằng socket tạm nhưng log cảnh báo rõ.
  - **Ghi log chi tiết từng query:** tên query, loại (PTR/SRV/TXT/A), id, và 100 byte hex đầu của gói trả lời — ảnh chụp lần tới sẽ cho biết iOS đã thấy gì.
  - **Giải query DNS thật** (`parse_mdns_query`, có hỗ trợ con trỏ nén) thay vì đoán bằng chuỗi: chỉ trả lời query hỏi đúng dịch vụ của mình, và **echo lại phần question** (id + tên + loại) trong gói trả lời như mDNSResponder đòi hỏi.
  - **Thêm bản ghi PTR cho `_services._dns-sd._udp.local`** (liệt kê dịch vụ): iOS browse dịch vụ bằng cách hỏi tên này trước; không có nó, máy có thể không bao giờ hỏi tới tên dịch vụ của mình.
- **Sửa ở `signboot/sb_pairsetup.py`:** handshake giờ gửi **udid = chính identifier của host**, không để `""` nữa — theo idevice, host không có identity thì máy giữ nó ra khỏi danh sách máy đã ghép nối.
- **Kiểm tra lại:** authTag đã đúng theo spec (6 byte đầu SipHash-2-4 của identifier, khóa alt_irk, đảo ngược, base64 — khớp go rppair / idevice peer_device.rs), TXT đủ 7 khóa, SRV port = 49153 = port listener thật, bản ghi A = IP Wi-Fi thật, identity/alt_irk dùng chung cho mDNS + SRP + file pairing.
- **Luồng mới:** dán lệnh 1 dòng → tool tự mở trang PiP → bấm 1 nút PiP → sang **Cài đặt > Quyền riêng tư & Bảo mật > Chế độ nhà phát triển** (kéo xuống cuối, mục "Các thiết bị khác") — phải hiện **"Pair with signboot"**; nếu không, vào **Cài đặt > Chế độ nhà phát triển > Paired Macs** (đường khác trên iOS 27) xem có hiện không. Bấm vào, nhập mã PIN trên cửa sổ PiP.
- **CHƯA TEST trên iPhone thật** — chỉ kiểm tra offline; nếu "Pair with signboot" vẫn không hiện, gửi ảnh đoạn log `mDNS query: ...` + `mDNS: da tra loi ...` để xem iOS đang hỏi tên gì.


## Có gì mới trong v7.5 (2026-12-07) — tự mở trang PiP, chỉ còn 1 nút bấm

- **Yêu cầu của user (2026-12-07 ~12:02):** "Có cách nào tự chạy luôn file kia không em muốn tự làm ngắn gọn nhanh mà" — v7.4 đã chạy được trên iPhone thật (mDNS unicast nhận query từ 192.168.0.117 mỗi giây và trả lời được, IMG_6081), chỉ còn vướng tay là phải tự tìm file `Documents/.signboot/keepalive.html` rồi mở bằng tay.
- **Sửa ở `signboot/sb_keepalive.py` — `auto_open_pip_page()` mới:** khi Pair-Setup bắt đầu (sau khi tạo PIN, trước khi quảng bá mDNS), tool ghi `keepalive.html` + `pin.json` rồi **tự mở trang đó trong trình duyệt nội bộ của a-Shell**, thử lần lượt, mỗi cách có timeout ngắn, không bao giờ làm crash tool nếu tất cả thất bại: (a) `internalbrowser <đường dẫn>` (lệnh có sẵn của a-Shell, chạy nền, không chờ), (b) `open <đường dẫn>` chạy nền, (c) `webbrowser.open("file://...")`. Ghi log rõ cách nào mở được / cách nào hỏng.
- **Luồng mới:** dán lệnh 1 dòng → tool tự mở trang PiP → user **chỉ còn bấm 1 nút to "Bật Picture-in-Picture" ở đầu trang**, rồi sang Cài đặt > Developer Mode, bấm "Pair with signboot", nhập mã PIN hiện trên cửa sổ PiP. Nếu tự mở thất bại thì vẫn in hướng dẫn tay như cũ (đường dẫn + lệnh `internalbrowser`).
- **KHÔNG làm được — nói thật:** PiP **không tự bật được**, iOS bắt buộc phải có 1 cái bấm của user (`requestPictureInPicture` cần user gesture), Python trong a-Shell không tự bật PiP được. v7.5 chỉ rút ngắn được tới "tự mở trang + 1 nút bấm", không rút được tới "0 nút bấm".
- **CHƯA TEST trên iPhone thật** — chỉ kiểm tra offline; việc `internalbrowser` có chạy được từ Python trong a-Shell hay không chỉ biết khi chạy trên máy thật, và log sẽ nói rõ cách nào mở được.

## Có gì mới trong v7.4 (2026-12-07) — sửa crash cryptography 3.4.8 ở bước [2/7] Pair

- **Nguyên nhân (test trên iPhone thật, IMG_6079):** [1/7] LocalDevVPN đã qua ở v7.3, tới [2/7] Pair thì lỗi: `'_Ed25519PublicKey' object has no attribute 'public_bytes_raw'`. a-Shell chỉ có thư viện `cryptography` **3.4.8**, mà `public_bytes_raw()` / `private_bytes_raw()` chỉ có từ cryptography **42+** — code v7.3 viết/test trên bản 51.x nên dùng nhầm API mới.
- **Sửa ở `signboot/sb_cryptolib.py`:** rà soát hết code — chỉ đúng 3 chỗ dùng API mới (Ed25519 lấy pub, X25519 lấy pub, X25519 lấy priv), các API còn lại (`from_private_bytes`, `from_public_bytes`, `ChaCha20Poly1305`, `InvalidSignature`) đều có từ 2.6+ nên giữ nguyên. Thêm 2 hàm `_pub_bytes_raw()` / `_priv_bytes_raw()`: **thử API mới trước, gặp `AttributeError` thì dùng `public_bytes(Encoding.Raw, PublicFormat.Raw)` / `private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())`** (có từ 2.6+), nên chạy được cả 3.4.8 lẫn bản mới.
- **Test mới:** `_self_test_348_compat()` giả lập API 3.4.8 (fake key không có `*_bytes_raw` + thử monkeypatch lớp thật) và chứng minh đường fallback vẫn cho đúng 32 byte và đúng vector RFC 8032 / RFC 7748. `signboot.py --selftest` giờ in luôn phiên bản `cryptography` đang cài và chỉ cảnh báo (không dừng) nếu cũ hơn 3.4.8.
- **CHƯA TEST trên iPhone thật** — chỉ kiểm tra offline; bước [2/7] Pair-Setup host mode trên máy thật vẫn là bước chưa qua.

## Có gì mới trong v7.3 (2026-12-07) — sửa lỗi báo sai "LocalDevVPN chưa bật"

- **Nguyên nhân (user báo, 2026-12-07 ~11:49):** LocalDevVPN **đã bật rồi** mà bước [1/7] vẫn báo "Hãy bật LocalDevVPN > Connect" rồi hỏi "Tiếp tục dù không nối được iPhone?". Lỗi ở cách kiểm tra của v7.2: nó mở lockdownd rồi gửi **QueryType trần** để chứng minh VPN lên. Trên iOS 27, lockdownd **chưa được xác thực sẽ reset kết nối ngay** khi nhận QueryType (`[Errno 54] Connection reset by peer` — đã chứng minh trên iPhone thật ở v2/v3) cho tới khi xong RPPairing + TLS tunnel tới RSD. Nên kiểm tra cũ thất bại **ngay cả khi VPN đã bật**, và câu báo "Hãy bật LocalDevVPN" là sai, làm user tưởng VPN chưa bật.
- **Sửa ở `signboot.py` — `check_localdev()` viết lại, chỉ TCP connect, không gửi gì:** (1) TCP tới `10.7.0.1:49152` (RPPairing — cổng Pair-Setup dùng đầu tiên): nối được là VPN + remotepairingd lên, OK. (2) Nếu 49152 không trả lời (máy chưa từng Pair có thể không có listener ở cổng này — bình thường): TCP tới `10.7.0.1:62078` (lockdownd, chỉ connect, không gửi gì): nối được là VPN lên, OK. (3) Chỉ khi **cả 2 cổng đều không nối được** mới in checklist 3 điểm (LocalDevVPN Connect, Wi-Fi bật, quyền Mạng cục bộ cho a-Shell) và trả False. **Không bao giờ gửi QueryType trong bước kiểm tra này nữa** — QueryType thật chỉ được gửi SAU Pair-Verify → createListener → TLS-PSK → CDTunnel → RSD.
- **Giữ nguyên hành vi v7.2 khi kiểm tra thất bại:** trên terminal thật thì vẫn hỏi "Tiếp tục dù không nối được iPhone?" (y/N, mặc định Không, an toàn với EOF); stdin không phải terminal thì dừng sạch (mã 2) kèm hướng dẫn.
- **Đã rà soát:** `sb_pairing.connect_lockdown()` không còn được gọi ở đâu khác như một bước thăm dò trước Pair-Setup — chỗ gọi duy nhất trước đây là `check_localdev()` cũ, đã xóa. Các chỗ gọi còn lại (`sb_pairing.pair()`, `start_session()`, `sb_installer`) đều nằm trong luồng sau Pair-Setup / sau khi đã có session, giữ nguyên.
- **CHƯA TEST trên iPhone thật** — chỉ kiểm tra offline (test mới: listener TCP giả trên 127.0.0.1 chứng minh connect-only thành công mà server không nhận được byte nào, và cả 2 cổng đóng thì trả False không crash).

## Có gì mới trong v7.2 (2026-12-07) — sửa crash EOFError khi chạy bằng lệnh 1 dòng

- **Nguyên nhân (test trên iPhone thật, IMG_6078):** chạy bằng lệnh 1 dòng (`curl ... | sh`) thì stdin của `sh` là **pipe, không phải terminal**, nên `input()` trong Python gặp EOF ngay ở câu hỏi "Tiếp tục dù không nối được iPhone?" và crash `EOFError: EOF when reading a line` (dòng `ask_yes` trong `sb_common.py`). Lỗi này không liên quan tới LocalDevVPN — VPN chưa nối được chỉ là lý do câu hỏi đó xuất hiện.
- **Sửa ở `sb_common.py`:** `ask_yes()` và `ask()` giờ bọc `input()`/`getpass()` trong `try/except EOFError, KeyboardInterrupt` và **trả giá trị mặc định, không bao giờ crash**. Nếu stdin không phải terminal thì không hỏi nữa, ghi log rõ rồi trả mặc định luôn.
- **Sửa ở `install.sh`:** lần chạy cuối sau khi tải xong giờ gắn stdin về `/dev/tty` (`python3 signboot.py < /dev/tty`) khi có `/dev/tty`, để các câu hỏi y/N hoạt động bình thường khi chạy qua pipe. Không có `/dev/tty` thì chạy bình thường (nhờ sửa ở trên nên không crash). Lệnh `signboot` cài sẵn thì KHÔNG ép `/dev/tty` — nó chạy lại từ terminal thật nên stdin đã là terminal rồi.
- **Sửa ở `signboot.py` bước [1/7]:** thông báo "chưa nối được lockdownd" giờ liệt kê rõ 3 thứ cần kiểm tra (LocalDevVPN > Connect, Wi-Fi đang bật, quyền Mạng cục bộ cho a-Shell). Nếu stdin không phải terminal thì **không hỏi "tiếp tục?" nữa** mà dừng sạch (mã 2) kèm hướng dẫn chạy lại từ terminal sau khi bật VPN. Khi stdin là terminal thì vẫn hỏi y/N như cũ (giờ đã an toàn với EOF).
- **Luồng mới:** bật LocalDevVPN > Connect trước, Wi-Fi đang bật, rồi dán lệnh 1 dòng vào a-Shell — câu hỏi y/N giờ hiện ra và gõ được bình thường, không crash nữa.
- **CHƯA TEST trên iPhone thật** — chỉ kiểm tra offline (test mới chứng minh `ask_yes` trả mặc định khi stdin EOF, xem bên dưới).

**signboot** là tool do SignDev tự viết (Python, chỉ dùng thư viện chuẩn +
thư viện `cryptography` có sẵn trong a-Shell),
làm **đúng 1 việc**: cài app **SignDev** (`com.hoang.signdev`) lên chính chiếc
iPhone đang chạy nó, ký bằng **Apple ID của chính bạn** (miễn phí: 7 ngày / 3 app).
Không cài app khác, không cài SideStore / LiveContainer / AltStore, không chèn tweak.
Tự chủ hoàn toàn: tự ký Mach-O (CodeDirectory + CMS bằng openssl) và tự cài
qua AFC / InstallationProxy — không cần zsign, không cần ESign / SideStore.

## Có gì mới trong v7.1 (2026-12-07) — cửa sổ PiP hiện luôn mã PIN ghép nối

- **PiP hiện mã PIN to trên màn hình:** video PiP lấy stream từ canvas, nên thứ gì vẽ lên canvas sẽ hiện trong cửa sổ nổi trên Cài đặt. v7.1 vẽ chữ "MA PIN GHEP NOI" nhỏ ở trên và 6 số PIN **cỡ 64px đậm, trắng trên nền xanh #015C92** ở giữa canvas 320×180 — mã PIN là nhân vật chính của cửa sổ PiP, đọc được ngay khi đang ở Cài đặt, **không cần quay về a-Shell để xem mã nữa**.
- **Sửa lỗi thứ tự ở v7:** v7 tạo PIN sau khi đã ghi `keepalive.html`, nên trang PiP không bao giờ biết mã. v7.1 tạo PIN 6 số **trước tiên** trong `run_pair_setup_host()`, rồi mới ghi `keepalive.html` (PIN chen sẵn vào HTML) và `pin.json` cạnh đó.
- **Cập nhật trực tiếp nếu PIN đổi:** trang PiP đọc lại `pin.json` mỗi 1 giây và vẽ lại canvas khi mã thay đổi. **Giới hạn thật:** đọc file local bằng `fetch` có thể bị trình duyệt nội bộ chặn — khi đó PIN chen sẵn trong HTML vẫn là đường chính, trang vẫn hiện đúng mã của lần chạy này.
- **Luồng mới:** chạy tool → mở `keepalive.html` trong a-Shell, bấm nút PiP → sang Cài đặt > Developer Mode, bấm "Pair with signboot" → đọc mã PIN 6 số **trên cửa sổ PiP đang nổi** và nhập vào ô hỏi của Cài đặt.
- **CHƯA TEST trên iPhone thật** — chỉ kiểm tra offline (PIN có trong HTML, cỡ chữ 64px, pin.json đọc lại đúng).

## Có gì mới trong v7 (2026-12-07) — unicast trick + PiP keepalive + cryptography

- **mDNS unicast (sửa lỗi gốc của v6.3):** đã xác nhận multicast IPv4 từ a-Shell Python bị iOS chặn (`[Errno 65]`). v7 XÓA HẾT multicast (không join 224.0.0.251, không gửi ff02::fb). Thay vào đó, 1 gói announcement đúng (PTR/SRV/TXT/A) được gửi dạng **unicast UDP tới port 5353** của: (a) IP Wi-Fi của chính máy, (b) broadcast của subnet Wi-Fi, (c) mỗi địa chỉ IPv6 của máy — **mỗi 1 giây** trong lúc chờ, ghi log riêng từng đích. Dừng thì gửi gói "goodbye" (TTL=0) để rút quảng bá.
- **TXT record đúng chuẩn idevice PairableHost (7 khóa):** `name, identifier, authTag, model, flags=1, ver=26, minVer=17`; tên dịch vụ = chính identifier UUID của host; `authTag` = base64(6 byte đầu của SipHash-2-4(identifier, khóa là alt_irk của host), đảo ngược).
- **PiP keepalive (`sb_keepalive.py`):** watchdog mỗi 3 giây kiểm tra thread quảng bá, chết thì khởi động lại; khi bạn quay về a-Shell thì quảng bá gấp 3 lần ngay. **Giới hạn thật:** Python không tự bật được Picture-in-Picture — tool tạo file `keepalive.html`, bạn mở trong trình duyệt nội bộ của a-Shell rồi bấm nút PiP bằng tay; nếu không bật được PiP thì quay về a-Shell thật nhanh rồi bấm Enter để quảng bá lại.
- **Cryptography thay mã thuần Python (`sb_cryptolib.py`):** Ed25519 / X25519 / ChaCha20-Poly1305 giờ dùng thư viện `cryptography` 3.4.8 có sẵn trong a-Shell. Đã XÓA `sb_chacha.py` và `sb_ed25519.py` (không để 2 bản cài đặt song song). SRP vẫn dùng hashlib, TLS-PSK vẫn dùng `sb_tlspsk.py`, SipHash vẫn dùng `sb_siphash.py` (thư viện `cryptography` không có 3 thứ này). Nếu a-Shell không có `cryptography`, tool báo lỗi rõ và hướng dẫn `pip install cryptography`.
- **Pair-Setup host mode sửa theo đúng giao thức:** handshake trước M1 (wireProtocolVersion 26), khung RPPairing thật (magic + BE16 + JSON envelope, TLV trong pairingData event), khóa M5/M6 = HKDF-SHA512 (không dùng thẳng session_key), chữ ký M6 ký trên `accessory_x || identifier || host_ltpk`, M6 kèm blob Info (OPACK: altIRK host, model, name...). Mỗi lần chạy tạo identity MỚI (identifier + alt_irk + khóa Ed25519 mới), lưu `rppairing.json` mode 0600 dưới `Documents/.signboot/`.
- **Sau Pair-Setup, chuỗi duy nhất:** Pair-Verify trên 10.7.0.1 (thử 49152 trước, bị từ chối thì quét 49152–65535 trừ 62078) → createListener → TLS-PSK → CDTunnel → RSD → lockdownd QueryType. **Đã xóa** đường nối thẳng lockdownd 10.7.0.1:62078 và usbmuxd ở bước lockdownd — iOS 27 không chấp nhận QueryType trên socket trần nữa.
- **Bắt buộc trước khi chạy:** cấp quyền **Local Network cho a-Shell** (Cài đặt > Quyền riêng tư & Bảo mật > Mạng cục bộ > bật a-Shell). Không có quyền này thì cả quảng bá unicast lẫn kết nối đều không đi được.
- **CHƯA TEST trên iPhone thật** — toàn bộ v7 mới chỉ kiểm tra offline (py_compile, self-test vector RFC + socket ảo). Nếu máy không hiện "Pair with signboot" thì gửi lại log `mDNS unicast:` để xem đích nào gửi được.

100% mã nguồn do SignDev tự viết, KHÔNG dùng code/file của bất kỳ dự án nào khác. Nó chỉ dùng lại
các giao thức công khai mà SignDev v2 đã dùng: usbmux/lockdownd (ghép nối),
Anisette v3, GSA SRP-6a (đăng nhập Apple ID), developer portal v1
(xin chứng chỉ + tạo profile). Vì sao viết bằng Python? Vì a-Shell có sẵn
`python3` chạy native (có socket thật), còn chương trình WASM trong a-Shell
thì không có socket — Python là đường ngắn nhất và bạn đọc/sửa được code
ngay trên máy.

## Có gì mới trong v6.3 (2026-12-07) — thử hết 3 cách tìm host không cần build app

- **Vấn đề:** mDNS IPv4 multicast qua Wi-Fi vẫn lỗi `[Errno 65] No route to host`, cả khi tắt LocalDevVPN — iOS có vẻ chặn multicast IPv4 từ a-Shell Python. Cài đặt > Chế độ nhà phát triển cứ load mãi, không hiện "Pair with signboot".
- **Cách 1 — Nghe + trả lời unicast:** join nhóm 224.0.0.251:5353, nghe gói query Bonjour của iPhone, trả lời unicast thẳng tới IP người hỏi. Log: `mDNS: nhan duoc query tu <ip>` rồi `mDNS: da tra loi unicast cho <ip>`.
- **Cách 2 — Loopback VPN:** gửi qua IP_MULTICAST_IF=10.7.0.1 + unicast tới 10.7.0.1:5353 và 127.0.0.1:5353. Log riêng, không tính là thành công trên Wi-Fi.
- **Cách 3 — IPv6 multicast:** gửi tới ff02::fb:5353. Log riêng.
- Cả 3 đường chạy song song mỗi 2 giây, ghi log riêng từng đường để biết đường nào chạy được. Chưa test trên iPhone thật.

## Có gì mới trong v6.2 (2026-12-07) — sửa lỗi mDNS gửi nhầm qua loopback

- **Nguyên nhân v6.1 (test trên iPhone thật, PIN 072692, IP Wi-Fi 192.168.0.117):** `sb_mdns.py` thử gửi lần lượt Wi-Fi → 0.0.0.0 → 127.0.0.1. Gửi qua loopback 127.0.0.1 LUÔN "thành công" (loopback chấp nhận mọi gói tin), nên code ghi log "đã gửi được qua interface 127.0.0.1" và dừng ở đó — gói tin không bao giờ ra Wi-Fi, iPhone nghe trên Wi-Fi không thấy gì, Cài đặt > Developer Mode cứ load mãi không hiện "Pair with signboot".
- **Cách sửa:** CHỈ gửi qua IP Wi-Fi thật. Không coi 127.0.0.1 là thành công, không fallback về loopback. Gửi qua Wi-Fi lỗi thì ghi rõ `mDNS: KHONG gui duoc qua Wi-Fi <ip>: <errno>`, thử lại chỉ trên Wi-Fi tối đa 3 lần. Gửi được thì ghi rõ `mDNS: gui qua Wi-Fi <ip>`. Thêm unicast tới 224.0.0.251 qua Wi-Fi và tới chính IP Wi-Fi:5353.
- **CHƯA TEST trên iPhone thật** — chỉ kiểm tra offline. Nếu iOS chặn multicast trong a-Shell hoàn toàn thì log sẽ nói rõ đã thử Wi-Fi và lỗi gì, không giả vờ đã quảng bá.

## Có gì mới trong v6.1 (2026-12-07) — sửa lỗi mDNS "No route to host"

- **Nguyên nhân v6:** `sb_mdns.py` mở socket UDP mà không set `IP_MULTICAST_IF`, không chọn interface. Khi LocalDevVPN đang bật, tuyến mặc định đi qua VPN (utun) — utun không có tuyến multicast tới 224.0.0.251 nên `sendto()` lỗi `[Errno 65] No route to host`, iPhone không thấy gì trong Cài đặt > Developer Mode.
- **Cách sửa:** tự phát hiện IP Wi-Fi thật (UDP connect tới 8.8.8.8, không gửi dữ liệu), set `IP_MULTICAST_IF` = IP Wi-Fi, TTL=255, LOOP=1, thử gửi lần lượt qua Wi-Fi → mặc định → loopback, ghi rõ interface + errno đã thử. Bản ghi A trong gói mDNS giờ là IP Wi-Fi thật (v6 cứng 10.7.0.1 là sai — đó là loopback qua VPN, máy không nối tới listener 49153 qua đó được). Listener 49153 vẫn bind 0.0.0.0 (mọi interface) và log rõ IP Wi-Fi để em thấy.
- **Nếu vẫn không gửi được multicast:** tool báo rõ đã thử những interface nào, không giả vờ đã quảng bá. Lúc đó thử: Wi-Fi bật, a-Shell ở trước, LocalDevVPN Connect, chạy lại.
- **CHƯA TEST trên iPhone thật** — chỉ kiểm tra offline (gói tin tự giải mã được, bản ghi A = IP Wi-Fi). Nếu iOS chặn multicast trong a-Shell hoàn toàn thì vẫn có thể không hiện "Pair with signboot" — lúc đó cần cách khác, xem phần giới hạn bên dưới.

## Có gì mới trong v6 (2026-12-07) — Pair-Setup tự tạo, 100% mã nguồn của mình

- **Pair-Setup HOST MODE, tự tạo từ đầu (`sb_pairsetup.py`):** signboot mở TCP listener port 49153, quảng bá mDNS `_remotepairing-pairable-host._tcp` (module `sb_mdns.py`, tự viết theo RFC 6762/6763), em vào Cài đặt > Quyền riêng tư & Bảo mật > Chế độ nhà phát triển, bấm "Pair with signboot", iPhone tự nối tới listener, rồi SRP Pair-Setup phía SERVER (M1-M6, HAP) với mã PIN 6 số do signboot tạo và hiện trên màn hình a-Shell. Xong thì lưu file ghép nối `rppairing.json` (mode 0600) 100% do signboot tạo.
- **KHÔNG dùng file của ai cả:** hàm `import_siboot_pairing()` đã XÓA hẳn, không còn đọc `~/.siboot/` hay bất kỳ file ghép nối nào của dự án khác. Mọi khóa/chứng chỉ đều do signboot tự tạo.
- **Ed25519 thuần Python (`sb_ed25519.py`):** viết lại từ RFC 8032, kiểm tra bằng vector RFC 8032 — không còn dùng openssl cho Ed25519 nữa.
- **SipHash-2-4 thuần Python (`sb_siphash.py`):** viết lại từ spec, kiểm tra bằng vector chuẩn, dùng cho authTag trong quảng bá mDNS.
- **SRP-3072 phía server:** salt + verifier tự tạo, kiểm tra proof của máy, gửi proof của host (M4), trao đổi khóa dài hạn ở M5/M6 có kiểm tra chữ ký.
- **CHƯA TEST trên iPhone thật** — Pair-Setup host mode, mDNS, SRP server chỉ kiểm tra offline (self-test / round-trip). Khung tin trên kết nối host (TLV + độ dài BE32) là giả định theo HAP; nếu máy gửi dạng khác (RemoteXPC/OPack), tool sẽ báo lỗi kèm 300 ký tự đầu của dữ liệu thật để sửa tiếp, không giả vờ thành công.

## Có gì mới trong v5.1 (2026-12-07) — sửa bước PSK

- **PSK ở đâu, đã rõ:** PSK KHÔNG phải trường riêng trong file ghép nối. PSK = **shared secret X25519 của lần Pair-Verify vừa chạy** (32 byte, theo jkcoxson spec mục 8/10 và go-ios `SharedSecret()`). Sau M4 thành công, v5.1 lưu nó vào `rppairing.json` (`psk_b64`) ngay, lần sau đọc lại file là dùng thẳng, không cần Pair-Verify lại.
- **Pair-Verify thật (thay cho JSON đoán ở v5):** envelope đúng `{"message":{"plain":{"_0":…}}}` / `streamEncrypted` (base64), handshake `hostOptions` (wireProtocolVersion 19), M1/M2/M3/M4 theo HAP: X25519 thuần Python (RFC 7748, đã kiểm tra vector), HKDF `Pair-Verify-Encrypt-Salt/Info`, ChaCha20 nonce `PV-Msg02`/`PV-Msg03`, kiểm tra chữ ký M2 của máy, ký M3 bằng Ed25519.
- **Cipher chính đúng spec (mục 10):** `ClientEncrypt-main` / `ServerEncrypt-main`, nonce `[enc_seq u64 LE][00 00 00 00]`.
- **createListener thật:** gửi request đã mã hoá, lấy port máy trả về, rồi **mở socket TCP mới** tới port đó để chạy TLS-PSK (v5 cũ chạy TLS ngay trên socket RPPairing là sai), rồi CDTunnel tới RSD.
- **Module OPack mới (`sb_opack.py`):** encode/decode theo libimobiledevice `opack.c` + jkcoxson mục 6, dùng cho blob device-info trong pair-setup.
- **SRP-3072 sửa đúng chuẩn HAP:** v4 dùng SHA-256 và tự sinh salt là sai; v5.1 dùng SHA-512, salt lấy từ máy ở M2.
- **Pair-Setup trên raw socket 49152:** raw socket chỉ hỗ trợ Pair-Verify, nên v6 làm Pair-Setup ở HOST MODE (xem mục v6 bên dưới), không dùng file của ai.
- **`install.sh`:** đã thêm `sb_chacha.py`, `sb_tlspsk.py`, `sb_cdtunnel.py`, `sb_opack.py` vào danh sách tải (v5 thiếu 3 file này).
- **CHƯA TEST trên iPhone thật** — OPack/X25519/SRP chỉ kiểm tra offline (test vector + round-trip). Hình dạng chính xác của envelope `hostOptions` và request `createListener` vẫn có thể khác với máy thật; nếu máy trả về dạng khác, tool sẽ báo lỗi kèm 300 ký tự đầu của phản hồi thật để gửi lại sửa tiếp. Pair-Setup host mode ở v6 là đường tự làm, chưa test trên máy thật.

## Có gì mới trong v5 (2026-12-07)

- **ChaCha20-Poly1305 thật** (RFC 8439, pure Python, module `sb_chacha.py`): đã kiểm tra bằng test vector RFC 8439 A.5 — dùng cho Pair-Verify, thay cho chỗ báo lỗi ở v4.
- **TLS-PSK 1.2 thật** (module `sb_tlspsk.py`): ClientHello với cipher `TLS_PSK_WITH_AES_256_CBC_SHA384` (0x00AF), ClientKeyExchange với PSK identity, Finished kiểm tra cả 2 chiều, AES-256-CBC + HMAC-SHA384 (openssl CLI nếu có, không thì AES pure Python trong cùng module).
- **CDTunnel tới RSD thật** (module `sb_cdtunnel.py`): gói IPv6 + userspace TCP (bắt tay 3 bước, chia đoạn MSS, ráp lại đúng thứ tự, chống trùng) mở kết nối tới RSD trong đường hầm, rồi mới nói chuyện lockdownd.
- Thứ tự mới: RPPairing → TLS-PSK → CDTunnel → RSD → lockdownd QueryType; nếu đường này lỗi vẫn thử lại 2 đường cũ (usbmuxd / nối thẳng 62078).
- **CHƯA TEST trên iPhone thật** — 3 module mới chỉ kiểm tra offline (test vector / self-test cục bộ), chưa từng chạy với RSD thật của Apple. Nếu iOS 27 từ chối ClientHello hoặc PSK không khớp, tool sẽ báo lỗi đúng bước đó, không giả vờ thành công. Pair-Setup host mode ở v6 là đường tự làm, chưa test trên máy thật.

## Có gì mới trong v4 (best-effort, CHƯA TEST trên máy thật)

- **Module mới `sb_rppairing.py`:** RPPairing trên `10.7.0.1:49152` — framing
  magic `RPPairing` + độ dài BE 16-bit + JSON, TLV8, HKDF-SHA512 (stdlib),
  SRP-3072 thuần Python, Ed25519/X25519 qua `openssl` CLI nếu có.
- **Pair dùng chứng chỉ thật:** `_host_cert()` tạo RSA 2048 + self-signed
  bằng openssl, lưu `host_cert.pem`/`host_key.pem`, không gửi chuỗi rỗng nữa;
  không có openssl thì báo lỗi thật.
- **`install.sh`:** không ghi được `~/.signboot` thì tự đổi sang
  `~/Documents/.signboot`.
- **GIỚI HẠN THẬT — đọc kỹ:** ChaCha20-Poly1305 không có trong stdlib,
  TLS-PSK không làm được bằng Python `ssl`, CDTunnel (IPv6) + userspace
  TCP tới RSD chưa làm được ở v4. Nên v4 sẽ **dừng và báo rõ đúng bước
  đó**, không giả vờ thành công. Cách chắc nhất hôm nay vẫn là dùng
  tự làm Pair-Setup host mode ở v6 (chưa test trên máy thật).

## Có gì mới trong v3 (sửa lỗi v2 gặp trên máy thật)

- **Sửa lỗi ghép nối (Pair) — lỗi chính của v2:** v2 nối thẳng vào
  `10.7.0.1:49152` rồi gửi `QueryType` của lockdownd, nhưng cổng 49152 là
  **RPPairing**, không hiểu plist lockdownd, nên iOS reset kết nối ngay
  (`ConnectionResetError [Errno 54]`). v3 mở lockdownd đúng cách:
  thử **usbmuxd Connect** (`DeviceID` 0 rồi 1, `PortNumber` là
  `htons(62078)`) để mở ống tới lockdownd; nếu trên iPhone không có
  usbmuxd thì **nối thẳng lockdownd `10.7.0.1:62078`** qua LocalDevVPN.
  Ngoài ra v3 sửa cả **framing**: gói tin lockdownd dùng độ dài
  **big-endian 4 byte**, còn usbmuxd dùng little-endian — v2 dùng
  little-endian cho cả hai nên lockdownd cũng không đọc được.
- **Không cần export HOME bằng tay nữa:** v2 tạo `~/.signboot` ngay khi
  chạy và lỗi `PermissionError` trong a-Shell (vì `~` là gốc container
  của app). v3 tự thử `~/.signboot` trước, không ghi được thì tự đổi
  sang `~/Documents/.signboot`. Cứ gõ `python3 signboot.py` là chạy.
- **Bước [1/7] kiểm tra thật:** không còn chỉ thử nối TCP vào 49152,
  mà mở hẳn kết nối lockdownd rồi gửi `QueryType` xem có trả lời không.

> Lưu ý thật: v3 vẫn **chưa test end-to-end trên iPhone thật**. Nếu
> `QueryType` trên cổng 62078 vẫn bị reset, nghĩa là lockdownd trên
> iOS 27 đòi phiên RPPairing pair-verify + đường hầm TLS tới RSD trước
> (luồng ghép nối qua RPPairing + TLS tới RSD), chứ không chấp nhận `QueryType`
> trần nữa. Trường hợp đó signboot sẽ **báo lỗi thật kèm đường nào
> đã thử**, không giả vờ thành công — hãy chụp màn hình đoạn log
> gửi lại để sửa tiếp (đó sẽ là v4).

## Cần gì trước khi chạy

- iPhone iOS 27 trở lên, đang dùng Wi-Fi
- **LocalDevVPN** (App Store, miễn phí) — mở app, bấm **Connect**
- **a-Shell mini** hoặc **a-Shell** (App Store, miễn phí) — cần có `python3`
  và `openssl` trong a-Shell để ký (phần ký dùng `openssl cms -sign`)
- **Apple ID PHỤ** (tạo ở appleid.apple.com) — KHÔNG dùng Apple ID chính,
  vì mật khẩu sẽ nhập vào đây. Mật khẩu chỉ gửi cho Apple, không ghi log,
  không gửi cho server nào khác.
- File **IPA SignDev CHƯA KÝ** (build từ GitHub Actions của repo SignDevApp,
  tải về trong mục Artifacts, để trong Files)

## Cách chạy (chỉ trên điện thoại, không cần máy tính)

1. Mở **LocalDevVPN** > bấm **Connect** (đợi hiện Connected).
2. Mở **a-Shell mini**, dán lệnh cài signboot rồi bấm Return
   (lệnh nằm trong file `install.sh` của repo này — copy từ GitHub).
   Lệnh này tải code Python của signboot về `~/.signboot/` rồi chạy luôn.
3. signboot hỏi từng bước:
   - **[1/7]** Kiểm tra LocalDevVPN — phải mở được lockdownd ở
     `10.7.0.1:62078` (thử usbmuxd Connect trước, không được thì nối
     thẳng qua LocalDevVPN) và nhận được trả lời `QueryType`.
   - **[2/7] Ghép nối (Pair):** signboot hiện hướng dẫn — mở
     **Cài đặt > Quyền riêng tư & Bảo mật > Chế độ nhà phát triển**,
     kéo xuống cuối, bấm **Pair with signboot**, nhập mật khẩu máy + mã 6 số.
     Xong quay lại a-Shell bấm Enter. Sau đó **bật Chế độ nhà phát triển**,
     máy khởi động lại, bấm xác nhận. Lần sau không cần ghép lại
     (file đã lưu ở `pairing.plist` trong thư mục HOME của signboot).
   - **[3/7]** Lấy Anisette (tự động, thử lần lượt các server Mac-based).
   - **[4/7]** Nhập **email + mật khẩu Apple ID phụ**, rồi **mã 2FA 6 số**
     (gửi về thiết bị tin cậy / SMS).
   - **[5/7]** Tự xin chứng chỉ Development, đăng ký UDID, tạo App ID
     `com.hoang.signdev`, tạo provisioning profile, xuất file P12
     (đặt mật khẩu P12 — nhớ mật khẩu này để SignDev dùng sau).
   - **[6/7]** Nhập đường dẫn file **IPA SignDev chưa ký** trong Files,
     signboot tự ký lại IPA đó (CodeDirectory SHA-256 + CMS, ký từng
     Mach-O từ trong ra ngoài, rồi tự kiểm tra lại hash + CMS).
   - **[7/7]** Upload IPA đã ký lên `/PublicStaging` qua AFC rồi cài
     qua InstallationProxy, tới khi báo `Complete`.
4. Cài xong: vào **Cài đặt > Cài đặt chung > VPN & Quản lý thiết bị**,
   bấm Tin cậy Apple ID vừa dùng, rồi mở **SignDev** lên dùng.
   Từ sau đó SignDev tự gia hạn trong tab Apple ID, không cần signboot nữa.

Chạy lại sau này chỉ cần gõ trong a-Shell: `signboot`
Kiểm tra nhanh: `python3 signboot.py --check` (trong thư mục signboot-v3)
Tự test phần offline: `python3 signboot.py --selftest`

## Giới hạn thật — đọc trước khi chạy

- **CHƯA TEST end-to-end trên iPhone thật.** Các phần đã test được ở máy
  build (`--selftest` đều đạt): cú pháp Python, RSA + CSR thuần Python,
  toán SRP-6a, parse Anisette, encode/decode plist, **ký Mach-O thật trên
  Mach-O tạo bằng tay (cả 2 dạng chen lệnh tại chỗ và dịch file, FAT 2 slice,
  ký lại) + tự kiểm tra hash page và CMS bằng openssl**, **upload AFC và
  Install qua mock server**. Các phần **chưa test trên máy thật**: ghép nối
  qua LocalDevVPN, GSA/portal (Apple có thể đổi API), ký Mach-O thật của IPA
  SignDev, cài qua AFC/InstallationProxy thật (số hiệu operation AFC,
  SSL của InstallationProxy, định dạng StartService có thể khác trên máy thật).
  Nếu 1 bước lỗi, signboot sẽ **báo lỗi thật kèm mã lỗi**, không giả vờ
  thành công. Hãy chụp màn hình đoạn log + bước đang chạy gửi lại để sửa.
- Apple ID miễn phí: **profile hết hạn sau 7 ngày, tối đa 3 app đã ký cùng lúc,
  ~10 App ID mới / 7 ngày**. Tài khoản Developer trả phí ($99/năm): 1 năm,
  không giới hạn 3 app.
- **ĐỪNG dùng cùng Apple ID với SideStore** để tạo chứng chỉ mới — Apple chỉ
  cho 1 Apple ID có 1 chứng chỉ phát triển tại 1 thời điểm, tạo mới sẽ thu hồi
  chứng chỉ cũ của SideStore. Hãy dùng Apple ID phụ khác, hoặc dùng chung P12
  đã có.
- Mật khẩu Apple ID: chỉ nhập trong a-Shell/SignDev, không gửi cho ai khác.
  signboot không lưu mật khẩu vào file (trừ khi bạn chọn lưu, file quyền 0600).

## Cấu trúc repo

```
SignBoot/
  signboot.py                 # entry point, 7 buoc, tieng Viet
  signboot/
    sb_common.py              # log, HTTP, plist, cau hinh
    sb_anisette.py            # Anisette v3 (Mac-based servers)
    sb_gsa.py                 # GSA SRP-6a + 2FA + listTeams
    sb_portal.py              # portal v1: device/cert/App ID/profile
    sb_crypto.py              # RSA-2048 + CSR + P12 (openssl truoc, Python sau)
    sb_pairing.py             # usbmux/lockdownd Pair + StartSession
    sb_signer.py              # ky lai IPA: CodeDirectory v0x20100 + CMS (openssl)
                              # + superblob, tu kiem tra lai (v2: hoan thien)
    sb_installer.py           # cai qua AFC (header 32 byte) + InstallationProxy
                              # (v2: hoan thien, co mock server de test)
  install.sh                  # tai code ve ~/.signboot/ roi chay
  .github/workflows/build-signboot.yml   # kiem tra + dong goi release
  README-HUONG-DAN.md         # file nay
```

## Build / release (trên GitHub)

Tạo repo mới tên `SignBoot`, up toàn bộ file trong thư mục này lên,
tạo file `.github/workflows/build-signboot.yml` bằng file workflow riêng,
Commit + Push, vào Actions bấm Run workflow. Workflow sẽ kiểm tra cú pháp,
tạo `SHA256SUMS` và `signboot-v8.1.zip` trong Artifacts.
