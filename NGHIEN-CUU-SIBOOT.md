# NGHIÊN CỨU SIBOOT — Cách nó làm mọi thứ, và SignBoot v12.0 học gì từ nó

> Viết cho Hoang. Đọc kỹ, thực tế, không dài dòng. Nghiên cứu từ repo công khai
> github.com/FrizzleM/siboot (nhánh main, v2.1.1 ashell / v1.0.0 rootshell / v0.22.1 minis).
> Đã đọc hết **75/75 file** — không sót file nào. Chỉ học cách làm, **không copy code**;
> toàn bộ code SignBoot v12.0 là code của mình viết lại.
>
> Ghi chú: siboot phần lớn là code BariStore (MIT) + một phần SideInstaller.
> rootshell và minis là 2 biến thể đã dừng phát triển, không dùng cho luồng a-Shell.

---

## 1. Bản đồ repo — file nào làm gì, nối với nhau ra sao

### 1.1 Tài liệu gốc (5 file)

| File | Làm gì | Nối với |
|---|---|---|
| `README.md` | Tổng quan: tự ghép nối, tự ký bằng Apple ID của mình, iOS 27+, a-Shell + LocalDevVPN | Toàn bộ repo |
| `ashell/README.md` | Hướng dẫn a-Shell: bật Developer Mode, LocalDevVPN, PiP giữ sống, mDNS unicast, fallback khi GitHub bị chặn | `ashell/install.sh`, `web.html` |
| `ashell/THIRD_PARTY_NOTICES.md` | Ghi nguồn: engine là BariStore (MIT), app/catalog/install/handoff là SideInstaller | `crypto.py`, `der.py`, `srp.py` |
| `ashell/build.py` | Build zip xác định (tên file sắp xếp, ngày/giờ cố định, deflate-9), đóng SHA-256 + version vào `install.sh`, kiểm tra import sau khi build | `install.sh` |
| `ashell/install.sh` | Cài 1 dòng: chỉ chạy trong a-Shell (`TERM_PROGRAM=a-Shell`), tải zip từ raw.githubusercontent.com rồi 3 mirror jsDelivr, kiểm SHA-256 bằng `check.py` rồi mới chạy, đặt zip vào `Documents/.siboot/app`, lệnh vào `Documents/bin`, `SIBOOT_NO_START=1` thì không khởi động | `command.py`, `launcher.py` |

### 1.2 Lõi app — `ashell/siboot/*.py` (17 file)

| File | Làm gì (1 dòng) | Nối với |
|---|---|---|
| `__init__.py` | Version `2.1.1`, repo, branch — 1 chỗ duy nhất ghi version | `main.py`, `update.py` |
| `main.py` | CLI: `siboot` / `refresh` / `update` / `log` / `--version`, màn hình 34 cột, checklist lần đầu, dò Local Network, tìm bản đang chạy qua file `running` (cổng + key) + `api/ping`, gõ quit/log/refresh trong cửa sổ | `app.py`, `web.py`, `state.py` |
| `app.py` | Máy trạng thái 8 bước (mạng → ghép nối → kết nối → đăng nhập → tải → ký → cài → xong), 1 tác vụ nền tại 1 thời điểm, hỏi đáp/popup, giữ session giữa các tác vụ | `pairing/*`, `device/*`, `apple/*`, `sign/*`, `install.py` |
| `web.py` | Máy chủ vòng lặp: `ThreadingHTTPServer` chỉ nghe 127.0.0.1, key 128-bit trong mọi đường dẫn, kiểm tra Host + Origin, CSP, API `state/action/upload/log/ping`, callback `/certificate` cho SideStore, `watch()` tự tạo lại listener sau 2 lần tự ping hụt (mỗi 3 giây) | `web.html`, `main.py` |
| `web.html` | Giao diện 1 trang (nền xanh navy, kiểu SideInstaller): poll `api/state`, post `api/action`, upload IPA, canvas PiP lúc ghép nối, chỉ chèn text (không dùng innerHTML với dữ liệu từ server) | `web.py` |
| `ashell.py` | Cầu nối a-Shell qua subprocess: `internalbrowser`, `openurl`, `pbcopy`, `isForeground` (không tin được khi chạy trong thread) | `web.py`, `main.py` |
| `held.py` | Phát hiện bị treo: ticker 1 giây, lệch đồng hồ ≥ 5 giây nghĩa là iOS đã dừng a-Shell, ghi log để tác vụ báo lại | `app.py`, `pairing/flow.py` |
| `log.py` | Log an toàn đa luồng: timestamp UTC tới mili-giây, giữ 400 dòng cuối trong bộ nhớ, file cắt ở 2 MB còn 512 KB cuối, `SIBOOT_ECHO` ra stderr | Mọi module |
| `state.py` | Thư mục trạng thái `~/Documents/.siboot` (hoặc `$SIBOOT_HOME`), xuất ra `~/Documents/siboot`, ghi nguyên tử (file tạm + fsync + đổi tên, 0600), xóa thư mục từng file một — **không dùng `shutil.rmtree` trong a-Shell (nó treo)** | Mọi module |
| `http.py` | Client HTTP/1.1: pool keep-alive (45 giây), redirect, gzip/deflate, chunked, kết nối mới cho GrandSlam, hỗ trợ proxy, TLS với root Apple, client WebSocket RFC 6455 | `apple/*`, `catalog.py`, `sources.py` |
| `catalog.py` | Danh mục tải app: SideInstaller/SideStore/LiveContainer/Madeira/AltStore/Custom, bản stable/nightly qua GitHub redirect (không gọi API GitHub bị giới hạn), kiểm SHA-256/mirror, cache theo key + file JSON kèm | `app.py`, `install.py` |
| `sources.py` | Nguồn AltSource: nguồn FrizzleM mặc định, gợi ý SideStore/AltStore/LiveContainer, tải song song retry 1s/3s, kênh beta, giữ lại catalog cache khi tải lỗi | `catalog.py` |
| `command.py` | Lệnh `Documents/bin/siboot`: đọc `app/current`, chèn zip đó vào `sys.path`, chạy `launcher` — cập nhật không bao giờ ghi đè bản đang chạy | `launcher.py`, `update.py` |
| `launcher.py` | Vòng khởi động lại vào bản mới: bỏ các module `siboot.*`, import lại từ zip mới trong cùng process Python, giữ hàng đợi đọc stdin qua các bản | `command.py` |
| `update.py` | Tự cập nhật: tải `install.sh` đã phát hành, lấy SHA-256 trong đó, tải zip, kiểm tra, đặt thành `app/siboot-<sha16>.zip`, viết lại `Documents/bin/siboot`, đổi `current`, xóa bản cũ | `command.py`, `build.py` |
| `install.py` | Điều phối ký + cài: lấy song song chứng chỉ/thiết bị/App ID, App ID `original.team`, Increased Memory Limit (Madeira bắt buộc, lưu tắt), app group `group.<id>`, profile, đồ thêm của AltServer (`ALTCertificate.p12`, pairing đã niêm phong), upload AFC + installation_proxy, sổ `installed.json`, làm mới chỉ profile khi chứng chỉ còn khớp | `apple/*`, `sign/*`, `device/services.py` |
| `crypto.py` | Mọi hàm mã hóa gom 1 chỗ trên `cryptography` 3.4.8: HKDF, AES-CBC, 3DES-CBC, RC2-CBC tự viết (RFC 2268), PKCS#7, AES-GCM, ChaCha20-Poly1305, Ed25519/X25519, RSA-2048 — code còn lại không bao giờ chạm crypto thô | Mọi module |
| `der.py` | Mã hóa/đọc DER tối thiểu (TLV, OID, SET, SEQUENCE, thời gian, lấy thông tin chứng chỉ) — builder nhỏ ghép lại, không phải thư viện ASN.1 đầy đủ | `sign/p12.py`, `sign/codesign.py` |
| `srp.py` | SRP-6a cả 2 vai: GrandSlam nhóm N-2048/g=2/SHA-256 (M1 pad g), Pair-Setup nhóm N-3072/g=5/SHA-512 (không pad g), k=H(N\|PAD(g)), u=H(PAD(A)\|PAD(B)), K=H(S), công thức M1/M2, x có/không có tên user | `pairing/host.py`, `apple/gsa.py` |

### 1.3 Ghép nối — `ashell/siboot/pairing/*.py` (11 file)

| File | Làm gì (1 dòng) | Nối với |
|---|---|---|
| `__init__.py` | Ghi chú: tự ghép nối như host có thể ghép nối trong Settings › Developer Mode | `flow.py` |
| `announcer.py` | Quảng bá host có thể ghép nối: identity mới mỗi lần ghép, TTL 120 giây, gửi 1 giây/lần trong 30 giây đầu rồi 3 giây/lần, goodbye TTL-0 (kể cả quét `live.json` còn sót), mã PIN chỉ phát khi có M1, tạo lại socket sau khi bị treo, tối đa 3 lần thử | `mdns.py`, `identity.py`, `flow.py` |
| `flow.py` | Chạy ghép nối: 3 lần thử, chờ 10 phút, cửa sổ phát hiện Mạng cục bộ 20 giây, lưu `pairing.plist`, sự kiện waiting/code/wrong/paired/suspended | `announcer.py`, `host.py` |
| `host.py` | Vai server ghép nối: khung JSON `RPPairing` + u16-BE, bắt tay (wire 26, tối thiểu 8, `allowsPairSetup: true`), Pair-Setup M1–M6 kiểu SRP server (M2 salt+pubkey, M4 proof hoặc lỗi 0x02 khi sai mã, M5 ChaCha nonce `PS-Msg05`, M6 ChaCha nonce `PS-Msg06` với chữ ký Ed25519 trên accessory-sign-HKDF + identifier + pubkey, info OPACK) | `srp.py`, `tlv8.py`, `opack.py`, `crypto.py` |
| `identity.py` | Identity/record host: seed Ed25519 32 byte, UUID identifier, altIRK 16 byte, model `Mac17,7`, khóa TXT (name/identifier/authTag/model/flags=1/ver=26/minVer=17), plist có `public_key/private_key/identifier/alt_irk` + `peer_*`, bản XML chỉ-remote | `announcer.py`, `host.py` |
| `mdns.py` | Gói mDNS: trả lời QR+AA, id 0, bản ghi PTR/SRV/TXT/A/AAAA, bit cache-flush trên SRV/TXT/A/AAAA, parser nén tên | `announcer.py`, `ways.py` |
| `netinfo.py` | Tìm mạng bằng cách parse `ifconfig` (kể cả lỗi tách dòng `hwassist`): en0 Wi-Fi IPv4/mask/broadcast, utun LocalDevVPN (10.7.x), en0 IPv6 link-local, fallback route-address | `announcer.py`, `ways.py` |
| `opack.py` | Codec OPACK: int nhỏ ≤ 0x27, thang int/str/data, bool 0x01/0x02, float/double, list 0xD0+/dict 0xE0+ (0xDF/0xEF mở + 0x03 kết thúc), bảng tham chiếu ngược 0xA0–0xC4 cho scalar ngoài dòng | `host.py`, `device/rppairing.py` |
| `siphash.py` | SipHash-2-4 (k0/k1 từ key 16 byte, hằng v0–v3 chuẩn, 2 vòng/khối, 4 vòng kết thúc) — chỉ dùng cho authTag | `identity.py`, `announcer.py` |
| `tlv8.py` | TLV8: 1 byte loại + 1 byte độ dài, giá trị > 255 byte tách thành nhiều mảnh cùng loại, tag METHOD=0, IDENTIFIER=1, SALT=2, PUBLIC_KEY=3, PROOF=4, ENCRYPTED_DATA=5, STATE=6, ERROR=7, SIGNATURE=10, INFO=17 | `host.py`, `device/rppairing.py` |
| `ways.py` | Đường quảng bá (multicast bị a-Shell từ chối): mặc định `uni-wifi` + `bc-subnet` + `uni6`, unicast tới IP Wi-Fi của chính máy:5353, broadcast subnet:5353, IPv6 link-local/global của en0 | `announcer.py`, `mdns.py` |

### 1.4 Thiết bị — `ashell/siboot/device/*.py` (8 file)

| File | Làm gì (1 dòng) | Nối với |
|---|---|---|
| `__init__.py` | Ghi chú: dịch vụ RemotePairing qua LocalDevVPN, đường hầm, các dịch vụ — thứ tự các lớp | `session.py` |
| `rppairing.py` | Client RemotePairing: wire 19, khung JSON `RPPairing`, bắt tay `attemptPairVerify`, Pair-Verify M1 (state 1 + pubkey X25519) / M3 (state 3, ChaCha nonce `PV-Msg03`, chữ ký Ed25519 trên pubkey+identifier+khóa thiết bị, HKDF-SHA512 salt `Pair-Verify-Encrypt-Salt`/info `Pair-Verify-Encrypt-Info`), khóa phiên HKDF salt 0, info `ClientEncrypt-main`/`ServerEncrypt-main`, nonce luồng mã hóa = số thứ tự LE + 4 byte 0, `createListener` TCP | `session.py`, `tls_psk.py`, `pairing/tlv8.py` |
| `session.py` | Phiên làm việc: kiểm tra đường (Wi-Fi qua en0, LocalDevVPN qua UDP echo tới 10.7.0.1), gõ cổng ghép nối (49152, rồi quét 32 cổng/lần tới 65535 trừ 62078, nhớ cổng đã tìm), pair-verify → createListener → TLS-PSK → CDTunnel → TCP người dùng → bắt tay RSD, UUID host cố định mỗi lần cài | `rppairing.py`, `tls_psk.py`, `tcp.py`, `xpc.py` |
| `tcp.py` | TCP/IPv6 chạy trên đường hầm: mở chủ động, cửa sổ 64 KiB, MSS theo MTU đường hầm (tối đa 8192−60), bay tối đa 1 MiB, hàng đợi gói lộn xộn, ticker 50 ms, truyền lại mũ (0.4 giây → tối đa 4 giây), checksum RFC 1071, bỏ qua IPv6 extension header | `session.py`, `xpc.py` |
| `tls_psk.py` | TLS 1.2 PSK (RFC 4279): suite 0x00AF (AES-256-CBC/SHA384, ưu tiên) và 0x008C (AES-128-CBC/SHA), identity PSK RỖNG, PSK = secret X25519, premaster = độ dài + 0 + độ dài + PSK, PRF = P_hash, MAC-rồi-mã-hóa với IV ngẫu nhiên, kiểm tra Finished cả 2 phía | `session.py` |
| `xpc.py` | RemoteXPC trên HTTP/2 tối thiểu (không HPACK, HEADERS rỗng): preface `PRI * HTTP/2.0`, SETTINGS (100 stream, cửa sổ 1 MiB), WINDOW_UPDATE 983041, stream 1 (gốc) / 3 (trả lời), magic wrapper 0x29B00B92, magic payload 0x42133742, bảng tag XPC, truyền file trên stream 5,7,… có kiểm soát luồng, bắt tay RSD (giao thức v7, UUID host cố định, `RemoteXPCVersionFlags` 0x0100000000000006) | `session.py`, `services.py` |
| `services.py` | Dịch vụ RSD: `RSDCheckin` (`Label: siboot`, `ProtocolVersion: 2`) rồi `StartService`, khung u32-BE + plist XML; lockdownd GetValue (kể cả AMFI DeveloperModeStatus), AFC (`CFA6LPAA`, op 0x01 status/0x02 data/0x08 remove/0x09 mkdir/0x0D open/0x0E open-result/0x0F read/0x10 write/0x14 close, ghi 1 MiB), installation_proxy Install (Developer, `/PublicStaging/siboot-<hex>.ipa`) / Browse / Uninstall, misagent Install/CopyAll profile, AMFI bật Developer Mode, house_arrest VendContainer/VendDocuments | `xpc.py`, `session.py` |
| `jit.py` | JIT theo cách StikDebug: DDI cryptex từ doronz88, ticket TSS Cryptex1, cài cryptexd (payload GenericDmg/TrustCache/InfoPlist/Volume, id truyền file 1–5), chạy CoreDevice (đã dừng), debugserver GDB (`QStartNoAckMode`, `vAttach`, `brk #0xf00d` chung / `#0x69` cũ, chuẩn bị trang 16 KiB, `P20=pc+4` bỏ qua) | `services.py` |

### 1.5 Apple — `ashell/siboot/apple/*.py` (4 file)

| File | Làm gì (1 dòng) | Nối với |
|---|---|---|
| `__init__.py` | Ghi chú: anisette, GrandSlam, dịch vụ developer — chia 3 phần | `gsa.py`, `portal.py` |
| `anisette.py` | Anisette v3: danh sách server (thư viện macOS trước, rồi Windows; thư viện Android bị từ chối, -80046), thông tin client `<MacBookPro18,3> <Mac OS X;26.6;25F84>` (phải viết `Mac OS X`, không phải `macOS`, nếu không lỗi 503), claim máy hiện tại hay máy quảng cáo, identity riêng cho từng (server, client) (id keychain 16 byte + adi_pb plist), `/v3/client_info`, `/v3/get_headers` (retry 5xx, -45061 cấp lại), cấp qua WebSocket (`GiveIdentifier/GiveStartProvisioningData/GiveEndProvisioningData/ProvisioningSuccess`, `midStartProvisioning/midFinishProvisioning` của Apple), header `X-Mme-Device-Id/X-Apple-I-MD/X-Apple-I-MD-M`, dict cpd | `gsa.py`, `portal.py` |
| `gsa.py` | Đăng nhập GrandSlam: bag URL `gsa.apple.com/grandslam/GsService2/lookup`, kết nối mới cho mỗi yêu cầu, header `X-Mme-Client-Info/User-Agent/X-Xcode-Version: 14.2 (14C18)/X-Apple-App-Info: com.apple.gs.xcode.auth`, SRP init (`A2k`, `ps: [s2k, s2k_fo]`) → complete (M1), PBKDF2-SHA256 của SHA-256(mật khẩu) (hex cho s2k_fo), giải mã spd bằng khóa S hoặc H(S) với nhãn HMAC `extra data key:/iv:`, 2FA qua thiết bị tin cậy (`trustedDeviceSecondaryAuth`, hsc 409) hoặc điện thoại (`/auth`, `/auth/verify/phone`, sms/voice, 412 đổi số, -22979/-22981 dùng lại, -21669 sai mã), token app (`apptokens`, HMAC `apptokens+adsid+app`, `XYZ` + AES-GCM, `com.apple.gs.xcode.auth`), bảng lỗi (-20101/-20970/-22406 sai mật khẩu, -80045/-80046/-23782/-22410 identity, 503 dịch vụ, 429 dừng), retry đổi server/claim với tuyến đã lưu | `anisette.py`, `srp.py`, `portal.py` |
| `portal.py` | Portal developer `developerservices2.apple.com/services/QH65B2/` (+ `ios/` trừ listTeams), `clientId: XABBG36SBA`, `protocolVersion: QH65B2`, body plist, `X-Apple-GS-Token` + `X-Apple-I-Identity-Id`, endpoint listTeams/listDevices/addDevice/listAllDevelopmentCerts/submitDevelopmentCSR (7460 = hết chứng chỉ)/revokeDevelopmentCert/listAppIds/addAppId/updateAppId/listApplicationGroups/addApplicationGroup/assignApplicationGroupToAppId/downloadTeamProvisioningProfile, luật team miễn phí (10 App ID, profile 7 ngày, 3 app), CSR (RSA-2048, CN/O/C = siboot, SHA256-RSA), capability qua JSON:API `PATCH /services/v1/bundleIds/<id>` (ví dụ `INCREASED_MEMORY_LIMIT`) | `gsa.py`, `install.py` |

### 1.6 Ký — `ashell/siboot/sign/*.py` (5 file)

| File | Làm gì (1 dòng) | Nối với |
|---|---|---|
| `__init__.py` | Ghi chú: chữ ký Mach-O, bundle IPA, PKCS#12 — chia 3 phần | `codesign.py`, `bundle.py` |
| `bundle.py` | Xử lý IPA: đọc streaming (Mach-O mỏng stream, còn lại băm, giữ plist/profile), bỏ `__MACOSX/` + `._` AppleDouble + app Watch, ký từ sâu ra ngoài, viết lại identifier (kể cả id BGTask), CodeResources v1+v2 (SHA-1/SHA-256, rules/rules2), tự kiểm tra Info.plist/CodeResources | `codesign.py`, `zipwriter.py` |
| `codesign.py` | Ký Mach-O: SuperBlob (CodeDirectory 0x20400, SHA-256, trang 16 KiB), slot 0 CodeDirectory/1 Info/2 Requirements/3 Resources/5 entitlements XML/7 entitlements DER/0x10000 chữ ký, requirement chỉ định (`identifier X and anchor apple generic and certificate leaf[subject.CN]…`), CMS SignedData với thuộc tính cdhash 1.2.840.113635.100.9.1/.2, ký mỏng 1 lần (tính trước kích thước bằng CMS trống, băm trang streaming), fat binary sắp lại trong bộ nhớ, `__LINKEDIT` phải ở cuối | `der.py`, `bundle.py` |
| `p12.py` | PKCS#12: ghi PBES2 (PBKDF2-HMAC-SHA256, AES-256-CBC, 2048 vòng, MAC HMAC-SHA256, mật khẩu BMP + NUL cuối), đọc PBES2 + PBE cũ (3DES/RC2-40, MAC SHA-1) + không mã hóa, thử mật khẩu theo thứ tự (đã gửi → rỗng → machine-id), kiểm tra MAC trước | `install.py`, `bundle.py` |
| `zipwriter.py` | Ghi zip: copy thô entry không đổi (không giải nén lại), entry mới deflate mức 1 streaming, giữ mode/symlink, ZIP64 khi cần, central directory + EOCD64 | `bundle.py` |

### 1.7 Test — `ashell/tests/*.py` (12 file)

| File | Làm gì (1 dòng) |
|---|---|
| `helpers.py` | Helper test chung: thư mục `SIBOOT_HOME` tạm, Mach-O arm64 mỏng giả, fat binary, identity tự ký bằng OpenSSL, builder IPA, đọc slot superblob |
| `mock_pairing_device.py` | iPhone giả cho ghép nối: phía thiết bị bắt tay + Pair-Setup M1–M6 kiểu SRP client, kiểm tra chữ ký Ed25519 M6 của host |
| `peers/oracle/Cargo.toml` | Crate Rust oracle (num-bigint, sha2, rand, plist) để test đối chiếu SRP/SipHash/OPACK |
| `peers/smolpeer/Cargo.toml` | Crate smoltcp để test TCP |
| `test_apple.py` | Test GrandSlam: server Apple giả theo kịch bản, SRP s2k/s2k_fo, spd khóa S hay H(S), các cách 2FA, hồi quy Headers-iterable |
| `test_device.py` | Test thiết bị: vòng XPC, parse GDB JIT, TLS-PSK đối chiếu OpenSSL (cả 2 suite), thiết bị thay thế RemotePairing (pair-verify → listener → TLS-PSK → CDTunnel → TCP SYN), trường hợp NotPaired |
| `test_engine.py` | Test đơn vị engine: claim anisette, CSR portal (kiểm bằng OpenSSL), team miễn phí/trả phí, cắt log, menu 2FA, client HTTP |
| `test_install.py` | Test đầu-cuối dòng cài: `install.sh` chạy qua dash với server cục bộ, bỏ bản copy lỗi, lệnh `siboot`, `update`, khởi động lần đầu + trang + bản thứ 2 + thoát |
| `test_pairing.py` | Test ghép nối: SRP/SipHash/OPACK đối chiếu Rust oracle, vector RFC, ghép nối toàn bộ với mDNSResponder thay thế trên 127.0.0.1:5353 + thiết bị giả, goodbye, sự kiện/lần thử của flow |
| `test_siboot.py` | Test app: catalog, ký từng app, handoff, nguồn, máy chủ web (key/Host/Origin/upload/action), cài 8 bước với iPhone thay thế + Apple giả |
| `test_sign.py` | Test ký: kích thước chữ ký 1 lần/băm trang/slot đặc biệt, CMS kiểm bằng OpenSSL, ký + đóng gói + ký lại toàn app, P12 2 chiều với OpenSSL, DER, so sánh signer Rust |
| `test_tcp.py` | Test TCP: vector checksum, reassembler, parse option, truyền lớn với peer echo smoltcp |

### 1.8 Biến thể đã dừng — `minis/` (4 file) và `rootshell/` (6 file)

| File | Làm gì (1 dòng) |
|---|---|
| `minis/Cargo.toml` | Crate Rust v0.22.1 cho Open Minis (aarch64 musl, tĩnh), idevice/isideload từ submodule SideInstaller, tokio/reqwest/plist |
| `minis/README.md` | Hướng dẫn Open Minis: `minis-bonjour advertise` để ghép nối (shell không tự quảng bá được), giữ sống bằng âm thanh im lặng, Mobile Data Mode (chế độ máy bay), tài khoản Apple/token đã lưu, lịch sử quét cổng |
| `minis/install.sh` | Cài Minis: `wget/curl` binary tĩnh `siboot-aarch64`, kiểm SHA-256 + SIZE, thanh tiến trình, symlink `/usr/local/bin/siboot`, stdin gắn lại `/dev/tty` |
| `minis/src/web.html` | Trang Minis: server-sent events từ `events`, POST `answer`/`stop`, bảng màu SideInstaller, chỉ textContent |
| `rootshell/.cargo/config.toml` | Cấu hình WASI: target `wasm32-wasip1`, stack 8 MiB |
| `rootshell/Cargo.toml` | Crate Rust v1.0.0 cho rootshell WASM (chỉ tokio io-util, runtime riêng, engine BariStore 1.2.0) |
| `rootshell/README.md` | Hướng dẫn Rootshell: chương trình WASM trong rootshell, trang trong Safari, giữ sống bằng Location Diary + Terminal Notifications — rootshell 1.0.17 đã bỏ WASM nên biến thể này chết |
| `rootshell/THIRD_PARTY_NOTICES.md` | Nguồn/bản quyền cho bản build Rust (BariStore MIT, SideInstaller giới hạn dùng thương mại) |
| `rootshell/install.sh` | Installer chết: giờ chỉ in thông báo chuyển sang a-Shell, giữ SHA256/FILE/BRANCH cho `siboot update` cũ |
| `rootshell/src/web.html` | Trang rootshell: cùng thiết kế SideInstaller/API polling như `web.html` của ashell, hiển thị trong Safari |

---

## 2. Luồng chạy từ đầu tới cuối — siboot làm như nào, từng bước

### Bước 0 — Cài đặt (`install.sh`)

1. Chỉ chạy trong a-Shell: kiểm tra `TERM_PROGRAM=a-Shell`, nếu không thì dừng.
2. Tải zip từ `raw.githubusercontent.com/FrizzleM/siboot/main/...`, nếu lỗi thì thử 3 mirror jsDelivr.
3. Kiểm SHA-256 bằng file `check.py` sinh ra lúc build — **kiểm trước khi chạy**, sai hash thì dừng, không chạy code lạ.
4. Giải nén vào `Documents/.siboot/app/siboot-<sha16>.zip`, ghi lệnh `Documents/bin/siboot` trỏ vào zip đó qua file `app/current`.
5. Trừ khi `SIBOOT_NO_START=1`, khởi động luôn.

**SignBoot v12.0 học:** kiểm hash trước khi chạy + mirror dự phòng + cài bằng con trỏ `current` (bản mới không ghi đè bản đang chạy). SignBoot giữ đơn giản hơn: tải từng file `.py` trực tiếp từ GitHub (không đóng zip), thư mục `Documents/.signboot`.

### Bước 1 — Khởi động (`main.py` → `app.py` → `web.py`)

1. `main()` đọc cờ CLI, kiểm tra lần đầu (Developer Mode, LocalDevVPN, quyền Mạng cục bộ).
2. Tìm bản đang chạy: đọc file `running` (cổng + key), ping `api/ping` — có bản chạy rồi thì mở URL cũ, không chạy bản thứ 2.
3. `app.py` chạy máy trạng thái 8 bước, mỗi tác vụ dài chạy trong 1 thread nền (daemon), không bao giờ 2 tác vụ cùng lúc.
4. `web.py` mở `ThreadingHTTPServer` chỉ trên 127.0.0.1, cổng ngẫu nhiên; **mọi đường dẫn đều có key 128-bit** (ví dụ `/<key>/api/state`); kiểm tra Host phải là `127.0.0.1:cổng` hoặc `localhost:cổng`, Origin phải khớp; header CSP, không referrer, không frame.
5. `web.py` có `watch()`: tự ping chính mình mỗi 3 giây, hụt 2 lần thì tạo lại listener cùng cổng — tab cũ không bao giờ trỏ vào máy chủ chết.
6. `held.py` phát hiện bị treo: ticker 1 giây, nếu lệch đồng hồ ≥ 5 giây thì iOS đã dừng a-Shell — tác vụ đang chạy sẽ báo "bị treo" thay vì treo im.

**SignBoot v12.0 học:** 1 thread nền cho luồng chính + POST trả ngay; `running` + watch thread; phát hiện treo bằng lệch đồng hồ. Khác siboot: SignBoot nghe trên `0.0.0.0:18080` (để iPhone mở được qua IP Wi-Fi) thay vì chỉ 127.0.0.1, vì trang web của SignBoot mở trên iPhone qua Wi-Fi.

### Bước 2 — Giữ sống + PiP (`web.html`)

1. Trang web là nguồn PiP: canvas **640×352**, `captureStream(8)`, chỉ vẽ khi ở PiP hoặc mỗi 4 tick (1 khung/giây lúc chờ) — nhẹ, không đè chết main thread.
2. Thứ tự: xin PiP bằng `webkitSetPresentationMode('picture-in-picture')` TRƯỚC, API chuẩn `requestPictureInPicture()` sau (đúng thứ tự WKWebView của a-Shell); xin PiP **trước** `play()`; âm thanh im lặng vòng lặp giữ a-Shell sống khi vào nền.
3. Trang poll `api/state` (600 ms lúc bận, 1500 ms lúc rỗi), gửi hành động qua `api/action`, upload IPA theo chunk.

**SignBoot v12.0 học:** canvas 640×352 + `captureStream(8)` + vẽ khi cần + webkit-first — đúng bài học v11.4 (canvas 1280×720 vẽ mỗi 100–250 ms + encode 15 fps là nguyên nhân web treo).

### Bước 3 — Quảng bá mDNS (`pairing/announcer.py` + `mdns.py` + `ways.py` + `netinfo.py`)

1. Mỗi lần ghép nối tạo identity mới: seed Ed25519 32 byte, UUID identifier, altIRK 16 byte, model `Mac17,7`.
2. Lấy IP Wi-Fi bằng cách parse `ifconfig` (dòng `en0`, bỏ qua subnet LocalDevVPN 10.7.x).
3. Quảng bá **mù** (không chờ nghe query): unicast tới IP Wi-Fi của chính máy:5353 + broadcast subnet:5353 + IPv6 link-local của en0, 1 giây/lần trong 30 giây đầu rồi 3 giây/lần. Multicast gửi đi bị a-Shell từ chối nên không dùng.
4. Bản ghi: PTR `_remotepairing-pairable-host._tcp.local`, SRV (cổng listener ngẫu nhiên), TXT 7 khóa (`name`, `identifier`, `authTag`, `model`, `flags=1`, `ver=26`, `minVer=17`), A (IP Wi-Fi). `authTag` = base64 6 byte đầu của SipHash-2-4(key=altIRK, msg=identifier), đảo ngược.
5. Hostname mDNS: `siboot-<8 hex đầu của UUID>.local` — không dùng tên cố định, để iPhone không nhận nhầm host vừa hủy ghép nối.
6. Kích popup Mạng cục bộ: gửi 1 gói hỏi mDNS `_remotepairing._tcp.local` tới IP Wi-Fi:5353 trước khi ghép nối lần đầu.
7. Dừng thì gửi goodbye TTL=0 hai lần (kể cả quét file `live.json` còn sót).
8. Sau khi bị treo: tạo lại toàn bộ socket, giữ nguyên identity + hostname + cổng listener.

**SignBoot v12.0 học:** y hệt — quảng bá mù, identity mới, hostname theo UUID, trigger 1 gói hỏi, goodbye 2 lần, tạo lại socket sau treo. Đây là phần SignBoot đã chứng minh được trên máy thật (ghép nối thành công 06:03 ngày 08/12/2026).

### Bước 4 — Pair-Setup, vai host (`pairing/host.py` + `srp.py` + `tlv8.py` + `opack.py`)

Dây truyền: iPhone kết nối qua Wi-Fi tới cổng listener (ngẫu nhiên 49200–61199) → khung `RPPairing` + u16-BE + JSON.

1. **Bắt tay:** iPhone gửi `request._0.handshake._0` (wireProtocolVersion, hostOptions, correlationIdentifier). Host trả ngay, trước khi ghi log: `response._0.handshake._0.wireProtocolVersion=26`, `forRequestIdentifier=0` (số nguyên), **không echo correlationIdentifier**. `minimumSupportedWireProtocolVersion=8`, `deviceOptions.allowsPairSetup=true`, `peerDeviceInfo` (UDID rỗng, identifier, name, model `Mac17,7`).
2. **M1** (iPhone → host): TLV lồng trong `message.plain._0.event._0.pairingData._0`, `kind: "setupManualPairing"`, `startNewSession: true`, data `AAEABgEB` = TLV Method=0, State=1. **Chỉ khi có M1 mới sinh mã PIN** (6 số) và hiện lên PiP/web. Trước M1 chỉ hiện `------`. Lưu ý: iPhone hỏi **mật khẩu máy** trước, nhập đúng mới gửi M1 — mật khẩu máy và mã PIN là 2 thứ khác nhau.
3. **M2** (host → iPhone): TLV State=2, Salt (16 byte), PublicKey = B (384 byte). SRP-6a nhóm 3072-bit, g=5, SHA-512, tên user luôn `"Pair-Setup"`; x = H(salt || H("Pair-Setup:PIN")); k = H(N 384 byte || g); B = (k·v + g^b) mod N, sinh lại tới khi đúng 384 byte.
4. **M3** (iPhone → host): State=3, PublicKey = A, Proof. Host kiểm tra: u = H(PAD(A) || PAD(B)), S = (A·v^u)^b mod N, K = H(S), M1_client = H(H(N) xor H(g 1 byte) | H("Pair-Setup") | salt | A | B | K). Khớp → sang M4; sai → M4 lỗi State=4 Error 0x02, cho nhập PIN lại.
5. **M4** (host → iPhone): State=4, Proof = H(A || M1_client || K).
6. **M5** (iPhone → host): State=5, EncryptedData = ChaCha20-Poly1305 (khóa HKDF-SHA512 salt `Pair-Setup-Encrypt-Salt` / info `Pair-Setup-Encrypt-Info`, nonce `PS-Msg05`) → TLV Identifier, PublicKey, Signature, Info (OPACK thông tin thiết bị). **Siboot không kiểm tra chữ ký M5** — kiểm M3 khớp đã đủ chứng minh khóa phiên đúng.
7. **M6** (host → iPhone): State=6, EncryptedData (nonce `PS-Msg06`) → TLV Identifier, PublicKey = pubkey host, Signature = Ed25519(host_seed, accessory_x || identifier || host_pub), accessory_x = HKDF-SHA512 salt `Pair-Setup-Accessory-Sign-Salt` / info `Pair-Setup-Accessory-Sign-Info`. Info = OPACK `{altIRK, btAddr, mac, remotepairing_serial_number: "AAAAAAAAAAAA", accountID, remotepairing_udid: "", model, name}`.
8. Lưu `pairing.plist`: `public_key/private_key/identifier/alt_irk` + `peer_*` (dạng plist XML chuẩn idevice, app khác import được).
9. Số thứ tự: mỗi phía đếm riêng, reset mỗi kết nối (iPhone: handshake 0 → M1 1 → M3 2; host: handshake 0 → M2 1 → M4 2 → M6 3). M1/M3/M5 chấp nhận trên **bất kỳ** kết nối nào trong cùng lần chạy.

**SignBoot v12.0 học:** giữ nguyên dạng này, với 2 điểm đã chứng minh trên máy thật: chỉ dùng **1 dạng SRP duy nhất** (không thử 16 biến thể, không xoay tên user — máy thật trước đây cần 3–4 lần thử vì dạng đúng nằm ở vị trí 3–4 trong vòng xoay); **M5 sai chữ ký chỉ cảnh báo, không dừng** (bản v9.8 dừng ở M5 là lỗi hồi quy đã phá ghép nối).

### Bước 5 — Pair-Verify (`device/rppairing.py`)

Dây truyền: kết nối tới `10.7.0.1:49152` (LocalDevVPN, chỉ sau khi ghép nối xong).

1. Bắt tay: `hostOptions.attemptPairVerify: true`, wire version **19** (phía client; host quảng bá 26).
2. **M1:** TLV Method=0, State=1, PublicKey = pubkey X25519 tạm thời.
3. **M2:** State=2, PublicKey, EncryptedData → giải mã bằng khóa HKDF-SHA512 salt `Pair-Verify-Encrypt-Salt` / info `Pair-Verify-Encrypt-Info`, nonce `PV-Msg02` → TLV Identifier, Signature.
4. **M3:** TLV theo thứ tự **Identifier rồi Signature**, chất liệu ký `x_pub || ident || dev_x_pub`, nonce `PV-Msg03`, chữ ký Ed25519 trên pubkey+identifier+khóa thiết bị.
5. **M4:** State=4 là xong. Khóa phiên: `client_key = HKDF(salt 0, enc_key, "ClientEncrypt-main")`, `server_key = HKDF(salt 0, enc_key, "ServerEncrypt-main")`. Nonce luồng mã hóa = số thứ tự little-endian (8 byte) + 4 byte 0.
6. Sau đó gửi `createListener` kèm `"key": base64(PSK)` (PSK = secret X25519 vừa chạy, **không** phải field trong file pairing) → nhận cổng TCP listener.

**SignBoot v12.0 học:** viết lại đúng dạng này (bản v11.4 trước đây sai dạng tin Pair-Verify nên không bao giờ qua được bước này trên máy thật).

### Bước 6 — TLS-PSK (`device/tls_psk.py`)

1. TLS 1.2, 2 suite: 0x00AF (AES-256-CBC/SHA384, ưu tiên) và 0x008C (AES-128-CBC/SHA).
2. ClientHello: không có extension (không SNI), identity PSK **rỗng** (tránh alert `unknown_psk_identity` 115).
3. Premaster = độ dài + 0 (độ dài PSK) + độ dài + PSK — secret còn lại là **số 0**, không phải rỗng.
4. Master secret và key block bằng PRF P_hash; MAC-rồi-mã-hóa với IV ngẫu nhiên; kiểm tra Finished cả 2 phía.

**SignBoot v12.0 học:** đúng 2 suite + identity rỗng + premaster 0 + PRF theo từng suite.

### Bước 7 — CDTunnel + TCP người dùng (`device/session.py` + `tcp.py`)

1. Kiểm tra đường trước: Wi-Fi qua en0, LocalDevVPN qua UDP echo tới 10.7.0.1.
2. Gõ cổng ghép nối: thử 49152 trước, rồi quét 32 cổng/lần tới 65535 (trừ 62078), nhớ cổng đã tìm được.
3. Sau TLS-PSK: gửi bắt tay CDTunnel **trước mọi gói IPv6**: magic `CDTunnel` + u16-BE + JSON `{"mtu": 16000, "type": "clientHandshakeRequest"}` → nhận địa chỉ IPv6 2 đầu + cổng RSD + MTU. Không có bước này máy không định tuyến.
4. TCP người dùng trên đường hầm: mở chủ động, cửa sổ 64 KiB, MSS theo MTU (tối đa 8192−60), bay tối đa 1 MiB, gói lộn xộn xếp hàng, ticker 50 ms, truyền lại mũ 0.4 giây → tối đa 4 giây, checksum RFC 1071. Đủ dùng cho RSD, không phải stack TCP đầy đủ.

**SignBoot v12.0 học:** đúng thứ tự gõ cổng → pair-verify → listener → TLS → CDTunnel → TCP → RSD; UUID host cố định mỗi lần cài (iOS 27.2+ bỏ dịch vụ nếu 2 đường hầm dùng UUID khác nhau).

### Bước 8 — RSD / RemoteXPC / lockdownd (`device/xpc.py` + `services.py`)

1. **RemoteXPC trên HTTP/2 tối thiểu** (không HPACK, HEADERS rỗng): preface `PRI * HTTP/2.0`, SETTINGS (100 stream, cửa sổ 1 MiB), WINDOW_UPDATE 983041, stream 1 (gốc) / 3 (trả lời), magic wrapper 0x29B00B92, magic payload 0x42133742, bảng tag XPC (null 0x1000, bool 0x2000, int64 0x3000, uint64 0x4000, double 0x5000, date 0x7000, data 0x8000, string 0x9000, UUID 0xA000, array 0xE000, dict 0xF000), truyền file trên stream 5,7,… có kiểm soát luồng.
2. **Bắt tay RSD:** `{"MessageType":"Handshake","MessagingProtocolVersion":7,"UUID":<uuid host>,"Properties":{"RemoteXPCVersionFlags":0x0100000000000006,"SensitivePropertiesVisible":true},"Services":{}}` → nhận bảng `{tên dịch vụ: cổng}`.
3. **Mở dịch vụ:** `RSDCheckin` (`Label: siboot`, `ProtocolVersion: 2`) rồi `StartService`, khung u32-BE + plist XML. Mỗi dịch vụ là 1 stream TCP ảo riêng tới cổng RSD.
4. **lockdownd GetValue:** gửi thẳng sau StartService — **không** Pair/ValidatePair/StartSession bằng chứng chỉ host, không openssl. Lấy `DeviceName`, `ProductVersion`, `UniqueDeviceID` (UDID), `ProductType`.
5. **AFC** (`CFA6LPAA`, header 40 byte): FileOpen gửi mode (u64) **trước** đường dẫn, FileClose = **0x14**, ghi từng chunk 1 MiB.
6. **installation_proxy:** Install với `PackageType: Developer`, file ở `/PublicStaging/siboot-<hex>.ipa`; Browse/Uninstall tương tự.
7. **misagent:** Install/CopyAll profile. **AMFI:** xem/bật Developer Mode. **house_arrest:** VendContainer/VendDocuments.

**SignBoot v12.0 học:** đúng dạng này — bản v11.4 trước đây dùng lockdownd kiểu cũ (Pair bằng chứng chỉ host + openssl) nên không qua được.

### Bước 9 — Apple ID: anisette + GSA + 2FA (`apple/anisette.py` + `apple/gsa.py`)

1. **Anisette v3:** server thư viện macOS trước rồi Windows (thư viện Android bị từ chối, lỗi -80046); thông tin client `<MacBookPro18,3> <Mac OS X;26.6;25F84>` — phải viết `Mac OS X`, không phải `macOS`, nếu không lỗi 503; identity riêng cho từng (server, claim); `/v3/client_info`, `/v3/get_headers` (retry 5xx, -45061 cấp lại), cấp qua WebSocket; header `X-Mme-Device-Id/X-Apple-I-MD/X-Apple-I-MD-M`.
2. **GSA SRP:** nhóm **2048-bit/g=2/SHA-256** (khác nhóm ghép nối 3072-bit/g=5/SHA-512; M1 pad g — nhầm là lỗi -22406). Bag URL `gsa.apple.com/grandslam/GsService2/lookup`, kết nối mới mỗi yêu cầu, header `X-Apple-App-Info: com.apple.gs.xcode.auth`, `X-Xcode-Version: 14.2 (14C18)`.
3. **Luồng:** init (`A2k`, `ps: [s2k, s2k_fo]`) → complete (M1). x = SHA256(salt || SHA256("user:password")); PBKDF2-SHA256 của SHA-256(mật khẩu), hex cho s2k_fo. **1 giá trị `a` duy nhất** dùng chung cho init và M1 (dùng 2 giá trị `a` khác nhau là lỗi thật — M1 không bao giờ khớp B của Apple; SignBoot v11.4 đã sửa).
4. **spd:** giải mã bằng khóa S hoặc H(S), nhãn HMAC `extra data key:/iv:`.
5. **2FA:** qua thiết bị tin cậy (`trustedDeviceSecondaryAuth`, hsc 409) hoặc điện thoại (`/auth`, `/auth/verify/phone`, sms/voice; 412 đổi số, -22979/-22981 dùng lại, -21669 sai mã).
6. **Token app:** `apptokens`, HMAC `apptokens+adsid+app`, `XYZ` + AES-GCM.
7. **Bảng lỗi quyết định retry hay dừng:** -20101/-20970/-22406 sai mật khẩu (dừng), -80045/-80046/-23782/-22410 identity (đổi server/claim), 503 dịch vụ (retry), 429 (dừng hẳn).

**SignBoot v12.0 học:** đúng nhóm SRP 2048 + 1 giá trị `a` + anisette v3 + bảng lỗi retry/dừng. Dùng Apple ID phụ, mật khẩu chỉ giữ trong bộ nhớ, không ghi log.

### Bước 10 — Portal developer (`apple/portal.py`)

1. Endpoint `developerservices2.apple.com/services/QH65B2/` (+ `ios/` trừ listTeams), `clientId: XABBG36SBA`, `protocolVersion: QH65B2`, body plist, header `X-Apple-GS-Token` + `X-Apple-I-Identity-Id`.
2. Thứ tự: listTeams → listDevices/addDevice → listAllDevelopmentCerts/submitDevelopmentCSR (7460 = hết chứng chỉ) → listAppIds/addAppId → downloadTeamProvisioningProfile.
3. Luật team miễn phí: 10 App ID, profile 7 ngày, tối đa 3 app. CSR RSA-2048 (CN/O/C = tên app, SHA256-RSA). Capability (ví dụ `INCREASED_MEMORY_LIMIT`) qua JSON:API `PATCH /services/v1/bundleIds/<id>`.

**SignBoot v12.0 học:** đúng bảng endpoint + luật miễn phí. SignBoot dùng tên máy `signboot`, App ID `original.team` theo team.

### Bước 11 — Ký IPA (`sign/bundle.py` + `codesign.py` + `p12.py` + `zipwriter.py`)

1. Đọc IPA streaming (Mach-O mỏng stream, còn lại băm, giữ plist/profile); bỏ `__MACOSX/` + `._` + app Watch.
2. Ký từ sâu ra ngoài (framework trước, app chính sau); viết lại identifier (kể cả id BGTask).
3. Mach-O: SuperBlob, CodeDirectory 0x20400, SHA-256, trang 16 KiB; slot 0 CodeDirectory / 1 Info / 2 Requirements / 3 Resources / 5 entitlements XML / 7 entitlements DER / 0x10000 chữ ký; requirement chỉ định (`identifier X and anchor apple generic and certificate leaf[subject.CN]…`); CMS SignedData với thuộc tính cdhash; **ký mỏng 1 lần** (tính trước kích thước bằng CMS trống, băm trang streaming); fat binary sắp lại trong bộ nhớ; `__LINKEDIT` phải ở cuối.
4. CodeResources v1+v2 (SHA-1/SHA-256, rules/rules2); tự kiểm tra Info.plist/CodeResources sau khi ký.
5. P12: ghi PBES2 (PBKDF2-HMAC-SHA256, AES-256-CBC, 2048 vòng, MAC HMAC-SHA256); đọc cả PBE cũ (3DES/RC2-40, MAC SHA-1) + không mã hóa; thử mật khẩu theo thứ tự (đã gửi → rỗng → machine-id), kiểm tra MAC trước.
6. Zip: copy thô entry không đổi (không giải nén lại), entry mới deflate mức 1 streaming, giữ mode/symlink, ZIP64 khi cần.

**SignBoot v12.0 học:** ký 1 lần + slot đúng + tự kiểm tra sau khi ký. SignBoot giữ đơn giản: dùng `openssl cms` có sẵn thay vì tự viết CMS.

### Bước 12 — Cài đặt (`install.py` + `device/services.py`)

1. App ID `original.team`, Increased Memory Limit theo luật (Madeira bắt buộc), app group `group.<id>`, đồ thêm AltServer (`ALTCertificate.p12`, pairing đã niêm phong).
2. Upload IPA qua AFC tới `/PublicStaging/siboot-<hex>.ipa`, cài qua installation_proxy (`PackageType: Developer`), xóa file tạm sau khi cài.
3. Ghi sổ `installed.json` (app nào, chứng chỉ nào, hết hạn khi nào); làm mới chỉ profile khi chứng chỉ còn khớp.

**SignBoot v12.0 học:** đúng đường AFC → install proxy → xóa tạm → ghi sổ. SignBoot ghi sổ đơn giản trong `installed.json`.

### Bước 13 — Xử lý lỗi, retry, lưu trữ

- **Ghép nối:** 3 lần thử, chờ 10 phút, sự kiện waiting/code/wrong/paired/suspended; sai mã → M4 lỗi 0x02, cho nhập lại; hết 3 lần thì identity mới.
- **Pair-Verify lỗi:** phân loại stale (broken pipe/reset/invalidated/errno 32|54) → sao lưu file pairing + xóa + ghép nối lại (tối đa 3 lần); lỗi VPN (refused/timed out/no route/errno 61|110|51|65) → giữ file, báo checklist VPN.
- **GSA/portal:** bảng lỗi ở bước 9 quyết định retry hay dừng; đổi server/claim anisette khi gặp lỗi identity.
- **Lưu trữ:** ghi nguyên tử (file tạm + fsync + đổi tên, 0600); pairing dạng plist XML chuẩn idevice; UUID host RSD cố định mỗi lần cài; xóa thư mục từng file một, không `shutil.rmtree`.
- **Treo/nền:** phát hiện treo bằng lệch đồng hồ ≥ 5 giây; tạo lại socket giữ identity; web tự ping và tạo lại listener.

**SignBoot v12.0 học:** đúng phân loại stale/VPN + retry có giới hạn + ghi nguyên tử 0600 + phát hiện treo.

---

## 3. Tóm tắt: SignBoot v12.0 học gì, bỏ gì

| Học từ siboot | SignBoot v12.0 làm |
|---|---|
| Quảng bá mù + identity mới + hostname theo UUID | Giữ nguyên (đã chứng minh trên máy thật) |
| SRP 1 dạng duy nhất, M5 chỉ cảnh báo | Giữ nguyên (đã chứng minh trên máy thật) |
| Pair-Verify M1–M3 + `createListener` kèm key + TLS-PSK identity rỗng + CDTunnel trước IPv6 + RSD/RemoteXPC + lockdownd GetValue thẳng | Viết lại đúng dạng này (v11.4 sai hết) |
| GSA 1 giá trị `a` + anisette v3 + bảng lỗi retry/dừng | Viết lại đúng dạng này |
| Portal QH65B2 + luật miễn phí 10 App ID / 7 ngày / 3 app | Viết lại đúng dạng này |
| Ký Mach-O 1 lần + slot đúng + tự kiểm tra | Giữ, dùng `openssl cms` |
| Web ThreadingHTTPServer + POST trả ngay + watch thread + key/Host check | Giữ, nghe 0.0.0.0:18080 để iPhone mở qua Wi-Fi |
| PiP 640×352 + captureStream(8) + vẽ khi cần + webkit-first | Giữ (bài học v11.4: canvas nặng làm treo web) |
| Cài đặt kiểm hash trước khi chạy + mirror dự phòng | Giữ dạng đơn giản: tải từng file .py, kiểm SHA-256 nếu có SHA256SUMS |
| Ghi nguyên tử 0600 + phát hiện treo bằng lệch đồng hồ | Giữ |
| Bỏ: JIT (StikDebug), catalog tải app, nguồn AltSource, tự cập nhật, launcher hot-restart, P12 đọc/ghi đầy đủ, DER đầy đủ, TCP người dùng đầy đủ tính năng | SignBoot chỉ cần cài SignDev lần đầu — không mang theo phần không dùng tới |

**Chưa chứng minh trên máy thật:** mọi bước từ Pair-Verify trở đi mới chỉ kiểm chứng bằng máy giả (mock). Ghép nối Pair-Setup đã chứng minh trên máy thật ngày 08/12/2026 lúc 06:03 (1 lần thử là được).
