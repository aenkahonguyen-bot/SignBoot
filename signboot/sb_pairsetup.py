# sb_pairsetup.py — signboot v9.6: Pair-Setup HOST MODE, 100% code cua SignDev.
#
# v9.6 (2026-12-07) — M3 VAN BAO "Connection was invalidated" + POPUP
#   MANG CUC BO KHONG BAO GIO HIEN (test that v9.5, IMG_6130, 20:15):
#   PiP hien PIN 280725, o nhap PIN hien, nhap PIN xong iOS van bao
#   "Khong the ghep doi voi 'SignBoot' — Internal logic error:
#   Connection was invalidated" (giong het v9.4, da thu may lan).
#   (1) PROOF M3 — NGHI PHAM CHINH BAY GIO: host tinh proof M3 bang
#       1 dang ma hoa duy nhat (u = H(A pad384 || B pad384),
#       K = SHA512(S toi thieu), M = H(..., A toi thieu, B toi thieu,
#       K)) theo BariStore muc 6 — nhung HAP spec / may that co the
#       dung dang KHAC (A/B/K pad 384, hoac u dung A/B toi thieu).
#       Mock dung CHUNG code srp_client_* nen gia dinh sai khong bao
#       gio bi phat hien (dung bai hoc nhom SRP 2048-bit o v8.7).
#       v9.6: host THU CA 8 TO HOP (u pad/min x K pad/min x M pad/min)
#       o local — khong can them vong di lai voi may — bien the nao
#       khop thi dung session_key cua bien the do di tiep (M4/M5/M6),
#       ghi ro ten bien the vao log (1 dong). Mock gio tinh SRP bang
#       code RIENG trong sb_mockdevice (_mock_srp_client, khong dung
#       srp_client_* nua) va co the gui M3 theo tung bien the de test.
#   (2) POPUP MANG CUC BO KHONG BAO GIO HIEN: kich hoat v9.4/v9.5
#       that bai vi (a) UDP broadcast toi .255:5353 bi Errno 13 trong
#       a-Shell nen gui khong di; (b) TCP connect toi (IP Wi-Fi, 49152)
#       — KHONG co gi nghe o 49152 truoc khi Pair-Setup mo listener
#       nen connect that bai, khong co luu luong mang cuc bo that nao.
#       v9.6: browse Bonjour THAT (query PTR _services._dns-sd._udp.
#       local toi IP Wi-Fi:5353 unicast + lang nghe tra loi 2 giay) +
#       TCP connect toi (IP Wi-Fi, cong web UI — web UI dang nghe o
#       0.0.0.0) TRUOC KHI mo trang web. Trang web hien them canh bao:
#       iOS CHI HOI 1 LAN — neu truoc day da bam TU CHOI thi popup
#       KHONG bao gio hien lai, phai bat tay trong Cai dat > Mang cuc
#       bo > a-Shell; server dem so lan trang fetch /api/ping toi
#       duoc va hien len trang de biet yeu cau co toi that khong.
#   THANH THAT: v9.6 CHUA TEST tren iPhone that — chi kiem tra offline
#   (mock nghiem ngat + --diag + frame that "AAEABgEB"/"czrEP8").
#
# v9.5 (2026-12-07) — O NHAP PIN DA HIEN, NHAP PIN XONG BAO "Connection
#   was invalidated" (test that v9.4, IMG_6128, 20:01): PiP hien PIN
#   643056 (M1->M2 dung, M2 long v9.4 da duoc chung minh), may HIEN o
#   nhap PIN 6 so, user nhap PIN xong iOS bao "Khong the ghep doi voi
#   'SignBoot' — Internal logic error: Connection was invalidated".
#   Tuc la M3 da toi (hoac sap toi) thi ket noi bi vo hieu — 3 loi o
#   duong M3 cua v9.4:
#   (1) M3 CHI DUOC NHAN TREN DUNG KET NOI GUI M2. May that da chung
#       minh no mo ket noi moi giua chung (log v9.2: dong #1 sau
#       handshake, mo #2; v9.4: sau khi nhap PIN thi ket noi bi vo
#       hieu). Neu may gui M3 tren ket noi MOI, _try_session cua ket
#       noi do thay frame khong phai handshake -> bao "may khong gui
#       handshake" -> DONG ket noi -> iOS bao "Connection was
#       invalidated". v9.5: M3 (State=3) va M5 (State=5) duoc chap
#       nhan tren BAT KY ket noi nao trong cung lan chay khi ctx dang
#       doi buoc do (stage "awaiting_m3"/"awaiting_m5", SRP ctx dung
#       chung, claim nguyen tu duoi lock) — giong cach M1 thang da
#       duoc chap nhan tu v9.2. M4/M6 gui ngay tren CHINH ket noi M3/M5
#       toi (seq rieng cua ket noi do, dem tu 0).
#   (2) GUI LAI M2 SAU 5 GIAY — BO HAN: user doc PIN tren PiP roi nhap
#       vao may LUON mat hon 5 giay, nen lan gui lai nay chay o GAN
#       MOI lan test that. No an 1 so sequence (M2 gui lai = seq 2,
#       M4 sau do = seq 3 — mock doi M4 o seq 2) va dua may vao trang
#       thai sai (may doi M3 thi nhan them 1 M2) — co the la ly do may
#       vo hieu ket noi. v9.5: KHONG gui lai M2 nua; cho M3 tron 120
#       giay ke tu M2. M1 lap lai trong luc doi M3 thi gui lai M2 CU
#       (cung salt/B/PIN, khong tao moi) thay vi tao SRP moi.
#   (3) PROOF M3 SAI THI DONG IM LANG: v9.4 raise SignBootError ->
#       dong ket noi, khong gui gi — may chi thay ket noi chet nen bao
#       "Connection was invalidated". v9.5: proof sai thi gui M4 dang
#       loi (State=4 + TLV_ERROR 0x02 auth), ghi 1 dong ly do, danh
#       dau pin_wrong, dua stage ve "awaiting_m1" — user bam Pair lai
#       thi M1 ke cap PIN MOI, thu lai ma KHONG can chay lai tool.
#   THANH THAT: v9.5 CHUA TEST tren iPhone that — chi kiem tra offline
#   (mock nghiem ngat + --diag + frame that "AAEABgEB"/"czrEP8").
#   Toan hoc SRP (u = H(A pad384 || B pad384), K = SHA512(S toi thieu),
#   M = H(H(N) xor H(g), H(I), salt, A toi thieu, B toi thieu, K))
#   GIU NGUYEN theo BariStore muc 6 — mock dung chung code nen khong
#   the tu chung minh duoc phia may that; neu M3 van bao proof sai
#   tren may that (log ghi ro), nghi pham tiep theo la dang u/K cua
#   may khac (pad thay vi toi thieu) — se sua khi co bang chung log.
#
# v9.4 (2026-12-07) — M2 GUI SAI KHUNG + THIEU QUYEN MANG CUC BO:
#   Test that v9.3 (IMG_6125): bam Pair xong PIN DA HIEN tren PiP (M1
#   doc duoc, M2 da tao) nhung may KHONG BAO GIO hien o nhap PIN 6 so.
#   (1) KHUNG M2 SAI: v9.3 gui M2 dang {"event": ...} O MUC GOC. Nhung
#   M1 that cua may (IMG_6122) LONG trong message.plain._0.event, va
#   phan hoi handshake duoc may chap nhan vi LONG trong
#   message.plain._0.response — may chi doc pairingData ben trong
#   message.plain._0.event nen M2 o muc goc bi bo qua hoan toan, o
#   nhap PIN khong bao gio hien. v9.4: M2/M4/M6 gui dung khung
#   message.plain._0.event nhu chinh may gui M1. Mock nghiem ngat tu
#   nay CHI chap nhan dang long nay (khong chap nhan event muc goc).
#   (2) M3 CHO 120 GIAY + GUI LAI M2 CU 1 LAN: user can thoi gian doc
#   PIN tren PiP/web roi nhap vao may; 5 giay dau khong thay M3 thi
#   gui lai M2 CU (cung salt/B/PIN) 1 lan roi cho tiep. Ket noi van mo
#   trong luc cho M3, khong dong sau khi gui M2.
#   (3) QUYEN MANG CUC BO: siboot kich hoat duoc popup iOS "Cho phep
#   'a-Shell mini' tim cac thiet bi tren mang cuc bo?" khi chuan bi qua
#   trinh duyet; signboot chua bao gio kich hoat duoc popup nay — xem
#   sb_webui v9.4 (trang web fetch toi dia chi Wi-Fi cua may de iOS
#   hien popup + nut "Da cho phep") va signboot.py (kich hoat tu
#   Python + cho xac nhan truoc khi ghep noi).
#   THANH THAT: v9.4 CHUA TEST tren iPhone that — chi kiem tra offline
#   (mock nghiem ngat + --diag + frame that "AAEABgEB"/"czrEP8").
#
# v9.3 (2026-12-07) — M1 DA TOI NHUNG M2 KHONG GUI (IMG_6122): parser cu
#   chi tim pairingData o 3 cho co dinh, khong thay dang long trong tin
#   plain cua may that nen tra None, dong ket noi. Viet lai parser quet
#   de quy + duong M1->M6 mot duong thang, bo het log tim loi.
# v9.2 (2026-12-07) — SUA TRIET DE LOI M1 (khong phai sua tung truong nua):
#   User: "Sua triet de loi M1 di anh :))" — moi lan test that v8.0-v9.1
#   deu ket o M1 (may noi toi, handshake xong, may dong truoc M1, khong
#   co o nhap PIN). Chan doan mock DAT 24/24 nen dang tin da dung; van de
#   con lai la CHAN DOAN + THOI GIAN + KET NOI:
#   (1) LOG GOI TIN RA FILE: moi byte gui/nhan tren listener Pair-Setup
#       deu ghi them vao Documents/.signboot/pairing.log (timestamp,
#       huong gui/nhan, ket noi #N, 200 byte dau hex + chu) — file nay
#       song ca khi tool tat, user KHONG CAN copy log tren man hinh nua,
#       chi can tai file ve (nut "Tai log ghep noi" tren web UI) gui cho
#       anh. Ghi log terminal/web nhu cu chi de xem nhanh.
#   (2) PHAN HOI HANDSHAKE GUI TRUOC, GHI LOG SAU: _handshake cu doc
#       frame -> ghi log raw (hex 200 byte) + quet de quy tim
#       correlationIdentifier -> moi gui phan hoi. v9.2: doc frame (im
#       lang) -> parse toi thieu (wire/hostOptions/attemptPairVerify)
#       -> GUI PHAN HOI NGAY -> roi moi ghi log day du (raw hex, toan bo
#       request/response JSON, identifier, thoi gian xu ly ms). Khong co
#       bat ky xu ly nao chen giua luc nhan request va luc gui response.
#   (3) M1 TREN BAT KY KET NOI NAO, KE CA GUI THANG KHONG HANDSHAKE LAI:
#       may co the dong ket noi #1 sau khi nhap passcode roi gui M1 THANG
#       tren ket noi #2 (khong handshake lai). Host doc frame dau roi
#       phan biet: handshake thi xu ly nhu cu; M1 thang thi chap nhan
#       CHI KHI da co handshake truoc do trong cung lan chay (ctx dung
#       chung, hs_conn_no da co) — M1 thang ma chua tung handshake thi tu
#       choi (sai giao thuc). SRP ctx (PIN/salt/B) DUNG CHUNG cho ca lan
#       chay, cap/cap nhat nguyen tu duoi 1 RLock (de quy) — ket noi nao
#       gui M1 hop le cung nhan M2 tu cung ctx, cung PIN; hs_conn_no chi
#       ghi lan dau (first-wins); ghi ro "M1 o ket noi #N (handshake o
#       ket noi #M)".
#   (4) ACCEPT NHANH + BACKLOG LON: poll accept 0.5s -> 0.05s, backlog
#       16 -> 64; thread-per-connection da co tu v8.7, kiem tra lai.
#   (5) TINH TRUOC PHAN KHONG PHU THUOC PIN: hang so SRP k = SHA512(N||g)
#       duoc cache (tinh 1 lan duy nhat, dung cho moi M1); _srp_server_start
#       o M1 duoc do thoi gian (ms), canh bao neu >500ms. B van phu thuoc
#       PIN (qua verifier v) nen khong the tinh truoc salt/B — chi toi uu
#       phan tinh duoc.
#   (6) NHIP TIM M1: van cho 120 giay, nhung cu 10 giay ghi 1 dong
#       "van cho M1 ... giay sau handshake — ket noi con mo/da dong"
#       (kiem tra bang MSG_PEEK khong tieu thu du lieu) de user thay ket
#       noi con song hay da chet trong luc nhap passcode.
#   THANH THAT: v9.2 CHUA TEST tren iPhone that — chi kiem tra offline
#   (mock nghiem ngat + --diag). Neu may that van ket o M1, file
#   pairing.log lan nay se cho thay chinh xac may gui gi / dong luc nao.
#
# v9.1 (2026-12-07) — DONG DOT NGOT KHONG DUOC NEM LOI THO (IMG_6120):
#   Web UI chet vi ConnectionResetError khi user roi trang sang Cai dat;
#   cung 1 dang loi co the xay ra o day: may RST giua luc host doc/ghi
#   frame Pair-Setup. Truoc day _exact chi bat socket.timeout — recv nem
#   ConnectionResetError tho (khong qua _PeerClosed) nen _try_session chi
#   bat duoc o nhanh `except Exception` chung ("LOI khong ngo toi").
#   v9.1: recv/sendall boc (ConnectionResetError, BrokenPipeError,
#   ConnectionAbortedError) -> _PeerClosed 1 dong; _try_session ghi log
#   ngan va cho ket noi tiep theo nhu moi lan dong binh thuong khac.
#   Test moi: gia socket nem ConnectionResetError o recv/sendall + mock
#   TCP that RST giua handshake (xem cuoi _self_test).
#
# v9.0 (2026-12-07) — TAI SAO O NHAP MA PIN 6 SO KHONG BAO GIO HIEN?
#   User: "van hien thi de ghep noi ma chi o buoc nhap mat khau, buoc ma
#   PIN 6 so khong co" — muon chay tu dau toi cuoi bang code cua minh.
#   Nghien cuu lai tu BariStore docs/pairing.md §1-§12 + log that:
#   (1) O NHAP PIN CHI HIEN SAU KHI MAY NHAN DUOC M2 HOP LE (BariStore
#       muc 1: tap -> ket noi -> handshake -> M1 (may) -> tao ma ->
#       M2 (salt, B) -> user nhap ma). Mat khau may (passcode) user nhap
#       GIUA handshake va M1 — ket noi TCP phai song sot trong luc cho
#       user nhap passcode (vai giay den vai chuc giay), host chi viec
#       doi M1 (v8.9 cho 120 giay, dung).
#   (2) CHU KY KET NOI SAU PASSCODE (BariStore muc 6): may chu dong,
#       MOT ket noi duy nhat: handshake -> M1 tren CUNG ket noi, host
#       KHONG gui them frame nao giua handshake va M1. Log that thi may
#       dong ket noi #1 sau handshake, co the mo ket noi #2 sau khi
#       nhap passcode xong — code da chiu duoc mau nay tu v8.7 (thread
#       moi ket noi + test 6 mock), nhung khi ket noi dong sau handshake
#       thi chi ghi "DONG TRUOC M1" chung chung, khong phan biet duoc
#       "may dong trong luc user nhap passcode, se noi lai" voi "phan
#       hoi handshake bi bo". v9.0: tra sentinel "closed-after-handshake"
#       rieng + quang ba gap (burst) de muc Pair luon tuoi cho lan noi
#       lai, va ghi ro so giay tu luc gui phan hoi handshake toi luc
#       may dong / toi luc M1 den (theo tung ket noi #N).
#   (3) KEEPALIVE — LOI THAT TIM DUOC O v9.0: ca 2 the <video> (web UI
#       + keepalive.html) deu co thuoc tinh `autoplay` — BariStore muc 9
#       muc 1 CAM DUT: "No autoplay attribute, no play() outside the
#       Start tap" vi WKWebView cua a-Shell khong set
#       allowsInlineMediaPlayback nen MOI play() ngoai gesture bam nut
#       deu mo FULLSCREEN player tren iPhone, lam PiP tat (dung trieu
#       chung user bao "PiP tu dong ngat"). v9.0 bo `autoplay`, chi
#       phat lai khi DANG O PiP (pause / an-hien trang / moi 1 giay
#       trong PiP — dung nhu BariStore muc 9 muc 9), play() trong
#       gesture bam nut PiP thi giu nguyen (PiP truoc, play() sau).
#   (4) PHAN HOI HANDSHAKE QUAY VE DANG BARISTORE (v8.6): chi co dang
#       nay co 12 lan ghep noi that (forRequestIdentifier=0 SO NGUYEN,
#       KHONG correlationIdentifier). To hop v8.9 (0 + echo corr) la
#       phong doan chua bao gio duoc chung minh tren may that, va lan
#       chay v8.9 cung that bai — dung doan them, quay ve dang da chay
#       that. Mock nghiem ngat doi theo: tu choi dang echo v8.9.
#   (5) Accept loop da thread-per-connection tu v8.7 (kiem tra lai o
#       v9.0: _wait_for_session accept xong spawn thread ngay, khong
#       cho _try_session) — bo luon done.wait(0.05) sau moi accept va
#       tang backlog 8 -> 16 de ket noi #2 khong bao gio phai xep hang.
#
# v8.8 (2026-12-07) — LAM THEO CACH SIBOOT (nghien cuu lai tu dau den
#   cuoi theo BariStore docs/pairing.md + siboot ashell README):
#   S1 PIN CHI TAO O M1 — truoc do PiP/web chi hien "DANG CHO...".
#      v8.7 da co _issue_pin_at_m1 nhung run_pair_setup_host van sinh
#      PIN san tu dau lan chay roi dang len PiP/web; siboot chi tao
#      PIN khi may gui M1 (moi lan thu sai la PIN moi). v8.8: ctx
#      pin=None, _issue_pin_at_m1 tao + dang PIN that truoc khi gui M2.
#   S2 PiP THEO DUNG CACH SIBOOT (BariStore muc 9): ve canvas bang
#      setInterval 250ms (khong dung requestAnimationFrame — rAF dung
#      khi trang xuong nen), captureStream(8), video o hop 2x2 px
#      opacity 0.02 (KHONG BAO GIO display:none), 1 pixel doi mau moi
#      lan ve de stream luon gui frame, PiP TRUOC roi play() SAU
#      (nguoc lai mo fullscreen), phat lai khi pause / an-hien trang /
#      moi 1 giay trong luc o PiP, xin lai PiP neu mo fullscreen.
#   S3 mDNS THEO NHIP SIBOOT: 1 giay trong 30 giay dau, roi 3 giay
#      (truoc day 1 giay mai); goodbye TTL=0 gui 2 lan luc dung.
#   S4 Cong listener LUON ngau nhien 49200-61199 (truoc day thu 49153
#      co dinh truoc — 49153 la cong RPPairing cua may).
#   S5 Query kich hoat Local Network: gui 1 query mDNS toi IP Wi-Fi
#      cua chinh may truoc khi ghep noi lan dau, de iOS hoi cap quyen
#      Mang cuc bo cho a-Shell luc a-Shell dang o truoc; 20 giay khong
#      co query nao thi canh bao quyen co the bi tu choi.
#   S6 Watchdog tu hoi listener: moi ~30 giay TCP-connect toi
#      127.0.0.1:cong-listener, loi thi warn ro (socket chet / a-Shell
#      bi tam dung). Ket noi probe hien trong log dang "ket noi THAM DO".
#   THANH THAT: v8.8 CHUA TEST tren iPhone that — chi kiem tra offline
#   (mock iPhone nghiem ngat sb_mockdevice chay full M1-M6 + PIN-o-M1
#   + --diag). Duong prefix 128-bit ngau nhien cho web UI cua siboot
#   CHUA lam (chi lien quan bao mat, khong anh huong stall M1).
#
# v8.9 (2026-12-07) — KIEM TRA GIA THUYET, KHONG DOAN THEM TRUONG:
#   Chan doan mock DAT 24/24 ma may that van ket o M1 qua v8.1-v8.8.
#   Ket luan kiem tra bang log that + doc code:
#   - SAI dinh dang handshake (originatedBy/seq/forRequestIdentifier/
#     pairingData/K/SRP) -> BAC BO: diag 24/24 + handshake hoan tat
#     tren may that, mock nghiem ngat kiem tra tung truong.
#   - Nhom SRP sai (2048 thay vi 3072) -> BAC BO cho stall M1: M1 toi
#     truoc SRP; da sua o v8.7, khong lien quan.
#   - Cong SRV/A record/TXT/authTag sai -> BAC BO: may NOI DUOC toi
#     listener (log thay ket noi tu 192.168.1.4).
#   - attemptPairVerify=true -> BAC BO o lan chay v8.7 (17:17): khong
#     thay dong dung chay, van cho M1.
#   - a-Shell bi tam dung -> VAN CO THE: chua bao gio thay dong "watchdog
#     bi tre" hay "thoi gian xu ly handshake" trong anh user gui (chi
#     gui duoi log); v8.9 dua 2 so nay len DONG TRANG THAI 30 giay de
#     lan toi chup la biet ngay.
#   - May doi echo correlationIdentifier trong phan hoi handshake ->
#     CHUA THU TO HOP NAY: v8.4 echo CHUOI vao forRequestIdentifier,
#     v8.6 bo han truong; v8.9 gui forRequestIdentifier=0 SO NGUYEN +
#     correlationIdentifier echo {"value": ...} (RemoteXPC ghep phan
#     hoi bang correlationIdentifier).
#   - M1 chi cho 10 giay (v8.5) trong khi user phai nhap mat khau may
#     (passcode) truoc khi may gui M1 -> VAN CO THE: v8.9 cho M1 toi
#     120 giay (thread-per-connection nen khong chan listener).
#   - Am thanh im lang bang WebAudio (khong phai <audio>) -> LECH VOI
#     CACH CHUNG MINH cua BariStore muc 9: v8.9 them phan tu <audio>
#     lap file WAV im lang 1 giay (8kHz, 16-bit mono) tao ngay trong JS.
#   - Giua handshake va M1 host KHONG gui them frame nao (BariStore muc
#     6: M1 do may gui ngay sau phan hoi handshake, cung ket noi) — neu
#     may dong thi la do phan hoi bi bo hoac a-Shell tre; v8.9 gui phan
#     hoi TRUOC, ghi log day du SAU.
#
# v8.7 (2026-12-07) — SUA LOI CHUYEN SAU (khong doan tung truong nua):
#   Dao lai TOAN BO luong Pair-Setup host tu cac tai lieu cong khai
#   (BariStore docs/pairing.md muc 1-11, jkcoxson RPPairing spec, go-ios
#   rppair Respond, rPlayHub REMOTEPAIRING-PROTOCOL.md, pymobiledevice3
#   remote pair-host), so tung cho voi code v8.6, tim ra 10 lech:
#   D1 accept tuan tu — 1 ket noi chet chan ket noi that ke tiep trong
#      backlog -> moi ket noi 1 thread rieng (BariStore muc 5).
#   D2 attemptPairVerify=true chi canh bao roi cho M1 (dung nhu stall
#      that) -> dung ngay, chay lai = identity + ten host moi.
#   D3 b = randbelow(N) lam B ngan hon 384 byte ~1/256 lan -> b 32 byte
#      ngau nhien, thu lai toi khi B day 384 byte toi thieu.
#   D4 proof M1 dung A/B PAD 384 byte -> dung dang toi thieu (BariStore
#      muc 6 buoc 5; g 1 byte khong pad). M4 giu pad-A (chuan HAP).
#   D5 bc-subnet bi cat o v7.7 -> khoi phuc + SO_BROADCAST + tat duong
#      loi vinh vien sau 1 lan thu (xem sb_mdns).
#   D6 OPACK khong giai duoc back-reference trong Info M5 -> giai
#      con tro 0xA0-0xC4 (xem sb_opack).
#   D7 PIN sai khong duoc cap lai -> M1 ke cap PIN MOI + dang lai.
#   D8 cong 49153 co dinh, bi chiem la chet ca luong -> thu 49153 roi
#      cong ngau nhien 49200-61199 (BariStore muc 5).
#   D9 TEN HOST co dinh "signboot.local" -> doi theo identity moi lan
#      chay: signboot-<8 hex dau UUID>.local (BariStore muc 3).
#   D10 NHOM SRP SAI HOAN TOAN — hang so N la nhom 2048-bit (RFC 5054
#      muc 2.3) trong khi Pair-Setup HAP dung nhom 3072-bit (muc 2.4):
#      k/v/B/S/K/proof deu tinh mod N sai, B gui di chi co 256 byte
#      that + 128 byte 0 o dau — may tinh bang N 3072-bit nen proof M3
#      KHONG BAO GIO khop du PIN dung. Loi nay bi che boi stall M1/M2
#      (chua bao gio toi M3) va tu test cu chi doi chieu server/client
#      CUNG N sai nen van "pass". Da thay bang N 3072-bit dung
#      (768 hex, safe prime, kiem tra Miller-Rabin o sb_rppairing).
#   THANH THAT: v8.7 CHUA TEST tren iPhone that — chi kiem tra offline
#   (mock iPhone nghiem ngat sb_mockdevice chay full M1-M6 + --diag).
#
# v8.6 (2026-12-07) — KIEM TRA TUNG BYTE phan hoi handshake (IMG_6113,
#   chay v8.5, 16:38): handshake "xong" (echo identifier='NhWoMU' tu
#   correlationIdentifier) nhung may VAN DONG TRUOC M1, khong toi o nhap
#   PIN. So sanh TUNG TRUONG phan hoi v8.5 voi BariStore docs/pairing.md
#   muc 6 (da chay that 12 lan tren iPhone 14 / iOS 27.2.1):
#   KHOP: wrapper message.plain._0.response, _1/_0, wire 26, min 8,
#   deviceOptions (5 truong), peerDeviceInfo (udid "", identifier UUID,
#   name SignBoot, model Mac17,7), originatedBy="device" (frame cua may
#   noi "host" — lech nhau la DUNG), sequenceNumber 0.
#   SAI — 2 cho, ca 2 deu do v8.4 them vao:
#   (1) forRequestIdentifier: v8.5 echo CHUOI "NhWoMU"; BariStore gui
#       SO NGUYEN 0. Trong RemoteXPC, forRequestIdentifier la id so cua
#       request (mac dinh 0 khi request khong mang requestIdentifier);
#       correlationIdentifier {"value":"nVnsUG"} trong HandshakeRequest
#       la token tuong quan phien, KHONG phai requestIdentifier — echo
#       no vao cho so co the lam may bo qua phan hoi.
#   (2) Truong correlationIdentifier {"value": ...} THEM trong response
#       — BariStore KHONG co truong nay; bo giai ma nghiem cua may co
#       the tu choi response co truong la.
#   v8.6: tra VE DANG BariStore (forRequestIdentifier=0 so nguyen, KHONG
#   correlationIdentifier), ghi log TOAN BO request + TOAN BO response
#   (JSON gon, 1 dong) + thoi gian xu ly handshake (ms) de lan toi biet
#   attemptPairVerify = gi va phan hoi co toi kip khong. JSON gui di
#   chuyen sang dang gon (khong khoang trang) nhu Rust/idevice.
#   THANH THAT: v8.3 da tra dung dang BariStore (0, khong correlation)
#   ma may VAN dong — nen sua noi dung response co the CHUA DU; 2 nghi
#   pham con lai la (a) a-Shell bi tam dung giua luc nhan handshake va
#   gui phan hoi (may chi cho vai giay roi dong — log thoi gian ms o
#   duoi se chung minh), (b) attemptPairVerify=true trong request cua
#   may (gia tri nay chua bao gio duoc ghi day du — log toan bo request
#   o v8.6 se lo ra). v8.6 khong tuyen bo da sua xong.
#
# v8.5 (2026-12-07) — muc tieu DUY NHAT: toi duoc o nhap ma PIN (chuoi
#   handshake -> M1 -> M2 -> may hien o nhap PIN). Bang chung IMG_6108
#   (chay v8.4, 16:13:44): may noi toi tu 192.168.1.4:49437, handshake
#   XONG, roi may dong truoc M1 — doc header RPPairing nhan 0/11 byte.
#   2 kha nang: (a) ket noi do chi la tham do (may noi thu roi dong),
#   (b) a-Shell bi iOS tam dung dung luc may gui handshake — may cho
#   phan hoi vai giay khong thay thi dong, host tinh lai sau moi doc
#   duoc handshake da nam san trong bo dem kernel, gui phan hoi vao
#   ket noi chet, roi doi M1 nhan 0 byte (log watchdog gap o sb_keepalive
#   se chung minh (b) neu co). v8.5: (1) phan biet KET NOI THAM DO (0
#   byte truoc khi nhan duoc frame nao) voi lan ghep noi that — tham do
#   chi ghi log, KHONG dem la lan thu loi, KHONG doi PIN/SRP, KHONG dat
#   last_step = M1; (2) accept nhanh: listener timeout 5s -> 0.5s, ghi
#   thoi gian accept + thoi gian tu accept toi khi header toi (neu >2s
#   thi a-Shell co the da bi tam dung); (3) frame DAU (handshake + M1)
#   chi cho toi da 10s thay vi 30s — may gui handshake ngay khi noi,
#   cho 30s tren ket noi chet chi lam ket noi that sau phai xep hang
#   trong backlog; M3/M5 (doi user nhap PIN) van 30s; (4) _exact ghi
#   hex cua byte da nhan duoc khi may dong giua chung (de thay may gui
#   TLS ClientHello 0x16 0x03 hay JSON hay khong gi); (5) web UI phat
#   am thanh im lang lap khi bam PiP de giu a-Shell song khi user sang
#   Cai dat (xem sb_webui v8.5). AI NOI TRUOC: MAY (chung minh bang log
#   that IMG_6101 + BariStore docs/pairing.md muc 1: tap -> may noi toi
#   SRV port -> handshake tu may -> M1 tu may; host KHONG gui frame mo
#   dau) — v8.5 KHONG them frame host-noi-truoc.
#
# v8.4 (2026-12-07) — sua theo BANG CHUNG LOG THAT (IMG_6100/IMG_6101,
#   chay v8.3, 15:14:34): gia thuyet v8.3 SAI — KHONG co requestIdentifier
#   o muc envelope. Tin handshake that cua may la:
#   {"originatedBy":"host","sequenceNumber":0,"message":{"plain":{"_0":
#   {"request":{"_0":{"handshake":{"_0":{"correlationIdentifier":
#   {"value":"nVnsUG"},"wireProtocolVersion":26,"hostOptions":
#   {"attemptPairV...}}}}}}}}}
#   Log v8.3 ghi: "requestIdentifier (muc envelope)=None" — nen host
#   tra forRequestIdentifier=0, may bo qua phan hoi handshake, khong
#   bao gio gui M1. v8.4 doc correlationIdentifier.value NAM TRONG
#   handshake._0 (ca dang chuoi tran + dang {"value": ...} + bat ky
#   requestIdentifier nao o envelope/plain), echo lai CA 2 dang o phan
#   hoi (forRequestIdentifier + correlationIdentifier), ghi log ro gia
#   tri + lay tu dau. attemptPairVerify luc do chi canh bao (khong dung
#   chay); v8.7 DUNG NGAY khi attemptPairVerify=true (BariStore muc 6
#   buoc 1). mDNS: goi query 631 byte giai khong duoc (IMG_6100, 15:14:18)
#   — xem sb_mdns v8.4 (parse nhieu question, phan biet response/query).
#
# v8.3 (2026-12-07) — kiem tra lai handshake sau khi v8.2 VAN KET
#   (IMG_6096, chay v8.2): mDNS OK (query 15, tra loi 15), "Pair with
#   signboot" hien, nhap mat khau may xong xoay mai, khong toi o nhap
#   PIN, PiP tu ngat khi quay ve a-Shell; log: 2 ket noi, dung o M1.
#   2 loi con lai, ca 2 deu lam may bo qua phan hoi handshake:
#   (1) requestIdentifier nam o MUC ENVELOPE (anh em voi "message"),
#       khong nam trong plain._0 — v8.2 chi tim trong plain._0 nen
#       luon echo forRequestIdentifier=0; (2) bo dem sequenceNumber
#       lay theo id(conn) khong bao gio xoa — Python tai dung id cua
#       socket cu cho socket moi, lam phan hoi handshake cua ket noi
#       thu 2 bat dau tu seq=1 thay vi 0. Ca 2 da sua + ghi log RAW
#       frame (hex 200 byte dau) de lan toi biet may gui gi.
#   PiP tu ngat khi quay ve a-Shell la hanh vi cua iOS (khong co code
#   nao tat PiP), khong sua duoc bang code — bu lai trang web gio hien
#   ma PIN TO bat cu luc nao co PIN (khong chi o buoc 2), de doc duoc
#   ngay ca khi PiP tat.
#
# v8.2 (2026-12-07) — sua loi khung handshake theo BariStore docs/pairing.md
#   muc 6 + jkcoxson RPPairing spec (chi doc de hieu, KHONG copy code):
#   (1) MOI frame host gui phai co originatedBy="device" + sequenceNumber
#       dem tu 0; (2) pairingData phai la {"_0":{"data":b64,"startNewSession":
#       false,"kind":"setupManualPairing"}} chu khong phai base64 tran;
#   (3) handshake peerDeviceInfo.udid = "" (v7.6 de udid = identifier la
#       sai); (4) K = SHA512(S dang byte toi thieu, khong pad 384 byte);
#   (5) salt/B moi duoc tao lai o MOI M1 moi (khong dung lai SRP cu).
#   Nhung loi nay giai thich IMG_6093: handshake xong roi may dong ket
#   noi giua chung, khong bao gio toi buoc nhap ma PIN.
# Viet lai tu HAP Pair-Setup (RFC 5054 SRP-3072 + TLV8), tai lieu cong khai
# ve RPPairing host/responder mode (jkcoxson RPPairing spec, idevice
# responder.rs — chi doc de hieu giao thuc, KHONG copy code). KHONG dung
# code/file cua bat ky du an nao khac. Ma hoa qua sb_cryptolib
# (thu vien `cryptography` cua a-Shell), SRP van dung hashlib stdlib.
#
# v8.1 (2026-12-07) — sua loi that tren iPhone that (IMG_6093, chay v7.7):
#   iPhone ket noi duoc ("iPhone da ket noi tu 192.168.1.4"), handshake
#   xong (wireProtocolVersion 26), roi MAY DONG KET NOI giua chung khi
#   bat dau Pair-Setup — khong bao gio toi buoc nhap ma PIN 6 so.
#   Nguyen nhan kha nang cao nhat (chua kiem chung tren may that):
#   (a) may gui M1 dang `message.plain` chu khong phai `event` — code
#       v8 CHI chap nhan `event._0.pairingData` nen bao loi roi tu dong
#       ket noi; phia may thay host dong nen cung dong theo; (b) host
#       tra `forRequestIdentifier: 0` cung trong khi may gui request
#       co identifier rieng, may co the bo qua phan hoi handshake.
#   v8.1 sua ca 2: chap nhan pairingData o CA 2 dang (event + plain),
#   echo lai requestIdentifier neu may gui, log moi byte/truong o tung
#   buoc SRP, va KHONG chet ca luong khi 1 ket noi loi — dong ket noi
#   do, ghi log, quang ba + cho ket noi tiep theo (user bam Pair lai)
#   cho toi het 600 giay.
#
# Luong HOST MODE (may chu dong ket noi toi minh):
#   1) signboot mo TCP listener o 0.0.0.0:<port> (mac dinh 49153),
#      quang ba mDNS unicast _remotepairing-pairable-host._tcp (sb_mdns v7,
#      moi 1 giay, co sb_keepalive giu a-Shell song).
#   2) User vao Cai dat > Quyen rieng tu & Bao mat > Che do nha phat trien,
#      bam "Pair with signboot". iPhone tu noi toi listener cua minh.
#   3) Handshake: may gui handshake request (plain envelope) — host tra
#      wireProtocolVersion=26, deviceOptions allowsPairSetup=true,
#      peerDeviceInfo (name/model/identifier/udid).
#   4) SRP Pair-Setup phia SERVER (M1-M6, HAP), khung RPPairing that:
#      magic "RPPairing" + BE16 len + JSON envelope (khong phai BE32+TLV
#      tho nhu v6); TLV nam trong pairingData event (base64).
#      M1 may -> host: Method=0(Pair-Setup), State=1
#      M2 host -> may: State=2, Salt, PublicKey B
#      M3 may -> host: State=3, PublicKey A, Proof M
#      M4 host -> may: State=4, Proof (server proof)
#      M5 may -> host: State=5, EncryptedData (ChaCha, key =
#          HKDF-SHA512("Pair-Setup-Encrypt-Salt"/"Pair-Setup-Encrypt-Info",
#          session_key), nonce PS-Msg05) — chua thong tin may + altIRK may
#      M6 host -> may: State=6, EncryptedData (nonce PS-Msg06): Identifier
#          + PublicKey host + Signature (ky tren accessory_x || identifier
#          || host_ltpk, accessory_x = HKDF-SHA512(...Accessory-Sign...))
#          + Info (OPACK: altIRK host, model, name, accountID...)
#   5) Luu pairing record vao rppairing.json (mode 0600, duoi
#      Documents/.signboot/): identifier, host Ed25519 seed/pub,
#      device Ed25519 pub, device identifier, host alt_irk, device alt_irk.
#      Moi lan chay tao identity MOI (identifier + alt_irk + khoa moi).
#
# GHI CHU THANH THAT: khung pairingData event co 2 dang tren tai lieu
# (base64 thang, hoac dict {data, startNewSession, kind}) — code chap
# nhan ca 2 khi doc, gui dang base64 (dang dung o client Pair-Verify v5).
# Neu may gui dang khac, code bao loi kem 300 ky tu dau cua du lieu that.
# CHUA TEST tren iPhone that — chi kiem tra offline (SRP round-trip,
# ChaCha/Ed25519 qua cryptography, handshake + M5/M6 tren socket ao).
import base64
import hashlib
import json
import os
import random
import secrets
import socket
import struct
import threading
import time

from sb_common import HOME, SignBootError, debug_packet_log, log, ok, warn
from sb_cryptolib import (chacha20_poly1305_decrypt,
                          chacha20_poly1305_encrypt, ed25519_keypair_from_seed,
                          ed25519_sign, ed25519_verify)
from sb_mdns import (HOST_MODEL, HOST_NAME, MDNSAdvertiser,
                     WIRE_PROTOCOL_VERSION, detect_wifi_ip,
                     make_pairing_advertisement)
from sb_rppairing import (PAIRING_FILE, SRP_G, SRP_N, _srp_k, hkdf_sha512,
                          load_rppairing_file, save_rppairing_file,
                          tlv_decode, tlv_encode,
                          TLV_ENCRYPTED_DATA, TLV_ERROR, TLV_IDENTIFIER,
                          TLV_INFO, TLV_METHOD, TLV_PROOF, TLV_PUBLIC_KEY,
                          TLV_SALT, TLV_SIGNATURE, TLV_STATE)

LISTEN_PORT = 49153
LISTEN_BACKLOG = 64  # v9.2: 16 -> 64 — ket noi #2 (sau passcode) khong bao gio phai xep hang, accept poll 0.05s
# v8.1: het thoi gian cho TOAN BO qua trinh cho Pair (giay) — tang tu 300
# len 600 vi iOS co the mat vai phut moi noi lai sau khi user nhap mat
# khau may; het thoi gian cho 1 TIN NHAN (giay) — may noi roi nhung
# khong gui gi trong 30 giay thi dong ket noi do va CHO TIEP, khong
# chet ca luong.
TOTAL_TIMEOUT = 600
MSG_TIMEOUT = 30
# v8.5: frame DAU cua 1 ket noi (handshake request + M1) phai toi trong
# 10 giay ke tu luc accept — may gui handshake NGAY khi noi toi (log
# that IMG_6101), cho 30 giay tren 1 ket noi chet/im lang chi lam ket
# noi that ke tiep phai xep hang trong backlog trong luc do. M3/M5 van
# dung MSG_TIMEOUT (doi user nhap PIN co the lau).
FIRST_FRAME_TIMEOUT = 10
# v8.9 — M1 CO THE TOI CHAM: user phai nhap mat khau may (passcode) sau
# khi bam Pair, truoc khi may gui M1; 10 giay o v8.5 co the giet ket noi
# khi user nhap cham. Voi thread-per-connection (v8.7) thi cho M1 lau
# khong chan listener nua, nen M1 cho toi 120 giay. Handshake van 10 giay
# (may gui ngay khi noi toi).
M1_TIMEOUT = 120
USERNAME = "Pair-Setup"
MAGIC = b"RPPairing"
HOST_WIRE_VERSION = 26
HOST_MIN_WIRE_VERSION = 8


class _PeerClosed(SignBootError):
    """May dong ket noi giua chung (recv tra ve rong)."""


class _PairVerifyAsked(SignBootError):
    """May hoi attemptPairVerify=true — may nay DA ghep noi voi identity
    nay roi (hoac mac dinh muon pair-verify); host pairable khong lam
    pair-verify duoc (BariStore muc 6 buoc 1: ket thuc ket noi)."""


class _MsgTimeout(SignBootError):
    """May noi roi nhung khong gui du 1 tin nhan trong MSG_TIMEOUT giay."""


# v10.0 — HOI QUY v9.8: class _M5BadSignature DA XOA. Ly do (xem
# _continue_from_m5): dung luong khi chu ky M5 khong khop la HOI
# QUY — v9.7 ghep duoc (20:53:30) DUNG VI M5 khong khop van tiep tuc
# luu file; v9.8/v9.9 chet o M5 sau khi user da nhap dung PIN.
def _pad_nonce(text):
    return b"\x00\x00\x00\x00" + text.encode()


def _srp_server_start(pin, username=USERNAME, k_form="g384"):
    """Tao salt + verifier. Tra (salt, v, b, B).
    v8.7 (BariStore muc 6 buoc 4, D3): b la 32 byte ngau nhien, thu lai
    cho toi khi B dai du 384 byte dang toi thieu ("may doi hoi the").
    b = randbelow(N) cu lam B ngan hon 384 byte khoang 1/256 lan —
    may co the tu choi M2.
    v9.7 — k_form: dang byte cua g trong k = H(N||g) ("g1" = 1 byte,
    "g384" = pad 384). k anh huong B gui o M2 nen phai chon o M2, khong
    sua duoc o M3 (xem _srp_candidates).
    v11.0 — DANG DUY NHAT CHINH (theo siboot): k_form mac dinh "g384"
    (k = H(N toi thieu || g pad 384)). Dang cu "g1" chi la du phong
    duy nhat, doi sang sau 2 lan M3 that bai lien tiep (xem
    _continue_from_m3). username LUON "Pair-Setup", khong xoay sang
    UUID host nua (siboot chung minh may that luon dung "Pair-Setup")."""
    salt = secrets.token_bytes(16)
    inner = hashlib.sha512(username.encode() + b":" + pin.encode()).digest()
    x = int.from_bytes(hashlib.sha512(salt + inner).digest(), "big")
    v = pow(SRP_G, x, SRP_N)
    k = _srp_k(k_form)
    while True:
        b = int.from_bytes(secrets.token_bytes(32), "big")
        if b < 2:
            continue
        B = (k * v + pow(SRP_G, b, SRP_N)) % SRP_N
        if B.bit_length() > 8 * 383:
            return salt, v, b, B, x


def _srp_server_session(b, A, B, salt, pin, v, username=USERNAME):
    """Kiem tra A hop le, tinh S/K. Tra (session_key_64, u).
    v11.0 — k KHONG can o phia server (S = (A * v^u)^b, k chi can o
    phia client khi tru k*g^x khoi B) nen bo dong tinh k thua truoc day."""
    if A % SRP_N == 0:
        raise SignBootError("SRP: A cua may = 0 mod N — tu choi")
    u = int.from_bytes(hashlib.sha512(
        A.to_bytes(384, "big") + B.to_bytes(384, "big")).digest(), "big")
    S = pow((A * pow(v, u, SRP_N)) % SRP_N, b, SRP_N)
    # v8.2: K = SHA512(S dang byte TOI THIEU, khong pad 384 byte) — pad
    # 384 byte lam K sai, may tinh K khac nen M3/M4 khong bao gio khop.
    s_min = S.to_bytes(max(1, (S.bit_length() + 7) // 8), "big")
    return hashlib.sha512(s_min).digest(), u


def _srp_server_proof(A, B, session_key, salt, username=USERNAME):
    """M (proof cua client) ma host tinh de doi chieu + proof cua host (M4).
    v8.7 (BariStore muc 6 buoc 5, D4): M1 dung N, g, A, B dang byte TOI
    THIEU (g khong pad — 1 byte). Dung A/B pad 384 byte lam proof sai
    moi khi A hoac B co byte 0 o dau (~1/256 moi cai) — may bao "sai
    PIN" du PIN dung. M4 giu nguyen dang pad-A theo chuan HAP (BariStore
    khong ghi chu gi them ve M4); mock nghiem ngat chap nhan ca 2 dang
    va ghi lai dang nao khop."""
    h_n = hashlib.sha512(SRP_N.to_bytes(384, "big")).digest()
    h_g = hashlib.sha512(SRP_G.to_bytes(1, "big")).digest()
    h_xor = bytes(a ^ c for a, c in zip(h_n, h_g))
    h_u = hashlib.sha512(username.encode()).digest()
    from sb_rppairing import _min_bytes
    m_client = hashlib.sha512(h_xor + h_u + salt + _min_bytes(A)
                              + _min_bytes(B) + session_key).digest()
    m_server = hashlib.sha512(A.to_bytes(384, "big") + m_client + session_key).digest()
    return m_client, m_server


# v11.0 — DANG SRP DUY NHAT (theo siboot, da chung minh tren may
# that): M3 chi kiem tra DUNG 1 dang, khong thu 16 bien the nua.
#   username LUON "Pair-Setup" (khong xoay sang UUID host)
#   u = H(A pad384 || B pad384)
#   K = SHA512(S dang byte TOI THIEU)
#   M = H(H(N) xor H(g 1 byte) | H("Pair-Setup") | salt | A toi thieu
#       | B toi thieu | K)
#   M4 = H(A pad384 | M_client | K)
# Ly do bo 16 bien the (v9.6/v9.7): log that 20:31 chung minh ca 8
# bien the padding deu that bai — padding khong phai nguyen nhan.
# Nguyen nhan that la k: host mac dinh k=g1 trong khi may that dung
# k=g384 (k anh huong B o M2, khong sua duoc o M3). Vay chi can dung
# dang k=g384 ngay tu M2 (xem _srp_server_start) + kiem tra M3 bang
# 1 dang duy nhat tren. Dang du phong duy nhat la k=g1 — chi doi
# sang sau 2 lan M3 that bai lien tiep, o M1 KE (xem _srp_candidates).
_SRP_M3_SINGLE_NAME = "siboot-single"


def _srp_verify_m3(b, A, B, salt, pin, v, proof_client, username=USERNAME):
    """Kiem tra proof M3 cua may bang DANG DUY NHAT (siboot-single).
    Tra (session_key, m_server, "siboot-single", da_thu) neu khop;
    (None, None, None, da_thu) neu khong khop. da_thu chi co 1 muc.
    username bi BO QUA co y — luon dung "Pair-Setup" (siboot chung
    minh may that luon dung dinh danh nay); tham so chi giu de khong
    doi chu ky ham o cac noi goi. PIN dang chuoi 6 so ASCII (strip
    khoang trang 2 dau, GIU so 0 o dau — "012345" van la "012345")."""
    if A % SRP_N == 0:
        raise SignBootError("SRP: A cua may = 0 mod N — tu choi")
    pin = str(pin).strip()
    from sb_rppairing import _min_bytes
    h_n = hashlib.sha512(SRP_N.to_bytes(384, "big")).digest()
    h_g1 = hashlib.sha512(SRP_G.to_bytes(1, "big")).digest()
    h_xor = bytes(a ^ c for a, c in zip(h_n, h_g1))
    h_u = hashlib.sha512(USERNAME.encode()).digest()
    u = int.from_bytes(hashlib.sha512(
        A.to_bytes(384, "big") + B.to_bytes(384, "big")).digest(), "big")
    S = pow((A * pow(v, u, SRP_N)) % SRP_N, b, SRP_N)
    session_key = hashlib.sha512(_min_bytes(S)).digest()
    m_client = hashlib.sha512(
        h_xor + h_u + salt + _min_bytes(A) + _min_bytes(B)
        + session_key).digest()
    tried = [(_SRP_M3_SINGLE_NAME, m_client[:4].hex())]
    if m_client == proof_client:
        m_server = hashlib.sha512(
            A.to_bytes(384, "big") + m_client + session_key).digest()
        return session_key, m_server, _SRP_M3_SINGLE_NAME, tried
    return None, None, None, tried


def _setup_cipher_key(session_key):
    """Khoa ChaCha cho M5/M6: HKDF-SHA512(session_key), khong dung thang
    session_key[:32] nhu v6 (sai theo idevice responder)."""
    return hkdf_sha512(b"Pair-Setup-Encrypt-Salt", session_key,
                       "Pair-Setup-Encrypt-Info", 32)


def _accessory_x(session_key):
    """accessory_x de ky M6: HKDF-SHA512(session_key)."""
    return hkdf_sha512(b"Pair-Setup-Accessory-Sign-Salt", session_key,
                       "Pair-Setup-Accessory-Sign-Info", 32)


# ---------- Khung RPPairing: magic + BE16 len + JSON envelope ----------
# v8.1: moi lan doc/ghi deu ghi log (so byte, dang tin, State) de anh
# chup lan toi cho biet may dung o buoc nao; het thoi gian 1 tin nhan
# thi bao _MsgTimeout (de lop tren dong ket noi do va cho tiep), may
# dong ket noi thi bao _PeerClosed — khong bao gio treo im lang.
def _exact(conn, n, timeout=MSG_TIMEOUT, label="tin"):
    conn.settimeout(timeout)
    buf = b""
    try:
        while len(buf) < n:
            try:
                c = conn.recv(n - len(buf))
            except (ConnectionResetError, BrokenPipeError,
                    ConnectionAbortedError) as e:
                # v9.1: may RST giua chung (vd user tat trang Cai dat,
                # mang doi) — recv nem ConnectionResetError thay vi tra
                # ve rong. Doi thanh _PeerClosed 1 dong nhu truong hop
                # recv tra ve rong, de _try_session ghi log ngan va cho
                # ket noi tiep theo, KHONG nem loi tho ra ngoai.
                raise _PeerClosed(
                    "May dong ket noi giua chung khi dang doc %s "
                    "(nhan duoc %d/%d byte) — %s: %s"
                    % (label, len(buf), n, type(e).__name__, e))
            if not c:
                # v8.5: kem hex cua byte da nhan duoc (neu co) — de biet
                # may gui TLS ClientHello (16 03 01...), JSON, hay 0 byte.
                # v9.2: ghi ca byte do ra file pairing.log (file song ca
                # khi tool tat — lan toi doc file la biet may gui gi truoc
                # khi dong, khong can chup man hinh).
                # v11.0: hex chi in ra man hinh o che do --debug; mac
                # dinh chi ghi so byte (hex day du da co trong file).
                if buf:
                    _packet_log(_CONN_NO.get(id(conn), 0), "<-", buf,
                                "dong giua chung khi doc %s (%d/%d byte)"
                                % (label, len(buf), n))
                _partial = (" — du lieu da nhan (%d byte, hex): %s"
                            % (len(buf), buf[:64].hex())) if (buf and debug_packet_log()) else ""
                raise _PeerClosed(
                    "May dong ket noi giua chung khi dang doc %s "
                    "(nhan duoc %d/%d byte)%s" % (label, len(buf), n, _partial))
            buf += c
    except socket.timeout:
        raise _MsgTimeout(
            "Het %d giay cho %s (nhan duoc %d/%d byte) — may co the "
            "dang cho host tra loi truoc, hoac da bo ket noi nay"
            % (timeout, label, len(buf), n))
    return buf


def _recv_envelope(conn, timeout=MSG_TIMEOUT, quiet=False):
    """Doc 1 frame RPPairing (magic 9 byte + BE16 len + JSON).
    quiet=True (v9.2, chi dung cho handshake): KHONG ghi log terminal
    o day — frame tho duoc luu vao _LAST_RAW/_LAST_HDR_DT de _handshake
    ghi log SAU khi gui phan hoi (gui truoc, ghi log sau). Log goi tin
    ra FILE pairing.log thi van ghi ngay (ghi file nhanh, khong lam
    cham duong gui phan hoi, va file la bang chung neu tool tat)."""
    hdr = _exact(conn, 11, timeout, "header RPPairing (11 byte)")
    # v8.5: neu header toi >2 giay sau khi accept thi a-Shell co the da
    # bi iOS tam dung trong luc may gui — may chi cho phan hoi vai giay
    # roi dong (dung hien tuong IMG_6108: handshake xong roi dong truoc M1).
    _t_acc = _ACCEPT_TIME.pop(id(conn), None)
    _hdr_dt = (time.time() - _t_acc) if _t_acc is not None else None
    if quiet:
        _LAST_HDR_DT[id(conn)] = _hdr_dt
    elif _hdr_dt is not None:
        if _hdr_dt > 2.0:
            warn("Pair-Setup: header toi %.1f giay SAU khi accept — a-Shell co the bi tam dung luc may noi (may chi cho vai giay roi dong); xem them log 'keepalive: watchdog bi tre'" % _hdr_dt)
        else:
            log("Pair-Setup: header toi sau %.2f giay ke tu accept (nhanh)" % _hdr_dt)
    if hdr[:9] != MAGIC:
        # v8.5: ghi hex 64 byte dau + doan TLS ClientHello (0x16 0x03)
        # de lan toi biet may gui gi thay vi RPPairing magic.
        # v9.2: ghi ca header la nay ra file pairing.log truoc khi bao loi.
        # v11.0: hex chi in ra man hinh o che do --debug; mac dinh chi
        # bao magic sai + goi y (hex day du da co trong file).
        _packet_log(_CONN_NO.get(id(conn), 0), "<-", hdr,
                    "magic sai (khong phai RPPairing)")
        _hint = ""
        if hdr[:1] == b"\x16" and hdr[1:3] in (b"\x03\x01", b"\x03\x03"):
            _hint = " — day la TLS ClientHello (0x16 0x03...), KHONG phai RPPairing: may dang noi TLS toi cong Pair-Setup, hoac co ket noi nao do khac nham cong"
        _hexpart = (" — du lieu dau (hex 64 byte): %s" % hdr[:64].hex()) if debug_packet_log() else " (xem hex day du trong file pairing.log)"
        raise SignBootError(
            "Pair-Setup: may tra ve magic sai (%r)%s%s"
            % (hdr[:9], _hexpart, _hint))
    (n,) = struct.unpack(">H", hdr[9:11])
    raw = _exact(conn, n, timeout, "than JSON (%d byte)" % n)
    # v9.2: moi frame nhan duoc deu ghi ra file pairing.log (huong <-),
    # ke ca khi quiet — file la bang chung day du neu tool tat giua chung.
    _packet_log(_CONN_NO.get(id(conn), 0), "<-", hdr + raw)
    if quiet:
        _LAST_RAW[id(conn)] = hdr + raw
        # Khong ghi log terminal o day — _handshake se ghi SAU khi gui phan hoi.
    else:
        # v8.3: ghi RAW frame (hex + chu in duoc, 200 byte dau) + cac truong
        # o muc envelope — de lan toi biet may gui dung hinh dang nao, co
        # requestIdentifier o muc envelope khong, sequenceNumber cua may la
        # bao nhieu. Khong bao gio ghi PIN (frame nay khong co PIN).
        # v11.0: mac dinh chi log 1 dong ngan (so byte); hex + chu day du
        # chi in o che do --debug (hex day du luon co trong file pairing.log).
        if debug_packet_log():
            _hex = raw[:200].hex()
            _txt = "".join(chr(c) if 32 <= c < 127 else "." for c in raw[:200])
            log("Pair-Setup: nhan envelope %d byte (magic OK, BE16 len=%d) — "
                "raw dau (hex): %s — (chu): %s" % (11 + n, n, _hex, _txt))
        else:
            log("Pair-Setup: nhan envelope %d byte (magic OK, BE16 len=%d)"
                % (11 + n, n))
    try:
        obj = json.loads(raw.decode())
    except Exception:
        raise SignBootError("Pair-Setup: may tra ve JSON khong doc duoc: %s"
                            % raw[:300])
    if isinstance(obj, dict) and not quiet:
        log("Pair-Setup: envelope co khoa: %s | originatedBy=%r, "
            "sequenceNumber=%r, requestIdentifier (muc envelope)=%r"
            % (", ".join(obj.keys()), obj.get("originatedBy"),
               obj.get("sequenceNumber"), obj.get("requestIdentifier")))
    return obj


# v8.2: moi frame host gui phai mang originatedBy="device" + sequenceNumber
# dem tu 0 theo tung ket noi (BariStore docs/pairing.md muc 6). May dung
# sequenceNumber de biet thu tu tin; thieu 2 truong nay may co the bo qua
# hoan toan phan hoi handshake — dung hien tuong IMG_6093.
_SEQ_COUNTERS = {}
# v8.5: gio accept() cua tung ket noi — de do thoi gian tu accept toi
# khi frame dau toi (phat hien a-Shell bi tam dung).
_ACCEPT_TIME = {}
# v9.2: so thu tu ket noi (#N) cua tung socket — de log goi tin ra file
# biet frame nay thuoc ket noi nao (handshake o #1, M1 o #2, ...).
_CONN_NO = {}
# v9.2: frame tho cuoi cung + thoi gian header toi, luu tam de _handshake
# ghi log SAU khi gui phan hoi (gui truoc, ghi log sau — khong de xu ly
# log chen giua luc nhan request va luc gui response).
_LAST_RAW = {}
_LAST_HDR_DT = {}


def pairing_log_path():
    """Duong dan file log goi tin Pair-Setup: Documents/.signboot/pairing.log
    (HOME da duoc sb_common giai quyet: ~/Documents/.signboot tren a-Shell).
    File nay song ca khi tool tat — user tai ve o web UI nut 'Tai log ghep noi'."""
    return os.path.join(HOME, "pairing.log")


_PAIRING_LOG_LOCK = threading.Lock()


def _packet_log(conn_no, direction, data, note=""):
    """Ghi 1 goi tin Pair-Setup ra file pairing.log: timestamp, huong
    (-> host gui / <- may gui), ket noi #N, so byte, 200 byte dau (hex +
    chu in duoc). Chi ghi file, KHONG in ra terminal (tranh lam cham
    duong gui phan hoi handshake). Khong bao gio nem loi — ghi file that
    bai thi bo qua im lang (log terminal van con). PIN khong bao gio nam
    trong frame Pair-Setup (M1/M2 chi co salt/B, M3 chi co proof) nen
    file nay khong lo mat khau; no chua salt/khoa SRP cua phien — chi
    nam tren may, khong gui di dau."""
    try:
        _dir = "-> SEND" if direction == "->" else "<- RECV"
        _hex = data[:200].hex() if data else ""
        _txt = "".join(chr(c) if 32 <= c < 127 else "."
                       for c in data[:200]) if data else ""
        _line = ("[%s] #%s %s %d byte%s (hex dau): %s — (chu): %s\n"
                 % (time.strftime("%H:%M:%S"), conn_no, _dir,
                    len(data) if data else 0,
                    (" — " + note) if note else "", _hex, _txt))
        with _PAIRING_LOG_LOCK:
            with open(pairing_log_path(), "a", encoding="utf-8") as f:
                f.write(_line)
    except Exception:
        pass


def _packet_log_text(conn_no, note):
    """Ghi 1 dong chu (mo/dong ket noi, tham do...) ra file pairing.log."""
    try:
        _line = "[%s] #%s -- %s\n" % (time.strftime("%H:%M:%S"), conn_no, note)
        with _PAIRING_LOG_LOCK:
            with open(pairing_log_path(), "a", encoding="utf-8") as f:
                f.write(_line)
    except Exception:
        pass


def _next_seq(conn):
    key = id(conn)
    n = _SEQ_COUNTERS.get(key, 0)
    _SEQ_COUNTERS[key] = n + 1
    return n


def _send_envelope(conn, obj):
    if isinstance(obj, dict) and ("message" in obj or "event" in obj):
        obj = dict(obj)
        obj["originatedBy"] = "device"
        obj["sequenceNumber"] = _next_seq(conn)
    # v8.6: JSON GON (khong khoang trang) nhu Rust/idevice — khop dang
    # byte cua ban da chay that; JSON co khoang trang van hop le, nhung
    # khong co ly do gi de khac voi ban mau.
    data = json.dumps(obj, separators=(",", ":")).encode()
    try:
        conn.sendall(MAGIC + struct.pack(">H", len(data)) + data)
    except (ConnectionResetError, BrokenPipeError,
            ConnectionAbortedError) as e:
        # v9.1: may RST giua luc host gui (vd user tat trang Cai dat) —
        # sendall nem BrokenPipe/ConnectionReset thay vi tra ve loi.
        # Doi thanh _PeerClosed 1 dong de _try_session ghi log ngan va
        # cho ket noi tiep theo, KHONG nem loi tho ra ngoai.
        raise _PeerClosed(
            "May dong ket noi khi host dang gui envelope (%s: %s)"
            % (type(e).__name__, e))
    # v9.2: moi frame gui di deu ghi ra file pairing.log (huong ->).
    _packet_log(_CONN_NO.get(id(conn), 0), "->",
                MAGIC + struct.pack(">H", len(data)) + data)
    log("Pair-Setup: gui envelope %d byte (khoa: %s, seq=%s)"
        % (11 + len(data), ", ".join(obj.keys()) if isinstance(obj, dict) else "?",
           obj.get("sequenceNumber") if isinstance(obj, dict) else "?"))


def _send_plain(conn, obj):
    _send_envelope(conn, {"message": {"plain": {"_0": obj}}})


def _send_pairing_tlv(conn, tlv_bytes):
    """Gui TLV trong pairingData event, LONG DUNG KHUNG MAY THAT GUI M1
    (IMG_6122, chay v9.2, 19:09:39):
      {"message": {"plain": {"_0": {"event": {"_0": {"pairingData":
      {"_0": {"data": "<b64 TLV8>", "startNewSession": false,
      "kind": "setupManualPairing"}}}}}}}}
    v9.4 — LY DO SUA: v9.3 gui M2 dang {"event": ...} O MUC GOC (khong
    co lop message.plain). PIN hien tren PiP (M1 doc duoc, M2 da tao)
    nhung may KHONG BAO GIO hien o nhap PIN — may chi doc pairingData
    ben trong message.plain._0.event (dung khung no tu gui M1), nen M2
    o muc goc bi bo qua hoan toan. Phan hoi handshake da duoc may chap
    nhan vi no LONG trong message.plain._0.response — M2/M4/M6 phai
    long tuong tu. Mock nghiem ngat tu nay CHI chap nhan dang long
    nay (xem sb_mockdevice recv_validate_m2/m4/m6)."""
    st = tlv_decode(tlv_bytes).get(TLV_STATE)
    log("Pair-Setup: gui TLV %d byte (State=%s) — dang message.plain._0.event"
        % (len(tlv_bytes), st.hex() if st else "?"))
    _send_envelope(conn, {"message": {"plain": {"_0": {"event": {"_0": {
        "pairingData": {"_0": {
            "data": base64.b64encode(tlv_bytes).decode(),
            "startNewSession": False,
            "kind": "setupManualPairing"}}}}}}}})


def _pairing_data_dict(msg):
    """Tim dict pairingData trong 1 envelope, o BAT KY do sau nao.
    May that gui M1 long trong tin plain:
      {"message":{"plain":{"_0":{"event":{"_0":{"pairingData":{"_0":
      {"kind":"setupManualPairing","startNewSession":true,
       "sendingHost":"iPhone cua Hoang Da","data":"AAEABgEB"}}}}}}}
    Code cu chi tim 3 cho co dinh nen khong thay pairingData, bao loi
    "doi pairingData", dong ket noi, KHONG BAO GIO GUI M2 — dung log
    that v9.2 (M1 229 byte toi roi ket noi dong ngay, khong co SEND).
    Ham nay quet DE QUY tim khoa "pairingData", boc cac lop "_0", tra
    dict trong cung (co "data"/"kind"/"startNewSession"/"sendingHost")
    hoac None."""
    found = []

    def _scan(node):
        if isinstance(node, dict):
            if "pairingData" in node:
                found.append(node["pairingData"])
            for _v in node.values():
                _scan(_v)
        elif isinstance(node, list):
            for _v in node:
                _scan(_v)

    _scan(msg)
    for inner in found:
        node = inner
        while isinstance(node, dict) and "_0" in node and "data" not in node:
            node = node["_0"]
        if isinstance(node, dict):
            return node
        if isinstance(node, str):
            return {"data": node}
    return None


def _pairing_tlv_from_envelope(msg):
    """Trich TLV bytes tu 1 envelope DA DOC (khong doc them). Chap nhan
    moi dang may co the gui: event o muc goc, event long trong plain,
    plain truc tiep; pairingData la b64 thang hay dict {data, ...}.
    Tra None neu envelope khong chua pairingData. Duong cu: plain._0
    co "data" thang (khong co khoa pairingData) thi giai thu — chi
    chap nhan neu ra TLV co State."""
    pd = _pairing_data_dict(msg)
    if pd is not None:
        data = pd.get("data", "") if isinstance(pd, dict) else pd
        if isinstance(data, str) and data:
            try:
                return base64.b64decode(data)
            except Exception:
                return None
        if isinstance(data, (bytes, bytearray)):
            return bytes(data)
        return None
    # Duong cu (tuong thich nguoc): plain._0 co "data" thang, khong co
    # khoa pairingData — chi chap nhan neu giai ra TLV co State.
    try:
        cand = msg["message"]["plain"]["_0"]
        if isinstance(cand, dict) and isinstance(cand.get("data"), str):
            raw = base64.b64decode(cand["data"])
            if TLV_STATE in tlv_decode(raw):
                return raw
    except Exception:
        pass
    return None


def _recv_pairing_tlv(conn, timeout=MSG_TIMEOUT):
    """Nhan pairingData o bat ky dang nao may gui (event o muc goc,
    event long trong plain, plain truc tiep; pairingData la b64 thang
    hay dict {data, kind, startNewSession, sendingHost}). Tra TLV bytes.
    May that gui M1 long trong plain — xem _pairing_data_dict."""
    msg = _recv_envelope(conn, timeout)
    tlv = _pairing_tlv_from_envelope(msg)
    if tlv is None:
        raise SignBootError(
            "Pair-Setup: doi pairingData, nhan duoc envelope co khoa muc goc: %s — (chu): %s"
            % (", ".join(msg.keys()) if isinstance(msg, dict) else "?",
               str(msg)[:300]))
    dec = tlv_decode(tlv)
    log("Pair-Setup: nhan TLV %d byte (Method=%s, State=%s)"
        % (len(tlv), dec.get(TLV_METHOD, b"?").hex(),
           dec.get(TLV_STATE, b"?").hex()))
    return tlv


def _recv_plain(conn, timeout=MSG_TIMEOUT, quiet=False):
    """Nhan 1 tin plain. Tra (payload, envelope) — v8.3: phai tra ca
    envelope vi requestIdentifier nam o MUC ENVELOPE (anh em voi
    "message"), khong nam trong plain._0; v8.2 chi tra payload nen
    _request_identifier khong bao gio thay no va luon echo 0.
    quiet=True (v9.2): khong ghi log terminal khi doc — chi dung cho
    handshake (gui phan hoi truoc, ghi log sau)."""
    msg = _recv_envelope(conn, timeout, quiet=quiet)
    try:
        payload = msg["message"]["plain"]["_0"]
    except Exception:
        raise SignBootError("Pair-Setup: doi tin plain, nhan duoc: %s"
                            % str(msg)[:300])
    if isinstance(payload, dict):
        log("Pair-Setup: nhan tin plain (khoa: %s)" % ", ".join(payload.keys()))
    return payload, msg


def _expect_state(tlv, want, step):
    if TLV_ERROR in tlv:
        raise SignBootError("Pair-Setup %s: may bao loi: %s" % (step, tlv[TLV_ERROR]))
    got = tlv.get(TLV_STATE)
    if got != bytes([want]):
        raise SignBootError("Pair-Setup %s: doi State=0x%02x, nhan duoc %s (du lieu: %s)"
                            % (step, want, got, str(tlv)[:300]))


def _corr_value(node):
    """Lay gia tri correlationIdentifier o 1 node: dang chuoi tran
    ("nVnsUG") hoac dang dict {"value": "nVnsUG"}. Tra None neu khong co."""
    if isinstance(node, str):
        return node
    if isinstance(node, dict):
        v = node.get("value")
        if isinstance(v, (str, int)):
            return v
    return None


def _request_identifier(req, envelope=None):
    """Tim identifier cua request handshake cua may de echo lai o phan hoi.
    v8.4 — BANG CHUNG LOG THAT (IMG_6101, 15:14:34): KHONG co
    requestIdentifier o muc envelope. Identifier that la
    correlationIdentifier.value NAM TRONG handshake._0:
      {"message":{"plain":{"_0":{"request":{"_0":{"handshake":{"_0":
      {"correlationIdentifier":{"value":"nVnsUG"},
       "wireProtocolVersion":26,"hostOptions":{...}}}}}}}}}
    v8.3 chi tim requestIdentifier o muc envelope/plain._0 nen luon tra
    0 — may bo qua phan hoi handshake, khong bao gio gui M1.
    Tra (gia_tri, lay_tu_dau) — gia_tri co the la chuoi ("nVnsUG") hoac
    so (42 o test cu); None neu khong tim thay o dau ca. v8.6: CHI DUNG
    DE GHI LOG (xem _handshake) — KHONG echo vao phan hoi nua, vi echo
    chuoi vao forRequestIdentifier + them truong correlationIdentifier
    la 2 cho sai duy nhat so voi BariStore muc 6. Thu tu tim:
    (1) correlationIdentifier trong handshake._0 (dang that cua may),
    (2) requestIdentifier o muc envelope, (3) correlationIdentifier o
    muc envelope, (4) requestIdentifier trong plain._0 / request /
    request._0, (5) quet de quy tim bat ky khoa "correlationIdentifier"
    hoac "requestIdentifier" nao con lai."""
    hs = None
    if isinstance(req, dict):
        try:
            hs = req["request"]["_0"]["handshake"]["_0"]
        except Exception:
            hs = None
    if isinstance(hs, dict):
        v = _corr_value(hs.get("correlationIdentifier"))
        if v is not None:
            return v, "handshake._0.correlationIdentifier"
        if isinstance(hs.get("requestIdentifier"), (str, int)):
            return hs["requestIdentifier"], "handshake._0.requestIdentifier"
    if isinstance(envelope, dict):
        if isinstance(envelope.get("requestIdentifier"), (str, int)):
            return envelope["requestIdentifier"], "envelope.requestIdentifier"
        v = _corr_value(envelope.get("correlationIdentifier"))
        if v is not None:
            return v, "envelope.correlationIdentifier"
    if isinstance(req, dict):
        if isinstance(req.get("requestIdentifier"), (str, int)):
            return req["requestIdentifier"], "plain._0.requestIdentifier"
        if isinstance(req.get("request"), dict):
            if isinstance(req["request"].get("requestIdentifier"), (str, int)):
                return req["request"]["requestIdentifier"], "request.requestIdentifier"
            if isinstance(req["request"].get("_0"), dict):
                if isinstance(req["request"]["_0"].get("requestIdentifier"), (str, int)):
                    return req["request"]["_0"]["requestIdentifier"], "request._0.requestIdentifier"
    # Quet de quy phong khi may doi vi tri truong o ban iOS khac.
    seen = []
    def _scan(node, path):
        if isinstance(node, dict):
            for k, val in node.items():
                if k in ("correlationIdentifier", "requestIdentifier"):
                    if isinstance(val, (str, int)):
                        seen.append((val, path + "." + k))
                    elif isinstance(val, dict) and isinstance(val.get("value"), (str, int)):
                        seen.append((val["value"], path + "." + k + ".value"))
                _scan(val, path + "." + k)
        elif isinstance(node, list):
            for i, val in enumerate(node):
                _scan(val, "%s[%d]" % (path, i))
    _scan(envelope, "envelope")
    _scan(req, "plain._0")
    if seen:
        return seen[0]
    return None, "khong tim thay"


def _handshake_from(req, envelope, conn, host_info, stats=None):
    """Xu ly 1 handshake request DA DOC (req/envelope tu _recv_plain).
    host_info: (identifier, name, model, udid). Tra (requestIdentifier
    cua may de log, thoi diem gui phan hoi).
    v9.2 — GUI TRUOC, GHI LOG SAU (triet de): frame da duoc doc IM LANG
    (quiet=True, chi ghi ra FILE pairing.log) -> parse TOI THIEU (chi
    lay handshake._0 + hostOptions) -> GUI PHAN HOI NGAY -> roi moi ghi
    log day du (raw hex, toan bo request/response JSON, identifier,
    thoi gian xu ly ms). Giua luc nhan xong request va luc gui xong
    response KHONG co bat ky xu ly nao khac ngoai xay dung dict response
    (vai micro giay). stats (neu co): ghi hs_ms + attempt_pv de dong
    trang thai 30 giay hien cho user lan toi."""
    identifier, name, model, udid = host_info
    # Buoc 1 — parse TOI THIEU: chi lay handshake._0 + hostOptions
    # (attemptPairVerify). KHONG quet tim identifier o day (de sau khi gui).
    try:
        hs = req["request"]["_0"]["handshake"]["_0"]
    except Exception:
        raise SignBootError("Pair-Setup handshake: may khong gui handshake "
                            "request dung dang: %s" % str(req)[:300])
    # v8.7 (BariStore muc 6 buoc 1, D2): attemptPairVerify=true thi
    # DUNG NGAY — host pairable khong lam pair-verify duoc; cho M1
    # nhu v8.4-v8.6 chi tao stall dung nhu tren may that (handshake OK
    # nhung khong bao gio M1). Chay lai = identity + ten host moi.
    host_opts = hs.get("hostOptions", {}) or {}
    if stats is not None:
        stats["attempt_pv"] = bool(host_opts.get("attemptPairVerify"))
    if host_opts.get("attemptPairVerify"):
        raise _PairVerifyAsked(
            "May dat attemptPairVerify=true — may nay DA ghep noi voi "
            "identity nay roi (hoac mac dinh muon pair-verify); host "
            "pairable khong lam pair-verify duoc. Hay chay lai de tao "
            "identity + ten host moi")
    _t_hs_recv = time.time()
    peer_info = {"udid": udid, "deviceKVSIncludesSensitiveInfo": False,
                 "identifier": identifier, "name": name, "model": model}
    # v9.0 — PHAN HOI HANDSHAKE QUAY VE DANG BARISTORE (nhu v8.6):
    #   forRequestIdentifier=0 (SO NGUYEN) + KHONG correlationIdentifier.
    #   Day la dang DUY NHAT co bang chung ghep noi that (BariStore,
    #   12 lan ghep noi, iPhone 14 / iOS 27.2.1). To hop v8.9 (0 + echo
    #   correlationIdentifier) la phong doan chua bao gio duoc chung
    #   minh tren may that, va lan chay v8.9 cung that bai — dung doan
    #   them. Gia tri correlationIdentifier cua may chi duoc GHI LOG
    #   de chan doan (khong gui lai).
    resp_id, resp_corr = 0, None
    resp = {"forRequestIdentifier": resp_id,
            "_1": {
        "handshake": {"_0": {
            "wireProtocolVersion": HOST_WIRE_VERSION,
            "minimumSupportedWireProtocolVersion": HOST_MIN_WIRE_VERSION,
            "deviceOptions": {"allowsPairSetup": True,
                              "allowsPinlessPairing": False,
                              "allowsIncomingTunnelConnections": False,
                              "allowsUpgradeOfLockdownPairings": False,
                              "allowsSharingSensitiveInfo": False},
            "peerDeviceInfo": peer_info}}}}
    # Buoc 2 — GUI PHAN HOI NGAY (v8.9 + v9.2: khong co log nao truoc dong nay).
    _send_plain(conn, {"response": resp})
    _t_hs_sent = time.time()
    if stats is not None:
        stats["hs_ms"] = (_t_hs_sent - _t_hs_recv) * 1000.0
    # Buoc 3 — GHI LOG DAY DU, SAU KHI GUI XONG. _request_identifier
    # (quet de quy) chi chay o day, khong anh huong thoi gian gui.
    req_id, req_id_from = _request_identifier(req, envelope)
    _raw_hs = _LAST_RAW.pop(id(conn), None)
    _hdr_dt = _LAST_HDR_DT.pop(id(conn), None)
    # v11.0: hex + JSON day du chi in o che do --debug; mac dinh chi
    # log 1 dong ngan moi buoc (hex day du luon co trong file pairing.log).
    if _raw_hs and debug_packet_log():
        _hex = _raw_hs[:200].hex()
        _txt = "".join(chr(c) if 32 <= c < 127 else "." for c in _raw_hs[:200])
        log("Pair-Setup: nhan envelope %d byte (magic OK) — raw dau (hex): %s — (chu): %s"
            % (len(_raw_hs), _hex, _txt))
    elif _raw_hs:
        log("Pair-Setup: nhan envelope %d byte (magic OK)" % len(_raw_hs))
    if isinstance(envelope, dict):
        log("Pair-Setup: envelope co khoa: %s | originatedBy=%r, "
            "sequenceNumber=%r, requestIdentifier (muc envelope)=%r"
            % (", ".join(envelope.keys()), envelope.get("originatedBy"),
               envelope.get("sequenceNumber"), envelope.get("requestIdentifier")))
    if _hdr_dt is not None:
        if _hdr_dt > 2.0:
            warn("Pair-Setup: header toi %.1f giay SAU khi accept — a-Shell co the bi tam dung luc may noi (may chi cho vai giay roi dong); xem them log 'keepalive: watchdog bi tre'" % _hdr_dt)
        else:
            log("Pair-Setup: header toi sau %.2f giay ke tu accept (nhanh)" % _hdr_dt)
    log("Pair-Setup handshake: may hoi wireProtocolVersion=%s, "
        "hostOptions=%s, correlationIdentifier=%r"
        % (hs.get("wireProtocolVersion"), str(host_opts)[:200],
           hs.get("correlationIdentifier")))
    # v11.0: JSON day du chi in o che do --debug (mac dinh chi 1 dong
    # tom tat moi buoc; ban day du luon co trong file pairing.log).
    if debug_packet_log():
        log("Pair-Setup handshake: TOAN BO request cua may (JSON gon): %s"
            % json.dumps(envelope, separators=(",", ":"))[:1500])
        log("Pair-Setup handshake: TOAN BO response da gui (JSON gon, da co "
            "originatedBy/sequenceNumber): %s"
            % json.dumps({"message": {"plain": {"_0": {"response": resp}}},
                           "originatedBy": "device", "sequenceNumber": 0},
                       separators=(",", ":")))
    log("Pair-Setup handshake: identifier cua may = %r (lay tu %s) — "
        "v9.2 tra dang BariStore (forRequestIdentifier=0, KHONG "
        "correlationIdentifier), gia tri may chi ghi log"
        % (req_id, req_id_from))
    log("Pair-Setup handshake: thoi gian xu ly handshake: nhan request "
        "-> gui response %.0f ms (neu >2000 ms thi a-Shell co the bi tam "
        "dung giua chung, may chi cho vai giay roi dong truoc M1)"
        % ((_t_hs_sent - _t_hs_recv) * 1000.0))
    ok("Handshake xong (wireProtocolVersion %d, forRequestIdentifier=0 "
       "dang BariStore) — may bat dau Pair-Setup"
       % HOST_WIRE_VERSION)
    return req_id, _t_hs_sent


def _handshake(conn, host_info, timeout=MSG_TIMEOUT, stats=None):
    """Handshake host mode: doc 1 frame (im lang) roi xu ly bang
    _handshake_from. Dung trong self-test / noi goi cu — _try_session
    goi _handshake_from truc tiep de con phan biet frame dau la
    handshake hay M1 thang (v9.2)."""
    req, envelope = _recv_plain(conn, timeout, quiet=True)
    return _handshake_from(req, envelope, conn, host_info, stats=stats)


def _host_info_opack(alt_irk, identifier, name, model, udid=""):
    """Blob Info (OPACK) gui o M6: altIRK host + thong tin may host."""
    from sb_opack import opack_encode
    return opack_encode({"altIRK": alt_irk,
                         "btAddr": "11:22:33:44:55:66",
                         "mac": bytes([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]),
                         "remotepairing_serial_number": "AAAAAAAAAAAA",
                         "accountID": identifier,
                         "remotepairing_udid": udid,
                         "model": model,
                         "name": name})


def _parse_device_info_opack(info_bytes):
    """Giai blob Info cua may o M5. Tra dict (co the rong neu giai khong duoc)."""
    if not info_bytes:
        return {}
    try:
        from sb_opack import opack_decode
        val = opack_decode(info_bytes)
        return val if isinstance(val, dict) else {}
    except Exception as e:
        warn("Pair-Setup M5: khong giai duoc blob Info cua may (%s) — bo qua" % e)
        return {}


def _publish_pin(pin):
    """Dang PIN len moi noi user co the doc: web UI (STATE.pin) + file
    pin.json + trang PiP keepalive.html (CHI khi KHONG dung web UI —
    che do --cli). Tra True neu it nhat 1 noi nhan duoc (de mock nghiem
    ngat kiem tra PIN hien == PIN dung SRP).
    v11.0: web UI CHINH LA trang PiP (canvas ve PIN to + nut PiP) nen
    khi web UI dang chay thi KHONG ghi keepalive.html nua — trang
    rieng chi con dung o che do --cli (khong co web UI)."""
    ok_any = False
    try:
        from sb_webui import publish_pin as _pp
        _pp(pin)
        ok_any = True
    except Exception as e:
        warn("Dang PIN len web UI that bai: %s" % e)
    try:
        from sb_keepalive import write_pin_json as _wpj
        _wpj(pin)
        ok_any = True
    except Exception as e:
        warn("Ghi pin.json that bai: %s" % e)
    try:
        from sb_webui import is_webui_active as _webui_on
        _webui = _webui_on()
    except Exception:
        _webui = False
    if not _webui:
        try:
            from sb_keepalive import write_pip_html as _wph
            # write_pip_html(path=..., pin=...) — PIN la tham so THU 2,
            # goi theo ten de khong ghi nham file ten la ma PIN.
            _wph(pin=pin)
            ok_any = True
        except Exception as e:
            warn("Ghi trang PiP that bai: %s" % e)
    return ok_any


def _issue_pin_at_m1(ctx):
    """Cap PIN cho M1 nay (BariStore muc 6 + muc 8, D7): PIN duoc tao
    khi may gui M1. Neu chua co PIN (lan dau) hoac PIN truoc bi may
    bao sai (ctx["pin_wrong"]) thi tao PIN MOI 6 so va dang lai len
    PiP/web; khong thi dung lai PIN da hien. Tra PIN dung cho M1 nay.
    v9.2: toan bo quyet dinh PIN chay trong ctx["lock"] — M1 co the toi
    tren 2 ket noi cung luc (ket noi #1 van cho, ket noi #2 gui M1),
    2 thread khong duoc cap 2 PIN khac nhau cho cung 1 lan chay."""
    _lock = ctx.get("lock")
    if _lock is not None:
        _lock.acquire()
    try:
        # v10.0 — ghi thoi diem M1 gan nhat (trang web dung de biet
        # may van dang noi toi — neu qua 30 giay khong co M1 thi hien
        # goi y kiem tra VPN/Wi-Fi thay vi xoay im lang).
        try:
            from sb_webui import STATE as _WS
            _WS.set_last_m1()
        except Exception:
            pass
        if ctx.get("pin") and not ctx.get("pin_wrong"):
            if not ctx.get("pin_published"):
                _publish_pin(ctx["pin"])
                ctx["pin_published"] = True
            return ctx["pin"]
        pin = "%06d" % secrets.randbelow(1000000)
        ctx["pin"] = pin
        ctx["pin_wrong"] = False
        ctx["pin_published"] = _publish_pin(pin)
        log("Pair-Setup M1: PIN %s (PIN moi — lan dau hoac PIN cu bi may "
            "bao sai)" % pin)
        return pin
    finally:
        if _lock is not None:
            _lock.release()


def _make_session_ctx(pin=None):
    """Tao toan bo du lieu phien Pair-Setup (identity moi, SRP salt/
    verifier/B). pin=None: PIN + SRP chua tao — se cap o M1 dau tien
    (_issue_pin_at_m1); PIN + identity KHONG doi khi may noi lai trong
    cung 1 lan chay, tru PIN bi may bao sai thi cap moi o M1 ke."""
    import uuid
    identifier = str(uuid.uuid4()).upper()
    alt_irk = secrets.token_bytes(16)
    host_seed = secrets.token_bytes(32)
    _seed, host_pub = ed25519_keypair_from_seed(host_seed)
    if pin is None:
        salt = v = b = B = None
    else:
        # v11.0 — dang duy nhat chinh: k=g384 (theo siboot).
        salt, v, b, B, _x = _srp_server_start(pin, USERNAME, "g384")
    # v9.2: ctx DUNG CHUNG cho moi ket noi trong cung 1 lan chay (M1 co
    # the toi tren bat ky ket noi nao — xem _try_session). "lock" la
    # RLock (khoa de quy) bao ve PIN/salt/B: cap PIN + tao salt/B +
    # cap nhat ctx la 1 khoi NGUYEN TU duoi 1 lock — neu M1 toi cung
    # luc tren 2 ket noi, 2 thread khong duoc cap 2 PIN khac nhau hay
    # ghi de salt/B cua nhau (M3 sau do dung sai salt thi proof khong
    # khop). "hs_conn_no"/"hs_time" ghi lai handshake gan nhat o ket
    # noi nao (de log M1 ghi ro "M1 o ket noi #N (handshake o ket
    # noi #M)").
    # v9.5: may gui M3/M5 tren ket noi MOI — ctx phai nho BUOC dang doi
    # ("stage") + SRP da tinh ("session_key"/"m_server"/"A") + ket qua
    # ("pairing") de ket noi nao cung tiep tuc duoc. "m3_event"/
    # "m5_event"/"done_event": luong dang cho o ket noi cu thoat ngay
    # khi ket noi khac xu ly xong buoc do (khong cho het 120 giay).
    # "stage": awaiting_m1 -> awaiting_m3 (da gui M2) -> awaiting_m5
    # (da gui M4) -> done; ve lai awaiting_m1 khi M3 sai proof (thu lai).
    return {"pin": pin, "pin_wrong": False, "pin_published": False,
            "identifier": identifier, "alt_irk": alt_irk,
            "host_seed": host_seed, "host_pub": host_pub,
            "salt": salt, "v": v, "b": b, "B": B,
            "stage": "awaiting_m1", "session_key": None, "m_server": None,
            "A": None, "pairing": None, "m3_error": None,
            # v11.0 — DANG SRP DUY NHAT CHINH (theo siboot): dinh danh
            # LUON "Pair-Setup", k bat dau "g384". "username" trong ctx
            # chi con de log/ghi lich su — KHONG xoay sang UUID host
            # nua (siboot chung minh may that luon dung "Pair-Setup";
            # xoay sang UUID chi lam lan nhap dung ke cung that bai).
            # "k_form" = dang byte cua g trong k = H(N||g). "m3_fails"
            # = so lan M3 that bai LIEN TIEP voi to hop nay — chi doi
            # to hop khi that bai 2 lan lien tiep (xem _continue_from_m3).
            "username": USERNAME, "k_form": "g384", "srp_combo_no": 0,
            "m3_fails": 0,
            # v10.0 — dem TONG so lan M3 that bai trong lan chay nay +
            # lich su to hop tung lan (de pairing.log cho thay vong
            # xoay to hop co bao gio toi dung to hop khong): moi lan
            # M3 that bai ghi (lan_thu_tong, "to hop #N: ident + k").
            "m3_total": 0,
            "m3_combo_history": [],
            "m3_event": threading.Event(),
            "m5_event": threading.Event(),
            "done_event": threading.Event(),
            "lock": threading.RLock(), "hs_conn_no": None, "hs_time": None}


def _srp_candidates(ctx):
    """v11.0 — CHI 2 TO HOP (dang SRP duy nhat chinh + 1 du phong):
    ("Pair-Setup", k=g384) truoc, roi ("Pair-Setup", k=g1).
    Dinh danh KHONG xoay sang UUID host nua — siboot chung minh may
    that luon dung "Pair-Setup". Chi doi dang k qua cac lan Pair (moi
    lan M1 moi = 1 to hop) vi k anh huong B da gui o M2 — doi k o M3
    thi S khong bao gio khop. Het danh sach thi quay lai to hop dau."""
    return [(USERNAME, "g384"), (USERNAME, "g1")]


def _advance_srp_combo(ctx):
    """Chuyen sang to hop (dinh danh, k) KE TIEP cho lan M1 toi (sau
    khi M3 that bai voi to hop hien tai). Tra to hop moi. v11.0: chi
    co 2 to hop, dinh danh luon "Pair-Setup" — het danh sach thi quay
    lai ("Pair-Setup", k=g384)."""
    _lk = ctx.get("lock")
    if _lk is not None:
        _lk.acquire()
    try:
        combos = _srp_candidates(ctx)
        cur = (ctx.get("username", USERNAME), ctx.get("k_form", "g384"))
        try:
            _i = combos.index(cur)
        except ValueError:
            _i = -1
        nxt = combos[(_i + 1) % len(combos)]
        ctx["username"], ctx["k_form"] = nxt
        ctx["srp_combo_no"] = ctx.get("srp_combo_no", 0) + 1
        return nxt
    finally:
        if _lk is not None:
            _lk.release()


def _claim_stage(ctx, want, new):
    """Chiem buoc `want` (doi thanh `new`) neu ctx dang o dung buoc do.
    Nguyen tu duoi ctx["lock"] — 2 ket noi cung gui M3 thi chi 1 duoc
    xu ly, ket noi kia thay stage da doi thi rut lui im lang."""
    _lk = ctx.get("lock")
    if _lk is not None:
        _lk.acquire()
    try:
        if ctx.get("stage") == want:
            ctx["stage"] = new
            return True
        return False
    finally:
        if _lk is not None:
            _lk.release()


def _recv_pairing_tlv_until(conn, deadline, stop_event, label="tin"):
    """Nhan 1 TLV pairingData, cho toi `deadline` (epoch) hoac khi
    `stop_event` duoc set (ket noi khac da xu ly xong buoc do). Doc
    theo lan 5 giay: het 5 giay ma chua co tin thi kiem tra event/
    deadline roi doc tiep — khong bao gio cho 1 lan dai. Tra TLV bytes,
    hoac None neu stop_event duoc set truoc khi tin toi. _PeerClosed /
    SignBootError (tin sai dang) van nem ra nhu cu."""
    while True:
        if stop_event is not None and stop_event.is_set():
            return None
        _left = deadline - time.time()
        if _left <= 0:
            raise _MsgTimeout(
                "Het thoi gian cho %s (toi %s) — may khong gui tin nay"
                % (label, time.strftime("%H:%M:%S", time.localtime(deadline))))
        try:
            return _recv_pairing_tlv(conn, min(5.0, _left))
        except _MsgTimeout:
            continue


def _continue_from_m3(conn, ctx, m3_tlv, conn_no, stats=None):
    """Xu ly M3 da nhan (tren BAT KY ket noi nao): kiem tra proof,
    gui M4, doi M5, gui M6, luu pairing. Tra pairing dict neu xong,
    None neu loi (da gui M4 loi / ghi log, khong dong ca luong).
    ctx phai co salt/v/b/B/pin (da co tu M2) — doc 1 lan duoi lock."""
    _lk = ctx.get("lock")
    if _lk is not None:
        _lk.acquire()
    try:
        salt, v, b, B = ctx["salt"], ctx["v"], ctx["b"], ctx["B"]
        pin = ctx["pin"]
    finally:
        if _lk is not None:
            _lk.release()
    if salt is None or B is None or not pin:
        raise SignBootError("Pair-Setup M3: chua co salt/B/PIN tu M2 — "
                            "khong the kiem tra proof (may gui M3 truoc M2?)")
    m3 = m3_tlv if isinstance(m3_tlv, dict) else tlv_decode(m3_tlv)
    _expect_state(m3, 0x03, "M3")
    if TLV_PUBLIC_KEY not in m3 or TLV_PROOF not in m3:
        raise SignBootError("Pair-Setup M3: thieu PublicKey A hoac Proof "
                            "(khoa TLV: %s)" % sorted(m3.keys()))
    A = int.from_bytes(m3[TLV_PUBLIC_KEY], "big")
    proof_client = m3[TLV_PROOF]
    # v11.0 — M3 chi kiem tra DANG DUY NHAT (siboot-single): dinh danh
    # LUON "Pair-Setup", u pad, K toi thieu, M toi thieu, H(g) 1 byte.
    # Bien the nao khop thi dung session_key cua no di tiep (M4/M5/M6).
    session_key, m_server, _variant, _tried = _srp_verify_m3(
        b, A, B, salt, pin, v, proof_client,
        username=ctx.get("username", USERNAME))
    if session_key is None:
        # v9.5: proof sai KHONG dong im lang nua (may chi thay ket noi
        # chet -> bao "Connection was invalidated"). Gui M4 dang loi
        # (State=4 + TLV_ERROR 0x02) dung khung long nhu M4 thuong, ghi
        # 1 dong ly do (so byte A/proof + 4 byte dau cua proof nhan duoc
        # + 4 byte dau cua dang duy nhat da thu — de phan biet "PIN sai"
        # voi "toan hoc SRP lech"), danh dau pin_wrong, dua stage ve
        # awaiting_m1 — user bam Pair lai thi M1 ke cap PIN MOI, thu
        # lai khong can chay lai tool. Proof la hash, khong phai PIN —
        # ghi 4 byte dau khong lo mat khau.
        warn("Pair-Setup M3: proof cua may khong khop DANG DUY NHAT "
             "SRP (siboot-single; dinh danh %r, k=%s; A %d byte, proof "
             "nhan %d byte %s...) — PIN nhap sai hoac may dung dang ma "
             "hoa thu %d chua biet; da thu: %s; "
             "gui M4 loi, cho M1 moi cap PIN moi"
             % (ctx.get("username", USERNAME), ctx.get("k_form", "g384"),
                len(m3[TLV_PUBLIC_KEY]), len(proof_client),
                proof_client[:4].hex(),
                ctx.get("srp_combo_no", 0) + 1,
                ", ".join("%s:%s" % (n, p) for n, p in _tried)))
        try:
            _send_pairing_tlv(conn, tlv_encode(
                [(TLV_STATE, b"\x04"), (TLV_ERROR, b"\x02")]))
        except _PeerClosed:
            pass
        if _lk is not None:
            _lk.acquire()
        try:
            ctx["pin_wrong"] = True
            ctx["m3_error"] = "proof M3 khong khop"
            ctx["stage"] = "awaiting_m1"
            ctx["m3_event"].set()
        finally:
            if _lk is not None:
                _lk.release()
        # v9.7 — CHI DOI TO HOP SAU 2 LAN M3 THAT BAI LIEN TIEP voi cung
        # to hop. Ly do: host khong phan biet duoc "nhap sai PIN" voi
        # "to hop SRP sai" — ca 2 deu cho proof khong khop. Neu doi to
        # hop ngay sau 1 lan that bai thi lan nhap DUNG ke (PIN moi)
        # cung that bai (B o M2 da tinh bang to hop moi, may van tinh
        # bang to hop cu) va user phai Pair toi 5 lan moi quay lai to
        # hop dung — dung loi test (9) da bat duoc. That bai 1 lan thi
        # giu nguyen to hop (co the do nhap sai PIN); that bai 2 lan
        # lien tiep voi 2 PIN khac nhau thi moi doi to hop. v11.0: chi
        # co 2 to hop, het danh sach thi quay lai ("Pair-Setup", k=g384).
        _fails = ctx.get("m3_fails", 0) + 1
        ctx["m3_fails"] = _fails
        # v10.0 — ghi TONG so lan M3 that bai + to hop dang dung vao
        # ctx + pairing.log + trang web, de lan sau doc log la thay
        # vong xoay to hop co toi dung to hop khong (yeu cau 21:58c).
        _total = ctx.get("m3_total", 0) + 1
        ctx["m3_total"] = _total
        _combo_label = ("to hop #%d: %r + k=%s"
                        % (ctx.get("srp_combo_no", 0) + 1,
                           ctx.get("username", USERNAME),
                           ctx.get("k_form", "g384")))
        ctx.setdefault("m3_combo_history", []).append((_total, _combo_label))
        log("Pair-Setup M3: that bai #%d TONG CONG trong lan chay nay "
            "(lien tiep #%d voi %s) — lich su: %s"
            % (_total, _fails, _combo_label,
               "; ".join("#%d %s" % h for h in ctx["m3_combo_history"])))
        try:
            from sb_webui import STATE as _WS
            _WS.set_m3_status(_total, _combo_label)
        except Exception:
            pass
        if _fails >= 2:
            ctx["m3_fails"] = 0
            _nxt_user, _nxt_k = _advance_srp_combo(ctx)
            log("Pair-Setup M3: that bai lan 2 lien tiep voi to hop nay "
                "— lan Pair toi se thu dinh danh %r + k=%s (to hop SRP "
                "#%d) — bam 'Pair with signboot' lan nua"
                % (_nxt_user, _nxt_k, ctx.get("srp_combo_no", 0) + 1))
        else:
            log("Pair-Setup M3: that bai lan 1 voi to hop nay (dinh danh "
                "%r, k=%s) — co the do nhap sai PIN, GIU NGUYEN to hop "
                "cho lan Pair ke (nhap dung PIN moi la qua)"
                % (ctx.get("username", USERNAME), ctx.get("k_form", "g384")))
        if stats is not None:
            stats["last_error"] = "M3 proof sai — da gui M4 loi, cho M1 moi"
        return None
    ok("SRP M3 dung — PIN dung (bien the SRP khop: %s; A %d byte, "
       "proof %d byte)" % (_variant, len(m3[TLV_PUBLIC_KEY]),
                           len(proof_client)))
    if _lk is not None:
        _lk.acquire()
    try:
        ctx["session_key"] = session_key
        ctx["m_server"] = m_server
        ctx["A"] = A
    finally:
        if _lk is not None:
            _lk.release()
    # M4: State=4, Proof cua host — gui ngay tren CHINH ket noi M3 toi.
    if stats is not None:
        stats["last_step"] = "M4 (gui Proof cua host)"
    _send_pairing_tlv(conn, tlv_encode(
        [(TLV_STATE, b"\x04"), (TLV_PROOF, m_server)]))
    ok("Pair-Setup M4 da gui tren ket noi #%d — may se gui M5"
       % conn_no)
    if _lk is not None:
        _lk.acquire()
    try:
        ctx["stage"] = "awaiting_m5"
    finally:
        if _lk is not None:
            _lk.release()
    # M5: cho tren ket noi nay 60 giay; ket noi khac co the nhan M5
    # thay (m5_event) — luc do thoat im lang, khong bao loi.
    m5_tlv = _recv_pairing_tlv_until(
        conn, time.time() + 60, ctx.get("m5_event"), "M5")
    if m5_tlv is None:
        log("Pair-Setup M5: ket noi khac da nhan M5 thay ket noi #%d — "
            "rut lui" % conn_no)
        return ctx.get("pairing")
    return _continue_from_m5(conn, ctx, m5_tlv, conn_no, stats)


def _continue_from_m5(conn, ctx, m5_tlv, conn_no, stats=None):
    """Xu ly M5 da nhan (tren BAT KY ket noi nao): giai ma ChaCha, gui
    M6, luu pairing. Tra pairing dict neu xong."""
    _lk = ctx.get("lock")
    if _lk is not None:
        _lk.acquire()
    try:
        session_key = ctx["session_key"]
        identifier = ctx["identifier"]
        alt_irk = ctx["alt_irk"]
        host_seed = ctx["host_seed"]
        host_pub = ctx["host_pub"]
        A = ctx["A"]
    finally:
        if _lk is not None:
            _lk.release()
    if session_key is None or A is None:
        raise SignBootError("Pair-Setup M5: chua co session_key/A tu M3 — "
                            "khong the giai ma (may gui M5 truoc M3?)")
    m5 = m5_tlv if isinstance(m5_tlv, dict) else tlv_decode(m5_tlv)
    _expect_state(m5, 0x05, "M5")
    if TLV_ENCRYPTED_DATA not in m5:
        raise SignBootError("Pair-Setup M5: thieu EncryptedData")
    enc_key = _setup_cipher_key(session_key)
    plain5 = chacha20_poly1305_decrypt(enc_key, _pad_nonce("PS-Msg05"),
                                       m5[TLV_ENCRYPTED_DATA])
    tlv5 = tlv_decode(plain5)
    dev_ident = tlv5.get(TLV_IDENTIFIER, b"").decode(errors="replace")
    dev_pub = tlv5.get(TLV_PUBLIC_KEY)
    dev_sig = tlv5.get(TLV_SIGNATURE)
    dev_info = _parse_device_info_opack(tlv5.get(TLV_INFO, b""))
    dev_alt_irk = dev_info.get("altIRK")
    if not dev_pub or not dev_sig:
        raise SignBootError("Pair-Setup M5: thieu khoa cong khai / chu ky cua may")
    material = dev_pub + dev_ident.encode() + A.to_bytes(384, "big")
    # v10.0 — HOI QUY v9.8 (day la loi HOI QUY chinh, xem README):
    # v9.7 tro ve truoc chi dung 1 material (A-384) va may that KHONG
    # ky dang do (log that 20:53:30: "Chu ky M5 cua may KHONG khop
    # material gia dinh") NHUNG van tiep tuc luu file — va chinh lan
    # do ghep NOI THANH CONG (Settings hien SignBoot da ghep noi).
    # Ly do no van dung: M3 da khop nghia la session key K DUNG
    # (M3 la proof tren K — K sai thi khong bien the SRP nao khop);
    # chu ky M5 chi sai khi MATERIAL GIA DINH cua host sai, khong
    # phai K sai. v9.8 doi thanh "thu 3 material, khong khop thi
    # DUNG CA LUONG + khong luu file" — may that dung dang thu 4
    # chua biet nen MOI LAN nhap dung PIN deu chet o M5, ghep 2 lan
    # la tool dung han, quang ba tat, muc Pair chi xoay (IMG_6139 +
    # xac nhan 21:58). v10.0 quay ve cach v9.7: thu ca 3 material,
    # khop thi ghi ro dang nao; KHONG khop thi CHI CANH BAO + ghi
    # lai cac truong tho (de tim dang thu 4 sau) + TIEP TUC gui M6
    # va luu file — Pair-Verify sau moi la bai test that file co
    # dung khong.
    _m5_candidates = [
        ("dev_pub||ident||dev_pub (HAP)",
         dev_pub + dev_ident.encode() + dev_pub),
        ("dev_pub||ident||host_pub (Pair-Verify)",
         dev_pub + dev_ident.encode() + host_pub),
        ("dev_pub||ident||A-384 (cu)",
         dev_pub + dev_ident.encode() + A.to_bytes(384, "big")),
    ]
    _m5_matched = None
    for _name, _mat in _m5_candidates:
        if ed25519_verify(dev_pub, _mat, dev_sig):
            _m5_matched = _name
            break
    if _m5_matched is not None:
        ok("Chu ky M5 cua may dung (%s) — may: %s" % (_m5_matched, dev_ident))
    else:
        # v10.0: KHONG dung luong, KHONG set_error (khong phai loi
        # chet) — chi warn + ghi truong tho de tim material thu 4.
        warn("Chu ky M5 cua may KHONG khop BAT KY material nao trong 3 "
             "dang da thu (dev_pub||ident||dev_pub, dev_pub||ident||"
             "host_pub, dev_pub||ident||A-384) — VAN TIEP TUC nhu v9.7 "
             "(M3 da khop nen khoa phien dung; co the may ky dang thu 4 "
             "chua biet). Se biet file co dung khong o Pair-Verify sau.")
        warn("M5 KHONG khop — dev_pub=%s... dev_ident=%s host_pub=%s... A(384B)=%s... (len %d) — xem du trong file pairing.log"
             % (dev_pub.hex()[:8], dev_ident, host_pub.hex()[:8],
                A.to_bytes(384, "big")[:8].hex(), 384))
    # M6: State=6, EncryptedData: Identifier + PublicKey host +
    # Signature (ky tren accessory_x || identifier || host_ltpk) + Info.
    if stats is not None:
        stats["last_step"] = "M6 (gui Identifier + PublicKey host + Signature)"
    acc_x = _accessory_x(session_key)
    material_h = acc_x + identifier.encode() + host_pub
    sig_h = ed25519_sign(host_seed, material_h)
    m6_plain = tlv_encode([(TLV_IDENTIFIER, identifier),
                           (TLV_PUBLIC_KEY, host_pub),
                           (TLV_SIGNATURE, sig_h),
                           (TLV_INFO, _host_info_opack(
                               alt_irk, identifier, HOST_NAME, HOST_MODEL))])
    m6_enc = chacha20_poly1305_encrypt(enc_key, _pad_nonce("PS-Msg06"), m6_plain)
    _send_pairing_tlv(conn, tlv_encode(
        [(TLV_STATE, b"\x06"), (TLV_ENCRYPTED_DATA, m6_enc)]))
    pairing = {"identifier": identifier,
               "device_identifier": dev_ident,
               "device_ed_public_b64": base64.b64encode(dev_pub).decode(),
               "device_alt_irk_b64": (base64.b64encode(dev_alt_irk).decode()
                                      if isinstance(dev_alt_irk, (bytes, bytearray)) else None),
               "ed_private_seed_b64": base64.b64encode(host_seed).decode(),
               "ed_public_b64": base64.b64encode(host_pub).decode(),
               "ed_private_pem_b64": None,
               "alt_irk_b64": base64.b64encode(alt_irk).decode(),
               "psk_b64": None, "shared_secret_b64": None,
               "source": "signboot-pair-setup-host-v9.6"}
    if _lk is not None:
        _lk.acquire()
    try:
        ctx["pairing"] = pairing
        ctx["stage"] = "done"
        ctx["done_event"].set()
    finally:
        if _lk is not None:
            _lk.release()
    ok("Pair-Setup xong tren ket noi #%d — file ghep noi se luu vao rppairing.json (100%% do signboot tao, mode 0600)"
       % conn_no)
    if stats is not None:
        stats["last_step"] = "xong"
    return pairing


def _try_session(conn, addr, ctx, stats=None, msg_timeout=MSG_TIMEOUT,
                 save=True, conn_no=0):
    """1 phien Pair-Setup tren 1 ket noi: handshake -> M1 -> M2 -> M3
    -> M4 -> M5 -> M6 (BariStore). Tra dict pairing neu xong, "probe"
    neu ket noi tham do (0 byte), "pair-verify" neu may hoi pair-verify,
    "closed-after-handshake" neu may dong sau handshake (user dang nhap
    passcode, se noi lai), None neu loi. Khong bao gio nem loi ra ngoai
    — lop cho ket noi phai song de don ket noi tiep theo."""
    pin = ctx["pin"]
    identifier = ctx["identifier"]
    alt_irk = ctx["alt_irk"]
    host_seed = ctx["host_seed"]
    host_pub = ctx["host_pub"]
    salt, v, b, B = ctx["salt"], ctx["v"], ctx["b"], ctx["B"]
    _lk = ctx.get("lock")
    _t_hs_sent = None
    _conn_no = conn_no or (stats.get("connections") if stats else 0) or 1
    _SEQ_COUNTERS.pop(id(conn), None)
    _CONN_NO[id(conn)] = _conn_no
    _packet_log_text(_conn_no, "mo ket noi tu %s:%d" % (addr[0], addr[1]))
    log("Pair-Setup [ket noi #%d]: bat dau phien voi %s:%d"
        % (_conn_no, addr[0], addr[1]))
    got_any = False

    def _mark(step):
        if stats is not None:
            stats["last_step"] = step

    try:
        # Frame dau: handshake, hoac M1 thang (may noi lai ket noi moi
        # sau khi nhap passcode ma khong handshake lai — chi chap nhan
        # khi DA CO handshake truoc do trong lan chay nay).
        _mark("handshake")
        _m1_early = None
        _first_env = _recv_envelope(
            conn, min(msg_timeout, FIRST_FRAME_TIMEOUT), quiet=True)
        try:
            _first = _first_env["message"]["plain"]["_0"]
        except Exception:
            _first = None
        try:
            _first["request"]["_0"]["handshake"]["_0"]
            _is_hs = True
        except Exception:
            _is_hs = False
        if _is_hs:
            _req_id, _t_hs_sent = _handshake_from(
                _first, _first_env, conn,
                (identifier, HOST_NAME, HOST_MODEL, ""), stats=stats)
            got_any = True
            if _lk is not None:
                _lk.acquire()
            try:
                if ctx.get("hs_conn_no") is None:
                    ctx["hs_conn_no"] = _conn_no
                    ctx["hs_time"] = _t_hs_sent
            finally:
                if _lk is not None:
                    _lk.release()
        else:
            # v9.5: frame dau khong phai handshake — co the la M1/M3/M5
            # THANG tren ket noi moi (may dong ket noi cu roi mo ket noi
            # moi giua chung, khong handshake lai). Giai TLV 1 lan roi
            # di theo State: 1 = M1 (chi khi da handshake), 3 = M3 (chi
            # khi dang doi M3 sau M2), 5 = M5 (chi khi dang doi M5 sau
            # M4). Moi buoc duoc CHIEM nguyen tu (claim stage) — 2 ket
            # noi cung gui M3 thi chi 1 duoc xu ly.
            _early_raw = None
            _early_tlv = None
            try:
                _early_raw = _pairing_tlv_from_envelope(_first_env)
                _early_tlv = tlv_decode(_early_raw or b"")
            except Exception:
                _early_tlv = None
            _early_state = (_early_tlv.get(TLV_STATE)
                            if isinstance(_early_tlv, dict) else None)
            if (_early_tlv is not None and _early_state == b"\x01"
                    and _early_tlv.get(TLV_METHOD, b"\x00") == b"\x00"
                    and ctx.get("hs_conn_no") is not None):
                _m1_early = _early_tlv
                _t_hs_sent = ctx.get("hs_time")
                got_any = True
                ok("Pair-Setup [ket noi #%d]: may gui M1 THANG ma khong "
                   "handshake lai (handshake o ket noi #%s)"
                   % (_conn_no, ctx.get("hs_conn_no")))
            elif (_early_tlv is not None and _early_state == b"\x03"
                    and _claim_stage(ctx, "awaiting_m3", "m3_claimed")):
                # M3 tren ket noi MOI — may dong ket noi gui M2 roi mo
                # ket noi moi gui M3 (dung mau may that: dong ket noi
                # cu giua chung). Xu ly ngay tren ket noi nay, gui M4
                # tren chinh no (seq rieng dem tu 0).
                got_any = True
                ok("Pair-Setup [ket noi #%d]: may gui M3 THANG tren ket "
                   "noi moi (M2 o ket noi truoc) — xu ly ngay tren ket "
                   "noi nay" % _conn_no)
                _res = _continue_from_m3(conn, ctx, _early_raw, _conn_no, stats)
                if isinstance(_res, dict) and save:
                    save_rppairing_file(_res)
                return _res
            elif (_early_tlv is not None and _early_state == b"\x05"
                    and _claim_stage(ctx, "awaiting_m5", "m5_claimed")):
                got_any = True
                ok("Pair-Setup [ket noi #%d]: may gui M5 THANG tren ket "
                   "noi moi — xu ly ngay tren ket noi nay" % _conn_no)
                ctx["m5_event"].set()  # danh thuc luong doi M5 o ket noi gui M4
                _res = _continue_from_m5(conn, ctx, _early_raw, _conn_no, stats)
                if isinstance(_res, dict) and save:
                    save_rppairing_file(_res)
                return _res
            else:
                raise SignBootError(
                    "Pair-Setup handshake: may khong gui handshake "
                    "request dung dang: %s" % str(_first_env)[:300])
        # M1: Method=0, State=1. Cho toi 120 giay — user nhap mat khau
        # may (passcode) sau khi bam Pair truoc khi may gui M1.
        _mark("M1 (doi may gui Method=0, State=1)")
        if _m1_early is not None:
            m1 = _m1_early
        else:
            m1 = tlv_decode(_recv_pairing_tlv(conn, max(msg_timeout, M1_TIMEOUT)))
        _expect_state(m1, 0x01, "M1")
        ok("Pair-Setup M1 nhan duoc [ket noi #%d] (Method=%s, State=1)"
           % (_conn_no, m1.get(TLV_METHOD, b"?").hex()))
        # M2: cap PIN o M1, tao salt/B moi, gui State=2 + Salt + B.
        # Tao salt/B + cap nhat ctx la 1 khoi nguyen tu duoi lock (2 M1
        # cung luc tren 2 ket noi khong duoc cap 2 PIN hay ghi de salt/B
        # cua nhau). Neu tao/gui loi thi thu lai 1 lan voi salt/B moi
        # (cung PIN) — M1 hop le LUON phai co 1 lan gui M2.
        # v9.5: M1 LAP LAI trong luc dang doi M3 (may gui lai M1 thay
        # vi M3) thi GUI LAI M2 CU (cung salt/B/PIN) — khong tao SRP
        # moi lam hong M2 may da nhan.
        _mark("M2 (gui Salt + PublicKey B)")
        _m2_sent = False
        _m2_err = None
        for _m2_try in (1, 2):
            try:
                if _lk is not None:
                    _lk.acquire()
                try:
                    if ctx.get("stage") == "awaiting_m3" and ctx.get("salt") is not None and ctx.get("B") is not None:
                        # M1 lap lai trong luc doi M3 — dung lai SRP cu.
                        pin = ctx["pin"]
                        salt, v, b, B = ctx["salt"], ctx["v"], ctx["b"], ctx["B"]
                        log("Pair-Setup M1 lap lai trong luc doi M3 — gui lai M2 CU (cung salt/B/PIN %s)" % pin)
                    else:
                        pin = _issue_pin_at_m1(ctx)
                        # v11.0 — M2 dung dinh danh + dang k cua TO HOP
                        # dang thu (ctx["username"]/ctx["k_form"]):
                        # mac dinh ("Pair-Setup", k=g384) — dang duy
                        # nhat chinh theo siboot; sau 2 lan M3 that bai
                        # lien tiep thi doi sang ("Pair-Setup", k=g1)
                        # o lan M1 ke (xem _advance_srp_combo).
                        salt, v, b, B = _srp_server_start(
                            pin, ctx.get("username", USERNAME),
                            ctx.get("k_form", "g384"))[:4]
                        ctx.update({"salt": salt, "v": v, "b": b, "B": B})
                finally:
                    if _lk is not None:
                        _lk.release()
                _m2_tlv = tlv_encode(
                    [(TLV_STATE, b"\x02"), (TLV_SALT, salt),
                     (TLV_PUBLIC_KEY, B.to_bytes(384, "big"))])
                _send_pairing_tlv(conn, _m2_tlv)
                _m2_sent = True
                break
            except _PeerClosed:
                raise
            except Exception as _e:
                _m2_err = _e
                warn("Pair-Setup M2: lan thu %d that bai (%r) — thu lai "
                     "1 lan voi salt/B moi (cung PIN)" % (_m2_try, _e))
        if not _m2_sent:
            raise SignBootError("Pair-Setup M2: khong gui duoc M2 sau 2 lan "
                                "thu: %r" % (_m2_err,))
        if _lk is not None:
            _lk.acquire()
        try:
            ctx["stage"] = "awaiting_m3"
            ctx["m3_event"].clear()
        finally:
            if _lk is not None:
                _lk.release()
        ok("Pair-Setup M2 da gui (Salt %d byte, B %d byte) — may se hien "
           "o nhap ma PIN 6 so" % (len(salt), 384))
        # M3: State=3, PublicKey A + Proof. Cho tron 120 giay ke tu M2
        # — user can thoi gian doc PIN tren PiP/web roi nhap vao may.
        # v9.5: BO gui lai M2 sau 5 giay (v9.4) — lan gui lai nay chay o
        # gan moi lan test that (user luon nhap PIN cham hon 5 giay),
        # an 1 so sequence (M4 sau do thanh seq 3 thay vi 2) va dua may
        # vao trang thai sai (may doi M3 thi nhan them 1 M2).
        # M3 co the toi tren ket noi KHAC (may dong ket noi nay roi mo
        # ket noi moi gui M3 — dung mau may that): luong nay cho bang
        # _recv_pairing_tlv_until, neu m3_event duoc set (ket noi khac
        # da xu ly M3) thi rut lui im lang; neu ket noi nay chet thi
        # tra "closed-after-m2" (khong phai loi — van cho M3 tren ket
        # noi moi, xem _wait_for_session).
        _mark("M3 (doi may gui PublicKey A + Proof — sau khi user nhap PIN)")
        _m3_deadline = time.time() + max(msg_timeout, 120)
        try:
            m3_tlv = _recv_pairing_tlv_until(
                conn, _m3_deadline, ctx.get("m3_event"), "M3")
        except _PeerClosed:
            if ctx.get("stage") in ("awaiting_m3", "m3_claimed"):
                warn("Pair-Setup [ket noi #%d]: may dong ket noi SAU M2 "
                     "(dang doi M3) — may co the gui M3 tren ket noi "
                     "moi, van cho tiep" % _conn_no)
                if stats is not None:
                    stats["last_error"] = "dong sau M2 (cho M3 tren ket noi moi?)"
                return "closed-after-m2"
            raise
        if m3_tlv is None:
            # Ket noi khac da xu ly M3 (m3_event set) — rut lui.
            if isinstance(ctx.get("pairing"), dict):
                return ctx["pairing"]
            if ctx.get("stage") == "awaiting_m1":
                # M3 sai proof tren ket noi khac — da gui M4 loi, dang
                # cho M1 moi cap PIN moi. Ket noi nay het viec.
                log("Pair-Setup M3: ket noi khac bao proof sai, da gui M4 loi — cho M1 moi")
                return None
            log("Pair-Setup M3: ket noi khac da xu ly M3 thay ket noi #%d — rut lui"
                % _conn_no)
            return "m3-elsewhere"
        if not _claim_stage(ctx, "awaiting_m3", "m3_claimed"):
            if isinstance(ctx.get("pairing"), dict):
                return ctx["pairing"]
            log("Pair-Setup M3: ket noi khac da chiem M3 truoc ket noi #%d — rut lui"
                % _conn_no)
            return "m3-elsewhere"
        _res = _continue_from_m3(conn, ctx, m3_tlv, _conn_no, stats)
        if isinstance(_res, dict) and save:
            save_rppairing_file(_res)
            ok("Pair-Setup xong — file ghep noi da luu vao rppairing.json (100% do signboot tao, mode 0600)")
        elif isinstance(_res, dict):
            ok("Pair-Setup xong (test: khong ghi file)")
        _mark("xong")
        return _res
    except _PairVerifyAsked as e:
        warn("Pair-Setup: may hoi pair-verify (%s) — dung luong, hay "
             "chay lai de tao identity + ten host moi" % e)
        if stats is not None:
            stats["last_error"] = str(e)[:200]
        return "pair-verify"
    except (_PeerClosed, _MsgTimeout, SignBootError) as e:
        # Ket noi tham do: may dong khi chua gui byte nao (0/11 byte o
        # header dau) — khong phai lan ghep noi that, PIN/SRP khong doi.
        if isinstance(e, _PeerClosed) and "0/11 byte" in str(e) and not got_any:
            if stats is not None:
                stats["probes"] = stats.get("probes", 0) + 1
                stats["last_step"] = "cho ket noi"
            log("Pair-Setup: ket noi THAM DO tu %s:%d — may noi roi dong ngay khong gui gi (0 byte), khong phai lan ghep noi that"
                % (addr[0], addr[1]))
            return "probe"
        # Dong SAU handshake: user dang nhap passcode, may se noi lai
        # bang ket noi moi — khong phai loi, PIN/SRP khong doi.
        if isinstance(e, _PeerClosed) and got_any:
            _elapsed = (time.time() - _t_hs_sent) if _t_hs_sent else -1.0
            warn("Pair-Setup [ket noi #%d]: may dong SAU handshake (%.1f giay sau phan hoi) — user dang nhap mat khau may, se noi lai bang ket noi moi"
                 % (_conn_no, _elapsed))
            if stats is not None:
                stats["last_error"] = "dong sau handshake %.1fs (cho passcode?)" % _elapsed
            return "closed-after-handshake"
        warn("Pair-Setup voi %s:%d LOI o buoc [%s]: %s — dong ket noi nay, "
             "van cho may noi lai (bam 'Pair with signboot' lan nua neu can)"
             % (addr[0], addr[1],
                stats.get("last_step") if stats else "?", e))
        if stats is not None:
            stats["last_error"] = str(e)[:200]
        return None
    except Exception as e:
        warn("Pair-Setup voi %s:%d LOI khong ngo toi o buoc [%s]: %r — "
             "dong ket noi nay, van cho may noi lai"
             % (addr[0], addr[1],
                stats.get("last_step") if stats else "?", e))
        if stats is not None:
            stats["last_error"] = repr(e)[:200]
        return None
    finally:
        # sequenceNumber PHAI dem lai tu 0 o moi ket noi moi — xoa bo dem
        # cua ket noi nay de id socket co tai dung o ket noi sau cung dem lai tu 0.
        _packet_log_text(_conn_no, "dong ket noi voi %s:%d"
                         % (addr[0], addr[1]))
        _CONN_NO.pop(id(conn), None)
        _SEQ_COUNTERS.pop(id(conn), None)
        _ACCEPT_TIME.pop(id(conn), None)
        _LAST_RAW.pop(id(conn), None)
        _LAST_HDR_DT.pop(id(conn), None)
        try:
            conn.close()
        except Exception:
            pass

def _recreate_listener_socket(old_srv, preferred_port):
    """Tao lai socket listener Pair-Setup sau khi a-Shell bi tam dung
    (suspend) lam socket cu chet. Giu NGUYEN cong cu neu con trong
    (preferred_port), khong thi chon cong ngau nhien 49200-61199.
    Tra (socket_moi, cong). Socket cu duoc shutdown truoc khi dong
    (shutdown lam accept() dang cho o thread khac bao loi ngay thay vi
    treo mai). Ket noi da thiet lap truoc do KHONG bi anh huong — chi
    socket NGHE (listening) duoc tao lai."""
    if old_srv is not None:
        try:
            old_srv.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass
        try:
            old_srv.close()
        except Exception:
            pass
    _tried = [preferred_port] + [random.randint(49200, 61199)
                                 for _ in range(9)]
    for _cand in _tried:
        try:
            _ns = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            _ns.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            _ns.bind(("0.0.0.0", _cand))
            _ns.listen(LISTEN_BACKLOG)
            _ns.settimeout(0.05)
            log("Pair-Setup: da tao lai listener o cong %d (cong cu %s)"
                % (_cand, preferred_port))
            return _ns, _cand
        except OSError:
            try:
                _ns.close()
            except Exception:
                pass
            continue
    raise SignBootError("Khong tao lai duoc listener Pair-Setup sau khi "
                        "a-Shell bi tam dung (cong %s + 9 cong ngau nhien "
                        "deu ban)" % (preferred_port,))


def _wait_for_session(srv, ctx, deadline, adv=None, keepalive=None,
                      msg_timeout=MSG_TIMEOUT, stats=None, save=True,
                      port=LISTEN_PORT, recreate_listener=None,
                      listener_flag=None):
    """Vong cho ket noi (v8.7, D1): MOI ket noi chay tren 1 thread rieng
    (BariStore muc 5: "A connection is handled on a thread of its own")
    — ket noi chet/im lang khong chan ket noi that ke tiep dang cho
    trong backlog nua. Listener van mo cho toi khi 1 thread tra ve
    pairing dict, hoac 1 thread bao "pair-verify" (dung ca luong), hoac
    het deadline.
    v11.0 — KHOI PHUC SAU KHI NGU (theo siboot): neu watchdog phat hien
    a-Shell bi tam dung (gap > 3.5 giay) thi dat listener_flag["recreate"]
    = True; vong nay kiem tra co moi 0.05 giay (cung nhip accept poll)
    va tu tao lai listener bang recreate_listener() — GIU NGUYEN cong
    neu con trong. Neu accept() tu bao OSError (socket chet) thi cung
    tao lai ngay. Ket noi da thiet lap khong bi anh huong."""
    if stats is None:
        stats = {"connections": 0, "last_step": "cho ket noi",
                 "last_error": "", "probes": 0}
    stats.setdefault("probes", 0)
    wait_started = time.time()
    next_status = wait_started + 30.0
    done = threading.Event()
    holder = {"pairing": None}
    # v8.5: accept poll ngan 0.5s (truoc 5s) — ket noi toi la doc ngay,
    # khong de may cho lau; ghi thoi gian accept de thay a-Shell co bi tre.
    # v9.2: 0.5s -> 0.05s — ket noi #2 (sau passcode) duoc accept gan nhu
    # ngay lap tuc, khong cho nua vong poll.
    srv.settimeout(0.05)

    def _worker(conn, addr, conn_no):
        try:
            res = _try_session(conn, addr, ctx, stats=stats,
                               msg_timeout=msg_timeout, save=save,
                               conn_no=conn_no)
        except Exception as e:
            res = None
            warn("Pair-Setup thread %s:%d loi khong ngo: %r"
                 % (addr[0], addr[1], e))
        if isinstance(res, dict):
            holder["pairing"] = res
            done.set()
        elif res == "pair-verify":
            holder["pairing"] = "pair-verify"
            done.set()
        elif res == "probe":
            # v8.5: ket noi tham do — khong phai lan thu loi, cho tiep.
            log("Van dang cho ket noi ghep noi that (con %.0f giay) — ket noi tham do vua roi khong tinh la lan thu loi."
                % max(0.0, deadline - time.time()))
        elif res == "closed-after-m2":
            # v9.5: may dong ket noi SAU M2 (dang doi M3) — may co the
            # gui M3 tren ket noi moi. Khong phai loi, cho tiep; quang
            # ba gap de muc Pair luon tuoi cho lan noi lai.
            if adv is not None:
                try:
                    adv.burst(3)
                except Exception:
                    pass
            log("Van dang cho M3 tren ket noi moi (con %.0f giay) — ket noi vua roi dong sau M2, KHONG phai loi. Neu may khong noi lai trong 1-2 phut, hay tat trang Che do nha phat trien roi mo lai, bam 'Pair with signboot' lan nua."
                % max(0.0, deadline - time.time()))
        elif res == "m3-elsewhere":
            # v9.5: M3 da duoc ket noi khac xu ly — ket noi nay het viec.
            log("M3 da duoc xu ly tren ket noi khac (con %.0f giay) — van dang cho ket qua ghep noi."
                % max(0.0, deadline - time.time()))
        elif res == "closed-after-handshake":
            # v9.0: may dong SAU handshake — dung mau user dang nhap
            # passcode, may se noi lai sau khi nhap xong. Quang ba gap
            # (burst) de muc "Pair with signboot" luon tuoi cho lan noi
            # lai, PIN/SRP khong doi, cho tiep.
            if adv is not None:
                try:
                    adv.burst(3)
                except Exception:
                    pass
            log("Van dang cho may noi lai sau khi nhap mat khau xong (con %.0f giay) — ket noi vua roi dong sau handshake, KHONG phai loi. Neu may khong noi lai trong 1-2 phut, hay tat trang Che do nha phat trien roi mo lai, bam 'Pair with signboot' lan nua."
                % max(0.0, deadline - time.time()))
        else:
            # Ket noi loi — KHONG dung quang ba, KHONG dung keepalive, cho tiep.
            log("Van dang cho ket noi tiep theo (con %.0f giay) — neu may van "
                "xoay o Cai dat, hay tat trang Che do nha phat trien roi mo "
                "lai, bam 'Pair with signboot' lan nua."
                % max(0.0, deadline - time.time()))

    while not done.is_set():
        # v11.0 — watchdog vua phat hien a-Shell bi tam dung: tao lai
        # listener NGAY tren chinh thread nay (an toan — khong dong
        # socket tu thread khac trong luc accept() dang cho).
        if listener_flag is not None and listener_flag.get("recreate"):
            listener_flag["recreate"] = False
            if recreate_listener is not None:
                try:
                    _ns = recreate_listener()
                    if _ns is not None:
                        srv = _ns
                        log("Pair-Setup: da tao lai listener sau khi a-Shell "
                            "bi tam dung (co watchdog) — tiep tuc cho ket noi")
                except Exception as _re:
                    warn("Pair-Setup: tao lai listener sau khi tam dung loi: %s" % _re)
        _t0 = time.time()
        try:
            conn, addr = srv.accept()
        except socket.timeout:
            if time.time() >= deadline:
                raise SignBootError(
                    "Het %d giay cho iPhone ket noi toi listener port %d "
                    "(da thay %d ket noi, trong do tham do 0 byte: %d, buoc xa nhat: %s, loi gan nhat: %s)"
                    % (TOTAL_TIMEOUT, port, stats["connections"],
                       stats.get("probes", 0),
                       stats.get("last_step"), stats.get("last_error") or "khong co"))
            if time.time() >= next_status:
                # v8.9: dong trang thai 30 giay hien luon cac so chan doan
                # quyet dinh (de anh chup lan toi la biet ngay): thoi gian
                # xu ly handshake (ms), attemptPairVerify, gap watchdog
                # lon nhat (tam dung a-Shell) — khong can mo log tren nua.
                _gap = -1.0
                try:
                    _gap = float(getattr(keepalive, "max_gap", -1.0))
                except Exception:
                    _gap = -1.0
                log("Dang cho... da cho %.0f giay / toi da %d giay — "
                    "ket noi da thay: %d (tham do 0 byte: %d), buoc xa nhat: %s, query mDNS: %d, "
                    "tra loi da gui: %d | handshake xu ly: %s ms, attemptPairVerify: %s, "
                    "watchdog gap max: %.1f giay"
                    % (time.time() - wait_started, TOTAL_TIMEOUT,
                       stats["connections"], stats.get("probes", 0),
                       stats.get("last_step"),
                       adv.queries_received if adv else -1,
                       adv.responses_sent if adv else -1,
                       ("%.0f" % stats["hs_ms"]) if stats.get("hs_ms") is not None else "?",
                       stats.get("attempt_pv", "?"), _gap))
                next_status = time.time() + 30.0
            continue
        except OSError as _ae:
            # v11.0 — socket listener chet (a-Shell bi tam dung lam
            # socket hong): tao lai ngay, khong dung ca luong.
            warn("Pair-Setup: accept() loi (%s: %s) — socket listener co "
                 "the da chet do a-Shell bi tam dung, thu tao lai"
                 % (type(_ae).__name__, _ae))
            if recreate_listener is not None:
                try:
                    _ns = recreate_listener()
                    if _ns is not None:
                        srv = _ns
                        continue
                except Exception as _re2:
                    warn("Pair-Setup: tao lai listener loi: %s" % _re2)
            raise
        _ACCEPT_TIME[id(conn)] = time.time()
        stats["connections"] += 1
        log("TCP: ket noi #%d tu %s:%d luc %s (accept sau %.2f giay cho)"
            % (stats["connections"], addr[0], addr[1],
               time.strftime("%H:%M:%S"), time.time() - _t0))
        ok("iPhone da ket noi tu %s" % (addr[0],))
        # v9.0: accept xong spawn thread NGAY, khong cho thread truoc
        # (bo done.wait(0.05) cua v8.7) — ket noi #2 (sau passcode)
        # phai duoc xu ly ngay ca khi ket noi #1 van dang cho M1 120 giay.
        threading.Thread(target=_worker, args=(conn, addr, stats["connections"]),
                         daemon=True).start()
    res = holder["pairing"]
    if res == "pair-verify":
        raise SignBootError(
            "iPhone hoi pair-verify (da ghep noi voi identity nay roi) — "
            "khong the ghep noi tiep trong lan chay nay. Hay chay lai de "
            "tao identity + ten host moi.")
    return res


def run_pair_setup_host(timeout=TOTAL_TIMEOUT):
    """Chay Pair-Setup host mode. Tra pairing dict da luu vao rppairing.json.
    v8.8 (theo siboot/BariStore muc 6 + muc 8): PIN CHI DUOC TAO O M1 —
    truoc do PiP/web chi hien "DANG CHO..." (khong sinh PIN san tu dau
    lan chay). Identity MOI moi lan chay: identifier + alt_irk + khoa
    Ed25519 moi. v8.1: cho toi 600 giay, chap nhan nhieu ket noi lien
    tiep — 1 ket noi loi chi bi dong roi cho tiep, khong chet ca luong.
    v9.0: dong sau handshake duoc phan biet rieng (user dang nhap
    passcode, may se noi lai) + quang ba gap; phan hoi handshake ve
    dang BariStore; PiP khong autoplay."""
    ctx = _make_session_ctx(None)  # PIN=None: cap o M1 dau tien
    identifier = ctx["identifier"]
    alt_irk = ctx["alt_irk"]
    # v9.2: tinh truoc hang so SRP k (cache trong sb_rppairing — tinh 1
    # lan, moi M1 sau dung lai) + bao user biet file log goi tin o dau.
    # v11.0: tinh truoc dang g384 (dang duy nhat chinh).
    _t_k = time.time()
    _srp_k("g384")
    log("SRP k da tinh truoc mat %.0f ms (cache — moi M1 sau dung lai, "
        "khong tinh lai)" % ((time.time() - _t_k) * 1000.0))
    # v10.0 — ghi RO identity moi cua lan chay nay (yeu cau 1): moi
    # lan chay Pair-Setup tao UUID + ten host mDNS MOI (signboot-<8
    # hex dau UUID>.local) — may KHONG nhan ra host cu vua huy ghep
    # noi, nen khong bi bo qua nhu host cu. Identity nay KHONG luu
    # truoc o dau (chi luu vao rppairing.json SAU M6) nen xoa file
    # cu cung khong lam mat no.
    log("Pair-Setup v10.0: identity MOI cho lan chay nay — identifier=%s, "
        "ten host mDNS=signboot-%s.local (khac lan truoc)"
        % (identifier, identifier.replace("-", "")[:8]))
    log("Log goi tin Pair-Setup ghi vao file: %s — tai ve o web UI nut "
        "'Tai log ghep noi' (file song ca khi tool tat, khong can copy "
        "log tren man hinh)" % pairing_log_path())
    log("Pair-Setup host mode v10.0 — PIN se duoc tao o M1 (theo siboot), identity moi, KHONG dung file cua ai ca")
    print("\n  >>> MA PIN GHEP NOI se hien tren PiP/web SAU KHI may gui M1")
    print("  (PiP luc dau chi hien 'DANG CHO...' — dung nhu siboot.)")
    # v8.8: dang PIN cho "------" de web/PiP hien trang thai cho, khong
    # hien ma that truoc M1.
    try:
        from sb_webui import publish_pin as _publish_pin
        _publish_pin("------")
    except Exception:
        pass
    print("  Mo Cai dat > Quyen rieng tu & Bao mat > Che do nha phat trien,")
    print("  bam 'Pair with signboot', nhap ma PIN tren khi may hoi.\n")
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # v8.8 (BariStore muc 5, theo siboot): cong listener LUON ngau nhien
    # 49200-61199, khong thu 49153 co dinh truoc nua — 49153 la cong
    # RPPairing cua may, dung no lam cong host de gay nham lan.
    listen_port = None
    for _try in range(10):
        _cand = random.randint(49200, 61199)
        try:
            srv.bind(("0.0.0.0", _cand))
            listen_port = _cand
            break
        except OSError:
            continue
    if listen_port is None:
        raise SignBootError("Khong mo duoc cong listener ngau nhien 49200-61199 sau 10 lan thu")
    srv.listen(LISTEN_BACKLOG)
    wifi_ip = detect_wifi_ip()
    # v8.1: kiem tra + ghi ro 3 gia tri phai khop nhau: cong listener,
    # cong SRV trong goi mDNS, IP ban ghi A. May se noi toi A:SRV.
    log("Listener dang nghe 0.0.0.0:%d (backlog %d) — SRV port %d, "
        "ban ghi A = IP Wi-Fi %s — iPhone se noi toi %s:%d (mDNS unicast "
        "v7, moi 1 giay)"
        % (listen_port, LISTEN_BACKLOG, listen_port,
           wifi_ip or "KHONG BIET", wifi_ip or "?", listen_port))
    if not wifi_ip:
        warn("KHONG xac dinh duoc IP Wi-Fi — ban ghi A se roi ve "
             "10.7.0.1 (loopback VPN), iPhone co the khong noi duoc toi "
             "listener! Kiem tra Wi-Fi truoc khi bam Pair.")
    instance, host_name, txt, _ak = make_pairing_advertisement(
        listen_port, identifier, alt_irk)
    adv = MDNSAdvertiser(instance, host_name, listen_port, txt, host_ip=wifi_ip)
    keepalive = None
    try:
        from sb_webui import is_webui_active as _webui_on
        _webui = _webui_on()
    except Exception:
        _webui = False
    # v8.8 (PIN o M1): chua co PIN that luc nay — chi ghi cho "------"
    # de PiP/web hien "DANG CHO..."; PIN that se duoc _issue_pin_at_m1
    # cap va dang lai ngay khi may gui M1 (truoc khi gui M2).
    if _webui:
        # v8: trang web CHINH LA trang PiP (canvas ve PIN to + nut PiP),
        # da mo san tu luc khoi dong — khong mo them keepalive.html nua
        # (mo trang khac se lam mat trang web). Chi ghi pin.json du phong.
        try:
            from sb_keepalive import write_pin_json
            write_pin_json("------")
        except Exception as e:
            warn("keepalive: khong ghi duoc pin.json (%s)" % e)
    else:
        try:
            from sb_keepalive import KeepAlive, pip_instructions, write_pin_json
            pip_instructions("------")
            write_pin_json("------")
        except Exception as e:
            warn("keepalive: khong tao duoc huong dan PiP (%s) — van quang ba binh thuong" % e)
    adv.start()
    # v10.0 — ghi thoi diem bat dau quang ba: trang web dung de hien
    # goi y sau 30 giay khong co M1 ("Chua thay may noi toi — kiem
    # tra...") thay vi de PiP xoay "------" im lang.
    try:
        from sb_webui import STATE as _WS
        _WS.set_advertising_since()
    except Exception:
        pass
    # v11.0 — KHOI PHUC SAU KHI NGU (theo siboot): watchdog phat hien
    # a-Shell bi tam dung (gap > 3.5 giay) thi goi _on_suspend: quang
    # ba lai VOI NGUYEN identity + ten host + cong (chi tao lai
    # socket), roi dat co de vong accept tu tao lai listener tren
    # chinh thread cua no. Ket noi da thiet lap khong bi anh huong —
    # chi socket nghe duoc tao lai. Dinh nghia O NGOAI try KeepAlive
    # de _wait_for_session luon co ham tao lai du watchdog co chay
    # duoc hay khong.
    _srv_holder = {"srv": srv, "port": listen_port}
    _listener_flag = {"recreate": False}

    def _recreate_listener():
        _old = _srv_holder["srv"]
        _ns, _np = _recreate_listener_socket(_old, _srv_holder["port"])
        _srv_holder["srv"] = _ns
        if _np != _srv_holder["port"]:
            _srv_holder["port"] = _np
            try:
                adv.set_port(_np)
            except Exception as _pe:
                warn("keepalive: doi cong quang ba sang %d loi: %s" % (_np, _pe))
        return _ns

    def _on_suspend():
        try:
            adv.restart_same_identity()
        except Exception as _ae:
            warn("keepalive: khoi dong lai quang ba sau khi tam dung loi: %s" % _ae)
        _listener_flag["recreate"] = True
        log("keepalive: da dat co tao lai listener sau khi a-Shell bi tam dung")

    try:
        from sb_keepalive import KeepAlive
        # v8.8 (theo siboot): watchdog tu hoi listener cua chinh minh
        # moi ~30 giay — ket noi probe nay se hien trong log dang
        # "ket noi THAM DO" (0 byte, khong tinh la lan thu loi).
        def _probe_listener():
            try:
                import socket as _s
                _ps = _s.socket(_s.AF_INET, _s.SOCK_STREAM)
                _ps.settimeout(2)
                _ps.connect(("127.0.0.1", _srv_holder["port"]))
                _ps.close()
                return True
            except Exception:
                return False
        keepalive = KeepAlive(adv, probe_fn=_probe_listener,
                              on_suspend_fn=_on_suspend)
        keepalive.start()
    except Exception as e:
        warn("keepalive: watchdog khong chay duoc (%s) — van quang ba binh thuong" % e)
    try:
        # v8.1 — quang ba + keepalive VAN CHAY trong luc cho ket noi
        # (v8 dung quang ba ngay sau ket noi dau tien, nen may khong
        # the noi lai lan 2 neu ket noi dau loi).
        log("Dang cho iPhone ket noi toi listener port %d (toi da %d giay, "
            "chap nhan nhieu lan thu)..." % (listen_port, timeout))
        log("Luu y: mo Cai dat > Che do nha phat trien NGAY BAY GIO de iPhone "
            "hoi tim host — query chi toi khi trang do dang mo.")
        deadline = time.time() + timeout
        stats = {"connections": 0, "last_step": "cho ket noi",
                 "last_error": ""}
        _pairing = _wait_for_session(srv, ctx, deadline, adv=adv,
                                     keepalive=keepalive, stats=stats,
                                     port=listen_port,
                                     recreate_listener=_recreate_listener,
                                     listener_flag=_listener_flag)
        # v9.8 — Pair-Setup xong: cap nhat NGAY trang web + PiP sang
        # trang thai "da ghep noi" (xoa ma PIN cu khoi man hinh — truoc
        # day PiP van hien PIN cu + "SignBoot dang cho..." mai sau khi
        # ghep xong, user tuong tool dung lai). Luong chinh tiep tuc
        # Pair-Verify ngay sau do, khong doi user bam gi them.
        if isinstance(_pairing, dict):
            try:
                from sb_webui import STATE as _WS
                _WS.set_paired()
            except Exception:
                pass
            try:
                from sb_keepalive import write_pin_json
                write_pin_json("XONG")  # v9.8: PiP hien "DA GHEP NOI / XONG"
            except Exception:
                pass
            ok("Da ghep noi xong — dang mo Pair-Verify (khong can bam them gi)")
        return _pairing
    finally:
        adv.stop()
        if keepalive is not None:
            keepalive.stop()
        try:
            # v11.0: listener co the da duoc tao lai sau khi tam dung
            # (nam trong holder) — dong socket HIEN TAI, khong phai
            # socket ban dau.
            _srv_holder["srv"].close()
        except Exception:
            try:
                srv.close()
            except Exception:
                pass


def _self_test():
    # SRP server/client round-trip: client (v5.1) vs server (v7) voi cung PIN.
    from sb_rppairing import srp_client_start, srp_client_session, srp_client_proof
    pin = "123456"
    salt, v, b, B, _x = _srp_server_start(pin)
    A, a = srp_client_start()
    sess_c = srp_client_session(a, A, B, salt, pin)
    sess_s, _u = _srp_server_session(b, A, B, salt, pin, v)
    assert sess_c == sess_s, "SRP session key server/client khac nhau"
    # v8.2 (d): K phai = SHA512(S dang byte toi thieu, khong pad 384).
    _S = pow((A * pow(v, _u, SRP_N)) % SRP_N, b, SRP_N)
    _smin = _S.to_bytes(max(1, (_S.bit_length() + 7) // 8), "big")
    assert sess_s == hashlib.sha512(_smin).digest(), "K khong phai SHA512(S toi thieu)"
    assert len(_smin) < 384 or _S.bit_length() > 8 * 383, "S toi thieu phai ngan hon 384 byte tru khi S that lon"
    m_c, m_s = _srp_server_proof(A, B, sess_s, salt)
    assert srp_client_proof(A, B, sess_c, salt) == m_c
    # v11.0 — DANG SRP DUY NHAT (siboot-single): mock tinh proof bang
    # code RIENG (_mock_srp_client, khong dung srp_client_*) theo dang
    # duy nhat (minimal + k=g384 + H(g) 1 byte); host PHAI xac minh
    # duoc NGAY LAN DAU, session_key 2 ben phai giong nhau, ten bien
    # the khop phai la "siboot-single", chi thu dung 1 dang. PIN sai
    # thi khong khop. Mock dung k=g1 (cu) hoac H(g) g384 thi host PHAI
    # tu choi (chung minh dang duy nhat la dang dung, khong phai thu
    # dai).
    from sb_mockdevice import _mock_srp_client as _mock_srp
    _k_mock, _proof_mock = _mock_srp(a, A, B, salt, pin, "minimal",
                                     k_g_form="g384")
    _sk, _ms, _vn, _tr = _srp_verify_m3(b, A, B, salt, pin, v, _proof_mock)
    assert _sk is not None, "host phai xac minh duoc M3 dang duy nhat ngay lan dau"
    assert _vn == "siboot-single", "ten bien the khop phai la 'siboot-single', nhan %r" % _vn
    assert _sk == _k_mock, "session_key host/mock phai giong nhau (dang duy nhat)"
    _ms_want = hashlib.sha512(A.to_bytes(384, "big") + _proof_mock + _k_mock).digest()
    assert _ms == _ms_want, "M4 cua host phai khop (dang duy nhat)"
    assert len(_tr) == 1, "chi duoc thu dung 1 dang, nhan %d" % len(_tr)
    _k_bad, _proof_bad = _mock_srp(a, A, B, salt, "000000", "minimal",
                                   k_g_form="g384")
    _sk2, _ms2, _vn2, _tr2 = _srp_verify_m3(b, A, B, salt, pin, v, _proof_bad)
    assert _sk2 is None, "PIN sai thi dang duy nhat khong duoc khop"
    assert len(_tr2) == 1, "PIN sai thi cung chi thu 1 dang, nhan %d" % len(_tr2)
    _k_old, _proof_old = _mock_srp(a, A, B, salt, pin, "minimal",
                                   k_g_form="g1")
    _sk_old, _, _, _ = _srp_verify_m3(b, A, B, salt, pin, v, _proof_old)
    assert _sk_old is None, "mock dung k=g1 (cu) thi host phai tu choi (B da tinh bang k=g384)"
    _k_hg, _proof_hg = _mock_srp(a, A, B, salt, pin, "minimal",
                                 k_g_form="g384", h_g_form="g384")
    _sk_hg, _, _, _ = _srp_verify_m3(b, A, B, salt, pin, v, _proof_hg)
    assert _sk_hg is None, "mock dung H(g) g384 thi host phai tu choi (dang duy nhat dung H(g) 1 byte)"
    # M5/M6 ChaCha (khoa HKDF) + Ed25519 (cryptography) round-trip.
    seed = secrets.token_bytes(32)
    _s, pub = ed25519_keypair_from_seed(seed)
    sig = ed25519_sign(seed, pub + b"test")
    assert ed25519_verify(pub, pub + b"test", sig)
    assert not ed25519_verify(pub, pub + b"xxxx", sig)
    enc_key = _setup_cipher_key(sess_s)
    assert len(enc_key) == 32 and enc_key != sess_s[:32]
    enc = chacha20_poly1305_encrypt(enc_key, _pad_nonce("PS-Msg05"), b"hello")
    assert chacha20_poly1305_decrypt(enc_key, _pad_nonce("PS-Msg05"), enc) == b"hello"
    # M6 signature material: accessory_x || identifier || host_ltpk.
    acc_x = _accessory_x(sess_s)
    assert len(acc_x) == 32
    sig6 = ed25519_sign(seed, acc_x + b"IDENT" + pub)
    assert ed25519_verify(pub, acc_x + b"IDENT" + pub, sig6)
    # Handshake + M1/M2 qua socket ao (socketpair): khung RPPairing that.
    import threading
    s1, s2 = socket.socketpair()
    hs_req = {"request": {"_0": {"handshake": {"_0": {"hostOptions": {"attemptPairVerify": False}}}}}}
    errs = []
    def _server():
        try:
            _handshake(s2, ("IDENT-1", "SignBoot", "Mac17,7", ""))
            _send_pairing_tlv(s2, tlv_encode([(TLV_STATE, b"\x02"), (TLV_SALT, b"salt")]))
        except Exception as e:
            errs.append(e)
    t = threading.Thread(target=_server)
    t.start()
    _send_envelope(s1, {"message": {"plain": {"_0": hs_req}}})
    resp, _env = _recv_plain(s1)
    assert resp["response"]["_1"]["handshake"]["_0"]["wireProtocolVersion"] == 26
    assert resp["response"]["_1"]["handshake"]["_0"]["deviceOptions"]["allowsPairSetup"] is True
    m2 = tlv_decode(_recv_pairing_tlv(s1))
    assert m2[TLV_STATE] == b"\x02" and m2[TLV_SALT] == b"salt"
    t.join(timeout=5)
    assert not errs, errs
    s1.close()
    s2.close()
    # v9.0 (hoi quy, giong v8.6) — du may gui requestIdentifier DANG SO o
    # muc envelope hay correlationIdentifier dang CHUOI TRAN trong
    # handshake, host VAN tra ve dang BariStore: forRequestIdentifier
    # == 0 (so nguyen), KHONG co truong correlationIdentifier trong
    # response. To hop v8.9 (0 + echo corr) da that bai tren may that
    # nen quay ve dang nay; mock nghiem ngat cung doi theo.
    for _id_val, _id_where in ((42, "envelope"), ("AbC123", "handshake")):
        _a1, _a2 = socket.socketpair()
        _got = []
        def _srv2(_a=_a2):
            try:
                _handshake(_a, ("IDENT-1", "SignBoot", "Mac17,7", ""))
            except Exception as e:
                _got.append(e)
        _th = threading.Thread(target=_srv2, daemon=True)
        _th.start()
        if _id_where == "envelope":
            _env = {"message": {"plain": {"_0": {"request": {"_0": {"handshake": {"_0": {
                "hostOptions": {"attemptPairVerify": False},
                "wireProtocolVersion": 26}}}}}}},
                "originatedBy": "host", "sequenceNumber": 0,
                "requestIdentifier": _id_val}
        else:
            _env = {"message": {"plain": {"_0": {"request": {"_0": {"handshake": {"_0": {
                "correlationIdentifier": _id_val,
                "hostOptions": {"attemptPairVerify": False},
                "wireProtocolVersion": 26}}}}}}},
                "originatedBy": "host", "sequenceNumber": 0}
        _send_envelope(_a1, _env)
        _resp, _e = _recv_plain(_a1)
        # v9.0: dang BariStore — forRequestIdentifier LUON = 0 (so
        # nguyen), KHONG correlationIdentifier, bat ke may gui gi.
        assert _resp["response"]["forRequestIdentifier"] == 0, _resp["response"]
        assert isinstance(_resp["response"]["forRequestIdentifier"], int), _resp["response"]
        assert "correlationIdentifier" not in _resp["response"], _resp["response"]
        _th.join(timeout=5)
        assert not _got, _got
        _a1.close(); _a2.close()
    # v8.2: _recv_pairing_tlv van chap nhan dang PLAIN cu (tuong thich
    # nguoc) — gui 1 tin plain qua socketpair, phai doc duoc TLV.
    _p1, _p2 = socket.socketpair()
    _send_envelope(_p1, {"message": {"plain": {"_0": {
        "pairingData": base64.b64encode(tlv_encode([(TLV_STATE, b"\x01")])).decode()}}}})
    assert tlv_decode(_recv_pairing_tlv(_p2))[TLV_STATE] == b"\x01"
    _p1.close(); _p2.close()
    # v8.1 — fake client lam TRON M1-M6 qua TCP that (127.0.0.1), M1 gui
    # dang EVENT dung chuan v8.2; truoc do
    # 1 ket noi rac (noi roi dong ngay khong gui gi) phai bi bo qua ma
    # khong giet vong cho — dung la loi IMG_6093.
    pin_test = "123456"
    ctx = _make_session_ctx(pin_test)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(LISTEN_BACKLOG)
    port = srv.getsockname()[1]
    stats = {"connections": 0, "last_step": "cho ket noi", "last_error": "", "probes": 0}
    result = {}

    def _fake_device():
        import time as _time
        # (a) ket noi rac: noi roi dong ngay, khong gui gi.
        try:
            junk = socket.create_connection(("127.0.0.1", port), timeout=5)
            junk.close()
        except Exception:
            pass
        _time.sleep(0.1)
        # (a2) v8.5: ket noi gui TLS ClientHello roi dong — host phai
        # bao loi magic ro rang (co hex 16 03) chu khong phai loi chung,
        # roi van cho tiep.
        try:
            tls = socket.create_connection(("127.0.0.1", port), timeout=5)
            tls.sendall(b"\x16\x03\x01\x00\x2e\x01\x00\x00\x2a\x03\x03" + bytes(20))
            tls.close()
        except Exception:
            pass
        _time.sleep(0.1)
        # (b) may that: handshake + M1(plain) -> M2 -> M3(event) -> M4
        # -> M5 -> M6, dung SRP client that voi PIN 123456.
        c = socket.create_connection(("127.0.0.1", port), timeout=10)
        try:
            # v9.0: gui request handshake DUNG hinh dang may that
            # TRONG LOG IMG_6101 (15:14:34) — originatedBy "host", seq 0,
            # correlationIdentifier {"value": "nVnsUG"} NAM TRONG
            # handshake._0, KHONG co requestIdentifier o muc envelope;
            # frame chia lam 2 doan TCP. Host PHAI tra ve DANG BARISTORE
            # (nhu v8.6): forRequestIdentifier == 0 (so nguyen) + KHONG
            # correlationIdentifier — to hop v8.9 (0 + echo) da that bai
            # tren may that nen quay ve dang nay.
            hs_req = {"request": {"_0": {"handshake": {"_0": {
                "correlationIdentifier": {"value": "nVnsUG"},
                "hostOptions": {"attemptPairVerify": False},
                "wireProtocolVersion": 26}}}}}
            hs_env = {"message": {"plain": {"_0": hs_req}},
                      "originatedBy": "host", "sequenceNumber": 0}
            hs_data = json.dumps(hs_env).encode()
            hs_frame = MAGIC + struct.pack(">H", len(hs_data)) + hs_data
            half = len(hs_frame) // 2
            c.sendall(hs_frame[:half])
            _time.sleep(0.2)
            c.sendall(hs_frame[half:])
            # v9.0 — mock NGHIEM THEO DANG BARISTORE: phan hoi handshake
            # PHAI khop tung truong: originatedBy="device", seq=0,
            # forRequestIdentifier == 0 (SO NGUYEN, khong phai chuoi) +
            # KHONG correlationIdentifier (v8.9 echo truong nay cung
            # that bai tren may that), _1/_0, wire 26, deviceOptions day
            # du, peerDeviceInfo dung dang. Neu khong thi KHONG gui M1.
            raw_resp = _recv_envelope(c)
            assert raw_resp.get("originatedBy") == "device", raw_resp
            assert raw_resp.get("sequenceNumber") == 0, raw_resp
            resp = raw_resp["message"]["plain"]["_0"]
            _r = resp["response"]
            assert _r["forRequestIdentifier"] == 0, \
                "host phai gui forRequestIdentifier=0 (so nguyen), nhan %r" % _r.get("forRequestIdentifier")
            assert isinstance(_r["forRequestIdentifier"], int), _r
            assert "correlationIdentifier" not in _r, \
                "response KHONG duoc co correlationIdentifier (dang BariStore, v9.0), nhan %r" % _r.get("correlationIdentifier")
            assert _r["_1"]["handshake"]["_0"]["wireProtocolVersion"] == 26
            assert _r["_1"]["handshake"]["_0"]["minimumSupportedWireProtocolVersion"] == 8
            assert _r["_1"]["handshake"]["_0"]["deviceOptions"]["allowsPairSetup"] is True
            _pi = _r["_1"]["handshake"]["_0"]["peerDeviceInfo"]
            assert _pi["udid"] == "" and _pi["model"] == "Mac17,7", _pi
            assert _pi["identifier"] == ctx["identifier"], _pi
            # v9.4: M1 gui dung khung may that (IMG_6122) — event LONG
            # trong message.plain._0.event, khong phai event o muc goc.
            m1 = tlv_encode([(TLV_METHOD, b"\x00"), (TLV_STATE, b"\x01")])
            _send_envelope(c, {"message": {"plain": {"_0": {"event": {"_0": {
                "pairingData": {"_0": {
                    "data": base64.b64encode(m1).decode(),
                    "startNewSession": True,
                    "kind": "setupManualPairing",
                    "sendingHost": "iPhone cua Hoang Da"}}}}}}}})
            # v9.4: M2 PHAI ve dang message.plain._0.event (long dung
            # khung may that gui M1) — dang event o muc goc (v9.3) bi
            # may bo qua nen khong hien o nhap PIN. Doc envelope tho
            # de kiem tra, mock khong gui M3 neu sai dang.
            raw_m2 = _recv_envelope(c)
            assert raw_m2.get("originatedBy") == "device", raw_m2
            assert raw_m2.get("sequenceNumber") == 1, raw_m2
            assert "event" not in raw_m2, \
                "M2 KHONG duoc la event o muc goc (v9.4) — phai long trong message.plain._0.event: %s" % list(raw_m2.keys())
            pd2 = raw_m2["message"]["plain"]["_0"]["event"]["_0"]["pairingData"]
            inner2 = pd2.get("_0", pd2) if isinstance(pd2, dict) else pd2
            assert isinstance(inner2, dict) and inner2.get("kind") == "setupManualPairing", inner2
            assert inner2.get("startNewSession") is False, inner2
            m2 = tlv_decode(base64.b64decode(inner2["data"]))
            assert m2[TLV_STATE] == b"\x02" and len(m2[TLV_SALT]) == 16
            # v8.7 (D3): B PHAI day 384 byte dang toi thieu — b 32 byte
            # ngau nhien + thu lai (truoc day b = randbelow(N) lam B
            # ngan hon 384 byte ~1/256 lan, may co the tu choi M2).
            assert int.from_bytes(m2[TLV_PUBLIC_KEY], "big").bit_length() > 8 * 383, \
                "B phai day 384 byte dang toi thieu (v8.7)"
            # v8.2: salt da tao lai o M1, dung salt MOI nay cho SRP client.
            B = int.from_bytes(m2[TLV_PUBLIC_KEY], "big")
            ctx["salt"] = m2[TLV_SALT]
            A, a = srp_client_start()
            sess = srp_client_session(a, A, B, ctx["salt"], pin_test)
            proof = srp_client_proof(A, B, sess, ctx["salt"])
            # M3 dang EVENT (doi dang).
            m3 = tlv_encode([(TLV_STATE, b"\x03"),
                             (TLV_PUBLIC_KEY, A.to_bytes(384, "big")),
                             (TLV_PROOF, proof)])
            _send_pairing_tlv(c, m3)
            m4 = tlv_decode(_recv_pairing_tlv(c))
            assert m4[TLV_STATE] == b"\x04"
            _mc, m_server = _srp_server_proof(A, B, sess, ctx["salt"])
            assert m4[TLV_PROOF] == m_server, "M4 proof cua host sai"
            # M5: ky material dev_pub || dev_ident || A.
            dev_seed = secrets.token_bytes(32)
            _ds, dev_pub = ed25519_keypair_from_seed(dev_seed)
            dev_ident = "TEST-DEVICE-1"
            sig5 = ed25519_sign(dev_seed, dev_pub + dev_ident.encode()
                                 + A.to_bytes(384, "big"))
            from sb_opack import opack_encode
            info5 = opack_encode({"altIRK": bytes(range(16)),
                                  "model": "iPhone18,2"})
            plain5 = tlv_encode([(TLV_IDENTIFIER, dev_ident),
                                 (TLV_PUBLIC_KEY, dev_pub),
                                 (TLV_SIGNATURE, sig5),
                                 (TLV_INFO, info5)])
            enc_key = _setup_cipher_key(sess)
            enc5 = chacha20_poly1305_encrypt(enc_key, _pad_nonce("PS-Msg05"), plain5)
            _send_pairing_tlv(c, tlv_encode(
                [(TLV_STATE, b"\x05"), (TLV_ENCRYPTED_DATA, enc5)]))
            m6 = tlv_decode(_recv_pairing_tlv(c))
            assert m6[TLV_STATE] == b"\x06"
            plain6 = chacha20_poly1305_decrypt(enc_key, _pad_nonce("PS-Msg06"),
                                               m6[TLV_ENCRYPTED_DATA])
            tlv6 = tlv_decode(plain6)
            assert tlv6[TLV_IDENTIFIER].decode() == ctx["identifier"]
            assert tlv6[TLV_PUBLIC_KEY] == ctx["host_pub"]
            acc_x = _accessory_x(sess)
            assert ed25519_verify(ctx["host_pub"],
                                  acc_x + ctx["identifier"].encode() + ctx["host_pub"],
                                  tlv6[TLV_SIGNATURE]), "chu ky M6 sai"
            result["ok"] = True
        except Exception as e:
            result["err"] = e
        finally:
            c.close()

    t2 = threading.Thread(target=_fake_device, daemon=True)
    t2.start()
    pairing = _wait_for_session(srv, ctx, time.time() + 30,
                                stats=stats, msg_timeout=5, save=False)
    t2.join(timeout=10)
    srv.close()
    assert result.get("ok"), result.get("err")
    assert pairing["device_identifier"] == "TEST-DEVICE-1", pairing
    assert pairing["identifier"] == ctx["identifier"]
    # v8.5: 3 ket noi toi (1 tham do 0 byte + 1 TLS + 1 that), trong do
    # tham do dem rieng, khong tinh la lan thu loi; loi magic cua ket noi
    # TLS van con trong last_error (khong bi xoa khi lan that xong).
    assert stats["connections"] == 3, stats  # 1 tham do + 1 TLS + 1 that
    assert stats.get("probes") == 1, stats
    assert "magic sai" in (stats.get("last_error") or ""), stats
    # v8.5 (a): ket noi tham do (noi roi dong ngay, 0 byte) — _try_session
    # phai tra "probe", KHONG doi PIN/SRP ctx, dem vao stats["probes"],
    # last_step van la "cho ket noi" (khong dat thanh M1).
    _ctx2 = _make_session_ctx("123456")
    _salt0, _B0 = _ctx2["salt"], _ctx2["B"]
    _pstats = {"connections": 0, "last_step": "cho ket noi", "last_error": "", "probes": 0}
    _q1, _q2 = socket.socketpair()
    _q2.close()
    assert _try_session(_q1, ("127.0.0.1", 9998), _ctx2, stats=_pstats,
                        msg_timeout=5, save=False) == "probe"
    assert _ctx2["salt"] == _salt0 and _ctx2["B"] == _B0, "tham do khong duoc doi SRP ctx"
    assert _pstats["probes"] == 1, _pstats
    assert _pstats["last_step"] == "cho ket noi", _pstats
    _q1.close()
    # v8.7 (D2): may hoi attemptPairVerify=true — _try_session PHAI tra
    # "pair-verify" (dung ca luong), KHONG cho M1 nhu v8.4-v8.6.
    _ctx3 = _make_session_ctx("123456")
    _d1, _d2 = socket.socketpair()
    _pv = {}
    def _pv_host():
        _pv["res"] = _try_session(_d2, ("127.0.0.1", 9997), _ctx3,
                                  stats={"connections": 0, "last_step": "cho ket noi",
                                         "last_error": "", "probes": 0},
                                  msg_timeout=5, save=False)
    _pt = threading.Thread(target=_pv_host, daemon=True)
    _pt.start()
    _send_envelope(_d1, {"message": {"plain": {"_0": {
        "request": {"_0": {"handshake": {"_0": {
            "correlationIdentifier": {"value": "AbC123"},
            "hostOptions": {"attemptPairVerify": True},
            "wireProtocolVersion": 26}}}}}}},
        "originatedBy": "host", "sequenceNumber": 0})
    _pt.join(timeout=5)
    assert _pv.get("res") == "pair-verify", _pv
    _d1.close()
    _d2.close()
    # v8.1 — ket noi im lang (noi roi khong gui gi) phai het thoi gian
    # theo tung tin nhan ma KHONG giet listener: _try_session tra None
    # sau ~2 giay, socket van dung duoc sau do.
    s3, s4 = socket.socketpair()
    t0 = time.time()
    assert _try_session(s3, ("127.0.0.1", 9999), ctx, stats=stats,
                        msg_timeout=2, save=False) is None
    assert time.time() - t0 < 10, "het thoi gian 1 tin phai nhanh, khong treo"
    assert "2 giay" in (stats.get("last_error") or ""), stats
    s4.close()
    # v8.3 (b) — test AM: mock NGHIEM phan biet duoc loi cu. Host GIA
    # (broken) tra phan hoi handshake KHONG co originatedBy/
    # sequenceNumber; mock doc xong PHAI KHONG gui M1 (giong may that bo
    # qua phan hoi sai dinh dang) — neu mock van gui M1 thi test nay
    # khong phan biet duoc loi, phai sua mock.
    _b1, _b2 = socket.socketpair()
    _broke = {"m1_seen": False}
    def _broken_host():
        try:
            _req = _recv_envelope(_b2)
            assert _req["message"]["plain"]["_0"]["request"]["_0"]["handshake"]
            bad = {"message": {"plain": {"_0": {"response": {
                "forRequestIdentifier": 42, "_1": {"handshake": {"_0": {
                    "wireProtocolVersion": 26}}}}}}}}
            data = json.dumps(bad).encode()
            _b2.sendall(MAGIC + struct.pack(">H", len(data)) + data)
            _b2.settimeout(2)
            try:
                _recv_envelope(_b2, timeout=2)
                _broke["m1_seen"] = True
            except Exception:
                pass  # het thoi gian / dong — dung la mock khong gui M1
        except Exception as e:
            _broke["err"] = e
    _bt = threading.Thread(target=_broken_host, daemon=True)
    _bt.start()
    _send_envelope(_b1, {"message": {"plain": {"_0": {
        "request": {"_0": {"handshake": {"_0": {
            "hostOptions": {"attemptPairVerify": False},
            "wireProtocolVersion": 26}}}}}}},
        "originatedBy": "device", "sequenceNumber": 0,
        "requestIdentifier": 42})
    _raw = _recv_envelope(_b1)
    assert _raw.get("originatedBy") != "device" or \
        _raw.get("sequenceNumber") is None, \
        "phan hoi gia phai thieu originatedBy/seq, neu khong test am vo nghia"
    # Mock NGHIEM: thay thieu 2 truong thi KHONG gui M1, dong luon.
    _b1.close()
    _bt.join(timeout=5)
    assert not _broke.get("m1_seen"), "mock van gui M1 du phan hoi thieu originatedBy/seq — test am that bai"
    assert "err" not in _broke, _broke.get("err")
    _b2.close()
    # v8.6 — test AM 2: mock NGHIEM THEO BARISTORE tu choi dang v8.5.
    # Host GIA tra phan hoi handshake kieu v8.5 (forRequestIdentifier la
    # CHUOI "nVnsUG" + them truong correlationIdentifier); mock doc
    # xong PHAI KHONG gui M1 (giong may that o IMG_6113 bo qua phan hoi
    # roi dong truoc M1) — neu mock van gui M1 thi test nay khong phan
    # biet duoc loi v8.5, phai sua mock.
    _c1, _c2 = socket.socketpair()
    _v85 = {"m1_seen": False}
    def _v85_host():
        try:
            _req = _recv_envelope(_c2)
            assert _req["message"]["plain"]["_0"]["request"]["_0"]["handshake"]
            bad = {"message": {"plain": {"_0": {"response": {
                "forRequestIdentifier": "nVnsUG",
                "correlationIdentifier": {"value": "nVnsUG"},
                "_1": {"handshake": {"_0": {
                    "wireProtocolVersion": 26}}}}}}},
                "originatedBy": "device", "sequenceNumber": 0}
            data = json.dumps(bad).encode()
            _c2.sendall(MAGIC + struct.pack(">H", len(data)) + data)
            _c2.settimeout(2)
            try:
                _recv_envelope(_c2, timeout=2)
                _v85["m1_seen"] = True
            except Exception:
                pass  # het thoi gian / dong — dung la mock khong gui M1
        except Exception as e:
            _v85["err"] = e
    _ct = threading.Thread(target=_v85_host, daemon=True)
    _ct.start()
    _send_envelope(_c1, {"message": {"plain": {"_0": {
        "request": {"_0": {"handshake": {"_0": {
            "correlationIdentifier": {"value": "nVnsUG"},
            "hostOptions": {"attemptPairVerify": False},
            "wireProtocolVersion": 26}}}}}}},
        "originatedBy": "host", "sequenceNumber": 0})
    _raw85 = _recv_envelope(_c1)
    _r85 = _raw85["message"]["plain"]["_0"]["response"]
    # Mock NGHIEM: forRequestIdentifier PHAI la so nguyen 0 va KHONG co
    # truong correlationIdentifier — neu sai 1 trong 2 thi KHONG gui M1.
    assert not (_r85.get("forRequestIdentifier") == 0
                and isinstance(_r85.get("forRequestIdentifier"), int)
                and "correlationIdentifier" not in _r85), \
        "phan hoi gia phai SAI dang BariStore (chuoi + correlationIdentifier), neu khong test am vo nghia"
    _c1.close()
    _ct.join(timeout=5)
    assert not _v85.get("m1_seen"), "mock van gui M1 du phan hoi kieu v8.5 (chuoi + correlationIdentifier) — test am that bai"
    assert "err" not in _v85, _v85.get("err")
    _c2.close()
    # v9.1 (b) — RST DOT NGOT GIUA HANDSHAKE: host KHONG duoc nem loi tho.
    # (b1) Gia socket: recv nem ConnectionResetError, sendall nem
    # BrokenPipeError — _exact/_send_envelope PHAI doi thanh _PeerClosed
    # 1 dong (de _try_session ghi log ngan va cho ket noi tiep theo),
    # KHONG de ConnectionResetError/BrokenPipeError tho ra ngoai.
    class _RSTSocket:
        def settimeout(self, t):
            pass
        def recv(self, n):
            raise ConnectionResetError(54, "Connection reset by peer")
        def sendall(self, data):
            raise BrokenPipeError(32, "Broken pipe")
        def close(self):
            pass
    try:
        _exact(_RSTSocket(), 11, timeout=5, label="header RPPairing (11 byte)")
        raise AssertionError("le ra _exact phai doi ConnectionResetError thanh _PeerClosed")
    except _PeerClosed as _e:
        assert "reset" in str(_e).lower() or "Connection reset" in str(_e), _e
    try:
        _send_envelope(_RSTSocket(), {"message": {"plain": {"_0": {"x": 1}}}})
        raise AssertionError("le ra _send_envelope phai doi BrokenPipeError thanh _PeerClosed")
    except _PeerClosed:
        pass
    # (b2) TCP that (127.0.0.1) RST giua handshake — _try_session tra ve
    # sach ("probe"/None/"closed-after-handshake"), KHONG nem loi tho,
    # KHONG chet luong cho. (b2a) gui 9/11 byte header roi RST;
    # (b2b) handshake xong roi RST truoc M1 -> "closed-after-handshake".
    _rst_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    _rst_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    _rst_srv.bind(("127.0.0.1", 0))
    _rst_srv.listen(LISTEN_BACKLOG)
    _rst_port = _rst_srv.getsockname()[1]
    _rst_ctx = _make_session_ctx("123456")
    _rst_stats = {"connections": 0, "last_step": "cho ket noi",
                  "last_error": "", "probes": 0}
    _rst_res = {}
    def _rst_accept(_tag):
        _c, _a = _rst_srv.accept()
        _rst_res[_tag] = _try_session(
            _c, _a, _rst_ctx, stats=_rst_stats, msg_timeout=5, save=False)
    _rt1 = threading.Thread(target=_rst_accept, args=("a",), daemon=True)
    _rt1.start()
    _rc1 = socket.create_connection(("127.0.0.1", _rst_port), timeout=5)
    _rc1.sendall(b"RPPairing")  # 9/11 byte header roi RST
    _rc1.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    _rc1.close()
    _rt1.join(timeout=10)
    assert "a" in _rst_res and _rst_res["a"] in ("probe", None, "closed-after-handshake"), _rst_res
    _rt2 = threading.Thread(target=_rst_accept, args=("b",), daemon=True)
    _rt2.start()
    _rc2 = socket.create_connection(("127.0.0.1", _rst_port), timeout=5)
    _send_envelope(_rc2, {"message": {"plain": {"_0": {
        "request": {"_0": {"handshake": {"_0": {
            "hostOptions": {"attemptPairVerify": False},
            "wireProtocolVersion": 26}}}}}}},
        "originatedBy": "host", "sequenceNumber": 0})
    _recv_envelope(_rc2, timeout=5)  # doc phan hoi handshake xong roi RST
    _rc2.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    _rc2.close()
    _rt2.join(timeout=10)
    assert _rst_res.get("b") == "closed-after-handshake", _rst_res
    _rst_srv.close()
    # v9.2 (a) — M1 TREN KET NOI KHAC HANDSHAKE, GUI THANG KHONG
    # HANDSHAKE LAI: mock handshake o ket noi #1 roi dong (giong may
    # that sau khi nhap passcode), mo ket noi #2, gui M1 THANG (khong
    # handshake lai) — host PHAI tra M2 tren ket noi #2 (cung PIN, cung
    # ctx dung chung), va hs_conn_no phai = 1 (handshake goc).
    _x_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    _x_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    _x_srv.bind(("127.0.0.1", 0))
    _x_srv.listen(LISTEN_BACKLOG)
    _x_port = _x_srv.getsockname()[1]
    _x_ctx = _make_session_ctx(None)
    _x_stats = {"connections": 0, "last_step": "cho ket noi",
                "last_error": "", "probes": 0}
    _x_res = {}
    def _x_wait():
        try:
            _wait_for_session(_x_srv, _x_ctx, time.time() + 12,
                              stats=_x_stats, msg_timeout=5, save=False)
        except Exception as e:
            _x_res["wait_err"] = e
    _xt = threading.Thread(target=_x_wait, daemon=True)
    _xt.start()
    def _x_hs(_c):
        _hs = {"message": {"plain": {"_0": {"request": {"_0": {"handshake": {"_0": {
            "correlationIdentifier": {"value": "XcRoSs"},
            "hostOptions": {"attemptPairVerify": False},
            "wireProtocolVersion": 26}}}}}}},
            "originatedBy": "host", "sequenceNumber": 0}
        _send_envelope(_c, _hs)
        _r = _recv_envelope(_c, timeout=5)
        assert _r["message"]["plain"]["_0"]["response"]["forRequestIdentifier"] == 0, _r
    try:
        _c1 = socket.create_connection(("127.0.0.1", _x_port), timeout=5)
        _x_hs(_c1)
        _c1.close()  # dong sau handshake, giong may that sau passcode
        time.sleep(0.3)
        _c2 = socket.create_connection(("127.0.0.1", _x_port), timeout=5)
        # KHONG handshake lai — gui M1 thang tren ket noi #2, dung khung
        # may that (event long trong message.plain._0.event).
        _m1 = tlv_encode([(TLV_METHOD, b"\x00"), (TLV_STATE, b"\x01")])
        _send_envelope(_c2, {"message": {"plain": {"_0": {"event": {"_0": {
            "pairingData": {"_0": {
                "data": base64.b64encode(_m1).decode(),
                "startNewSession": True,
                "kind": "setupManualPairing",
                "sendingHost": "iPhone cua Hoang Da"}}}}}}}})
        _raw_m2 = _recv_envelope(_c2, timeout=10)
        assert "event" not in _raw_m2, \
            "M2 KHONG duoc la event o muc goc (v9.4): %s" % list(_raw_m2.keys())
        _pd2 = _raw_m2["message"]["plain"]["_0"]["event"]["_0"]["pairingData"]
        _in2 = _pd2.get("_0", _pd2) if isinstance(_pd2, dict) else _pd2
        _m2 = tlv_decode(base64.b64decode(_in2["data"]))
        assert _m2[TLV_STATE] == b"\x02", _m2
        assert len(_m2[TLV_SALT]) == 16, _m2
        assert int.from_bytes(_m2[TLV_PUBLIC_KEY], "big").bit_length() > 8 * 383
        # M2 tren ket noi #2 phai dung salt/B cua ctx dung chung (cung PIN).
        assert _x_ctx["salt"] == _m2[TLV_SALT], "salt ctx phai bang salt trong M2"
        assert _x_ctx["B"].to_bytes(384, "big") == _m2[TLV_PUBLIC_KEY], "B ctx phai bang B trong M2"
        assert _x_ctx["pin"] and len(_x_ctx["pin"]) == 6, _x_ctx.get("pin")
        _x_res["m2_ok"] = True
        _c2.close()
    except Exception as e:
        _x_res["err"] = e
    _xt.join(timeout=15)
    _x_srv.close()
    assert _x_res.get("m2_ok"), _x_res
    assert _x_ctx.get("hs_conn_no") == 1, _x_ctx.get("hs_conn_no")
    assert _x_stats["connections"] == 2, _x_stats
    # v9.2 (a2) — M1 thang NHUNG CHUA TUNG HANDSHAKE: host PHAI tu choi
    # (sai giao thuc), khong cap PIN, khong tra M2. Dung _try_session
    # truc tiep tren socketpair.
    _n1, _n2 = socket.socketpair()
    _nctx = _make_session_ctx(None)
    _nres = {}
    def _n_host():
        _nres["res"] = _try_session(_n2, ("127.0.0.1", 9995), _nctx,
                                    stats={"connections": 0, "last_step": "cho ket noi",
                                           "last_error": "", "probes": 0},
                                    msg_timeout=5, save=False)
    _nt = threading.Thread(target=_n_host, daemon=True)
    _nt.start()
    _m1n = tlv_encode([(TLV_METHOD, b"\x00"), (TLV_STATE, b"\x01")])
    _send_envelope(_n1, {"event": {"_0": {"pairingData": {"_0": {
        "data": base64.b64encode(_m1n).decode(),
        "startNewSession": False,
        "kind": "setupManualPairing"}}}}})
    _n1.settimeout(5)
    try:
        _got = _recv_envelope(_n1, timeout=5)
        _nres["unexpected_m2"] = _got  # host tra gi do — sai, phai im lang/dong
    except Exception:
        pass  # host dong/im lang — dung
    _nt.join(timeout=8)
    assert "unexpected_m2" not in _nres, _nres
    assert _nctx.get("pin") is None, "M1 thang chua handshake khong duoc cap PIN"
    assert _nctx.get("hs_conn_no") is None, _nctx
    _n1.close(); _n2.close()
    # v9.2 (b) — M1 GUI TRE 20 GIAY tren cung ket noi (user nhap passcode
    # cham): host van cho toi 120 giay, PHAI tra M2 (khong tu dong ket
    # noi nhu v8.5 cu). Nhip tim 10 giay chi ghi log, khong anh huong.
    _l1, _l2 = socket.socketpair()
    _late = {}
    def _late_host():
        _late["res"] = _try_session(_l2, ("127.0.0.1", 9996), _make_session_ctx(None),
                                    stats={"connections": 0, "last_step": "cho ket noi",
                                           "last_error": "", "probes": 0},
                                    msg_timeout=5, save=False)
    _lt = threading.Thread(target=_late_host, daemon=True)
    _lt.start()
    _send_envelope(_l1, {"message": {"plain": {"_0": {
        "request": {"_0": {"handshake": {"_0": {
            "correlationIdentifier": {"value": "LaTe20"},
            "hostOptions": {"attemptPairVerify": False},
            "wireProtocolVersion": 26}}}}}}},
        "originatedBy": "host", "sequenceNumber": 0})
    _recv_envelope(_l1, timeout=5)  # phan hoi handshake
    time.sleep(20)
    _m1b = tlv_encode([(TLV_METHOD, b"\x00"), (TLV_STATE, b"\x01")])
    _send_envelope(_l1, {"message": {"plain": {"_0": {"event": {"_0": {
        "pairingData": {"_0": {
            "data": base64.b64encode(_m1b).decode(),
            "startNewSession": True,
            "kind": "setupManualPairing",
            "sendingHost": "iPhone cua Hoang Da"}}}}}}}})
    _raw_m2b = _recv_envelope(_l1, timeout=10)
    assert "event" not in _raw_m2b, \
        "M2 KHONG duoc la event o muc goc (v9.4): %s" % list(_raw_m2b.keys())
    _pd2b = _raw_m2b["message"]["plain"]["_0"]["event"]["_0"]["pairingData"]
    _in2b = _pd2b.get("_0", _pd2b) if isinstance(_pd2b, dict) else _pd2b
    _m2b = tlv_decode(base64.b64decode(_in2b["data"]))
    assert _m2b[TLV_STATE] == b"\x02" and len(_m2b[TLV_SALT]) == 16, _m2b
    _l1.close()
    _lt.join(timeout=5)
    _l2.close()
    # v9.5 (d) — KHONG GUI LAI M2 NUA: sau M2, 8 giay khong thay M3 thi
    # host KHONG duoc gui them bat ky frame nao (v9.4 gui lai M2 cu sau
    # 5 giay — an 1 so sequence va dua may vao trang thai sai, co the
    # la ly do may that bao "Connection was invalidated"). Fake device:
    # handshake + M1 long trong plain, doc M2 lan 1, doi 8 giay (khong
    # co frame thu 2), roi gui M3 muon — host phai tra M4 o seq 2 (khong
    # bi lech sequence vi khong co M2 gui lai).
    _r1, _r2 = socket.socketpair()
    _resend = {}
    def _resend_host():
        _resend["res"] = _try_session(_r2, ("127.0.0.1", 9994), _make_session_ctx("123456"),
                                      stats={"connections": 0, "last_step": "cho ket noi",
                                             "last_error": "", "probes": 0},
                                      msg_timeout=5, save=False)
    _rt = threading.Thread(target=_resend_host, daemon=True)
    _rt.start()
    _send_envelope(_r1, {"message": {"plain": {"_0": {
        "request": {"_0": {"handshake": {"_0": {
            "correlationIdentifier": {"value": "NoRsnd"},
            "hostOptions": {"attemptPairVerify": False},
            "wireProtocolVersion": 26}}}}}}},
        "originatedBy": "host", "sequenceNumber": 0})
    _recv_envelope(_r1, timeout=5)  # phan hoi handshake
    _m1r = tlv_encode([(TLV_METHOD, b"\x00"), (TLV_STATE, b"\x01")])
    _send_envelope(_r1, {"message": {"plain": {"_0": {"event": {"_0": {
        "pairingData": {"_0": {
            "data": base64.b64encode(_m1r).decode(),
            "startNewSession": True,
            "kind": "setupManualPairing",
            "sendingHost": "iPhone cua Hoang Da"}}}}}}}})
    _raw_m2_first = _recv_envelope(_r1, timeout=10)
    _d1 = _raw_m2_first["message"]["plain"]["_0"]["event"]["_0"]["pairingData"]["_0"]["data"]
    assert _d1, _raw_m2_first
    # 8 giay khong gui M3 — host KHONG duoc gui them frame nao (het
    # timeout la DAT, co frame toi la LOI).
    _r1.settimeout(8)
    try:
        _extra = _recv_envelope(_r1, timeout=8)
        raise AssertionError("v9.5: host KHONG duoc gui lai M2 sau 5 giay, nhan them frame: %s" % str(_extra)[:200])
    except _MsgTimeout:
        pass
    # Gui M3 muon (sau 8 giay) — host phai tra M4 o seq 2 (khong lech).
    _m2r = tlv_decode(base64.b64decode(_d1))
    _Br = int.from_bytes(_m2r[TLV_PUBLIC_KEY], "big")
    _Ar, _ar = srp_client_start()
    _sessr = srp_client_session(_ar, _Ar, _Br, _m2r[TLV_SALT], "123456")
    _proofr = srp_client_proof(_Ar, _Br, _sessr, _m2r[TLV_SALT])
    _m3r = tlv_encode([(TLV_STATE, b"\x03"),
                       (TLV_PUBLIC_KEY, _Ar.to_bytes(384, "big")),
                       (TLV_PROOF, _proofr)])
    _send_pairing_tlv(_r1, _m3r)
    _raw_m4r = _recv_envelope(_r1, timeout=15)
    assert _raw_m4r.get("sequenceNumber") == 2, \
        "M4 phai o seq 2 (khong co M2 gui lai an seq), nhan %r" % _raw_m4r.get("sequenceNumber")
    _pd4r = _raw_m4r["message"]["plain"]["_0"]["event"]["_0"]["pairingData"]
    _in4r = _pd4r.get("_0", _pd4r) if isinstance(_pd4r, dict) else _pd4r
    _m4r = tlv_decode(base64.b64decode(_in4r["data"]))
    assert _m4r[TLV_STATE] == b"\x04", _m4r
    _r1.close()
    _rt.join(timeout=8)
    _r2.close()
    print("PASS: v9.5 KHONG gui lai M2 sau 5 giay + M3 muon 8 giay van duoc M4 o seq 2")
    # v9.2 (c) — LOG GOI TIN RA FILE: moi frame Pair-Setup (ca 2 chieu)
    # duoc ghi vao pairing.log voi timestamp + huong SEND/RECV + ket
    # noi #N + hex; file song ca khi tool tat (kiem tra sau test (a):
    # file phai co dong cua ca ket noi #1 va #2).
    _plog_path = pairing_log_path()
    assert os.path.exists(_plog_path), _plog_path
    with open(_plog_path, "r", encoding="utf-8", errors="replace") as f:
        _plog_txt = f.read()
    assert "-> SEND" in _plog_txt and "<- RECV" in _plog_txt, _plog_txt[-1000:]
    assert "#1" in _plog_txt and "#2" in _plog_txt, _plog_txt[-1000:]
    assert "525050616972696e67" in _plog_txt, "log phai co hex cua 'RPPairing' (magic 9 byte)"
    # v9.3 (a)+(b) — M1 THAT DUNG KHUNG MAY THAT GUI (IMG_6122, chay
    # v9.2, 19:09:39, 232 byte handshake + 229 byte M1, cung ket noi #1,
    # cung giay). Frame M1 that, KHONG phai frame mock tu che:
    #   {"message":{"plain":{"_0":{"event":{"_0":{"pairingData":{"_0":
    #   {"kind":"setupManualPairing","startNewSession":true,
    #    "sendingHost":"iPhone cua Hoang Da",
    #    "data":"AAEABgEB"}}}}}}}}  (data "AAEABgEB" = TLV Method=0, State=1)
    #   + originatedBy "host" o muc envelope.
    # Host PHAI gui M2 (State=2, salt 16B, B 384B toi thieu) tren CUNG
    # ket noi, roi tron M1-M6 voi M3/M5 cung dang long event-trong-plain
    # nhu may that (vi may that gui M3/M5 cung dang do). Test nay DUA
    # TREN FRAME THAT — mock cu gui M1 dang event o muc goc nen khong
    # bao gio bat duoc loi parser v9.2 (chi tim pairingData o 3 cho,
    # khong co dang long nay) — dung bai hoc user nhac o v9.3: mock chi
    # la cong cu test, may that moi la dich.
    _r3_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    _r3_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    _r3_srv.bind(("127.0.0.1", 0))
    _r3_srv.listen(LISTEN_BACKLOG)
    _r3_port = _r3_srv.getsockname()[1]
    _r3_ctx = _make_session_ctx("123456")
    _r3_stats = {"connections": 0, "last_step": "cho ket noi",
                 "last_error": "", "probes": 0}
    _r3_res = {}
    _r3_pairing = {}

    def _r3_send_real(_c, _obj, _seq):
        # Gui frame DANG MAY THAT: originatedBy "host", seq rieng.
        _o = dict(_obj)
        _o["originatedBy"] = "host"
        _o["sequenceNumber"] = _seq
        _d = json.dumps(_o, separators=(",", ":")).encode()
        _c.sendall(MAGIC + struct.pack(">H", len(_d)) + _d)

    def _r3_send_nested_tlv(_c, _tlv, _seq):
        # pairingData dang may that: event long trong plain + kind +
        # startNewSession true + sendingHost.
        _r3_send_real(_c, {"message": {"plain": {"_0": {"event": {"_0": {
            "pairingData": {"_0": {
                "data": base64.b64encode(_tlv).decode(),
                "startNewSession": True,
                "kind": "setupManualPairing",
                "sendingHost": "iPhone cua Hoang Da"}}}}}}}} , _seq)

    def _r3_wait():
        try:
            _r3_pairing["res"] = _wait_for_session(
                _r3_srv, _r3_ctx, time.time() + 30,
                stats=_r3_stats, msg_timeout=5, save=False)
        except Exception as e:
            _r3_res["wait_err"] = e
    _r3t = threading.Thread(target=_r3_wait, daemon=True)
    _r3t.start()
    try:
        _rc = socket.create_connection(("127.0.0.1", _r3_port), timeout=10)
        # Handshake THAT: correlationIdentifier "czrEP8" (tu log that),
        # attemptPairVerify false, wire 26 — giong het frame 232 byte
        # may that gui 19:09:39.
        _r3_send_real(_rc, {"message": {"plain": {"_0": {"request": {
            "_0": {"handshake": {"_0": {
                "correlationIdentifier": {"value": "czrEP8"},
                "hostOptions": {"attemptPairVerify": False},
                "wireProtocolVersion": 26}}}}}}}}, 0)
        _resp3 = _recv_envelope(_rc, timeout=5)
        assert _resp3["message"]["plain"]["_0"]["response"]["forRequestIdentifier"] == 0, _resp3
        # M1 THAT: dung CHUOI base64 trong log that ("AAEABgEB"), khong
        # dung tlv_encode tu che — de test dung byte may that gui.
        _r3_send_real(_rc, {"message": {"plain": {"_0": {"event": {"_0": {
            "pairingData": {"_0": {
                "data": "AAEABgEB",
                "startNewSession": True,
                "kind": "setupManualPairing",
                "sendingHost": "iPhone cua Hoang Da"}}}}}}}} , 1)
        # Host PHAI gui M2 tren CUNG ket noi (khong dong nhu v9.2).
        _raw_m2_3 = _recv_envelope(_rc, timeout=10)
        _m2_3 = tlv_decode(_pairing_tlv_from_envelope(_raw_m2_3))
        assert _m2_3[TLV_STATE] == b"\x02", _m2_3
        assert len(_m2_3[TLV_SALT]) == 16, _m2_3
        assert int.from_bytes(_m2_3[TLV_PUBLIC_KEY], "big").bit_length() > 8 * 383, _m2_3
        # Tron M1-M6: M3/M5 cung dang long nhu may that.
        _B3 = int.from_bytes(_m2_3[TLV_PUBLIC_KEY], "big")
        _A3, _a3 = srp_client_start()
        _sess3 = srp_client_session(_a3, _A3, _B3, _m2_3[TLV_SALT], "123456")
        _proof3 = srp_client_proof(_A3, _B3, _sess3, _m2_3[TLV_SALT])
        _r3_send_nested_tlv(_rc, tlv_encode(
            [(TLV_STATE, b"\x03"),
             (TLV_PUBLIC_KEY, _A3.to_bytes(384, "big")),
             (TLV_PROOF, _proof3)]), 2)
        _m4_3 = tlv_decode(_recv_pairing_tlv(_rc, timeout=5))
        assert _m4_3[TLV_STATE] == b"\x04", _m4_3
        _mc3, _ms3 = _srp_server_proof(_A3, _B3, _sess3, _m2_3[TLV_SALT])
        assert _m4_3[TLV_PROOF] == _ms3, "M4 proof cua host sai"
        _dev_seed3 = secrets.token_bytes(32)
        _ds3, _dev_pub3 = ed25519_keypair_from_seed(_dev_seed3)
        _dev_ident3 = "TEST-DEVICE-9.3"
        _sig5_3 = ed25519_sign(_dev_seed3, _dev_pub3 + _dev_ident3.encode()
                               + _A3.to_bytes(384, "big"))
        from sb_opack import opack_encode as _opack_encode3
        _info5_3 = _opack_encode3({"altIRK": bytes(range(16)),
                                   "model": "iPhone18,2"})
        _plain5_3 = tlv_encode([(TLV_IDENTIFIER, _dev_ident3),
                                (TLV_PUBLIC_KEY, _dev_pub3),
                                (TLV_SIGNATURE, _sig5_3),
                                (TLV_INFO, _info5_3)])
        _enc_key3 = _setup_cipher_key(_sess3)
        _enc5_3 = chacha20_poly1305_encrypt(_enc_key3, _pad_nonce("PS-Msg05"), _plain5_3)
        _r3_send_nested_tlv(_rc, tlv_encode(
            [(TLV_STATE, b"\x05"), (TLV_ENCRYPTED_DATA, _enc5_3)]), 3)
        _m6_3 = tlv_decode(_recv_pairing_tlv(_rc, timeout=5))
        assert _m6_3[TLV_STATE] == b"\x06", _m6_3
        _plain6_3 = chacha20_poly1305_decrypt(_enc_key3, _pad_nonce("PS-Msg06"),
                                              _m6_3[TLV_ENCRYPTED_DATA])
        _tlv6_3 = tlv_decode(_plain6_3)
        assert _tlv6_3[TLV_IDENTIFIER].decode() == _r3_ctx["identifier"]
        assert _tlv6_3[TLV_PUBLIC_KEY] == _r3_ctx["host_pub"]
        _acc_x3 = _accessory_x(_sess3)
        assert ed25519_verify(_r3_ctx["host_pub"],
                              _acc_x3 + _r3_ctx["identifier"].encode() + _r3_ctx["host_pub"],
                              _tlv6_3[TLV_SIGNATURE]), "chu ky M6 sai"
        _r3_res["ok"] = True
        _rc.close()
    except Exception as e:
        _r3_res["err"] = e
    _r3t.join(timeout=15)
    _r3_srv.close()
    assert _r3_res.get("ok"), _r3_res
    assert _r3_pairing.get("res", {}).get("device_identifier") == "TEST-DEVICE-9.3", _r3_pairing
    assert _r3_stats["connections"] == 1, _r3_stats  # M1-M6 tron tren CUNG ket noi #1 nhu may that
    print("sb_pairsetup self-test: SRP server/client + Ed25519/ChaCha (cryptography) + handshake/M1-M2 socket ao + v8.2 (envelope originatedBy/seq + pairingData dict kind/startNewSession + K toi thieu + M1-M6 tron qua TCP that + ket noi rac/im lang) + v8.3 (requestIdentifier muc envelope + frame chia 2 doan + sequenceNumber dem lai tu 0 + raw frame log + mock nghiem test am) + v8.4 (correlationIdentifier.value trong handshake._0 + hoi quy requestIdentifier so o envelope + correlationIdentifier chuoi tran) + v8.5 (ket noi tham do 0 byte tra 'probe' + khong doi SRP ctx + TLS ClientHello bao magic sai co hex + accept 0.5s + frame dau 10s) + v8.6 (phan hoi handshake DUNG DANG BARISTORE: forRequestIdentifier=0 so nguyen, KHONG correlationIdentifier + log toan bo request/response JSON gon + thoi gian xu ly handshake ms + mock nghiem tu choi dang v8.5) + v8.7 (B day 384 byte toi thieu + attemptPairVerify=true tra 'pair-verify' + N 3072-bit dung) + v9.0 (phan hoi handshake ve dang BariStore + dong sau handshake tra 'closed-after-handshake' + log ket noi #N + handshake->M1 giay + accept ngay khong doi 0.05 giay + backlog 16) + v9.1 (recv/sendall RST/BrokenPipe doi thanh _PeerClosed 1 dong + mock TCP RST giua handshake tra sach) + v9.2 (M1 thang tren ket noi khac handshake van toi M2 cung PIN/ctx dung chung + M1 thang chua handshake bi tu choi + M1 tre 20 giay van toi M2 + log goi tin ra file pairing.log co SEND/RECV + hex + ket noi #1/#2) + v9.3 (M1 THAT dang event long trong plain — kind setupManualPairing, startNewSession true, sendingHost 'iPhone cua Hoang Da', data 'AAEABgEB' — host gui M2 tren cung ket noi + tron M1-M6 voi M3/M5 cung dang long + log 'M1 nhan duoc, dang gui M2' truoc SRP + M2 thu lai 1 lan neu loi) + v9.7 (M3 thu 16 bien the: 8 cu + H(g) dang g384; dinh danh/k doi qua cac lan Pair — 'Pair-Setup' x k=g1/g384 roi UUID host x k=g1/g384) + v9.8 (M5 thu 3 material chu ky + set_paired cap nhat web/PiP ngay khi ghep xong) + v10.0 (HOI QUY M5: chu ky M5 khong khop thi CHI WARN + tiep tuc luu file nhu v9.7, khong dung luong nua + dem tong M3 that bai + lich su to hop SRP + ghi thoi diem quang ba/M1 cho web) + v11.0 (SRP DANG DUY NHAT siboot-single: k=g384 ngay tu M2, dinh danh luon Pair-Setup, M3 chi thu 1 dang, du phong duy nhat k=g1 sau 2 lan that bai lien tiep; khoi phuc sau khi ngu: watchdog gap > 3.5 giay thi quang ba lai cung identity + tao lai listener cung cong) OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
