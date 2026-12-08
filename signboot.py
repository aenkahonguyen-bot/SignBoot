#!/usr/bin/env python3
# signboot 11.4.0 — tool RIENG cua SignDev, chi de cai SignDev lan dau.
# v11.0: 4 CACH LAM CUA SIBOOT (chi hoc y tuong, code 100% cua minh):
# (1) SRP DANG DUY NHAT — k=g384 ngay tu M2, dinh danh luon
# "Pair-Setup", M3 chi thu 1 dang (siboot-single), du phong duy nhat
# k=g1 sau 2 lan M3 that bai lien tiep; bo 16 bien the + xoay UUID.
# (2) Kich hoat popup Mang cuc bo bang 1 goi cau hoi mDNS (PTR
# _remotepairing._tcp.local) toi IP Wi-Fi:5353 — bo browse + TCP cu.
# (3) Quang ba MU 3 duong, khong doi nghe query truoc.
# (4) Khoi phuc sau khi ngu: watchdog gap > 3.5 giay thi tao lai
# toan bo socket, giu nguyen identity + ten host + cong listener.
# v10.0: HOI QUY v9.8 (loi that IMG_6139 + xac nhan 21:58) — v9.7 ghep
# duoc (20:53:30) vi M5 khong khop van tiep tuc luu file; v9.8 doi
# thanh "M5 khong khop thi DUNG LUONG + khong luu file" nen moi lan
# nhap dung PIN deu chet o M5, 2 lan la tool tat, quang ba dung, muc
# Pair chi xoay. v10.0 quay ve cach v9.7 (M5 sai thi CHI WARN + van
# luu file, Pair-Verify moi la bai test that) + quang ba lai VO HAN
# khi Pair-Setup that bai (khong dung sau 2 lan) + bo qua IP VPN
# 10.7.0.0/24 khi tinh ban ghi A + dung lai goi mDNS khi IP Wi-Fi
# doi + trang web hien goi y sau 30 giay khong co M1 + canh bao may
# tam khong phan hoi sau nhieu lan M3 that bai + ghi tong so lan M3
# that bai + to hop SRP tung lan vao log. Xem README-HUONG-DAN.md.
# v9.9: TU KHOI PHUC khi may da huy ghep noi (loi that IMG_6138):
# Pair-Verify loi vi may dong ket noi giua chung (Broken pipe) thi
# sao luu file cu sang rppairing.json.bak.<ngay-gio> (0600), xoa file
# goc, TU QUAY LAI buoc 2/7 Pair-Setup (quang ba lai, hien lai the PIN
# + PiP) — khong can user xoa file hay chay lai tool; Pair-Setup that
# bai 2 lan lien tiep moi hien loi 4 diem. Loi VPN/Wi-Fi (khong noi
# duoc ngay tu dau) bao RIENG "LocalDevVPN chua bat..." va KHONG xoa
# file ghep noi. Xem README-HUONG-DAN.md.
# v9.8: TU CHAY TIEP sau Pair-Setup (xoa cho nut 'Toi da bam Pair
# xong' 300 giay o sb_pairing.pair — loi 20:53:30 tren may that:
# ghep xong roi khong thay gi nua) + M5 thu 3 material chu ky, sai
# thi dung luong + bao loi ro thay vi luu file xau + chi so buoc moi
# (2 Pair-Setup, 3 Pair-Verify/TLS/CDTunnel, 4 lay UDID, 5 Apple ID,
# 6 chung chi, 7 ky+cai) + mock RPPairing server test tron luong.
# v8: giao dien web tieng Viet chay tren chinh may (127.0.0.1:18080) —
# chay 1 lenh, trang web tu mo, hien PIN + tien do + form Apple ID/2FA.
# Them --cli de chay lai luong terminal cu (debug).
# v8.7: sua loi chuyen sau luong Pair-Setup (nhom SRP 3072-bit dung,
# proof M1 dang toi thieu, B day 384 byte, moi ket noi 1 thread,
# attemptPairVerify dung ngay, PIN moi khi PIN cu sai, cong du phong,
# ten host doi theo identity, OPACK back-reference, bc-subnet tro lai)
# + mock iPhone nghiem ngat (sb_mockdevice) + --diag.
# Chay trong a-Shell / a-Shell mini bang python3 co san (native, co socket).
#   python3 signboot.py                (chay day du 7 buoc)
#   python3 signboot.py --check        (chi kiem tra dieu kien)
#   python3 signboot.py --selftest     (tu test phan lam duoc offline)
#   python3 signboot.py --diag         (chan doan handshake+M1+M2 vs mock)
#   python3 signboot.py --help
# Can: thu vien `cryptography` cua a-Shell (3.4.8) + quyen Local Network
# cho a-Shell (Cai dat > Quyen rieng tu & Bao mat > Mang cuc bo).
#
# KHONG dung code/file cua bat ky du an nao khac. Chi dung lai cac giao thuc cong khai
# (usbmux/lockdownd, Anisette v3, GSA SRP-6a, portal v1, zsign).
# Mat khau Apple ID CHI gui cho Apple, KHONG ghi log, KHONG luu file
# (tru khi user chon luu, file quyen 0600). Hay dung Apple ID PHU.
# CHUA TEST end-to-end tren iPhone that — cac buoc chua xong se BAO LOI
# RO thay vi gia vo thanh cong. Xem README-HUONG-DAN.md.

import os
import socket
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "signboot"))

from sb_common import (HOME, SIGNBOOT_VERSION, TARGET_APP_NAME, TARGET_BUNDLE_ID,
                       SignBootError, ask, ask_yes, fail, log, ok, step, stdin_is_tty, warn)
import sb_anisette
import sb_crypto
import sb_gsa
import sb_pairing
import sb_portal
import sb_signer
import sb_installer


def _tcp_probe(host, port, timeout=3.0):
    """Chi mo ket noi TCP toi (host, port) roi dong ngay — KHONG gui
    bat ky du lieu nao. Tra True neu noi duoc, False neu bi tu choi /
    het thoi gian. Dung de kiem tra LocalDevVPN co len khong."""
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except Exception:
        return False
    try:
        sock.close()
    except Exception:
        pass
    return True


def check_localdev(host="10.7.0.1", rppairing_port=49152, lockdown_port=62078):
    """Kiem tra LocalDevVPN co len khong — CHI BANG TCP CONNECT, KHONG
    gui QueryType, KHONG goi sb_pairing.connect_lockdown().

    LY DO (v7.3, sua loi v7.2): v7.2 kiem tra bang cach mo lockdownd roi
    gui QueryType tran. Tren iOS 27, lockdownd CHUA DUOC XAC THUC se
    reset ket noi ngay khi nhan QueryType ([Errno 54] Connection reset
    by peer — da chung minh tren iPhone that o v2/v3) cho toi khi xong
    RPPairing + TLS tunnel toi RSD. Nen kiem tra cu that bai NGAY CA KHI
    LocalDevVPN DA BAT, va dong bao "Hay bat LocalDevVPN" la sai, lam
    user tuong VPN chua bat.

    Kiem tra moi, theo thu tu:
      1) TCP toi 10.7.0.1:49152 (RPPairing — cong ma Pair-Setup dung
         dau tien): noi duoc => VPN + remotepairingd len, OK.
      2) Neu 49152 khong tra loi (may chua tung Pair co the khong co
         listener o cong nay — binh thuong): TCP toi 10.7.0.1:62078
         (lockdownd, chi connect, khong gui gi): noi duoc => VPN len, OK.
      3) Ca 2 deu khong noi duoc moi in checklist 3 diem va tra False.
    QueryType that chi duoc gui SAU Pair-Verify -> createListener ->
    TLS-PSK -> CDTunnel -> RSD (xem sb_pairing.pair/start_session)."""
    if _tcp_probe(host, rppairing_port):
        ok("LocalDevVPN OK — noi duoc %s:%d (RPPairing)" % (host, rppairing_port))
        return True
    log("Chua noi duoc %s:%d (RPPairing) — thu cong lockdownd %s:%d..."
        % (host, rppairing_port, host, lockdown_port))
    if _tcp_probe(host, lockdown_port):
        ok("LocalDevVPN OK — noi duoc %s:%d (lockdownd, chi connect, "
           "chua gui QueryType); RPPairing chua tra loi la binh thuong "
           "tren may chua tung Pair, Pair-Setup host mode van quang ba."
           % (host, lockdown_port))
        return True
    warn("Chua noi duoc iPhone qua LocalDevVPN (%s:%d va %s:%d deu khong "
         "tra loi)" % (host, rppairing_port, host, lockdown_port))
    print("  Kiem tra lai 3 thu nay roi chay lai:")
    print("  1) LocalDevVPN: mo app, bam Connect (phai hien da ket noi).")
    print("  2) Wi-Fi: dang bat Wi-Fi (khong dung 4G/5G).")
    print("  3) Quyen Mang cuc bo: Cai dat > Quyen rieng tu & Bao mat >")
    print("     Mang cuc bo > bat a-Shell.")
    return False


def _trigger_local_network_prompt(webui_port=None):
    """v11.0 — kich hoat popup quyen Mang cuc bo cho a-Shell (theo
    siboot): gui DUNG 1 goi cau hoi mDNS (PTR _remotepairing._tcp.local)
    bang UDP toi IP Wi-Fi cua chinh may, cong 5353 — truoc khi ghep
    noi lan dau. Chi can luu luong mang cuc bo THAT la iOS hien popup
    "Cho phep 'a-Shell mini' tim cac thiet bi tren mang cuc bo?".
    BO cach cu v9.6 (browse Bonjour + TCP toi cong web UI): browse
    chi hoi dich vu chung (khong phai _remotepairing) va TCP toi web
    UI chi la luu luong phu — goi cau hoi _remotepairing moi la dung
    thu iOS dung de hoi quyen. webui_port giu lai chi de tuong thich
    chu ky goi cu, khong dung nua.
    Neu quyen da bi TU CHOI tu truoc thi iOS CHI HOI 1 LAN, khong bao
    gio hien popup lai — phai bat tay trong Cai dat > Quyen rieng tu
    & Bao mat > Mang cuc bo > bat a-Shell. Tra True neu gui duoc goi."""
    try:
        from sb_mdns import send_local_network_trigger
        sent = send_local_network_trigger()
    except Exception as e:
        warn("Kich hoat popup Mang cuc bo loi: %s" % e)
        sent = False
    if sent:
        log("Da gui goi kich hoat Mang cuc bo — neu thay popup "
            "'Cho phep a-Shell mini...' thi bam CHO PHEP")
    else:
        warn("Khong gui duoc goi kich hoat Mang cuc bo — neu khong "
             "thay popup, quyen co the da bi TU CHOI tu truoc: iOS chi hoi "
             "1 lan, mo Cai dat > Quyen rieng tu & Bao mat > Mang cuc bo "
             "> bat a-Shell roi chay lai")
    return sent


def _self_test_check_localdev():
    """Test offline check_localdev() voi listener TCP gia tren 127.0.0.1:
    (a) connect-only thanh cong ma KHONG gui QueryType (server ghi lai
    byte nhan duoc, phai la rong); (b) ca 2 cong deu dong thi tra False
    ma khong crash."""
    import threading
    received = []

    def _dummy_server(port_holder):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port_holder.append(srv.getsockname()[1])
        srv.settimeout(5)
        try:
            conn, _addr = srv.accept()
        except socket.timeout:
            srv.close()
            return
        conn.settimeout(2)
        try:
            data = conn.recv(4096)
            received.append(data)
        except Exception:
            received.append(b"")
        conn.close()
        srv.close()

    ports = []
    t = threading.Thread(target=_dummy_server, args=(ports,), daemon=True)
    t.start()
    deadline = time.time() + 5
    while not ports and time.time() < deadline:
        time.sleep(0.05)
    assert ports, "khong mo duoc listener gia de test check_localdev"
    open_port = ports[0]
    # (a) cong mo: True, va server khong nhan duoc byte nao (khong QueryType).
    assert check_localdev(host="127.0.0.1", rppairing_port=open_port,
                          lockdown_port=59999) is True, \
        "check_localdev phai True khi cong RPPairing mo"
    t.join(timeout=6)
    assert received and received[0] == b"", \
        "check_localdev da gui du lieu (%r) — phai la connect-only, " \
        "khong QueryType" % (received[0] if received else None,)
    # (b) ca 2 cong dong: False, khong crash.
    assert check_localdev(host="127.0.0.1", rppairing_port=59998,
                          lockdown_port=59997) is False, \
        "check_localdev phai False khi ca 2 cong deu dong"
    print("  ✓ check_localdev v7.3: connect-only, khong gui QueryType, "
          "cong mo True / ca 2 dong False, khong crash")
    return 0


def selftest():
    """Tu test cac phan lam duoc offline (khong can iPhone, khong can Apple)."""
    print("signboot --selftest (chi test phan offline duoc)")
    # 1) DER + RSA thuan Python + CSR
    from sb_crypto import build_csr_pure
    pem, key = build_csr_pure("test@signdev.local")
    assert pem.startswith("-----BEGIN CERTIFICATE REQUEST-----"), "CSR PEM sai"
    assert key["n"] > 0 and key["e"] == 65537
    print("  ✓ RSA-2048 + CSR (Python thuan) OK")
    # 2) SRP: tinh M1 voi du lieu gia — chi kiem tra khong crash + M1 dai 32 byte
    import hashlib
    a_bytes, m1, m2 = sb_gsa._srp_m1("test@icloud.com", "matkhau", b"\x01" * 16, (2).to_bytes(256, "big"))
    assert len(m1) == 32 and len(m2) == 32
    print("  ✓ SRP-6a M1/M2 (32 byte) OK")
    # 3) Anisette: tao machine_id + parse header gia
    mid = sb_anisette.machine_id()
    assert mid
    h = sb_anisette._headers_from_json({"X-Apple-I-MD": "QUJD", "X-Apple-I-MD-M": "eA=="})
    assert h["X-Apple-I-MD"] == "QUJD"
    print("  ✓ Anisette parse header OK")
    # 4) plist encode/decode (GSA/lockdownd)
    from sb_common import plist_decode, plist_encode
    obj = {"MessageType": "Pair", "ProtocolVersion": "2"}
    assert plist_decode(plist_encode(obj)) == obj
    print("  ✓ plist encode/decode OK")
    # 4b) v7.2: ask_yes/ask EOF-safe (loi v7.1: chay qua `curl | sh`
    # stdin la pipe nen input() gap EOF va crash).
    from sb_common import _self_test as _common_self_test
    assert _common_self_test() == 0
    print("  ✓ sb_common: ask_yes/ask tra default khi stdin EOF / khong phai tty OK")
    # 4c) v7.3: check_localdev connect-only, khong gui QueryType (loi v7.2:
    # kiem tra cu gui QueryType tran nen iOS 27 reset, bao sai la VPN chua bat
    # du user da bat LocalDevVPN).
    assert _self_test_check_localdev() == 0
    # 4d) v7.4: in phien ban cryptography, canh bao neu cu hon 3.4.8
    # (muc tieu tuong thich), nhung KHONG dung lai o 3.4.8 — loi v7.3
    # la code dung public_bytes_raw() (chi co tu 42+) trong khi a-Shell
    # chi co 3.4.8. Ban test o day la ban moi, code phai chay ca 2 ban.
    try:
        import cryptography as _cg
        print("  - cryptography %s (muc tieu tuong thich: 3.4.8 cua a-Shell tro len)" % _cg.__version__)
        _maj, _min = (int(x) for x in str(_cg.__version__).split(".")[:2])
        if (_maj, _min) < (3, 4):
            print("  ! CANH BAO: cryptography cu hon 3.4.8 — mot so API co the thieu, van thu chay tiep")
    except Exception as _e:
        print("  ! Khong doc duoc phien ban cryptography: %s" % _e)
    import sb_cryptolib, sb_mdns, sb_keepalive, sb_pairsetup, sb_rppairing, sb_webui, sb_rsd
    assert sb_webui._self_test() == 0
    print("  ✓ Web UI v11.0: server 0.0.0.0 (mo bang 127.0.0.1) + the quyen Mang cuc bo (canh bao iOS chi hoi 1 lan) + /api/lan-url + /api/ping (CORS, dem lan_pings) + /api/permission-ok + PIN + POST Apple ID khong lo mat khau + set_paired (ghep xong xoa PIN khoi trang, an the PIN + nut Pair, /api/status tra pin='' + paired=true) + chi so buoc moi (2 Pair-Setup, 3 Pair-Verify/TLS, 4 UDID, 5 Apple ID, 6 chung chi, 7 ky+cai) + goi y 30 giay khong co M1 + canh bao may tam khong phan hoi sau nhieu lan M3 that bai OK")
    assert sb_cryptolib._self_test() == 0
    print("  ✓ cryptography: Ed25519/X25519/ChaCha (vector RFC) + fallback 3.4.8 OK")
    assert sb_mdns._self_test() == 0
    print("  ✓ mDNS unicast v11.0: ten host doi theo identity + bc-subnet (BO IPv6, chua chung minh) + duong loi tat vinh vien + nhip 1s/3s + QUANG BA MU 3 duong khong doi query + goi cau hoi _remotepairing kich hoat Local Network + sent_once + khoi dong lai cung identity OK")
    assert sb_keepalive._self_test() == 0
    print("  ✓ keepalive v11.0: PiP HTML + watchdog + burst + suspend hook (gap > 3.5 giay thi tao lai socket) OK — BO afplay (a-Shell khong co), chi giu <audio> WAV im lang")
    assert sb_pairsetup._self_test() == 0
    print("  ✓ Pair-Setup host v11.0: M2/M4/M6 long trong message.plain._0.event (dung khung may that) + M3 cho 120 giay (KHONG gui lai M2) + M3/M5 nhan tren BAT KY ket noi nao + M3 chi thu DANG DUY NHAT siboot-single (k=g384, dinh danh luon Pair-Setup) + M3 sai proof gui M4 loi + PIN moi + DOI TO HOP o M1 ke chi giua k=g384/g1 (khong xoay UUID) + SRP-3072 dung + PIN-o-M1 + cong ngau nhien + handshake + M1-M6 tron qua TCP that + B day 384 + attemptPairVerify tra 'pair-verify' + dong sau handshake tra 'closed-after-handshake' + dong sau M2 tra 'closed-after-m2' + log ket noi #N + M1 thang tren ket noi khac + log goi tin ra file + M5 thu 3 material chu ky (spec/host_pub/cu), sai thi CHI WARN + TIEP TUC luu file nhu v9.7 (HOI QUY v9.8) + dem tong M3 that bai + lich su to hop SRP + ghi thoi diem quang ba/M1 + set_paired cap nhat web/PiP ngay khi ghep xong OK")
    assert sb_rppairing._self_test() == 0
    print("  ✓ RPPairing v11.0: chi quet cong 49152-49156 (BO quet 49152-65535) + X25519/HKDF/SRP-3072 (N safe prime)/OPack + rppairing_lockdown tu chay tiep sau Pair-Setup (cap nhat buoc 2->3 tren web, khong doi nut bam) + TU KHOI PHUC stale-pairing (phan loai loi Pair-Verify stale/vpn/other + sao luu + xoa file cu + quay lai Pair-Setup, toi da 3 lan) + QUANG BA LAI VO HAN khi Pair-Setup that bai (khong dung sau 2 lan nhu v9.9) OK")
    # v11.4: RSD + RemoteXPC (moi) — XPC round-trip + wrapper + UUID
    # host co dinh + handshake voi mock RSD.
    assert sb_rsd._self_test() == 0
    print("  ✓ RSD v11.4: XPC encode/decode + wrapper + host_uuid co dinh + RSD handshake (HTTP/2 + RemoteXPC, ban dich vu + Properties) voi mock RSD OK")
    # 4e) v8.7: mock iPhone nghiem ngat — full M1-M6 vs host that +
    # test am (host sai dang, host cham) + run_diag.
    # v11.0: mock CHI CO TRONG REPO, KHONG SHIP trong goi cai (install.sh
    # khong tai sb_mockdevice.py) — tren may khach thi BO QUA phan nay
    # thay vi crash ImportError; chay --selftest tu repo thi van du.
    try:
        import sb_mockdevice
    except ImportError:
        print("  - Mock iPhone: BO QUA (sb_mockdevice.py chi co trong repo, khong ship trong goi cai)")
        sb_mockdevice = None
    if sb_mockdevice is not None:
        # v11.1 — CHAN LECH PHIEN BAN mock/host (loi CI v11.0): ban
        # v11.0 day len git THIEU sb_mockdevice.py nen repo chay mock
        # v10.0 (k=g1) voi host v11.0 (k=g384) — M3 bi tu choi, mock
        # bao nham "M4 proof khop dang KHONG dang nao". Kiem tra dang
        # SRP mac dinh cua mock co khop host khong TRUOC khi chay test.
        import inspect as _insp
        _mock_k = _insp.signature(
            sb_mockdevice._mock_srp_client).parameters["k_g_form"].default
        _host_k = sb_pairsetup._make_session_ctx(None).get("k_form")
        if _mock_k != _host_k:
            raise AssertionError(
                "Mock/Host LECH DANG SRP: mock mac dinh k=%r, host mac "
                "dinh k=%r — up file sb_mockdevice.py CUNG PHIEN BAN "
                "voi host len repo (khong duoc bo file nay khi day len "
                "git)" % (_mock_k, _host_k))
        assert sb_mockdevice._self_test() == 0
        print("  ✓ Mock iPhone nghiem ngat v11.0 (CHI TRONG REPO, KHONG SHIP TRONG GOI CAI): full M1-M6 + PIN-o-M1 + test am + M1 thang tren ket noi khac + M1 cham 20 giay cung ket noi + M3 tren ket noi KHAC + M3 sai PIN (M4 loi + PIN moi + ghep lai) + SRP client DOC LAP (_mock_srp_client, khong dung srp_client_*) + M3 dang duy nhat khop ngay lan 1 (k=g384) + M3 dang padded/min-u/H(g)-g384 bi TU CHOI (test am) + dinh danh UUID khong bao gio duoc thu (chi doi k g384<->g1) + GHEP LAI 2 lan deu khop ngay lan dau + KHOI PHUC SAU KHI NGU (advertiser restart cung identity + listener tao lai cung cong + phien Pair giua chung van xong) + M2/M4/M6 CHI chap nhan dang long trong message.plain._0.event + TRON LUONG Pair-Setup -> Pair-Verify -> createListener -> TLS-PSK -> CDTunnel -> lockdownd QueryType (MockRPPairingServer) + M5 dang host_pub van khop + M5 chu ky SAI thi CHI WARN + van luu file (hoi quy v9.7) + STALE PAIRING tu khoi phuc (file cu -> Broken pipe -> sao luu + xoa -> Pair-Setup moi -> tron luong toi QueryType) + M5 LA + STALE van tron luong toi QueryType + GHEP LAI SAU KHI HUY (2 lan Pair-Setup lien tiep, identity + ten host + PIN moi) + VPN TAT bao ro 'LocalDevVPN chua bat', KHONG xoa file + --diag OK")
    # 5) Ky Mach-O that (CodeDirectory + CMS + superblob) tren Mach-O test
    import tempfile
    tmpdir = tempfile.mkdtemp(prefix="signboot-selftest-")
    try:
        import sb_signer
        sb_signer.selftest_signer(tmpdir)
        print("  ✓ Ky Mach-O (slack/shift/FAT/ky lai) + tu kiem tra OK")
    except Exception as e:
        print("  ✗ Tu test ky Mach-O LOI: %s" % e)
        raise
    # 6) Cai dat qua AFC + InstallationProxy voi mock server
    try:
        import sb_installer
        sb_installer.selftest_installer(tmpdir)
        print("  ✓ Cai dat (AFC upload + InstallationProxy) voi mock server OK")
    except Exception as e:
        print("  ✗ Tu test cai dat LOI: %s" % e)
        raise
    finally:
        import shutil
        shutil.rmtree(tmpdir, ignore_errors=True)
    print("Tu test xong: cac phan offline OK (gom ky Mach-O that + cai dat mock).")
    print("Pairing/Anisette/GSA/portal + ky/cai tren iPhone that van CHUA test.")


def _run_flow(ipa_path, check_only, webui):
    """Chay 7 buoc. webui=None -> luong terminal cu (--cli).
    webui=WebUIState -> moi cau nhap (Apple ID, 2FA, P12, UDID, IPA,
    tiep tuc, xac nhan Pair) doi tren trang web, khong go terminal."""
    from sb_common import ask as _ask, ask_yes as _ask_yes
    ui = webui

    def _set_step(n, title):
        if ui is not None:
            ui.set_step(n, title)
        step(n, 7, title)

    def _log_device(text):
        if ui is not None:
            ui.set_device_info(text)

    try:
        # [1/7] Kiem tra LocalDevVPN
        _set_step(1, "Kiểm tra LocalDevVPN + mạng")
        if not check_localdev():
            if check_only:
                return 1
            if ui is not None:
                log("Web UI: doi ban chon 'Thu tiep' / 'Dung lai' tren trang web...")
                if not ui.wait_continue(timeout=900):
                    return 1
            elif not stdin_is_tty():
                print("\nChua noi duoc iPhone va khong hoi duoc ban (stdin khong")
                print("phai terminal). Bat LocalDevVPN > Connect roi chay lai")
                print("tu terminal a-Shell: python3 signboot.py")
                return 2
            elif not _ask_yes("Tiep tuc du khong noi duoc iPhone?", default=False):
                return 1
        if check_only:
            print("Kiem tra xong.")
            return 0

        # [2/7] Ghep noi + lay thong tin may
        _set_step(2, "Ghép nối iPhone (Pair-Setup)")
        udid, _record = sb_pairing.pair()
        if not udid:
            if ui is not None:
                log("Web UI: doi ban nhap UDID tren trang web...")
                udid = ui.wait_udid(timeout=900)
            else:
                udid = _ask("Nhap UDID cua may (40 ky tu, lay tu udid.tech hoac SideStore)")
        if len(udid) != 40:
            warn("UDID nhap vao dai %d ky tu (chuan la 40) — Apple co the tu choi" % len(udid))
        # v11.4 (theo siboot device/session.py): pair() da chay xong
        # Pair-Setup -> Pair-Verify -> TLS -> CDTunnel -> RSD ->
        # GetValue lay UDID (phien RSD cua pair() dong ngay sau do);
        # mo phien RSD MOI de hoi ten may/iOS (GetValue thang sau
        # StartService, khong Pair/StartSession kieu cu), roi dong.
        session = sb_pairing.start_session()
        try:
            info = sb_pairing.query_device_info(session)
        finally:
            session.close()
        _log_device("%s • iOS %s" % (info.get("DeviceName") or "iPhone",
                                     info.get("ProductVersion") or "?"))
        ok("May: %s • iOS %s • UDID %s..." % (info.get("DeviceName"), info.get("ProductVersion"), str(info.get("UniqueDeviceID"))[:8]))

        # [5/7] Anisette + Dang nhap Apple ID + 2FA
        # v9.8: buoc [3/7] Pair-Verify/TLS/CDTunnel va [4/7] lay UDID
        # da chay ben trong sb_pairing.pair() o buoc [2/7] roi — toi
        # day chi so buoc da o 4, tiep tuc len 5 luon.
        _set_step(5, "Đăng nhập Apple ID")
        anisette = sb_anisette.get_headers()
        if ui is not None:
            log("Web UI: doi ban nhap Apple ID tren trang web...")
            email, password = ui.wait_appleid(timeout=900)
        else:
            email = _ask("Email Apple ID (nen dung ID PHU)")
            password = _ask("Mat khau Apple ID", secret=True)
        try:
            session = sb_gsa.sign_in(email, password, anisette)
        except sb_gsa.Needs2FA as _need2fa:
            if ui is not None:
                log("Web UI: Apple doi ma 2FA — doi ban nhap tren trang web...")
                code = ui.wait_2fa(timeout=900)
            else:
                code = _ask("Ma 2FA 6 so (gui ve thiet bi tin cay / SMS)")
            # v8.1: kem session headers tu GSA (X-Apple-ID-Session-Id,
            # scnt) — idmsa bat buoc co khi xac minh ma 2FA.
            session = sb_gsa.verify_2fa(code, email, password, anisette,
                                        session_id=_need2fa.session_id,
                                        scnt=_need2fa.scnt)
        password = None  # xoa khoi bo nho ngay sau khi dung xong
        if session["is_paid"]:
            ok("Tai khoan tra phi — chung chi 1 nam, khong gioi han 3 app")
        else:
            warn("Tai khoan mien phi — chung chi 7 ngay, toi da 3 app")

        # [6/7] Chung chi + profile
        _set_step(6, "Tạo chứng chỉ + profile")
        device_id = sb_portal.register_device(session, anisette, udid)
        csr_pem = sb_crypto.make_key_and_csr(email)
        cert_id, cert_der, _exp = sb_portal.request_certificate(session, anisette, csr_pem)
        sb_crypto.save_cert_der(cert_der)
        prov = sb_portal.create_profile(session, anisette, TARGET_BUNDLE_ID, cert_id, device_id)
        with open(os.path.join(HOME, "signdev.mobileprovision"), "wb") as f:
            f.write(prov)
        if ui is not None:
            log("Web UI: doi ban dat mat khau P12 tren trang web...")
            p12_pw = ui.wait_p12(timeout=900)
        else:
            p12_pw = _ask("Dat mat khau cho file P12 (de SignDev dung sau nay)", secret=True)
        sb_crypto.export_p12(p12_pw)
        p12_pw = None

        # [7/7] Ky IPA SignDev + cai len may (v9.8: gop buoc ky va
        # buoc cai cu lai — buoc 3-4 da dung cho Pair-Verify / UDID)
        _set_step(7, "Ký + cài SignDev")
        if not ipa_path:
            if ui is not None:
                log("Web UI: doi ban nhap duong dan IPA tren trang web...")
                ipa_path = ui.wait_ipa(timeout=900)
            else:
                ipa_path = _ask("Duong dan file IPA %s CHUA KY (tu GitHub Artifacts)" % TARGET_APP_NAME)
        out_ipa = os.path.join(HOME, "SignDev-signed.ipa")
        cert_pem = os.path.join(HOME, "signdev.cert.pem")
        sb_signer.sign_ipa(ipa_path, os.path.join(HOME, "signdev.mobileprovision"),
                           cert_pem, sb_crypto.KEY_PATH, out_ipa)

        # v11.4: mo phien RSD MOI de cai (moi phien RSD la 1 ket noi
        # CDTunnel moi; phien hoi thong tin may o buoc 2 da dong).
        # install_signed_ipa(session, ipa, bundle_id): up len
        # /PublicStaging/signboot-<hex12>.ipa qua AFC (header 40 byte,
        # FileOpen mode-truoc) -> installation_proxy Install
        # PackageType Developer -> xoa file tam tren may.
        session = sb_pairing.start_session()
        try:
            sb_installer.install_signed_ipa(session, out_ipa, TARGET_BUNDLE_ID)
        finally:
            session.close()
        if ui is not None:
            ui.set_done()
        print("\nXONG! Vao Cai dat > Cai dat chung > VPN & Quan ly thiet bi >")
        print("tin cay Apple ID %s, roi mo %s len dung." % (email, TARGET_APP_NAME))
        print("Sau nay %s tu gia han trong tab Apple ID, khong can signboot nua." % TARGET_APP_NAME)
        return 0
    except SignBootError as e:
        if ui is not None:
            ui.set_error(str(e))
        print("\n✗ THAT BAI (khong gia vo thanh cong): %s" % e)
        print("Gui lai cho anh: anh chup man hinh doan log tren + buoc dang chay.")
        return 2
    except KeyboardInterrupt:
        print("\nDa dung lai theo yeu cau.")
        return 130


def main():
    args = sys.argv[1:]
    # v11.0: --debug bat che do debug goi tin (in hex + JSON day du ra
    # man hinh); mac dinh TAT — luong khach chi log 1 dong moi buoc,
    # hex day du chi ghi ra file pairing.log.
    if "--debug" in args or os.environ.get("SIGNBOOT_DEBUG") == "1":
        from sb_common import set_debug_packet_log
        set_debug_packet_log(True)
        print("signboot: che do --debug BAT — man hinh se in them hex goi tin (mac dinh TAT)")
    if "--help" in args or "-h" in args:
        print("signboot %s — cai %s (%s) lan dau, bang Apple ID cua chinh ban." % (SIGNBOOT_VERSION, TARGET_APP_NAME, TARGET_BUNDLE_ID))
        print("Dung: python3 signboot.py [--cli | --check | --selftest | --diag | --ipa <duong-dan-IPA>]")
        print("Mac dinh (v8): mo giao dien web tieng Viet o http://127.0.0.1:18080/")
        print("  --cli: chay luong terminal cu (go lenh trong a-Shell, debug).")
        print("  --diag: chan doan handshake+M1+M2 vs mock iPhone nghiem ngat (khong can may that).")
        print("  --debug: in them hex goi tin + JSON day du ra man hinh (mac dinh chi log 1 dong moi buoc, hex chi ghi ra file pairing.log).")
        print("Can: iOS 27+, Wi-Fi, LocalDevVPN da Connect, a-Shell/a-Shell mini, Apple ID PHU.")
        print("Va: a-Shell duoc cap quyen Local Network (Cai dat > Mang cuc bo).")
        return 0
    if "--selftest" in args:
        selftest()
        return 0
    if "--diag" in args:
        # v8.7: chi chay handshake+M1+M2 vs mock, khong can may that.
        # v11.0: mock chi co trong repo — tren may khach (goi cai
        # khong co sb_mockdevice.py) thi bao ro thay vi crash.
        try:
            from sb_mockdevice import run_diag
        except ImportError:
            print("Chan doan (mock) chi co trong repo — goi cai tren may nay khong co sb_mockdevice.py.")
            return 2
        return run_diag()

    print("signboot %s — cai %s lan dau (chi 1 app nay, khong cai app khac)" % (SIGNBOOT_VERSION, TARGET_APP_NAME))
    print("CANH BAO: hay dung Apple ID PHU, khong dung Apple ID chinh.")
    print("Can: a-Shell duoc cap quyen Local Network (Cai dat > Quyen rieng tu")
    print("& Bao mat > Mang cuc bo > bat a-Shell) + LocalDevVPN da Connect.")
    print("Trang web se xin quyen Mang cuc bo luc mo len — thay popup")
    print("'Cho phep a-Shell mini...' thi bam CHO PHEP, roi bam 'Da cho phep' tren trang.")
    print("Mat khau chi gui cho Apple, khong ghi log, khong gui cho server nao khac.")
    ipa_path = None
    if "--ipa" in args:
        ipa_path = args[args.index("--ipa") + 1]
    check_only = "--check" in args

    if "--cli" in args:
        # v9.6: kich hoat popup quyen Mang cuc bo + doi xac nhan truoc
        # khi ghep noi (luong terminal khong co trang web de bam nut).
        _trigger_local_network_prompt()
        print("Neu thay popup 'Cho phep a-Shell mini tim cac thiet bi tren")
        print("mang cuc bo?' thi bam CHO PHEP. Neu khong thay: Cai dat >")
        print("Quyen rieng tu & Bao mat > Mang cuc bo > bat a-Shell.")
        if stdin_is_tty() and not _ask_yes(
                "Da bam CHO PHEP o popup (hoac da bat a-Shell trong Cai dat > Mang cuc bo)?",
                default=True):
            print("Bat quyen Mang cuc bo cho a-Shell roi chay lai.")
            return 1
        return _run_flow(ipa_path, check_only, None)

    # v8 (mac dinh): giao dien web — server chay o thread rieng, luong
    # 7 buoc chay o thread chinh, moi cau nhap doi tren trang web.
    # v9.1: neu web UI KHONG khoi dong duoc (vd cong bi chiem, loi
    # socket) thi chay luong terminal thay the, KHONG dung ca tool truoc
    # khi ghep noi bat dau.
    from sb_webui import STATE as _ui, auto_open_url, start_webui
    from sb_webui import AlreadyRunning as _AlreadyRunning
    try:
        _server, _port, _url = start_webui()
    except _AlreadyRunning as e:
        # v11.4: da co ban SignBoot cu dang chay — KHONG chay them
        # ban moi (2 ban = 2 cong, user coi nham tab cu mai) va KHONG
        # roi ve luong terminal (cung lam roi luong cu). Dung lai,
        # bao URL ban cu de mo tab do.
        print("\nDA CO 1 ban SignBoot dang chay: %s" % e)
        print("Mo tab web do ra dung tiep. Muon chay lai tu dau: tat tab")
        print("a-Shell cu truoc, roi chay lai: python3 signboot.py")
        return 1
    except Exception as e:
        print("Web UI khong mo duoc (%s: %s) — chay luong terminal thay the."
              % (type(e).__name__, e))
        return _run_flow(ipa_path, check_only, None)
    _ui.set_step(0, "Đang chuẩn bị…")
    # v9.6: kich hoat popup quyen Mang cuc bo TRUOC KHI mo trang web
    # (browse Bonjour that + TCP toi web UI qua IP Wi-Fi) — de iOS hien
    # popup luc a-Shell dang o truoc, truoc khi trang web mo len che
    # man hinh. Trang web mo xong se fetch them 1 lan nua (/api/ping).
    _trigger_local_network_prompt(_port)
    opened = auto_open_url(_url)
    print("Giao dien web: %s" % _url)
    if opened:
        print("Trang web da tu mo (%s) — lam theo huong dan tren trang." % opened)
    else:
        print("Khong tu mo duoc trang web — mo bang tay: %s" % _url)
        print("  (trong a-Shell: internalbrowser %s)" % _url)
    # v9.6: BUOC 0 — doi user bam "Da cho phep" tren trang web (toi da
    # 300 giay) TRUOC KHI ghep noi. Het gio thi canh bao roi chay tiep
    # (quyen co the da duoc cap tu truoc; neu Pair that bai, kiem tra
    # Cai dat > Mang cuc bo — iOS chi hoi 1 lan, neu da bam TU CHOI
    # truoc day thi popup khong bao gio hien lai).
    try:
        if _ui.wait_permission(timeout=300):
            ok("Da cho phep Mang cuc bo — bat dau ghep noi")
        else:
            warn("Het 300 giay cho nut 'Da cho phep' — chay tiep (quyen co the "
                 "da duoc cap tu truoc; neu Pair that bai, kiem tra Cai dat > "
                 "Quyen rieng tu & Bao mat > Mang cuc bo > a-Shell)")
    except Exception as e:
        warn("Cho quyen Mang cuc bo loi (%s) — chay tiep" % e)
    try:
        return _run_flow(ipa_path, check_only, _ui)
    except Exception as e:
        # v9.1: loi khong ngo NGOAI SignBootError (da bat trong
        # _run_flow) va KeyboardInterrupt — ghi 1 dong, KHONG in
        # traceback dai ra terminal roi tat nhu IMG_6120.
        print("\n✗ LOI KHONG NGO: %s: %s" % (type(e).__name__, e))
        print("Gui lai cho anh: anh chup man hinh doan log tren + buoc dang chay.")
        try:
            _ui.set_error("%s: %s" % (type(e).__name__, e))
        except Exception:
            pass
        return 2
    finally:
        try:
            _server.shutdown()
            _server.server_close()
        except Exception:
            pass


if __name__ == "__main__":
    sys.exit(main())
