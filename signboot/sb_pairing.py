# sb_pairing.py — signboot v7: tu ghep noi iPhone voi chinh no qua LocalDevVPN.
#
# v7: lockdownd CHI mo qua RPPairing + TLS toi RSD (sb_rppairing).
# Da xoa duong usbmuxd Connect va noi thang 10.7.0.1:62078 o connect_lockdown()
# — tren iOS 27 lockdownd khong chap nhan QueryType tren socket tran nua.
# Cac ham usbmuxd cu (connect_usbmuxd, _usbmux_connect_lockdown, connect)
# van giu lai vi sb_installer._connect_service dung chung de mo cong DICH VU
# sau StartService — duong do chua duoc kiem chung tren iOS 27.
# Pair/ValidatePair/StartSession/GetValue tren phien lockdownd giu nguyen
# (framing big-endian + plist XML), chi khac la socket nay chay tren duong
# ham CDTunnel chu khong phai socket tran.
#
# Kien truc (theo libimobiledevice / SideStore minimuxer, mo ta cong khai):
#   LocalDevVPN chi phan xa goi tin: noi toi 10.7.0.1:<cong> se toi chinh
#   dich vu do cua iPhone. Co 2 dich vu khac nhau, dung nham la bi reset:
#   - 10.7.0.1:49152 = RPPairing (remotepairingd, wire protocol 19/26),
#     KHONG hieu plist lockdownd.
#   - 10.7.0.1:62078 = lockdownd (cong chuan) — chi noi duoc qua duong ham.
#
# !!! CHUA TEST tren iPhone that — day la phan kho nhat va de vo nhat.
# Chi tinh la xong khi lockdownd tra "Pair" thanh cong VA StartSession
# tra ve session co hieu luc. Loi se BAO LOI THAT, khong gia vo thanh cong.

import os
import plistlib
import socket
import struct
import uuid

from sb_common import (DEVICE_HOST, LOCKDOWN_HOST, LOCKDOWN_PORT,
                       USBMUXD_HOSTS, HOME, PairingDiagnosisError,
                       SignBootError, ask, ask_yes,
                       log, ok, warn)
import base64, subprocess

PAIRING_PATH = os.path.join(HOME, "pairing.plist")
HOST_ID_PATH = os.path.join(HOME, "host.json")


def _set_step(n, title):
    """v9.8 — cap nhat chi so buoc tren trang web + log (neu co web UI).
    Goi kieu lazy-import de khong vo vong tron import; loi thi bo qua
    (luong terminal van chay binh thuong)."""
    try:
        from sb_webui import STATE as _WS
        _WS.set_step(n, title)
    except Exception:
        pass


def _host_ids():
    import json
    if os.path.exists(HOST_ID_PATH):
        with open(HOST_ID_PATH) as f:
            return json.load(f)
    ids = {"HostID": str(uuid.uuid4()).upper(),
           "SystemBUID": str(uuid.uuid4()).upper()}
    with open(HOST_ID_PATH, "w") as f:
        json.dump(ids, f)
    os.chmod(HOST_ID_PATH, 0o600)
    return ids


def _host_cert():
    """Tao khoa + chung chi host that bang openssl (neu co), tra (cert_b64, key_b64).
    v2/v3 gui chuoi rong — lockdownd co the tu choi. Khong co openssl thi
    BAO LOI THAT, khong gui rong nua."""
    cert_path = os.path.join(HOME, "host_cert.pem")
    key_path = os.path.join(HOME, "host_key.pem")
    if os.path.exists(cert_path) and os.path.exists(key_path):
        with open(cert_path, "rb") as f: cert = f.read()
        with open(key_path, "rb") as f: key = f.read()
        return base64.b64encode(cert).decode(), base64.b64encode(key).decode()
    try:
        subprocess.run(["openssl", "version"], capture_output=True, timeout=10, check=True)
    except Exception:
        raise SignBootError("Can openssl de tao chung chi host cho Pair, nhung a-Shell khong co openssl — khong the gui Pair that (khong gui chuoi rong nua)")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", key_path,
                    "-out", cert_path, "-days", "3650", "-nodes", "-subj", "/CN=signboot"],
                   capture_output=True, timeout=60, check=True)
    os.chmod(key_path, 0o600)
    with open(cert_path, "rb") as f: cert = f.read()
    with open(key_path, "rb") as f: key = f.read()
    ok("Da tao chung chi host that bang openssl (luu o %s)" % cert_path)
    return base64.b64encode(cert).decode(), base64.b64encode(key).decode()


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise SignBootError("iPhone dong ket noi giua chung (nhan duoc %d/%d byte)" % (len(buf), n))
        buf += chunk
    return buf


def _usbmux_send_recv(sock, obj):
    """Gui/nhan 1 goi tin usbmuxd: 4 byte do dai LITTLE-endian + plist XML."""
    data = plistlib.dumps(obj, fmt=plistlib.FMT_XML)
    try:
        sock.sendall(struct.pack("<I", len(data)) + data)
        hdr = _recv_exact(sock, 4)
    except SignBootError:
        raise
    except Exception as e:
        raise SignBootError("usbmuxd dong ket noi (chua bat LocalDevVPN?): %s" % e)
    (n,) = struct.unpack("<I", hdr)
    if n <= 0 or n > 16 * 1024 * 1024:
        raise SignBootError("usbmuxd tra ve do dai goi tin bat thuong: %d" % n)
    return plistlib.loads(_recv_exact(sock, n))


def _lockdown_send_recv(sock, obj):
    """Gui/nhan 1 goi tin lockdownd: 4 byte do dai BIG-endian + plist XML.
    (lockdownd dung big-endian, khac voi usbmuxd — gui sai la bi reset.)"""
    data = plistlib.dumps(obj, fmt=plistlib.FMT_XML)
    try:
        sock.sendall(struct.pack(">I", len(data)) + data)
        hdr = _recv_exact(sock, 4)
    except SignBootError:
        raise
    except Exception as e:
        raise SignBootError(
            "lockdownd dong ket noi khi gui %s: %s\n"
            "  Co the do: LocalDevVPN vua ngat, hoac lockdownd tren iOS 27 "
            "doi phien RPPairing + duong ham TLS toi RSD truoc (xem README v3)."
            % (obj.get("MessageType") or obj.get("Request"), e))
    (n,) = struct.unpack(">I", hdr)
    if n <= 0 or n > 16 * 1024 * 1024:
        raise SignBootError("lockdownd tra ve do dai goi tin bat thuong: %d" % n)
    return plistlib.loads(_recv_exact(sock, n))


# _send_recv giu lai lam bi danh cua usbmuxd (sb_installer dung no cho
# lenh usbmuxd Connect mo cong dich vu). Len lockdownd PHAI dung
# _lockdown_send_recv (big-endian), khong dung ham nay.
_send_recv = _usbmux_send_recv


def connect_usbmuxd():
    """Ket noi toi usbmuxd (cong chuan 27015). Tra socket usbmuxd tho.
    Thu 10.7.0.1 truoc, roi 127.0.0.1. Loi thi bao ro ca 2 duong da thu."""
    errors = []
    for host, port in USBMUXD_HOSTS:
        try:
            sock = socket.create_connection((host, port), timeout=10)
            log("Da noi usbmuxd o %s:%d" % (host, port))
            return sock
        except Exception as e:
            errors.append("%s:%d (%s)" % (host, port, e))
    raise SignBootError(
        "Khong noi duoc usbmuxd — da thu: %s.\n"
        "  Tren iPhone thuong khong co usbmuxd chay san, day la binh thuong; "
        "signboot se tu doi sang noi thang lockdownd 10.7.0.1:62078."
        % "; ".join(errors))


def connect():
    """Ket noi usbmuxd (tuong thich nguoc voi v2 / sb_installer).
    Tra socket usbmuxd tho — CHUA phai socket lockdownd."""
    return connect_usbmuxd()


def _usbmux_connect_lockdown(usbmux_sock):
    """Tren socket usbmuxd, mo ong toi lockdownd (cong 62078).
    PortNumber PHAI la htons(62078). Tra socket do (gio la lockdownd)."""
    last_err = None
    for device_id in (0, 1):
        try:
            resp = _usbmux_send_recv(usbmux_sock, {
                "MessageType": "Connect",
                "DeviceID": device_id,
                "PortNumber": socket.htons(LOCKDOWN_PORT),
                "ProtocolVersion": "2"})
        except SignBootError as e:
            last_err = str(e)
            break
        if resp.get("Result") == "Success" or resp.get("Number") == 0:
            ok("usbmuxd Connect mo lockdownd thanh cong (DeviceID %s)" % device_id)
            return usbmux_sock
        last_err = "usbmuxd tra ve %s" % str(resp)[:200]
    raise SignBootError("usbmuxd Connect toi lockdownd that bai: %s" % last_err)


def connect_lockdown():
    """Mo ket noi lockdownd, tra socket lockdownd (dung framing big-endian).
    v7 — CHI DUONG RPPairing: Pair-Verify -> createListener -> TLS-PSK ->
    CDTunnel -> RSD -> lockdownd (sb_rppairing.rppairing_lockdown).
    DA XOA 2 duong cu (usbmuxd Connect, noi thang TCP 10.7.0.1:62078):
    tren iOS 27 lockdownd khong chap nhan QueryType tren socket tran nua
    (bi reset ngay, loi v2) — gui lockdownd tren socket tran la sai.
    Luu y: sb_installer._connect_service o v8.1 mo cong DICH VU (AFC,
    InstallationProxy) QUA DUONG HAM CDTunnel truoc (sb_pairing.
    open_service_stream), chi roi ve usbmuxd Connect / noi thang TCP
    khi phien khong co tunnel — duong cu chua duoc kiem chung tren
    iOS 27 va se ghi warn ro rang khi phai dung toi.
    v9.9: loi da duoc chan doan ro nguyen nhan o sb_rppairing
    (PairingDiagnosisError — vd "LocalDevVPN chua bat", "Pair-Setup
    that bai 2 lan") duoc tra thang, KHONG ghi de bang checklist 4
    diem chung chung nua."""
    try:
        from sb_rppairing import rppairing_lockdown
        return rppairing_lockdown()
    except PairingDiagnosisError:
        raise
    except Exception as e:
        raise SignBootError(
            "Khong mo duoc lockdownd qua RPPairing (duong duy nhat o v7): %s\n"
            "Hay chac chan:\n"
            "  1) LocalDevVPN da bat Connect (doi hien Connected)\n"
            "  2) Dang dung Wi-Fi (khong dung 4G/5G)\n"
            "  3) a-Shell duoc cap quyen Local Network\n"
            "     (Cai dat > Quyen rieng tu & Bao mat > Mang cuc bo > bat a-Shell)\n"
            "  4) Che do nha phat trien (Developer Mode) da bat va da Pair" % e)


def open_service_stream(session_sock, port):
    """v8.1 — Mo 1 ket noi toi dich vu lockdownd o cong `port` QUA
    DUONG HAM CDTunnel (mux), tra _TunnelSocket dung duoc nhu socket
    thuong (sendall/recv/close). Day la duong DUNG tren iOS 17+:
    cong dich vu ma StartService tra ve chi noi duoc ben trong duong
    ham (toi ::1:port), khong phai qua TCP thang 10.7.0.1:port.
    session_sock phai la socket do connect_lockdown() tra ve (co
    .tunnel). Khong co tunnel thi bao loi ro thay vi roi am ve duong cu."""
    tunnel = getattr(session_sock, "tunnel", None)
    if tunnel is None:
        raise SignBootError(
            "Khong mo duoc dich vu o cong %d qua duong ham: phien "
            "lockdownd nay khong co CDTunnel (socket khong phai do "
            "connect_lockdown() v8.1 tra ve). Hay chay lai tu buoc "
            "Pair-Setup." % port)
    try:
        from sb_cdtunnel import CDTunnelError
    except Exception:
        CDTunnelError = Exception
    try:
        stream = tunnel.connect(port)
    except Exception as e:
        raise SignBootError(
            "Khong mo duoc dich vu o cong %d qua duong ham CDTunnel: %s"
            % (port, e))
    from sb_rppairing import _TunnelSocket
    log("Dich vu o cong %d: da mo qua duong ham CDTunnel (mux, ::1:%d)"
        % (port, port))
    return _TunnelSocket(stream, tunnel=tunnel)


def load_pair_record():
    if os.path.exists(PAIRING_PATH):
        with open(PAIRING_PATH, "rb") as f:
            return plistlib.load(f)
    return None


def save_pair_record(record):
    with open(PAIRING_PATH, "wb") as f:
        plistlib.dump(record, f)
    os.chmod(PAIRING_PATH, 0o600)


def pair(udid_hint=None):
    """Ghep noi (hoac dung lai file cu). Tra (udid, pair_record).

    v9.8 — TU CHAY TIEP, KHONG DOI USER BAM NUT NAO:
    Pair-Setup xong -> connect_lockdown() tu chay Pair-Verify ->
    createListener -> TLS-PSK -> CDTunnel -> lockdownd (xem
    rppairing_lockdown, buoc 2->3) -> QueryType lay UDID (buoc 4) ->
    gui lockdownd Pair ngay. v9.7 doi o day toi 300 giay cho nut
    'Toi da bam Pair xong' tren trang web — user da bam Pair trong
    Cai Dat tu buoc Pair-Setup roi nen nut do khong bao gio duoc bam,
    trang web + PiP dung yen o buoc 2/7 (loi 20:53:30 tren may that:
    'ghep noi duoc roi khong thay gi nua'). Da XOA cho doi do: yeu cau
    Pair cua lockdownd TU NO hien hop 'Tin cay may tinh nay?' tren
    may va doi user bam Tin cay tren MAY (khong phai tren trang web);
    neu may da tin cay roi thi tra ve ngay."""
    ids = _host_ids()
    sock = connect_lockdown()
    try:
        # Buoc 0: hoi loai may de chac chan dang noi lockdownd that.
        _set_step(4, "Đang lấy UDID từ máy…")
        resp = _lockdown_send_recv(sock, {"MessageType": "QueryType",
                                          "Label": "signboot"})
        qtype = resp.get("Type")
        if qtype and qtype != "com.apple.mobile.lockdown":
            raise SignBootError(
                "May tra ve loai dich vu la %s, khong phai lockdownd "
                "(com.apple.mobile.lockdown). May co the dang o che do khoi phuc." % qtype)
        ok("Da noi lockdownd (QueryType: %s)" % (qtype or "khong ro"))
        # Buoc 1: thu file cu.
        record = load_pair_record()
        if record:
            log("Thu file ghep noi da luu tu lan truoc...")
            try:
                r = _lockdown_send_recv(sock, {"MessageType": "ValidatePair",
                                               "PairRecordID": record.get("HostID", ids["HostID"]),
                                               "Label": "signboot"})
                if r.get("Result") == "Success":
                    ok("File ghep noi cu van dung duoc — khong can ghep lai")
                    return record.get("DeviceID") or udid_hint, record
                warn("File cu het hieu luc, se ghep lai")
            except Exception as e:
                warn("Kiem tra file cu loi (%s), se ghep lai" % e)
        # Buoc 2: gui Pair — lockdownd Pair (khac voi Pair-Setup o
        # buoc tren: Pair-Setup RPPairing da xong trong connect_lockdown
        # o buoc 0, user da bam 'Pair with signboot' + nhap ma PIN roi).
        # Buoc nay chi la lockdownd Pair bang chung chi host: neu iOS
        # hoi "Tin cay may tinh nay?" thi bam Tin cay. v8.1 sua thong
        # bao cu (bao user bam Pair + nhap ma 6 so lan nua — sai buoc).
        log("Dang gui yeu cau Pair toi lockdownd (chung chi host)...")
        print("\n  >>> NEU iOS HOI 'Tin cay may tinh nay?': bam Tin cay.")
        print("  (Buoc Pair-Setup + ma PIN 6 so da xong o tren roi.)\n")
        # v9.8: GUI NGAY, KHONG DOI nut 'Toi da bam Pair xong' tren
        # trang web nua (loi v9.7: cho 300 giay vo ich — user da Pair
        # trong Cai Dat roi). Yeu cau Pair tu hien hop 'Tin cay may
        # tinh nay?' tren may va doi user bam Tin cay TREN MAY; neu
        # may da tin cay thi tra ve ngay lap tuc.
        host_cert, host_key = _host_cert()
        pair_req = {"MessageType": "Pair",
                    "PairRecord": {"HostID": ids["HostID"],
                                   "SystemBUID": ids["SystemBUID"],
                                   "HostCertificate": host_cert,
                                   "HostPrivateKey": host_key,
                                   "RootPrivateKey": host_key,
                                   "RootCertificate": host_cert},
                    "ProtocolVersion": "2",
                    "Label": "signboot"}
        resp = _lockdown_send_recv(sock, pair_req)
        if resp.get("Result") != "Success":
            err = resp.get("Error", resp)
            raise SignBootError(
                "Ghep noi that bai: %s\n"
                "Thu lai: tat LocalDevVPN roi bat lai, chay lai signboot, "
                "va chac chan da bam 'Pair with signboot' trong Cai Dat." % err)
        record = resp.get("PairRecord") or pair_req["PairRecord"]
        save_pair_record(record)
        udid = resp.get("DeviceID") or record.get("DeviceID") or udid_hint
        ok("Da ghep noi xong — file da luu, lan sau khong can ghep lai")
        return udid, record
    finally:
        sock.close()


def start_session():
    """Mo phien lockdownd sau khi da Pair. Tra (socket, session_id)."""
    ids = _host_ids()
    record = load_pair_record()
    if not record:
        raise SignBootError("Chua co file ghep noi — chay buoc Pair truoc")
    sock = connect_lockdown()
    resp = _lockdown_send_recv(sock, {"MessageType": "StartSession",
                                      "HostID": ids["HostID"],
                                      "SystemBUID": ids["SystemBUID"],
                                      "Label": "signboot"})
    if resp.get("Result") != "Success":
        raise SignBootError("StartSession that bai: %s" % resp.get("Error", resp))
    session_id = resp.get("SessionID")
    ok("Da mo phien lockdownd (SessionID %s...)" % str(session_id)[:8])
    return sock, session_id


def query_device_info(sock, session_id):
    """Hoi lockdownd lay ten may, iOS, UDID. Tra dict."""
    resp = _lockdown_send_recv(sock, {"MessageType": "GetValue", "SessionID": session_id,
                                      "Key": None, "Label": "signboot"})
    if resp.get("Result") != "Success":
        raise SignBootError("GetValue that bai: %s" % resp.get("Error", resp))
    info = resp.get("Value") or {}
    return {"DeviceName": info.get("DeviceName"),
            "ProductVersion": info.get("ProductVersion"),
            "UniqueDeviceID": info.get("UniqueDeviceID"),
            "ProductType": info.get("ProductType")}
