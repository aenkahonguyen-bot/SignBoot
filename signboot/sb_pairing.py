# sb_pairing.py — signboot v4: tu ghep noi iPhone voi chinh no qua LocalDevVPN.
#
# Kien truc (theo libimobiledevice / SideStore minimuxer, mo ta cong khai):
#   LocalDevVPN chi phan xa goi tin: noi toi 10.7.0.1:<cong> se toi chinh
#   dich vu do cua iPhone. Co 2 dich vu khac nhau, dung nham la bi reset:
#   - 10.7.0.1:49152 = RPPairing (remotepairingd, wire protocol 26, XPC),
#     KHONG hieu plist lockdownd.
#   - 10.7.0.1:62078 = lockdownd (cong chuan).
#
# Luong v3 (sua loi v2 — v2 noi thang vao 49152 roi gui QueryType cua
# lockdownd, nen iOS reset ket noi ngay: ConnectionResetError [Errno 54]):
#   1) Mo usbmuxd: noi TCP toi usbmuxd (10.7.0.1:27015, du phong
#      127.0.0.1:27015), gui {"MessageType": "Connect", "DeviceID": 0
#      (thu 1 neu 0 khong duoc), "PortNumber": htons(62078),
#      "ProtocolVersion": "2"}. usbmuxd tra Number == 0 la thanh cong,
#      socket luc nay la 1 ong noi thang toi lockdownd.
#      Go i tin usbmuxd: 4 byte do dai LITTLE-endian + plist XML.
#   2) Neu khong co usbmuxd nao tra loi (tren iPhone thuong khong co
#      usbmuxd chay san), noi thang TCP toi lockdownd 10.7.0.1:62078
#      qua LocalDevVPN — duong nay duoc ghi trong tai lieu cong khai
#      cua cac tool loopback (Madeira, TouchSynthesis).
#   3) Tren socket lockdownd, moi goi tin = 4 byte do dai BIG-endian +
#      plist XML (khac voi usbmuxd!). Gui QueryType truoc de kiem tra,
#      roi ValidatePair (neu co file cu) / Pair / StartSession / GetValue.
#   4) Pair: giong v2 (iOS hien ma 6 so trong Cai Dat > Che do nha phat
#      trien > "Pair with signboot"). Luu PairRecord vao
#      <HOME>/pairing.plist, quyen 0600. Lan sau dung lai file nay.
#
# !!! CHUA TEST tren iPhone that — day la phan kho nhat va de vo nhat.
# Neu QueryType tren 62078 van bi reset, nghia la lockdownd tren iOS 27
# doi phien RPPairing pair-verify + duong ham TLS toi RSD truoc (luong
# ma siboot/AltLoad dung), chu khong chap nhan QueryType tran nua.
# Truong hop do v3 se BAO LOI THAT (in ro duong nao da thu + loi goc),
# khong gia vo da ghep noi xong. Chi tinh la xong khi lockdownd tra
# "Pair" thanh cong VA StartSession tra ve session co hieu luc.

import os
import plistlib
import socket
import struct
import uuid

from sb_common import (DEVICE_HOST, LOCKDOWN_HOST, LOCKDOWN_PORT,
                       USBMUXD_HOSTS, HOME, SignBootError, ask, ask_yes,
                       log, ok, warn)
import base64, subprocess

PAIRING_PATH = os.path.join(HOME, "pairing.plist")
HOST_ID_PATH = os.path.join(HOME, "host.json")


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
    Thu 2 duong, theo thu tu:
      1) usbmuxd Connect -> lockdownd 62078 (luong chuan libimobiledevice).
      2) Noi thang TCP 10.7.0.1:62078 qua LocalDevVPN (duong loopback).
    Duong nao duoc thi dung duong do, ghi log ro rang. Ca 2 deu loi thi
    bao loi that kem loi goc cua tung duong, khong gia vo thanh cong."""
    errors = []
    # Duong 0 (v4): RPPairing + TLS toi RSD — duong dung tren iOS 27.
    try:
        from sb_rppairing import rppairing_lockdown
        return rppairing_lockdown()
    except Exception as e:
        errors.append('RPPairing: %s' % e)
        warn('RPPairing chua duoc: %s' % e)
    # Duong 1: qua usbmuxd.
    try:
        mux = connect_usbmuxd()
    except SignBootError as e:
        errors.append("usbmuxd: %s" % e)
        mux = None
    if mux is not None:
        try:
            return _usbmux_connect_lockdown(mux)
        except SignBootError as e:
            errors.append("usbmuxd Connect: %s" % e)
            try:
                mux.close()
            except Exception:
                pass
    # Duong 2: noi thang lockdownd qua LocalDevVPN.
    log("Thu noi thang lockdownd %s:%d qua LocalDevVPN..." % (LOCKDOWN_HOST, LOCKDOWN_PORT))
    try:
        sock = socket.create_connection((LOCKDOWN_HOST, LOCKDOWN_PORT), timeout=15)
        ok("Da noi thang lockdownd %s:%d" % (LOCKDOWN_HOST, LOCKDOWN_PORT))
        return sock
    except Exception as e:
        errors.append("noi thang lockdownd: %s" % e)
        raise SignBootError(
            "Khong mo duoc lockdownd — da thu ca 2 duong:\n"
            "  - %s\n"
            "Hay chac chan:\n"
            "  1) LocalDevVPN da bat Connect (doi hien Connected)\n"
            "  2) Dang dung Wi-Fi (khong dung 4G/5G)\n"
            "  3) a-Shell duoc cap quyen Local Network\n"
            "  4) Che do nha phat trien (Developer Mode) da bat" % "\n  - ".join(errors))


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
    """Ghep noi (hoac dung lai file cu). Tra (udid, pair_record)."""
    ids = _host_ids()
    sock = connect_lockdown()
    try:
        # Buoc 0: hoi loai may de chac chan dang noi lockdownd that.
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
        # Buoc 2: gui Pair — iOS se doi user xac nhan trong Cai Dat.
        log("Dang gui yeu cau ghep noi. iOS se hien ma 6 so...")
        print("\n  >>> MO CAI DAT NGAY BAY GIO:")
        print("  Cài đặt > Quyền riêng tư & Bảo mật > Chế độ nhà phát triển")
        print("  Keo xuong cuoi > bam 'Pair with signboot'")
        print("  Nhap mat khau may, roi nhap ma 6 so hien tren man hinh.\n")
        input("  Bam Enter o a-Shell SAU KHI da bam 'Pair' trong Cai Dat... ")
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
