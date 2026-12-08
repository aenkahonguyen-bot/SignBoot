# sb_pairing.py — signboot v11.4: ghep noi iPhone voi chinh no qua LocalDevVPN.
#
# v11.4 — VIET LAI LUONG SAU PAIR-SETUP theo siboot (device/session.py +
# device/services.py, chi hoc PHUONG PHAP, code viet lai 100% cua SignDev):
#   Pair-Setup (host mode, sb_pairsetup — DA CHUNG MINH tren iPhone that
#   06:03 08/12) -> Pair-Verify -> createListener -> TLS-PSK -> CDTunnel
#   handshake -> RSD (RemoteXPC handshake -> ban dich vu + UDID) ->
#   lockdownd GetValue GUI THANG sau StartService.
#   BO HOAN TOAN duong cu: lockdownd Pair/ValidatePair/StartSession voi
#   chung chi host tao bang openssl (a-Shell co the khong co openssl;
#   tren iOS 27 lockdownd khong chap nhan QueryType tren socket tran
#   nua, chi chap nhan qua RSD sau khi Pair-Verify xong). File
#   pairing.plist cu (chung chi host) khong dung nua — file ghep noi
#   duy nhat la rppairing.json (Ed25519/X25519, sb_rppairing).
#   Cung BO: usbmuxd Connect + noi thang TCP 10.7.0.1:port cho dich vu
#   (tren iOS 17+, cong dich vu chi noi duoc ben trong duong ham, qua
#   TEN RSD chu khong phai cong).
#
# Kien truc:
#   LocalDevVPN chi phan xa goi tin: noi toi 10.7.0.1:<cong> se toi chinh
#   dich vu do cua iPhone. Co 2 dich vu khac nhau, dung nham la bi reset:
#   - 10.7.0.1:49152 = RPPairing (remotepairingd, wire protocol 19),
#     KHONG hieu plist lockdownd.
#   - Cong RSD chi co sau CDTunnel handshake (trong phan hoi
#     clientHandshakeRequest), khong phai 62078 co dinh.
#
# !!! CHUA TEST tren iPhone that — phan sau Pair-Setup chi moi test
# offline voi mock RSD (sb_mockdevice). Chi tinh la xong khi lockdownd
# tra GetValue thanh cong VA InstallationProxy tra Status == "Complete"
# tren may that. Loi se BAO LOI THAT, khong gia vo thanh cong.

import os
import plistlib
import socket
import struct
import uuid

from sb_common import (DEVICE_HOST, HOME, PairingDiagnosisError,
                       SignBootError, log, ok, warn)

PAIRING_PATH = os.path.join(HOME, "pairing.plist")  # file cu, khong dung nua (giu ten de code cu khong vo)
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


# ------------------------------------------------------- kiem tra duong di
def udp_echo(host, data, wait=0.6):
    """v11.4 (theo siboot session.py udp_echo): gui 1 datagram UDP tu
    1 cong ngau nhien toi host:cong-do — LocalDevVPN phan xa goi tin
    cho 10.7.0.1 ve lai cho chinh socket gui (doi nguon/dich, giu
    nguyen cong). Tra True neu du lieu phan hoi ve trong `wait` giay.
    Dung de phan biet 'VPN chua bat' voi 'cong dich vu dong'."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for _ in range(8):
            port = 49152 + int.from_bytes(os.urandom(2), "big") % 16383
            if port == 62078:
                continue
            try:
                s.bind(("0.0.0.0", port))
                break
            except OSError:
                continue
        else:
            raise OSError("khong co cong UDP trong")
        s.connect((host, port))
        s.send(data)
        end = __import__("time").monotonic() + wait
        got = b""
        while True:
            left = end - __import__("time").monotonic()
            if left <= 0:
                return False
            s.settimeout(left)
            try:
                got += s.recv(256)
            except (socket.timeout, ConnectionRefusedError):
                return False
            if data in got:
                return True
    finally:
        s.close()


def check_route():
    """v11.4 (theo siboot session.py route): None neu Wi-Fi + LocalDevVPN
    deu co, khong thi tra ly do ('Khong co Wi-Fi' / 'LocalDevVPN chua
    bat'). Kiem tra Wi-Fi truoc (ifconfig en0 co IPv4), vi echo UDP
    van ve ca khi dung 4G/5G."""
    try:
        from sb_mdns import detect_wifi_ip
        if not detect_wifi_ip():
            log("Duong di: khong co Wi-Fi (en0 khong co IPv4)")
            return "Khong co Wi-Fi. Vao Wi-Fi roi thu lai."
    except Exception:
        pass
    for _ in range(2):
        word = ("signboot %s" % os.urandom(8).hex()).encode()
        try:
            if udp_echo(DEVICE_HOST, word, 0.6):
                return None
            log("Duong di: khong co phan hoi tu %s" % DEVICE_HOST)
        except OSError as e:
            log("Duong di: %s: %s" % (DEVICE_HOST, e))
        __import__("time").sleep(0.3)
    return ("LocalDevVPN chua bat. Mo LocalDevVPN roi bam Connect.")


# ------------------------------------------------------- file ghep noi cu
def load_pair_record():
    """File pairing.plist cu (chung chi host) — v11.4 khong dung nua.
    Giu lai de code cu khong vo; luon tra None neu file khong co."""
    if os.path.exists(PAIRING_PATH):
        with open(PAIRING_PATH, "rb") as f:
            return plistlib.load(f)
    return None


def save_pair_record(record):
    with open(PAIRING_PATH, "wb") as f:
        plistlib.dump(record, f)
    os.chmod(PAIRING_PATH, 0o600)


# ------------------------------------------------------- phien RSD
def connect_lockdown():
    """Mo phien RSD toi iPhone, tra RSDSession (sb_rsd).
    v11.4: Pair-Verify -> createListener -> TLS-PSK -> CDTunnel
    handshake -> RSD (sb_rppairing.rppairing_lockdown). Loi da duoc
    chan doan ro o sb_rppairing (PairingDiagnosisError) duoc tra thang,
    KHONG ghi de bang checklist 4 diem chung chung nua."""
    try:
        from sb_rppairing import rppairing_lockdown
        return rppairing_lockdown()
    except PairingDiagnosisError:
        raise
    except Exception as e:
        raise SignBootError(
            "Khong mo duoc phien RSD qua RPPairing (duong duy nhat o v11.4): %s\n"
            "Hay chac chan:\n"
            "  1) LocalDevVPN da bat Connect (doi hien Connected)\n"
            "  2) Dang dung Wi-Fi (khong dung 4G/5G)\n"
            "  3) a-Shell duoc cap quyen Local Network\n"
            "     (Cai dat > Quyen rieng tu & Bao mat > Mang cuc bo > bat a-Shell)\n"
            "  4) Che do nha phat trien (Developer Mode) da bat va da Pair" % e)


def open_service_stream(session, service_names):
    """v11.4 — Mo 1 dich vu RSD theo TEN (vd ("com.apple.afc.shim.remote",)).
    Tra ServiceConn (sb_rsd) dung duoc nhu ket noi plist. session phai
    la RSDSession do connect_lockdown() tra ve. Khong con mo dich vu
    theo CONG qua usbmux/TCP thang nua."""
    if session is None or not hasattr(session, "open_service"):
        raise SignBootError(
            "Khong mo duoc dich vu %s: phien RSD khong hop le — chay lai "
            "tu buoc Pair-Setup." % (service_names[0] if service_names else "?"))
    try:
        return session.open_service(service_names)
    except Exception as e:
        raise SignBootError("Khong mo duoc dich vu %s qua RSD: %s"
                            % (service_names[0] if service_names else "?", e))


def pair(udid_hint=None):
    """Ghep noi (hoac dung lai file cu). Tra (udid, pair_record).

    v11.4: Pair-Setup xong (sb_pairsetup, tu chay trong
    connect_lockdown) -> Pair-Verify -> TLS -> CDTunnel -> RSD ->
    lockdownd GetValue lay UDID. KHONG gui lockdownd Pair bang chung
    chi host nua — tren iOS 27, sau khi Pair-Setup xong thi may da
    tin cay host nay roi; UDID lay tu Properties cua RSD handshake
    (hoac GetValue neu RSD khong tra)."""
    _set_step(4, "Đang lấy UDID từ máy…")
    session = connect_lockdown()
    try:
        udid = session.udid or ""
        if not udid:
            info = query_device_info(session)
            udid = str(info.get("UniqueDeviceID") or "")
        if not udid:
            udid = udid_hint or ""
        if not udid:
            raise SignBootError(
                "Khong lay duoc UDID tu may (RSD khong tra UniqueDeviceID) — "
                "nhap UDID bang tay tren trang web (lay o udid.tech hoac SideStore).")
        ok("Da noi RSD — UDID %s..." % udid[:8])
        # pair_record: file ghep noi RPPairing (rppairing.json).
        from sb_rppairing import load_rppairing_file
        record = load_rppairing_file() or {}
        record["DeviceID"] = udid
        return udid, record
    finally:
        session.close()


def start_session():
    """Mo phien RSD moi sau khi da Pair. Tra RSDSession (giu song
    cho toi khi xong viec — dung session.close() de dong)."""
    session = connect_lockdown()
    ok("Da mo phien RSD (UDID %s...)" % (session.udid[:8] if session.udid else "?"))
    return session


def query_device_info(session):
    """Hoi lockdownd lay ten may, iOS, UDID qua RSD. Tra dict.
    v11.4: GetValue gui thang sau StartService (sb_rsd), khong can
    SessionID, khong can Pair/StartSession."""
    from sb_rsd import lockdown_get_values
    info = lockdown_get_values(session)
    return {"DeviceName": info.get("DeviceName"),
            "ProductVersion": info.get("ProductVersion"),
            "UniqueDeviceID": info.get("UniqueDeviceID"),
            "ProductType": info.get("ProductType")}
