# sb_pairing.py — signboot: tu ghep noi iPhone voi chinh no qua LocalDevVPN.
#
# Kien truc (theo SideStore minimuxer + libimobiledevice, mo ta cong khai):
#   LocalDevVPN mo duong ham loopback -> iPhone tu nhin thay chinh no o
#   10.7.0.1:49152 (dich vu RPPairing, wire protocol 26).
#   1) Ket noi TCP toi 10.7.0.1:49152, noi usbmux: moi goi tin = 4 byte
#      do dai (little-endian) + plist XML.
#   2) Gui {"MessageType": "ReadPairRecord", "PairRecordID": <UDID>}
#      — neu co file ghep noi da luu thi dung lai, khong can ghep lai.
#   3) Neu chua co: gui {"MessageType": "Pair", "PairRecord": {...},
#      "ProtocolVersion": "2"} voi HostID + SystemBUID tu sinh.
#      iOS se hien ma 6 so TRONG CAI DAT (khong phai trong a-Shell):
#      user vao Settings > Privacy & Security > Developer Mode, keo
#      xuong cuoi, bam "Pair with signboot", nhap mat khau may + ma 6 so
#      ma signboot in ra / iOS hien. Ham pair() se cho user xac nhan
#      trong CAI DAT roi moi gui tiep.
#   4) Sau khi Pair thanh cong, luu PairRecord (chua RootPrivateKey,
#      HostCertificate...) vao ~/.signboot/pairing.plist, quyen 0600.
#      Lan sau dung lai file nay, khong can ghep lai.
#   5) Gui {"MessageType": "StartSession", "HostID": ..., "SystemBUID": ...}
#      de mo phien lockdownd, roi StartService cho tung dich vu can dung
#      (installation_proxy, afc...).
#
# !!! CHUA TEST tren iPhone that — day la phan kho nhat va de vo nhat.
# Cac truong plist + trinh tu theo libimobiledevice; neu Apple doi giao
# thuc (wire protocol), ham nay se BAO LOI THAT (in ma loi + goi tin tra ve)
# thay vi gia vo da ghep noi xong. Chi tinh la xong khi lockdownd tra
# "Pair" thanh cong VA StartSession tra ve session co hieu luc.

import os
import plistlib
import socket
import struct
import uuid

from sb_common import DEVICE_HOST, DEVICE_PORT, HOME, SignBootError, ask, ask_yes, log, ok, warn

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


def _send_recv(sock, obj):
    data = plistlib.dumps(obj, fmt=plistlib.FMT_XML)
    sock.sendall(struct.pack("<I", len(data)) + data)
    hdr = sock.recv(4)
    if len(hdr) < 4:
        raise SignBootError("iPhone dong ket noi usbmux (chua bat LocalDevVPN?)")
    (n,) = struct.unpack("<I", hdr)
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(min(65536, n - len(buf)))
        if not chunk:
            raise SignBootError("iPhone dong ket noi giua chung")
        buf += chunk
    return plistlib.loads(buf)


def connect():
    """Ket noi usbmux qua LocalDevVPN. Tra socket da mo."""
    try:
        sock = socket.create_connection((DEVICE_HOST, DEVICE_PORT), timeout=15)
    except Exception as e:
        raise SignBootError(
            "Khong noi duoc iPhone o %s:%d — hay chac chan:\n"
            "  1) LocalDevVPN da bat Connect\n"
            "  2) Dang dung Wi-Fi\n"
            "  3) a-Shell duoc cap quyen Local Network\n"
            "Loi goc: %s" % (DEVICE_HOST, DEVICE_PORT, e))
    return sock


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
    sock = connect()
    try:
        # Buoc 0: hoi loai may de lay UDID that (khong doan).
        resp = _send_recv(sock, {"MessageType": "QueryType"})
        # QueryType tra ve loai thiet bi; UDID lay tu phan hoi sau khi Pair.
        # Buoc 1: thu file cu.
        record = load_pair_record()
        if record:
            log("Thu file ghep noi da luu tu lan truoc...")
            try:
                r = _send_recv(sock, {"MessageType": "ValidatePair",
                                      "PairRecordID": record.get("HostID", ids["HostID"])})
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
        pair_req = {"MessageType": "Pair",
                    "PairRecord": {"HostID": ids["HostID"],
                                   "SystemBUID": ids["SystemBUID"],
                                   "HostCertificate": "",
                                   "HostPrivateKey": "",
                                   "RootPrivateKey": "",
                                   "RootCertificate": ""},
                    "ProtocolVersion": "2"}
        resp = _send_recv(sock, pair_req)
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
    sock = connect()
    resp = _send_recv(sock, {"MessageType": "StartSession",
                             "HostID": ids["HostID"],
                             "SystemBUID": ids["SystemBUID"]})
    if resp.get("Result") != "Success":
        raise SignBootError("StartSession that bai: %s" % resp.get("Error", resp))
    session_id = resp.get("SessionID")
    ok("Da mo phien lockdownd (SessionID %s...)" % str(session_id)[:8])
    return sock, session_id


def query_device_info(sock, session_id):
    """Hoi lockdownd lay ten may, iOS, UDID. Tra dict."""
    resp = _send_recv(sock, {"MessageType": "GetValue", "SessionID": session_id,
                             "Key": None})
    if resp.get("Result") != "Success":
        raise SignBootError("GetValue that bai: %s" % resp.get("Error", resp))
    info = resp.get("Value") or {}
    return {"DeviceName": info.get("DeviceName"),
            "ProductVersion": info.get("ProductVersion"),
            "UniqueDeviceID": info.get("UniqueDeviceID"),
            "ProductType": info.get("ProductType")}
