# sb_mdns.py — signboot v6.1: quang ba Bonjour/mDNS PURE PYTHON, 100% code cua SignDev.
# Viet lai tu RFC 6762/6763, khong copy code tu bat ky du an nao, chi dung
# socket/UDP multicast cua stdlib. Quang ba dich vu:
#   _remotepairing-pairable-host._tcp.local
# de iPhone thay host nay trong Cai dat > Developer Mode > Pair with signboot.
#
# LOI v6 da sua (2026-12-07, test tren iPhone that):
#   v6 mo socket UDP, chi set TTL/LOOP, khong set IP_MULTICAST_IF, khong
#   bind, khong chon interface. Khi LocalDevVPN dang bat, tuyen mac dinh
#   di qua VPN (utun) — utun khong co tuyen multicast toi 224.0.0.251 nen
#   sendto() loi "[Errno 65] No route to host" va iPhone khong thay gi
#   trong Cai dat > Developer Mode.
#   v6.1: (1) phat hien IP Wi-Fi that (UDP connect toi 8.8.8.8, khong gui
#   du lieu), (2) set IP_MULTICAST_IF = IP Wi-Fi, TTL=255, LOOP=1,
#   SO_REUSEADDR, (3) thu gui lan luot qua Wi-Fi -> mac dinh -> loopback,
#   ghi ro interface + errno da thu, (4) ban ghi A dung IP Wi-Fi that
#   (v6 cung nhac 10.7.0.1 — do la dia chi loopback qua VPN, may khong
#   noi toi listener 49153 qua do duoc), (5) them unicast toi chinh IP
#   Wi-Fi:5353 de may tu thay minh.
# CHUA TEST tren iPhone that — chi kiem tra offline (goi tin tu giai ma duoc).
import secrets
import socket
import struct
import threading
import time

from sb_common import SignBootError, log, warn
from sb_siphash import auth_tag

MDNS_GROUP = "224.0.0.251"
MDNS_PORT = 5353
SERVICE_TYPE = "_remotepairing-pairable-host._tcp.local"
LOCAL_SUFFIX = ".local"


def detect_wifi_ip():
    """Lay IP Wi-Fi that cua may (khong gui du lieu di).
    Mo UDP socket toi 8.8.8.8:80 roi doc getsockname — chi hoi he dieu
    hanh tuyen nao se dung, khong gui goi tin nao. Loi thi tra None."""
    for target in (("8.8.8.8", 80), ("1.1.1.1", 80)):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(target)
            ip = s.getsockname()[0]
            s.close()
            if ip and not ip.startswith("127."):
                return ip
        except Exception:
            continue
    return None


def _encode_name(name):
    out = b""
    for part in name.rstrip(".").split("."):
        b = part.encode()
        out += bytes([len(b)]) + b
    return out + b"\x00"


def _encode_txt(records):
    out = b""
    for k, v in records:
        item = ("%s=%s" % (k, v)).encode()
        out += bytes([len(item)]) + item
    return out


def build_mdns_packet(service_instance, host_name, port, txt_records, ttl=120, host_ip=None):
    """Goi tra loi mDNS (response) gom PTR + SRV + TXT + A.
    service_instance: vd 'SignBoot._remotepairing-pairable-host._tcp.local'
    host_name: vd 'signboot.local'. host_ip: IP Wi-Fi that — ban ghi A
    phai la IP nay (may se noi toi IP nay:port). Khong co thi tu phat
    hien, cuoi cung moi dung 10.7.0.1 (loopback qua VPN). Tra bytes."""
    ip = host_ip or detect_wifi_ip() or "10.7.0.1"
    try:
        a_bytes = socket.inet_aton(ip)
    except Exception:
        ip = "10.7.0.1"
        a_bytes = socket.inet_aton(ip)
    flags = 0x8400  # response, authoritative
    qd, an, ns, ar = 0, 4, 0, 1
    pkt = struct.pack(">HHHHHH", 0, flags, qd, an, ns, ar)
    # PTR: _remotepairing-pairable-host._tcp.local -> instance
    pkt += _encode_name(SERVICE_TYPE)
    pkt += struct.pack(">HHIH", 12, 0x8001, ttl, len(_encode_name(service_instance)))
    pkt += _encode_name(service_instance)
    # SRV: instance -> host:port (priority 0, weight 0)
    pkt += _encode_name(service_instance)
    srv = struct.pack(">HHH", 0, 0, port) + _encode_name(host_name)
    pkt += struct.pack(">HHIH", 33, 0x8001, ttl, len(srv)) + srv
    # TXT: instance -> TXT records
    pkt += _encode_name(service_instance)
    txt = _encode_txt(txt_records)
    pkt += struct.pack(">HHIH", 16, 0x8001, ttl, len(txt)) + txt
    # A: host -> IP Wi-Fi that (v6 cung nhac 10.7.0.1 — sai o day)
    pkt += _encode_name(host_name)
    pkt += struct.pack(">HHIH", 1, 0x8001, ttl, 4) + a_bytes
    # Additional: A record cho host (ar=1)
    pkt += _encode_name(host_name)
    pkt += struct.pack(">HHIH", 1, 0x8001, ttl, 4) + a_bytes
    return pkt


def _open_multicast_socket(if_ip):
    """Mo socket gui multicast tren 1 interface cu the.
    if_ip: IP Wi-Fi ("192.168.x.x"), "0.0.0.0" (mac dinh), hoac
    "127.0.0.1" (loopback). Tra socket da set IP_MULTICAST_IF/TTL/LOOP.
    Loi thi raise — nguoi goi se thu interface tiep theo."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # Chon interface gui multicast — day la buoc v6 thieu, gay Errno 65.
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                 socket.inet_aton(if_ip))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
    return s


class MDNSAdvertiser:
    """Quang ba mDNS lap lai moi 2 giay cho den khi stop() duoc goi.
    Chay tren thread rieng, khong chan luong chinh.
    Thu lan luot: Wi-Fi -> mac dinh (0.0.0.0) -> loopback. Moi interface
    loi thi ghi ro errno + interface, khong gia vo da quang ba."""
    def __init__(self, service_instance, host_name, port, txt_records, host_ip=None):
        self.host_ip = host_ip or detect_wifi_ip()
        self.packet = build_mdns_packet(service_instance, host_name, port,
                                        txt_records, host_ip=self.host_ip)
        self._stop = threading.Event()
        self._thread = None
        self.active_interface = None

    def start(self):
        def _run():
            # Thu tu interface: Wi-Fi that truoc, roi mac dinh, roi loopback.
            candidates = []
            if self.host_ip:
                candidates.append(self.host_ip)
            candidates.append("0.0.0.0")
            candidates.append("127.0.0.1")
            sock = None
            tried = []
            for if_ip in candidates:
                try:
                    sock = _open_multicast_socket(if_ip)
                    # Thu gui 1 goi ngay de biet interface nay co tuyen khong.
                    sock.sendto(self.packet, (MDNS_GROUP, MDNS_PORT))
                    self.active_interface = if_ip
                    log("mDNS: da gui duoc qua interface %s (IP Wi-Fi: %s)"
                        % (if_ip, self.host_ip or "khong biet"))
                    break
                except Exception as e:
                    tried.append("%s: %s" % (if_ip, e))
                    try:
                        if sock:
                            sock.close()
                    except Exception:
                        pass
                    sock = None
            if sock is None:
                warn("mDNS: KHONG gui duoc multicast qua interface nao — "
                     "da thu: %s. iPhone co the khong thay 'Pair with "
                     "signboot'. Thu: Wi-Fi bat, a-Shell o truoc, "
                     "LocalDevVPN Connect, roi chay lai." % "; ".join(tried))
                return
            while not self._stop.is_set():
                try:
                    sock.sendto(self.packet, (MDNS_GROUP, MDNS_PORT))
                    # Them unicast toi chinh IP Wi-Fi:5353 de may tu thay minh.
                    if self.host_ip:
                        try:
                            sock.sendto(self.packet, (self.host_ip, MDNS_PORT))
                        except Exception:
                            pass
                except Exception as e:
                    warn("mDNS: gui goi tin loi (%s) tren interface %s — dung quang ba"
                         % (e, self.active_interface))
                    break
                self._stop.wait(2.0)
            try:
                sock.close()
            except Exception:
                pass
        self._thread = threading.Thread(target=_run, daemon=True)
        self._thread.start()
        log("mDNS: dang quang ba %s (moi 2 giay, IP Wi-Fi: %s)"
            % (SERVICE_TYPE, self.host_ip or "khong biet"))

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)


def make_pairing_advertisement(port, identifier):
    """Tao (instance, host, txt_records, auth_key) cho 1 lan Pair-Setup.
    authTag = SipHash-2-4(key ngau nhien, ten dich vu || port)."""
    auth_key = secrets.token_bytes(16)
    instance = "SignBoot-" + identifier[:8] + "._remotepairing-pairable-host._tcp.local"
    host_name = "signboot.local"
    tag = auth_tag(auth_key, instance, port).hex()
    txt = [("authTag", tag), ("id", identifier), ("prot", "19"), ("txtvers", "1")]
    return instance, host_name, txt, auth_key


def _self_test():
    pkt = build_mdns_packet("SignBoot-ABCD._remotepairing-pairable-host._tcp.local",
                            "signboot.local", 49153,
                            [("authTag", "0123456789abcdef"), ("id", "ABCD")],
                            host_ip="192.168.1.10")
    assert pkt[:2] == b"\x00\x00" and len(pkt) > 100
    assert b"_remotepairing-pairable-host" in pkt
    assert b"signboot" in pkt
    # Ban ghi A phai la IP Wi-Fi truyen vao, khong phai 10.7.0.1 cung nhac.
    assert socket.inet_aton("192.168.1.10") in pkt
    assert socket.inet_aton("10.7.0.1") not in pkt
    inst, host, txt, key = make_pairing_advertisement(49153, "ABCDEFGH-1234")
    assert len(key) == 16 and inst.startswith("SignBoot-")
    assert any(t[0] == "authTag" for t in txt)
    # detect_wifi_ip khong duoc crash khi khong co mang (tra None hoac IP).
    ip = detect_wifi_ip()
    assert ip is None or isinstance(ip, str)
    print("sb_mdns self-test: goi tin + A=Wi-Fi IP + detect_wifi_ip OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
