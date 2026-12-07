# sb_mdns.py — signboot v6.2: quang ba Bonjour/mDNS PURE PYTHON, 100% code cua SignDev.
# Viet lai tu RFC 6762/6763, khong copy code tu bat ky du an nao, chi dung
# socket/UDP multicast cua stdlib. Quang ba dich vu:
#   _remotepairing-pairable-host._tcp.local
# de iPhone thay host nay trong Cai dat > Developer Mode > Pair with signboot.
#
# LOI v6.1 da sua (2026-12-07, test tren iPhone that):
#   v6.1 thu gui lan luot Wi-Fi -> 0.0.0.0 -> 127.0.0.1. Gui qua loopback
#   127.0.0.1 LUON "thanh cong" (loopback chap nhan moi goi tin), nen code
#   ghi log "da gui duoc qua interface 127.0.0.1" va dung o do — goi tin
#   khong bao gio ra Wi-Fi, iPhone nghe tren Wi-Fi khong thay gi, Cai dat >
#   Developer Mode cu load mai khong hien "Pair with signboot".
#   v6.2: CHI gui qua IP Wi-Fi that. Khong coi 127.0.0.1 la thanh cong,
#   khong fallback ve loopback. Gui qua Wi-Fi loi thi ghi ro errno +
#   interface, thu lai chi tren Wi-Fi. Them unicast toi 224.0.0.251 qua
#   Wi-Fi va toi chinh IP Wi-Fi:5353.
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
    # A: host -> IP Wi-Fi that
    pkt += _encode_name(host_name)
    pkt += struct.pack(">HHIH", 1, 0x8001, ttl, 4) + a_bytes
    # Additional: A record cho host (ar=1)
    pkt += _encode_name(host_name)
    pkt += struct.pack(">HHIH", 1, 0x8001, ttl, 4) + a_bytes
    return pkt


def _open_multicast_socket(if_ip):
    """Mo socket gui multicast tren 1 interface cu the.
    if_ip: IP Wi-Fi that ("192.168.x.x") — v6.2 CHI dung IP nay, khong
    dung "0.0.0.0" hay "127.0.0.1" nua. Tra socket da set
    IP_MULTICAST_IF/TTL/LOOP. Loi thi raise — nguoi goi se ghi ro."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # Bat buoc chon interface gui multicast = IP Wi-Fi that.
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                 socket.inet_aton(if_ip))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
    return s


class MDNSAdvertiser:
    """Quang ba mDNS lap lai moi 2 giay cho den khi stop() duoc goi.
    Chay tren thread rieng, khong chan luong chinh.
    v6.2: CHI gui qua IP Wi-Fi that. Gui qua 127.0.0.1 KHONG duoc tinh
    la thanh cong — loopback luon chap nhan goi tin nhung goi tin khong
    bao gio ra Wi-Fi, do la loi cua v6.1."""
    def __init__(self, service_instance, host_name, port, txt_records, host_ip=None):
        self.host_ip = host_ip or detect_wifi_ip()
        self.packet = build_mdns_packet(service_instance, host_name, port,
                                        txt_records, host_ip=self.host_ip)
        self._stop = threading.Event()
        self._thread = None
        self.active_interface = None

    def start(self):
        def _run():
            if not self.host_ip or self.host_ip.startswith("127."):
                warn("mDNS: KHONG gui duoc qua Wi-Fi — khong tim duoc IP Wi-Fi "
                     "(chi thay %s). iPhone se khong thay 'Pair with "
                     "signboot'. Thu: Wi-Fi bat, a-Shell o truoc, "
                     "LocalDevVPN Connect, roi chay lai."
                     % (self.host_ip or "khong co IP"))
                return
            # v6.2: chi thu tren IP Wi-Fi, thu lai toi da 3 lan, moi lan
            # cach nhau 1 giay. Khong fallback ve 0.0.0.0 / 127.0.0.1.
            sock = None
            last_err = None
            for attempt in range(1, 4):
                try:
                    sock = _open_multicast_socket(self.host_ip)
                    sock.sendto(self.packet, (MDNS_GROUP, MDNS_PORT))
                    self.active_interface = self.host_ip
                    log("mDNS: gui qua Wi-Fi %s" % self.host_ip)
                    break
                except Exception as e:
                    last_err = e
                    try:
                        if sock:
                            sock.close()
                    except Exception:
                        pass
                    sock = None
                    warn("mDNS: KHONG gui duoc qua Wi-Fi %s (lan %d/3): %s"
                         % (self.host_ip, attempt, e))
                    if attempt < 3:
                        time.sleep(1.0)
            if sock is None:
                warn("mDNS: KHONG gui duoc qua Wi-Fi %s: %s. iPhone se "
                     "khong thay 'Pair with signboot'. Thu: Wi-Fi bat, "
                     "a-Shell o truoc, LocalDevVPN Connect, roi chay lai."
                     % (self.host_ip, last_err))
                return
            while not self._stop.is_set():
                try:
                    # (1) Multicast toi 224.0.0.251 qua IP Wi-Fi.
                    sock.sendto(self.packet, (MDNS_GROUP, MDNS_PORT))
                    # (2) Unicast mot ban toi chinh IP Wi-Fi:5353.
                    try:
                        sock.sendto(self.packet, (self.host_ip, MDNS_PORT))
                    except Exception:
                        pass
                except Exception as e:
                    warn("mDNS: gui goi tin loi (%s) tren Wi-Fi %s — dung quang ba"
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
    # v6.2: advertiser voi host_ip Wi-Fi, chua start() thi chua co interface.
    adv = MDNSAdvertiser("SignBoot-ABCD._remotepairing-pairable-host._tcp.local",
                         "signboot.local", 49153,
                         [("authTag", "0123456789abcdef")], host_ip="192.168.1.10")
    assert adv.host_ip == "192.168.1.10"
    assert adv.active_interface is None
    print("sb_mdns self-test: goi tin + A=Wi-Fi IP + detect_wifi_ip + Wi-Fi-only OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
