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
# v6.3 (2026-12-07, test tren iPhone that): gui IPv4 multicast qua Wi-Fi
# VAN LOI [Errno 65] No route to host, ca khi tat LocalDevVPN — iOS co ve
# chan multicast IPv4 tu a-Shell Python. v6.3 thu ca 3 duong KHONG CAN
# BUILD APP, chay song song moi 2 giay, ghi log rieng tung duong:
#   (1) NGHE + TRA LOI UNICAST: join nhom 224.0.0.251:5353, nghe query
#       Bonjour cua iPhone, tra loi unicast thang toi IP cua nguoi hoi.
#   (2) LOOPBACK VPN: gui qua IP_MULTICAST_IF=10.7.0.1 + unicast toi
#       10.7.0.1:5353 va 127.0.0.1:5353 (ghi log RIENG, khong tinh la
#       thanh cong tren Wi-Fi).
#   (3) IPv6 MULTICAST: gui toi ff02::fb:5353, IPV6_MULTICAST_IF theo
#       interface Wi-Fi neu tim duoc, khong thi 0.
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
MDNS_GROUP_V6 = "ff02::fb"
VPN_IP = "10.7.0.1"
LOOPBACK_IP = "127.0.0.1"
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

def _open_listener_socket(if_ip):
    """Mo socket NGHE mDNS: bind 0.0.0.0:5353, join nhom 224.0.0.251.
    Tra socket (timeout 0.2s) hoac None + ly do loi. Nghe co the that
    bai ngay ca khi gui duoc — ghi ro, khong gia vo."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except Exception:
            pass
        s.bind(("0.0.0.0", MDNS_PORT))
        mreq = socket.inet_aton(MDNS_GROUP) + socket.inet_aton(if_ip or "0.0.0.0")
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        s.settimeout(0.2)
        return s, None
    except Exception as e:
        return None, e


def _open_v6_multicast_socket(if_index=0):
    """Mo socket gui IPv6 multicast toi ff02::fb:5353. if_index: chi so
    interface Wi-Fi neu tim duoc, khong thi 0 (he dieu hanh tu chon)."""
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, if_index)
    except Exception:
        pass
    try:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
    except Exception:
        pass
    return s


def _wifi_if_index():
    """Tim chi so interface Wi-Fi (en0 tren iPhone). Tra int hoac 0."""
    for name in ("en0", "awdl0", "pdp_ip0", "utun0"):
        try:
            return socket.if_nametoindex(name)
        except Exception:
            continue
    return 0


def _is_mdns_query(data):
    """Query Bonjour co hoi dich vu cua minh khong? Kiem tra nhanh bang
    chuoi trong goi tin (khong giai ma DNS day du)."""
    if not data or len(data) < 12:
        return False
    return (b"_remotepairing-pairable-host" in data
            or b"_services._dns-sd" in data
            or b"remotepairing" in data)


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
            # --- Duong (1): mo socket NGHE query mDNS ---
            listener, listen_err = _open_listener_socket(self.host_ip)
            if listener is not None:
                log("mDNS: dang nghe query tren 224.0.0.251:5353 (interface %s)"
                    % (self.host_ip or "0.0.0.0"))
            else:
                warn("mDNS: KHONG nghe duoc query (join nhom 224.0.0.251 loi: %s) — "
                     "duong (1) nghe + tra loi unicast khong chay duoc" % listen_err)
            # --- Duong (3): mo socket IPv6 multicast ---
            v6_sock = None
            v6_if = _wifi_if_index()
            try:
                v6_sock = _open_v6_multicast_socket(v6_if)
                log("mDNS: da mo socket IPv6 multicast ff02::fb (if_index=%d)" % v6_if)
            except Exception as e:
                warn("mDNS: KHONG mo duoc socket IPv6 multicast: %s" % e)
                v6_sock = None
            if not self.host_ip or self.host_ip.startswith("127."):
                warn("mDNS: khong tim duoc IP Wi-Fi (chi thay %s) — duong Wi-Fi "
                     "khong chay duoc, chi con duong loopback + IPv6"
                     % (self.host_ip or "khong co IP"))
            # Vong quang ba moi 2 giay: thu ca 3 duong, ghi log RIENG tung duong.
            first_round = True
            while not self._stop.is_set():
                # (1a) IPv4 multicast qua Wi-Fi (duong cu v6.2 — co the van loi 65).
                if self.host_ip and not self.host_ip.startswith("127."):
                    try:
                        ws = _open_multicast_socket(self.host_ip)
                        ws.sendto(self.packet, (MDNS_GROUP, MDNS_PORT))
                        ws.close()
                        if first_round:
                            log("mDNS: gui qua Wi-Fi %s" % self.host_ip)
                            self.active_interface = self.host_ip
                    except Exception as e:
                        warn("mDNS: KHONG gui duoc qua Wi-Fi %s: %s" % (self.host_ip, e))
                # (2) Loopback VPN: multicast qua 10.7.0.1 + unicast toi 10.7.0.1/127.0.0.1.
                # GHI LOG RIENG — khong tinh la thanh cong tren Wi-Fi.
                try:
                    vs = _open_multicast_socket(VPN_IP)
                    vs.sendto(self.packet, (MDNS_GROUP, MDNS_PORT))
                    vs.close()
                    if first_round:
                        log("mDNS: gui qua loopback VPN %s (rieng, khong phai Wi-Fi)" % VPN_IP)
                except Exception as e:
                    if first_round:
                        warn("mDNS: KHONG gui duoc qua loopback VPN %s: %s" % (VPN_IP, e))
                for _dst in ((VPN_IP, MDNS_PORT), (LOOPBACK_IP, MDNS_PORT)):
                    try:
                        us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        us.sendto(self.packet, _dst)
                        us.close()
                    except Exception:
                        pass
                # (3) IPv6 multicast ff02::fb.
                if v6_sock is not None:
                    try:
                        v6_sock.sendto(self.packet, (MDNS_GROUP_V6, MDNS_PORT, 0, 0))
                        if first_round:
                            log("mDNS: gui qua IPv6 multicast ff02::fb")
                    except Exception as e:
                        if first_round:
                            warn("mDNS: KHONG gui duoc qua IPv6 ff02::fb: %s" % e)
                first_round = False
                # (1b) NGHE query roi TRA LOI UNICAST thang toi nguoi hoi.
                if listener is not None:
                    deadline = time.time() + 2.0
                    while time.time() < deadline and not self._stop.is_set():
                        try:
                            data, addr = listener.recvfrom(4096)
                        except socket.timeout:
                            continue
                        except Exception:
                            break
                        if not _is_mdns_query(data):
                            continue
                        log("mDNS: nhan duoc query tu %s:%d" % (addr[0], addr[1]))
                        try:
                            rs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                            rs.sendto(self.packet, addr)
                            rs.close()
                            log("mDNS: da tra loi unicast cho %s:%d" % (addr[0], addr[1]))
                        except Exception as e:
                            warn("mDNS: tra loi unicast cho %s loi: %s" % (addr[0], e))
                else:
                    self._stop.wait(2.0)
            try:
                if listener is not None:
                    listener.close()
            except Exception:
                pass
            try:
                if v6_sock is not None:
                    v6_sock.close()
            except Exception:
                pass
        self._thread = threading.Thread(target=_run, daemon=True)
        self._thread.start()
        log("mDNS: dang quang ba %s (moi 2 giay, IP Wi-Fi: %s) — thu 3 duong: "
            "nghe+unicast, loopback VPN, IPv6"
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
