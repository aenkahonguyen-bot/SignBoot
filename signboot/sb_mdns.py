# sb_mdns.py — signboot v6: quang ba Bonjour/mDNS PURE PYTHON, 100% code cua SignDev.
# Viet lai tu RFC 6762/6763, khong copy code tu bat ky du an nao, chi dung
# socket/UDP multicast cua stdlib. Quang ba dich vu:
#   _remotepairing-pairable-host._tcp.local
# de iPhone thay host nay trong Cai dat > Developer Mode > Pair with signboot.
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

def build_mdns_packet(service_instance, host_name, port, txt_records, ttl=120):
    """Goi tra loi mDNS (response) gom PTR + SRV + TXT + A.
    service_instance: vd 'SignBoot._remotepairing-pairable-host._tcp.local'
    host_name: vd 'signboot.local'. Tra bytes goi tin DNS day du."""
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
    # A: host -> 10.7.0.1 (dia chi iPhone tu thay qua LocalDevVPN)
    pkt += _encode_name(host_name)
    pkt += struct.pack(">HHIH", 1, 0x8001, ttl, 4) + socket.inet_aton("10.7.0.1")
    # Additional: A record cho host (ar=1)
    pkt += _encode_name(host_name)
    pkt += struct.pack(">HHIH", 1, 0x8001, ttl, 4) + socket.inet_aton("10.7.0.1")
    return pkt

class MDNSAdvertiser:
    """Quang ba mDNS lap lai moi 2 giay cho den khi stop() duoc goi.
    Chay tren thread rieng, khong chan luong chinh."""
    def __init__(self, service_instance, host_name, port, txt_records):
        self.packet = build_mdns_packet(service_instance, host_name, port, txt_records)
        self._stop = threading.Event()
        self._thread = None

    def start(self):
        def _run():
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
                s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
                s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
            except Exception as e:
                warn("mDNS: khong mo duoc socket multicast (%s) — may co the khong thay host" % e)
                return
            while not self._stop.is_set():
                try:
                    s.sendto(self.packet, (MDNS_GROUP, MDNS_PORT))
                except Exception as e:
                    warn("mDNS: gui goi tin loi (%s)" % e)
                    break
                self._stop.wait(2.0)
            try:
                s.close()
            except Exception:
                pass
        self._thread = threading.Thread(target=_run, daemon=True)
        self._thread.start()
        log("mDNS: dang quang ba %s (moi 2 giay)" % SERVICE_TYPE)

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
                            [("authTag", "0123456789abcdef"), ("id", "ABCD")])
    assert pkt[:2] == b"\x00\x00" and len(pkt) > 100
    assert b"_remotepairing-pairable-host" in pkt
    assert b"signboot" in pkt
    inst, host, txt, key = make_pairing_advertisement(49153, "ABCDEFGH-1234")
    assert len(key) == 16 and inst.startswith("SignBoot-")
    assert any(t[0] == "authTag" for t in txt)
    print("sb_mdns self-test: goi tin + advertisement OK")
    return 0

if __name__ == "__main__":
    raise SystemExit(_self_test())
