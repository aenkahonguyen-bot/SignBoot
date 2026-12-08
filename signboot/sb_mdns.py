# sb_mdns.py — SignBoot v12.0: mDNS/Bonjour advertisement, pure Python.
#
# Advertises _remotepairing-pairable-host._tcp.local so the iPhone shows
# this host under Settings > Developer Mode > Pair. Blind unicast only:
# one announcement packet is sent to the Wi-Fi IP and the subnet
# broadcast on port 5353, every 1s for the first 30s then every 3s.
# Written from RFC 6762/6763; wire values match the v11.4 behaviour.

import socket
import struct
import threading
import time

from .sb_codec import host_auth_tag

MDNS_PORT = 5353
SERVICE = "_remotepairing-pairable-host._tcp.local"
MODEL = "Mac17,7"


def detect_wifi_ip():
    """Wi-Fi IP of this machine, or None. UDP connect only asks the OS
    which route would be used; it sends nothing. Loopback and the
    LocalDevVPN subnet 10.7.0.0/24 are ignored."""
    for target in (("8.8.8.8", 80), ("1.1.1.1", 80)):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.connect(target)
                ip = sock.getsockname()[0]
            finally:
                sock.close()
            if not ip or ip.startswith("127.") or ip.startswith("10.7.0."):
                continue
            return ip
        except Exception:
            continue
    return None


def _encode_name(name):
    out = b""
    for part in name.rstrip(".").split("."):
        raw = part.encode()
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def _encode_txt(items):
    out = b""
    for key, value in items:
        item = ("%s=%s" % (key, value)).encode()
        out += bytes([len(item)]) + item
    return out


def _trigger_packet():
    """The single Local Network trigger query: header + PTR question
    for _remotepairing._tcp.local. Real local-network traffic is what
    makes iOS show the Local Network permission popup."""
    pkt = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0)
    pkt += _encode_name("_remotepairing._tcp.local")
    pkt += struct.pack(">HH", 12, 1)
    return pkt


def send_local_network_trigger(ip=None):
    """Send exactly ONE trigger query by UDP to our own Wi-Fi IP:5353.
    Returns True if it was sent."""
    ip = ip or detect_wifi_ip()
    if not ip:
        return False
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.sendto(_trigger_packet(), (ip, MDNS_PORT))
        finally:
            sock.close()
        return True
    except Exception:
        return False


def make_txt(identifier, alt_irk):
    """TXT records for one pairing identity (idevice PairableHostInfo)."""
    return {"name": "SignBoot", "identifier": identifier,
            "authTag": host_auth_tag(alt_irk, identifier),
            "model": MODEL, "flags": "1", "ver": "26", "minVer": "17"}


def _subnet_broadcast(ip):
    """Subnet broadcast, assuming /24 when the netmask is unknown."""
    parts = ip.split(".")
    if len(parts) != 4:
        return None
    return ".".join(parts[:3]) + ".255"


def _build_packet(instance, host, port, txt_items, ttl, ip):
    """One mDNS response: PTR (_services + service), SRV, TXT, A,
    plus an extra A in the additional section. Returns None without a
    usable Wi-Fi IP — a wrong A record is worse than silence."""
    if not ip:
        return None
    try:
        a_bytes = socket.inet_aton(ip)
    except Exception:
        return None
    pkt = struct.pack(">HHHHHH", 0, 0x8400, 0, 5, 0, 1)
    pkt += _encode_name("_services._dns-sd._udp.local")
    pkt += struct.pack(">HHIH", 12, 0x8001, ttl,
                       len(_encode_name(SERVICE)))
    pkt += _encode_name(SERVICE)
    pkt += _encode_name(SERVICE)
    pkt += struct.pack(">HHIH", 12, 0x8001, ttl,
                       len(_encode_name(instance)))
    pkt += _encode_name(instance)
    pkt += _encode_name(instance)
    srv = struct.pack(">HHH", 0, 0, port) + _encode_name(host)
    pkt += struct.pack(">HHIH", 33, 0x8001, ttl, len(srv)) + srv
    pkt += _encode_name(instance)
    txt = _encode_txt(txt_items)
    pkt += struct.pack(">HHIH", 16, 0x8001, ttl, len(txt)) + txt
    pkt += _encode_name(host)
    pkt += struct.pack(">HHIH", 1, 0x8001, ttl, 4) + a_bytes
    pkt += _encode_name(host)
    pkt += struct.pack(">HHIH", 1, 0x8001, ttl, 4) + a_bytes
    return pkt


class Advertiser:
    """Blind mDNS advertiser on one shared UDP socket bound to
    0.0.0.0:5353, so packets leave from port 5353 as RFC 6762 requires.
    No query listening: announcements go out on schedule regardless."""

    def __init__(self, port, identifier, alt_irk, host_ip=None):
        self.port = port
        self.identifier = identifier
        self.alt_irk = alt_irk
        self.instance = identifier + "." + SERVICE
        hexpart = identifier.replace("-", "")[:8]
        self.host = "signboot-%s.local" % hexpart
        self.txt = make_txt(identifier, alt_irk)
        self.host_ip = host_ip or detect_wifi_ip()
        self._sock = None
        self._thread = None
        self._stop = threading.Event()
        self._started_at = 0.0
        self.send_count = 0

    def _txt_items(self):
        return list(self.txt.items())

    def _packet(self, ttl=120):
        return _build_packet(self.instance, self.host, self.port,
                             self._txt_items(), ttl, self.host_ip)

    def _destinations(self):
        dests = []
        if self.host_ip and not self.host_ip.startswith("127."):
            dests.append(self.host_ip)
            bcast = _subnet_broadcast(self.host_ip)
            if bcast and bcast != self.host_ip:
                dests.append(bcast)
        return dests

    def _send_once(self, packet):
        if packet is None:
            return 0
        sent = 0
        for dest in self._destinations():
            try:
                if self._sock is not None:
                    self._sock.sendto(packet, (dest, MDNS_PORT))
                else:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    try:
                        sock.setsockopt(socket.SOL_SOCKET,
                                        socket.SO_BROADCAST, 1)
                        sock.sendto(packet, (dest, MDNS_PORT))
                    finally:
                        sock.close()
                sent += 1
            except Exception:
                continue
        return sent

    def _refresh_ip(self):
        ip = detect_wifi_ip()
        if ip and ip != self.host_ip:
            self.host_ip = ip

    def _run(self):
        while not self._stop.is_set():
            self._refresh_ip()
            if self._send_once(self._packet()) > 0:
                self.send_count += 1
            cycle = 1.0 if time.time() - self._started_at < 30.0 else 3.0
            self._stop.wait(cycle)

    def start(self):
        self._stop.clear()
        self.send_count = 0
        self._started_at = time.time()
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM,
                                 socket.IPPROTO_UDP)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except Exception:
                pass
            sock.bind(("0.0.0.0", MDNS_PORT))
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            except Exception:
                pass
            self._sock = sock
        except Exception:
            self._sock = None
        send_local_network_trigger(self.host_ip)
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def burst(self, n=3):
        self._refresh_ip()
        packet = self._packet()
        for _ in range(n):
            if self._send_once(packet) > 0:
                self.send_count += 1
            time.sleep(0.2)

    def set_port(self, port):
        if port != self.port:
            self.port = port

    def restart_same_identity(self):
        """Recreate the socket, keeping identity, hostname and port."""
        self.stop(goodbye=False)
        self.start()
        self.burst(3)

    def is_alive(self):
        return self._thread is not None and self._thread.is_alive()

    def stop(self, goodbye=True):
        if goodbye:
            for _ in range(2):
                self._send_once(self._packet(ttl=0))
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None
        if self._sock is not None:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None


def _self_test():
    import base64
    ident = "ABCDEFGH-1234-5678-90AB-CDEF12345678"
    alt_irk = bytes(range(16))
    txt = make_txt(ident, alt_irk)
    assert list(txt) == ["name", "identifier", "authTag", "model",
                         "flags", "ver", "minVer"]
    assert txt["name"] == "SignBoot" and txt["identifier"] == ident
    assert txt["model"] == "Mac17,7" and txt["flags"] == "1"
    assert txt["ver"] == "26" and txt["minVer"] == "17"
    assert len(base64.b64decode(txt["authTag"])) == 6
    pkt = _build_packet(ident + "." + SERVICE, "signboot-ABCDEFGH.local",
                        49153, list(txt.items()), 120, "192.168.1.10")
    assert pkt is not None and len(pkt) > 100
    assert socket.inet_aton("192.168.1.10") in pkt
    assert socket.inet_aton("10.7.0.1") not in pkt
    _qid, flags, qd, an, _ns, ar = struct.unpack(">HHHHHH", pkt[:12])
    assert flags == 0x8400 and qd == 0 and an == 5 and ar == 1
    assert struct.pack(">H", 49153) in pkt
    trigger = _trigger_packet()
    assert trigger[:12] == struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0)
    assert trigger[12:] == (_encode_name("_remotepairing._tcp.local")
                            + struct.pack(">HH", 12, 1))
    adv = Advertiser(49153, ident, alt_irk, host_ip="192.168.1.10")
    assert adv.instance == ident + "." + SERVICE
    assert adv.host == "signboot-ABCDEFGH.local"
    assert adv._destinations() == ["192.168.1.10", "192.168.1.255"]
    assert not adv.is_alive()
    assert _build_packet(adv.instance, adv.host, 49153,
                         adv._txt_items(), 120, None) is None
    ip = detect_wifi_ip()
    assert ip is None or isinstance(ip, str)
