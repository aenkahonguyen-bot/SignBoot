# sb_mdns.py — signboot v8.2: quang ba Bonjour/mDNS PURE PYTHON, 100% code cua SignDev.
#
# v8.2 (2026-12-07): JOIN nhom multicast 224.0.0.251 CHI DE NGHE query
#   (gui multicast van bi chan, nhung join de nhan thi duoc va can thiet
#   de nghe query). Gui van CHI unicast toi IP Wi-Fi cua chinh may.
#
# v7.7 (2026-12-07) — XOA broadcast subnet (IMG_6088): gui toi 192.168.0.255:5353
#   bi iOS chan '[Errno 13] Permission denied' moi giay, chi la nhieu vo ich
#   (khong lam iPhone thay host). Gio CHI gui unicast toi IP Wi-Fi cua chinh
#   may — duong duy nhat da chung minh duoc o v7.4 (IMG_6081: query toi moi
#   giay, tra loi duoc). Them heartbeat 'chua nhan duoc query' + bo dem
#   query/response de anh chup man hinh thay duoc tien trinh.
# Viet lai tu RFC 6762/6763, khong copy code tu bat ky du an nao.
# Quang ba dich vu _remotepairing-pairable-host._tcp.local de iPhone thay
# host nay trong Cai dat > Developer Mode > Pair with signboot.
#
# v7 (2026-12-07) — DOI HOAN TOAN CACH GUI (unicast trick):
#   v6.3 da chung minh multicast IPv4 tu a-Shell Python bi iOS chan
#   ([Errno 65] No route to host, ca khi tat LocalDevVPN). v7 XOA HET
#   gui/nhan multicast: khong IP_MULTICAST_IF, khong join nhom 224.0.0.251,
#   khong gui toi ff02::fb. Thay vao do, 1 goi tin announcement DUNG
#   (PTR/SRV/TXT/A) duoc gui dang UNICAST UDP toi port 5353 cua tung dich:
#     (a) IP Wi-Fi cua chinh may nay,
#     (b) dia chi broadcast cua subnet Wi-Fi,
#     (c) moi dia chi IPv6 cua may (co scope-id neu la link-local),
#   MOI 1 GIAY trong luc cho, ghi log RIENG tung dich. mDNSResponder cua
#   iPhone nhan cac goi unicast nay trong luc trang Developer Mode dang mo.
#   Khi dung, gui 1 goi "goodbye" (TTL=0) toi tung dich de rut quang ba.
#   Ngoai ra van mo them 1 socket NGHE unicast o 0.0.0.0:5353 (KHONG join
#   nhom multicast) de tra loi query neu co — neu bind khong duoc (vi
#   mDNSResponder da giu port) thi chi ghi warn, quang ba unicast van chay.
#
# TXT record v7 (7 khoa, theo idevice PairableHostInfo::mdns_txt_records):
#   name, identifier, authTag, model, flags=1, ver=26, minVer=17.
#   Ten dich vu (service instance) = chinh identifier UUID cua host.
#   authTag = base64(6 byte dau cua SipHash-2-4(identifier, khoa alt_irk),
#   dao nguoc) — xem sb_siphash.host_auth_tag.
# CHUA TEST tren iPhone that — chi kiem tra offline (goi tin tu giai ma duoc).
import ctypes
import socket
import struct
import threading
import time

from sb_common import SignBootError, log, warn
from sb_siphash import host_auth_tag

MDNS_PORT = 5353
SERVICE_TYPE = "_remotepairing-pairable-host._tcp.local"
LOCAL_SUFFIX = ".local"
HOST_NAME = "SignBoot"
HOST_MODEL = "Mac17,7"          # iOS coi host nhu 1 may Mac
WIRE_PROTOCOL_VERSION = 26      # iOS hien tai dung 26 (idevice mac dinh)
MIN_WIRE_VERSION = 17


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


def subnet_broadcast(ip):
    """Dia chi broadcast cua subnet chua IP Wi-Fi. Co gang doc netmask that
    qua getifaddrs (ctypes); khong doc duoc thi gia dinh /24 va GHI RO
    do la gia dinh (vd 192.168.1.255). Tra None neu khong tinh duoc."""
    mask = _wifi_netmask(ip)
    if mask is None:
        parts = ip.split(".")
        if len(parts) == 4:
            log("mDNS: khong doc duoc netmask — gia dinh subnet /24, "
                "broadcast %s.255" % ".".join(parts[:3]))
            return ".".join(parts[:3]) + ".255"
        return None
    ip_n = struct.unpack(">I", socket.inet_aton(ip))[0]
    mask_n = struct.unpack(">I", socket.inet_aton(mask))[0]
    bcast = socket.inet_ntoa(struct.pack(">I", (ip_n & mask_n) | (~mask_n & 0xFFFFFFFF)))
    return bcast


def _wifi_netmask(ip):
    """Doc netmask cua interface co IP `ip` qua getifaddrs (ctypes).
    Tra chuoi netmask hoac None neu khong doc duoc (a-Shell co the chan)."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)

        class Sockaddr(ctypes.Structure):
            _fields_ = [("sa_family", ctypes.c_uint8),
                        ("sa_len", ctypes.c_uint8),
                        ("sa_data", ctypes.c_char * 14)]

        class IfAddrs(ctypes.Structure):
            pass
        IfAddrs._fields_ = [("ifa_next", ctypes.POINTER(IfAddrs)),
                            ("ifa_name", ctypes.c_char_p),
                            ("ifa_flags", ctypes.c_uint),
                            ("ifa_addr", ctypes.POINTER(Sockaddr)),
                            ("ifa_netmask", ctypes.POINTER(Sockaddr)),
                            ("ifa_dstaddr", ctypes.POINTER(Sockaddr)),
                            ("ifa_data", ctypes.c_void_p)]
        head = ctypes.POINTER(IfAddrs)()
        if libc.getifaddrs(ctypes.byref(head)) != 0:
            return None
        try:
            cur = head
            while cur:
                ent = cur.contents
                if ent.ifa_addr and ent.ifa_netmask:
                    sa = ent.ifa_addr.contents
                    if sa.sa_family == socket.AF_INET:
                        raw = bytes(sa.sa_data[2:6])
                        if socket.inet_ntoa(raw) == ip:
                            nm = bytes(ent.ifa_netmask.contents.sa_data[2:6])
                            return socket.inet_ntoa(nm)
                cur = ent.ifa_next
        finally:
            libc.freeifaddrs(head)
    except Exception:
        return None
    return None


def local_ipv6_addresses():
    """Liet ke dia chi IPv6 cua may. Tra list (addr, scope_id).
    Dung getaddrinfo tren hostname; loai ::1. Link-local (fe80::) giu
    scope_id de sendto duoc. Khong tim duoc thi tra []."""
    out, seen = [], set()
    try:
        infos = socket.getaddrinfo(socket.gethostname(), MDNS_PORT,
                                   socket.AF_INET6, socket.SOCK_DGRAM)
    except Exception:
        return []
    for _fam, _typ, _proto, _canon, sockaddr in infos:
        addr = sockaddr[0]
        scope = sockaddr[3] if len(sockaddr) > 3 else 0
        if addr == "::1" or addr in seen:
            continue
        seen.add(addr)
        out.append((addr, scope))
    return out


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


def _parse_dns_name(data, off):
    """Doc 1 ten DNS tu goi tin (co ho tro con tro nen 0xC0).
    Tra (ten_day_du, offset_sau_ten). Ten tra ve co dau '.' cuoi."""
    labels = []
    jumped = False
    end = off
    hops = 0
    while True:
        if off >= len(data):
            raise ValueError("ten DNS vuot qua goi tin")
        ln = data[off]
        if ln == 0:
            if not jumped:
                end = off + 1
            break
        if ln & 0xC0 == 0xC0:
            if off + 1 >= len(data):
                raise ValueError("con tro nen bi cat")
            ptr = ((ln & 0x3F) << 8) | data[off + 1]
            if not jumped:
                end = off + 2
                jumped = True
            off = ptr
            hops += 1
            if hops > 10:
                raise ValueError("qua nhieu con tro nen")
            continue
        off += 1
        labels.append(data[off:off + ln].decode(errors="replace"))
        off += ln
    return ".".join(labels) + ".", end


def parse_mdns_query(data):
    """Giai 1 goi query mDNS. Tra dict {id, qname, qtype, qclass} hoac None.
    qname tra ve dang 'ten._tcp.local.' (co dau '.' cuoi) de so sanh de."""
    if not data or len(data) < 12:
        return None
    qid, flags, qd, _an, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    if flags & 0x8000:
        return None  # day la response, khong phai query
    if qd < 1:
        return None
    try:
        qname, end = _parse_dns_name(data, 12)
        if end + 4 > len(data):
            return None
        qtype, qclass = struct.unpack(">HH", data[end:end + 4])
    except Exception:
        return None
    return {"id": qid, "qname": qname, "qtype": qtype, "qclass": qclass}


def _question_bytes(q):
    """Ma hoa lai phan question (qname + qtype + qclass) de echo vao response."""
    return _encode_name(q["qname"]) + struct.pack(">HH", q["qtype"], q["qclass"] & 0x7FFF)


def build_mdns_packet(service_instance, host_name, port, txt_records, ttl=120, host_ip=None, question=None):
    """Goi tra loi mDNS (response) gom PTR + SRV + TXT + A.
    service_instance: vd '<UUID>._remotepairing-pairable-host._tcp.local'
    host_name: vd 'signboot.local'. host_ip: IP Wi-Fi that — ban ghi A
    phai la IP nay (may se noi toi IP nay:port). Khong co thi tu phat
    hien, cuoi cung moi dung 10.7.0.1 (loopback qua VPN). Tra bytes.
    question: dict tu parse_mdns_query() — neu co, echo phan question
    vao goi tra loi (qd=1, id = id cua query) nhu mDNSResponder doi hoi;
    neu None thi day la announcement tu phat (id=0, qd=0).
    v7.6 — them ban ghi PTR cho _services._dns-sd._udp.local (liet ke
    dich vu): iOS browse dich vu bang cach hoi ten nay truoc; khong co
    no, may co the khong bao gio hoi toi ten dich vu cua minh."""
    ip = host_ip or detect_wifi_ip() or "10.7.0.1"
    try:
        a_bytes = socket.inet_aton(ip)
    except Exception:
        ip = "10.7.0.1"
        a_bytes = socket.inet_aton(ip)
    flags = 0x8400  # response, authoritative
    qd = 1 if question is not None else 0
    qid = question["id"] if question is not None else 0
    # PTR dich vu, SRV, TXT, A, PTR _services._dns-sd = 5 ban ghi answer,
    # them 1 ban ghi A o additional.
    an, ns, ar = 5, 0, 1
    pkt = struct.pack(">HHHHHH", qid, flags, qd, an, ns, ar)
    if question is not None:
        pkt += _question_bytes(question)
    # PTR: _services._dns-sd._udp.local -> ten dich vu (de iOS liet ke)
    pkt += _encode_name("_services._dns-sd._udp.local")
    pkt += struct.pack(">HHIH", 12, 0x8001, ttl, len(_encode_name(SERVICE_TYPE)))
    pkt += _encode_name(SERVICE_TYPE)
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


def _query_matches_us(q):
    """Query nay co hoi dich vu cua minh khong? Tra True neu qname la
    ten dich vu, ten instance, ten host, hoac _services._dns-sd.
    Query khong giai duoc thi tra False (khong tra loi bua)."""
    if q is None:
        return False
    name = q["qname"].lower()
    return (name == SERVICE_TYPE + "."
            or name == "_services._dns-sd._udp.local."
            or name.endswith("._remotepairing-pairable-host._tcp.local.")
            or name == "signboot.local.")


def _is_mdns_query(data):
    """Query Bonjour co hoi dich vu cua minh khong? Giai DNS that (ten +
    loai), khong doan bang chuoi nua — v7.5 doan bang chuoi nen tra loi
    ca nhung query khong lien quan, va khong biet may dang hoi gi."""
    q = parse_mdns_query(data)
    if q is not None:
        return _query_matches_us(q)
    # Giai khong duoc (goi la): giu duong cuoi la doan bang chuoi.
    if not data or len(data) < 12:
        return False
    return (b"_remotepairing-pairable-host" in data
            or b"_services._dns-sd" in data
            or b"remotepairing" in data)


class MDNSAdvertiser:
    """Quang ba mDNS UNICAST lap lai moi 1 giay cho den khi stop() duoc goi.
    Chay tren thread rieng, khong chan luong chinh.
    v7: KHONG multicast — chi gui unicast UDP toi: IP Wi-Fi cua may,
    broadcast subnet, moi dia chi IPv6. Moi dich ghi log RIENG."""
    def __init__(self, service_instance, host_name, port, txt_records, host_ip=None):
        self.host_ip = host_ip or detect_wifi_ip()
        self._instance = service_instance
        self._host_name = host_name
        self._txt = txt_records
        self.packet = build_mdns_packet(service_instance, host_name, port,
                                        txt_records, host_ip=self.host_ip)
        self.goodbye_packet = build_mdns_packet(
            service_instance, host_name, port, txt_records, ttl=0,
            host_ip=self.host_ip)
        self.port = port
        self._stop = threading.Event()
        self._thread = None
        self._sock = None  # v7.6: 1 socket duy nhat bind 0.0.0.0:5353, dung chung cho nghe + gui
        self.send_count = 0
        self.queries_received = 0  # v7.7: so query mDNS da nhan duoc
        self.responses_sent = 0    # v7.7: so tra loi query da gui duoc
        self.destinations = self._compute_destinations()
        self.active_interface = self.host_ip

    def _compute_destinations(self):
        """List cac dich unicast: ('v4', ip) / ('v6', addr, scope)."""
        dests = []
        # v7.7 — CHI gui toi IP Wi-Fi cua chinh may. Broadcast subnet
        # (192.168.0.255) da XOA HOAN TOAN: iOS chan gui broadcast tu
        # a-Shell bang '[Errno 13] Permission denied' moi giay (IMG_6088),
        # khong giup iPhone thay host, chi lam nhieu log. Khong thu lai.
        if self.host_ip and not self.host_ip.startswith("127."):
            dests.append(("v4", self.host_ip))
        for addr, scope in local_ipv6_addresses():
            dests.append(("v6", addr, scope))
        return dests

    def _dest_label(self, d):
        if d[0] == "v4":
            return "%s:5353" % d[1]
        return "[%s%%%d]:5353" % (d[1], d[2])

    def _send_once(self, packet):
        """Gui 1 goi tin toi MOI dich, ghi log rieng tung dich.
        v7.6 — SAI LAM LON CUA v7.5: moi lan gui lai mo socket MOI nen
        goi tin di tu port NGAU NHIEN, khong phai 5353. RFC 6762 bat
        buoc response mDNS phai gui TU port 5353; iOS bo qua goi tra loi
        khong den tu 5353 — dung la hien tuong o IMG_6081/6082: may hoi
        lien tuc moi giay (khong nhan duoc cau tra loi hop le) va muc
        'Cac thiet bi khac' cu xoay mai. Gio dung CHUNG 1 socket da bind
        0.0.0.0:5353 (self._sock) cho MOI lan gui; neu chua bind duoc
        thi moi dung socket tam (va ghi warn). Tra so dich gui thanh cong."""
        ok_n = 0
        for d in self.destinations:
            try:
                if self._sock is not None:
                    if d[0] == "v4":
                        self._sock.sendto(packet, (d[1], MDNS_PORT))
                    else:
                        self._sock.sendto(packet, (d[1], MDNS_PORT, 0, d[2]))
                elif d[0] == "v4":
                    # v7.7: khong con dich broadcast nen khong can SO_BROADCAST.
                    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    s.sendto(packet, (d[1], MDNS_PORT))
                    s.close()
                else:
                    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                    s.sendto(packet, (d[1], MDNS_PORT, 0, d[2]))
                    s.close()
                ok_n += 1
                if self.send_count == 0:
                    log("mDNS unicast: da gui toi %s (tu port 5353: %s)"
                        % (self._dest_label(d), "co" if self._sock is not None else "KHONG - socket tam"))
            except Exception as e:
                warn("mDNS unicast: KHONG gui duoc toi %s: %s"
                     % (self._dest_label(d), e))
        return ok_n

    def _reply_to_query(self, data, addr):
        """Tra loi 1 query: giai ten/loai, log ro, gui response co echo
        question, TU port 5353 (socket chung). Tra True neu da tra loi."""
        q = parse_mdns_query(data)
        if q is None:
            # Giai khong duoc: tra loi bang goi announcement nhu cu.
            warn("mDNS: query tu %s:%d giai khong duoc (%d byte) — tra loi bang goi mac dinh"
                 % (addr[0], addr[1], len(data)))
            packet = self.packet
        elif not _query_matches_us(q):
            return False
        else:
            log("mDNS query: id=%d ten=%s loai=%d lop=%d (tu %s:%d)"
                % (q["id"], q["qname"], q["qtype"], q["qclass"], addr[0], addr[1]))
            packet = build_mdns_packet(self._instance, self._host_name,
                                       self.port, self._txt, host_ip=self.host_ip,
                                       question=q)
        try:
            if self._sock is not None:
                self._sock.sendto(packet, addr)
            else:
                rs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                rs.sendto(packet, addr)
                rs.close()
            self.responses_sent += 1
            log("mDNS: da tra loi unicast cho %s:%d (%d byte, hex dau: %s)"
                % (addr[0], addr[1], len(packet), packet[:100].hex()))
            return True
        except Exception as e:
            warn("mDNS: tra loi unicast cho %s loi: %s" % (addr[0], e))
            return False

    def burst(self, times=3):
        """Gui gap `times` lan lien nhau (dung khi vua quay ve a-Shell)."""
        for _ in range(times):
            self._send_once(self.packet)
            self.send_count += 1
            time.sleep(0.2)

    def is_alive(self):
        """Keepalive watchdog: thread quang ba con chay khong?"""
        return self._thread is not None and self._thread.is_alive()

    def start(self):
        self._stop.clear()
        self.send_count = 0

        def _run():
            # v7.6 — CHUNG 1 socket bind 0.0.0.0:5353 cho ca NGHE query
            # lan GUI (announcement + tra loi query). Chi co vay goi tin
            # moi di TU port 5353, iOS moi chap nhan. Neu bind khong
            # duoc thi chi warn — quang ba van chay bang socket tam
            # (nhung iOS co the bo qua, log se ghi ro).
            listener = None
            try:
                listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM,
                                         socket.IPPROTO_UDP)
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                except Exception:
                    pass
                listener.bind(("0.0.0.0", MDNS_PORT))
                listener.settimeout(0.2)
                # v8.2: JOIN nhom multicast 224.0.0.251 CHI DE NGHE query.
                # Gui multicast bi iOS chan, nhung join de nhan thi duoc
                # phep va can thiet de nghe query (BariStore muc 6). Gui
                # van CHI unicast toi IP Wi-Fi cua chinh may (khong doi).
                try:
                    listener.setsockopt(
                        socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                        struct.pack("4s4s", socket.inet_aton("224.0.0.251"),
                                    socket.inet_aton("0.0.0.0")))
                    log("mDNS: da join nhom multicast 224.0.0.251 de NGHE query (chi nhan, khong gui multicast)")
                except Exception as _je:
                    warn("mDNS: khong join duoc nhom 224.0.0.251 (%s) — van nghe "
                         "unicast o 0.0.0.0:5353, quang ba unicast van chay" % _je)
                self._sock = listener
                log("mDNS: dang nghe + gui query unicast o 0.0.0.0:5353 (chung 1 socket, nguon port 5353)")
            except Exception as e:
                warn("mDNS: khong bind duoc 0.0.0.0:5353 de nghe/gui query (%s) — "
                     "quang ba bang socket tam (iOS co the bo qua vi khong tu 5353)" % e)
                listener = None
                self._sock = None
            if not self.destinations:
                warn("mDNS: khong tim duoc dich unicast nao (khong co IP Wi-Fi "
                     "lan IPv6) — iPhone se khong thay quang ba")
            # v7.7 — heartbeat 'chua nhan duoc query': query chi toi khi
            # trang Cai dat > Che do nha phat trien DANG MO. Neu 30 giay
            # khong co query nao, log 1 lan de user biet phai mo trang do.
            last_query_at = time.time()
            next_heartbeat = last_query_at + 30.0
            while not self._stop.is_set():
                self._send_once(self.packet)
                self.send_count += 1
                # Trong 1 giay cho: nghe query (neu co listener) roi tra loi
                # unicast thang toi nguoi hoi, TU port 5353.
                deadline = time.time() + 1.0
                while time.time() < deadline and not self._stop.is_set():
                    if listener is None:
                        self._stop.wait(1.0)
                        break
                    try:
                        data, addr = listener.recvfrom(4096)
                    except socket.timeout:
                        continue
                    except Exception:
                        break
                    if not _is_mdns_query(data):
                        continue
                    self.queries_received += 1
                    last_query_at = time.time()
                    next_heartbeat = last_query_at + 30.0
                    self._reply_to_query(data, addr)
                if (self.queries_received == 0
                        and time.time() >= next_heartbeat):
                    log("mDNS: chua nhan duoc query nao trong 30 giay — hay mo "
                        "Cai dat > Che do nha phat trien de iPhone hoi tim host "
                        "(query chi toi khi trang do dang mo)")
                    next_heartbeat = time.time() + 30.0
            try:
                if listener is not None:
                    listener.close()
            except Exception:
                pass
            self._sock = None
        self._thread = threading.Thread(target=_run, daemon=True)
        self._thread.start()
        dests = ", ".join(self._dest_label(d) for d in self.destinations) or "khong co"
        log("mDNS v7.7: dang quang ba unicast %s (moi 1 giay, IP Wi-Fi: %s) toi: %s"
            % (SERVICE_TYPE, self.host_ip or "khong biet", dests))

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)
        # Goodbye (TTL=0) toi tung dich de rut quang ba.
        if self.destinations:
            try:
                self._send_once(self.goodbye_packet)
                log("mDNS: da gui goodbye (TTL=0) toi %d dich" % len(self.destinations))
            except Exception as e:
                warn("mDNS: gui goodbye loi: %s" % e)


def make_pairing_advertisement(port, identifier, alt_irk,
                               name=HOST_NAME, model=HOST_MODEL):
    """Tao (instance, host, txt_records, alt_irk) cho 1 lan Pair-Setup.
    Theo idevice PairableHostInfo::mdns_txt_records:
      - ten dich vu = chinh identifier UUID cua host,
      - 7 khoa TXT: name, identifier, authTag, model, flags, ver, minVer,
      - authTag = base64(6 byte dau SipHash-2-4(identifier, khoa alt_irk),
        dao nguoc). alt_irk nay phai duoc gui cho may o M6 va luu cung
        pairing record — neu doi alt_irk thi authTag sai."""
    instance = identifier + "._remotepairing-pairable-host._tcp.local"
    host_name = "signboot.local"
    tag = host_auth_tag(alt_irk, identifier)
    txt = [("name", name),
           ("identifier", identifier),
           ("authTag", tag),
           ("model", model),
           ("flags", "1"),
           ("ver", str(WIRE_PROTOCOL_VERSION)),
           ("minVer", str(MIN_WIRE_VERSION))]
    return instance, host_name, txt, alt_irk


def _self_test():
    pkt = build_mdns_packet("ABCDEFGH-1234._remotepairing-pairable-host._tcp.local",
                            "signboot.local", 49153,
                            [("name", "SignBoot"), ("authTag", "AbCdEfGh")],
                            host_ip="192.168.1.10")
    assert pkt[:2] == b"\x00\x00" and len(pkt) > 100
    assert b"_remotepairing-pairable-host" in pkt
    assert b"signboot" in pkt
    # Ban ghi A phai la IP Wi-Fi truyen vao, khong phai 10.7.0.1 cung nhac.
    assert socket.inet_aton("192.168.1.10") in pkt
    assert socket.inet_aton("10.7.0.1") not in pkt
    # v7: 7 khoa TXT, ten dich vu = identifier, authTag base64 6 byte.
    import base64
    alt_irk = bytes(range(16))
    ident = "ABCDEFGH-1234-5678-90AB-CDEF12345678"
    inst, host, txt, key = make_pairing_advertisement(49153, ident, alt_irk)
    assert inst == ident + "._remotepairing-pairable-host._tcp.local"
    assert len(txt) == 7 and [k for k, _v in txt] == [
        "name", "identifier", "authTag", "model", "flags", "ver", "minVer"]
    assert dict(txt)["identifier"] == ident
    assert len(base64.b64decode(dict(txt)["authTag"])) == 6
    assert dict(txt)["ver"] == "26" and dict(txt)["minVer"] == "17"
    assert key == alt_irk
    # detect_wifi_ip khong duoc crash khi khong co mang (tra None hoac IP).
    ip = detect_wifi_ip()
    assert ip is None or isinstance(ip, str)
    # subnet broadcast: /24 mac dinh hoac netmask that, phai khac IP goc.
    bcast = subnet_broadcast("192.168.1.10")
    assert bcast is None or (bcast.startswith("192.168.1.") and bcast != "192.168.1.10")
    # v7: advertiser tinh dich unicast, chua start() thi thread chet.
    adv = MDNSAdvertiser(inst, host, 49153, txt, host_ip="192.168.1.10")
    assert adv.host_ip == "192.168.1.10"
    assert not adv.is_alive()
    assert ("v4", "192.168.1.10") in adv.destinations
    # v7.7 — KHONG con dich broadcast nao: gui toi .255 bi iOS chan
    # '[Errno 13] Permission denied' moi giay (IMG_6088).
    assert not any(d[0] == "v4" and d[1].endswith(".255")
                   for d in adv.destinations), adv.destinations
    assert not any(d[0] == "v4" and d[1] == "192.168.1.255"
                   for d in adv.destinations)
    # Khong con multicast: trong phan code (tru comment giai thich + ham
    # self-test nay) khong co lenh mo socket multicast / join nhom nao.
    import sb_mdns as _self_mod
    src = open(_self_mod.__file__).read().split("def _self_test")[0]
    code = "\n".join(ln for ln in src.splitlines()
                     if not ln.lstrip().startswith("#"))
    # v8.2: join nhom multicast CHI DE NGHE (IP_ADD_MEMBERSHIP) — duoc
    # phep; van CAM gui multicast (IP_MULTICAST_IF / ff02::fb).
    assert "IP_ADD_MEMBERSHIP" in code, "v8.2 phai join 224.0.0.251 de nghe query"
    assert "IP_MULTICAST_IF" not in code
    assert "ff02::fb" not in code
    # Gui van chi unicast: khong co dich nao la multicast/broadcast.
    assert not any(d[0] not in ("v4", "v6") for d in adv.destinations)
    # v7.6 — giai nguoc goi tin: 5 ban ghi answer (gom PTR _services),
    # SRV port == port listener, ban ghi A == IP Wi-Fi.
    _id, _fl, _qd, an, _ns, ar = struct.unpack(">HHHHHH", pkt[:12])
    assert an == 5 and ar == 1 and _qd == 0, (an, ar, _qd)
    # Ten DNS duoc ma hoa bang do dai label (khong co dau '.' that),
    # nen kiem tra tung label thay vi chuoi co dau cham.
    assert b"_services" in pkt and b"dns-sd" in pkt
    assert struct.pack(">H", 49153) in pkt
    # v7.6 — query that: giai ten/loai, response echo dung id + question.
    q = struct.pack(">HHHHHH", 0x1234, 0x0000, 1, 0, 0, 0)
    q += _encode_name("_remotepairing-pairable-host._tcp.local")
    q += struct.pack(">HH", 12, 1)
    parsed = parse_mdns_query(q)
    assert parsed == {"id": 0x1234, "qname": "_remotepairing-pairable-host._tcp.local.",
                      "qtype": 12, "qclass": 1}, parsed
    assert _query_matches_us(parsed) is True
    assert _query_matches_us({"id": 1, "qname": "_http._tcp.local.", "qtype": 12, "qclass": 1}) is False
    resp = build_mdns_packet("ABCDEFGH-1234._remotepairing-pairable-host._tcp.local",
                             "signboot.local", 49153,
                             [("name", "SignBoot"), ("authTag", "AbCdEfGh")],
                             host_ip="192.168.1.10", question=parsed)
    _rid, _rfl, rqd, ran, _rns, _rar = struct.unpack(">HHHHHH", resp[:12])
    assert _rid == 0x1234 and rqd == 1 and ran == 5, (_rid, rqd, ran)
    assert resp[12:12 + len(q) - 12] == q[12:], "response khong echo dung question"
    # v7.6 — _reply_to_query dung socket chung 5353: tao advertiser,
    # gan socket gia da bind, goi tra loi phai di qua socket do.
    adv2 = MDNSAdvertiser(inst, host, 49153, txt, host_ip="192.168.1.10")
    class _FakeSock:
        def __init__(self):
            self.sent = []
        def sendto(self, data, addr):
            self.sent.append((data, addr))
    fake = _FakeSock()
    adv2._sock = fake
    assert adv2._reply_to_query(q, ("192.168.1.10", 50000)) is True
    assert len(fake.sent) == 1 and fake.sent[0][1] == ("192.168.1.10", 50000)
    assert fake.sent[0][0][:2] == b"\x12\x34", "tra loi phai mang id cua query"
    # v7.7 — listener nhan duoc goi: gui 1 query that toi 127.0.0.1:5353
    # qua socket chung da bind, advertiser phai dem duoc query + tra loi.
    adv3 = MDNSAdvertiser(inst, host, 49153, txt, host_ip="192.168.1.10")
    adv3.start()
    try:
        time.sleep(0.3)
        if adv3._sock is None:
            print("sb_mdns self-test: bo qua test listener (khong bind duoc 5353 o may nay)")
        else:
            try:
                qs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                qs.sendto(q, ("127.0.0.1", MDNS_PORT))
                qs.close()
            except (PermissionError, OSError) as e:
                # May nay (sandbox VM) chan gui UDP toi :5353 — khong phai
                # loi code: bo qua test listener, ghi ro ly do.
                print("sb_mdns self-test: bo qua test listener (may nay chan gui UDP :5353: %s)" % e)
                qs = None
            if qs is not None:
                ok_recv = False
                for _ in range(20):
                    time.sleep(0.1)
                    if adv3.queries_received >= 1 and adv3.responses_sent >= 1:
                        ok_recv = True
                        break
                assert ok_recv, ("listener khong nhan/tra loi query: queries=%d responses=%d"
                                 % (adv3.queries_received, adv3.responses_sent))
    finally:
        adv3.stop()
    print("sb_mdns self-test: goi tin + 7 TXT + authTag base64 + dich unicast + v7.6 (port 5353 chung, echo question, PTR _services) + v7.7 (khong broadcast, listener nhan query) + v8.2 (join multicast CHI DE NGHE) OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
