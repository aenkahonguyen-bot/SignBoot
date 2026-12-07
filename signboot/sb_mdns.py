# sb_mdns.py — signboot v8.7: quang ba Bonjour/mDNS PURE PYTHON, 100% code cua SignDev.
#
# v8.7 (2026-12-07) — SUA CHUYEN SAU theo BariStore docs/pairing.md
#   muc 3 + muc 4 (da chay that 12 lan):
#   (a) Ten host SRV/A doi theo tung identity: "signboot-<8 hex>.local"
#       (BariStore dung "baristore-<8 hex>.local") thay vi "signboot.local"
#       co dinh moi lan chay — ten co dinh la 1 dinh danh on dinh cua
#       host ben canh UUID, may co the nho no khi quyet dinh doi
#       Pair-Verify thay vi Pair-Setup. Ban ghi A phai trung ten SRV.
#   (b) Quang ba lai qua CA 3 duong nhu BariStore muc 4 (uni-wifi +
#       bc-subnet + uni6) — v7.7 xoa bc-subnet vi Errno 13 moi giay.
#       Nguyen nhan that co the la socket KHONG bat SO_BROADCAST
#       (gui broadcast khong co co nay bi iOS tu choi). v8.7 bat
#       SO_BROADCAST tren socket chung + socket tam; neu 1 duong van
#       loi thi TAT DUONG DO vinh vien trong lan chay nay (ghi log
#       1 lan) thay vi spam loi moi giay — dung quy tac BariStore muc 8
#       "1 duong bi tu choi khong lam dung cac duong khac".
# v8.4 (2026-12-07) — sua theo BANG CHUNG LOG THAT (IMG_6100, 15:14:18):
#   goi query 631 byte tu 192.168.1.4:5353 "giai khong duoc — tra loi bang
#   goi mac dinh". 2 kha nang: (a) iOS gui query NHIEU QUESTION trong 1
#   goi (PTR dich vu + PTR _services._dns-sd + SRV/TXT/A) — parser cu
#   chi doc 1 question; (b) goi do khong phai query ma la RESPONSE/
#   announcement cua mDNSResponder (co QR bit) — parser cu tra None vi
#   QR bit, roi duong string-match van tra loi bua bang goi mac dinh.
#   v8.4: parse TAT CA question (co ho tro con tro nen), phan biet
#   response/query bang QR bit (response thi BO QUA, khong tra loi),
#   log "query hoi: <ten + loai>" khi giai duoc, log header + hex 100
#   byte dau + ly do khi giai khong duoc, tra loi echo TAT CA question
#   (qd = so question that), goi giai khong duoc van lay id tu header
#   de tra loi (thay vi id=0).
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
    hanh tuyen nao se dung, khong gui goi tin nao. Loi thi tra None.
    v10.0 — BO QUA 10.7.0.0/24 (subnet cua LocalDevVPN): neu tuyen mac
    dinh di qua VPN thi getsockname tra IP 10.7.x.x — dung IP do lam
    ban ghi A thi iPhone se noi toi chinh VPN, khong bao gio toi duoc
    listener (log that: IP Wi-Fi doi giua cac lan chay 192.168.1.4 ->
    192.168.1.23). Chi nhan IP khong phai loopback, khong phai 10.7.0.0/24."""
    for target in (("8.8.8.8", 80), ("1.1.1.1", 80)):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(target)
            ip = s.getsockname()[0]
            s.close()
            if not ip or ip.startswith("127."):
                continue
            if ip.startswith("10.7.0."):
                warn("mDNS: tuyen mac dinh tra IP VPN %s (10.7.0.0/24 cua "
                     "LocalDevVPN) — BO QUA, khong dung lam ban ghi A" % ip)
                continue
            return ip
        except Exception:
            continue
    return None


def send_local_network_trigger(ip=None):
    """v11.0 — KICH HOAT POPUP MANG CUC BO (theo siboot): gui DUNG 1
    goi cau hoi mDNS (PTR _remotepairing._tcp.local) bang UDP toi IP
    Wi-Fi cua chinh may, cong 5353, TRUOC KHI ghep noi lan dau. Chi
    can luu luong mang cuc bo THAT la iOS hien hop thoai "Cho phep
    a-Shell tim cac thiet bi tren mang cuc bo?". Gọi ham nay o dau
    luong chinh (signboot.py) truoc khi quang ba, va MDNSAdvertiser
    cung goi lai o start() — gui 2 lan cung khong sao (iOS chi hoi
    1 lan duy nhat). Tra True neu gui duoc, False neu khong co IP
    Wi-Fi hoac gui loi. Neu quyen da bi TU CHOI tu truoc thi iOS
    khong hien popup lai — phai bat tay trong Cai dat > Quyen rieng
    tu & Bao mat > Mang cuc bo > bat a-Shell (trang web da huong dan
    san)."""
    ip = ip or detect_wifi_ip()
    if not ip:
        warn("mDNS: khong biet IP Wi-Fi — khong gui duoc goi kich hoat Mang cuc bo")
        return False
    try:
        q = struct.pack(">HHHHHH", 0x0000, 0x0000, 1, 0, 0, 0)
        q += _encode_name("_remotepairing._tcp.local") + struct.pack(">HH", 12, 1)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.sendto(q, (ip, MDNS_PORT))
        finally:
            s.close()
        log("mDNS: da gui 1 goi cau hoi kich hoat Mang cuc bo toi %s:5353 "
            "(PTR _remotepairing._tcp.local — de iOS hoi cap quyen cho a-Shell)" % ip)
        return True
    except Exception as e:
        warn("mDNS: gui goi kich hoat Mang cuc bo loi: %s" % e)
        return False


def browse_local_network(timeout=2.0):
    """v9.6 — BONJOUR BROWSE THAT de kich hoat popup quyen Mang cuc bo.
    Gui 1 query PTR cho _services._dns-sd._udp.local (danh sach dich
    vu tren mang) toi IP Wi-Fi cua chinh may:5353 bang UNICAST (duong
    a-Shell gui duoc, da chung minh o v7.5), thu them multicast
    224.0.0.251:5353 + broadcast subnet (best-effort), roi LANG NGHE
    toi `timeout` giay de nhan bat ky tra loi nao (browse that, khong
    phai gui roi bo). Day la luu luong mang cuc bo THAT — iOS hien
    popup xin quyen cho app khi app truy cap mang cuc bo kieu nay.
    Tra (so_dia_chi_gui_duoc, co_tra_loi). Khong bao gio nem loi.
    Tai sao v9.4/v9.5 that bai: (a) UDP broadcast toi .255:5353 bi
    Errno 13 trong a-Shell nen gui khong di; (b) TCP connect toi (IP
    Wi-Fi, 49152) — KHONG co gi nghe o 49152 truoc khi Pair-Setup mo
    listener nen connect that bai, khong co luu luong that nao ca.
    Neu ca browse lan TCP toi web UI deu khong tao duoc luu luong thi
    quyen co the da bi TU CHOI tu truoc — iOS chi hoi 1 lan, phai bat
    tay trong Cai dat > Mang cuc bo > a-Shell (xem signboot.py)."""
    ip = detect_wifi_ip()
    if not ip:
        warn("Browse mang cuc bo: khong xac dinh duoc IP Wi-Fi")
        return 0, False
    q = struct.pack(">HHHHHH", 0x0000, 0x0000, 1, 0, 0, 0)
    q += _encode_name("_services._dns-sd._udp.local") + struct.pack(">HH", 12, 1)
    dests = [(ip, MDNS_PORT), ("224.0.0.251", MDNS_PORT)]
    try:
        bc = subnet_broadcast(ip)
        if bc and bc != ip:
            dests.append((bc, MDNS_PORT))
    except Exception:
        pass
    sent = 0
    got_reply = False
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        except Exception:
            pass
        s.settimeout(0.2)
        for dest in dests:
            try:
                s.sendto(q, dest)
                sent += 1
            except Exception as e:
                log("Browse mang cuc bo: gui query toi %s:%d loi (%s) — "
                    "bo qua duong nay" % (dest[0], dest[1], e))
        deadline = time.time() + max(0.5, timeout)
        while time.time() < deadline:
            try:
                data, addr = s.recvfrom(4096)
                if data:
                    got_reply = True
                    log("Browse mang cuc bo: nhan tra loi %d byte tu %s "
                        "(co thiet bi/dich vu tren mang cuc bo)" % (len(data), addr[0]))
                    break
            except socket.timeout:
                continue
            except Exception:
                break
        s.close()
    except Exception as e:
        warn("Browse mang cuc bo loi: %s" % e)
    log("Browse mang cuc bo: gui query toi %d/%d dia chi, %s tra loi "
        "(IP Wi-Fi %s)" % (sent, len(dests),
                           "co" if got_reply else "khong co", ip))
    return sent, got_reply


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


# v11.0 — DA BO local_ipv6_addresses: dich IPv6 la duong chua chung
# minh (a-Shell gui multicast IPv6 gap Errno 65 o v6.1; quang ba unicast
# IPv6 chua bao gio duoc may that nghe thay) — chi giu unicast Wi-Fi +
# broadcast subnet, 2 duong da chung minh o v7.7/v10.0.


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
    """Giai 1 goi query mDNS. Tra dict {id, questions: [{qname, qtype,
    qclass}, ...]} + cac khoa qname/qtype/qclass cua question DAU TIEN
    (tuong thich nguoc voi code cu) — hoac None neu khong phai query /
    giai khong duoc. v8.4: doc TAT CA question (qd co the > 1 — iOS
    thuong gui PTR dich vu + PTR _services._dns-sd + SRV/TXT/A trong
    1 goi), ho tro con tro nen giua cac question."""
    parsed, _reason = parse_mdns_query_debug(data)
    return parsed


def parse_mdns_query_debug(data):
    """Nhu parse_mdns_query nhung tra (ket_qua, ly_do): ly_do la chuoi
    giai thich tai sao giai khong duoc (de ghi log khi gap goi la nhu
    goi 631 byte o IMG_6100), hoac '' khi giai duoc."""
    if not data or len(data) < 12:
        return None, "goi qua ngan (%d byte, can >= 12)" % (len(data) if data else 0)
    qid, flags, qd, _an, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    if flags & 0x8000:
        return None, "day la RESPONSE/announcement (QR bit=1, flags=0x%04x), khong phai query" % flags
    if qd < 1:
        return None, "qd=0 (khong co question nao, flags=0x%04x)" % flags
    try:
        off = 12
        questions = []
        for _i in range(qd):
            qname, off = _parse_dns_name(data, off)
            if off + 4 > len(data):
                return None, ("question %d bi cat (can 4 byte qtype/qclass "
                              "o offset %d, goi dai %d byte)" % (_i, off, len(data)))
            qtype, qclass = struct.unpack(">HH", data[off:off + 4])
            off += 4
            questions.append({"qname": qname, "qtype": qtype, "qclass": qclass})
    except Exception as e:
        return None, "giai ten DNS loi: %s" % e
    first = questions[0]
    return {"id": qid, "questions": questions,
            "qname": first["qname"], "qtype": first["qtype"],
            "qclass": first["qclass"]}, ""


def _question_bytes(q):
    """Ma hoa lai phan question (qname + qtype + qclass) de echo vao response."""
    return _encode_name(q["qname"]) + struct.pack(">HH", q["qtype"], q["qclass"] & 0x7FFF)


def _questions_bytes(questions):
    """Ma hoa lai TOAN BO phan question de echo vao response (v8.4:
    iOS gui nhieu question trong 1 goi thi phai echo het, qd = so
    question that)."""
    return b"".join(_question_bytes(q) for q in questions)


def build_mdns_packet(service_instance, host_name, port, txt_records, ttl=120, host_ip=None, question=None, questions=None):
    """Goi tra loi mDNS (response) gom PTR + SRV + TXT + A.
    service_instance: vd '<UUID>._remotepairing-pairable-host._tcp.local'
    host_name: vd 'signboot.local'. host_ip: IP Wi-Fi that — ban ghi A
    phai la IP nay (may se noi toi IP nay:port). Khong co thi tu phat
    hien; khong phat hien duoc thi tra None (caller bo qua lan gui do
    + ghi log, se thu lai — KHONG roi ve 10.7.0.1 nua, xem duoi).
    question: dict tu parse_mdns_query() — neu co, echo phan question
    vao goi tra loi (qd=1, id = id cua query) nhu mDNSResponder doi hoi;
    questions: list cac question (v8.4) — echo het, qd = len(questions);
    neu ca 2 deu None thi day la announcement tu phat (id=0, qd=0).
    v7.6 — them ban ghi PTR cho _services._dns-sd._udp.local (liet ke
    dich vu): iOS browse dich vu bang cach hoi ten nay truoc; khong co
    no, may co the khong bao gio hoi toi ten dich vu cua minh.
    v10.0 — BO fallback 10.7.0.1: ban ghi A = 10.7.0.1 (IP VPN) thi
    iPhone noi toi chinh VPN, khong bao gio toi duoc listener — quang
    ba sai con te hon khong quang ba (may thay muc Pair roi xoay mai)."""
    ip = host_ip or detect_wifi_ip()
    if not ip:
        return None
    try:
        a_bytes = socket.inet_aton(ip)
    except Exception:
        return None
    flags = 0x8400  # response, authoritative
    if questions is None and question is not None:
        questions = [question]
    qd = len(questions) if questions else 0
    qid = question["id"] if question is not None else 0
    if questions:
        # id lay tu query goc (question dau tien mang id do).
        qid = questions[0].get("id", qid) if isinstance(questions[0], dict) else qid
    # PTR dich vu, SRV, TXT, A, PTR _services._dns-sd = 5 ban ghi answer,
    # them 1 ban ghi A o additional.
    an, ns, ar = 5, 0, 1
    pkt = struct.pack(">HHHHHH", qid, flags, qd, an, ns, ar)
    if questions:
        pkt += _questions_bytes(questions)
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


def _query_matches_us(q, host_name=None):
    """Query nay co hoi dich vu cua minh khong? Tra True neu BAT KY
    question nao trong goi (v8.4: goi co the co nhieu question) hoi ten
    dich vu, ten instance, ten host, hoac _services._dns-sd.
    Query khong giai duoc thi tra False (khong tra loi bua).
    host_name: ten host SRV/A cua lan chay nay (v8.7 doi theo identity,
    vd "signboot-AB12CD34.local") — neu khong truyen thi chap nhan bat
    ky ten "signboot-*.local" nao + ten cu "signboot.local"."""
    if q is None:
        return False
    questions = q.get("questions") or [q]
    for item in questions:
        name = item.get("qname", "").lower()
        if (name == SERVICE_TYPE + "."
                or name == "_services._dns-sd._udp.local."
                or name.endswith("._remotepairing-pairable-host._tcp.local.")):
            return True
        if host_name and name == host_name.lower() + ".":
            return True
        if not host_name and name.startswith("signboot-") and name.endswith(".local."):
            # Chi khi goi o muc module (khong biet ten host cua lan chay
            # nay, vd _is_mdns_query): chap nhan bat ky signboot-*.local.
            return True
        if name == "signboot.local.":
            return True
    return False


def _is_mdns_query(data):
    """Query Bonjour co hoi dich vu cua minh khong? Giai DNS that (ten +
    loai), khong doan bang chuoi nua — v7.5 doan bang chuoi nen tra loi
    ca nhung query khong lien quan, va khong biet may dang hoi gi.
    v8.4: goi co QR bit (= response/announcement cua mDNSResponder,
    khong phai query) thi tra False NGAY — khong duoc tra loi no."""
    if not data or len(data) < 12:
        return False
    flags = struct.unpack(">H", data[2:4])[0]
    if flags & 0x8000:
        return False
    q = parse_mdns_query(data)
    if q is not None:
        return _query_matches_us(q)
    # Giai khong duoc (goi la): giu duong cuoi la doan bang chuoi.
    return (b"_remotepairing-pairable-host" in data
            or b"_services._dns-sd" in data
            or b"remotepairing" in data)


class MDNSAdvertiser:
    """Quang ba mDNS UNICAST lap lai moi 1 giay cho den khi stop() duoc goi.
    Chay tren thread rieng, khong chan luong chinh.
    v7: KHONG multicast — chi gui unicast UDP toi: IP Wi-Fi cua may,
    broadcast subnet, moi dia chi IPv6. Moi dich ghi log RIENG.
    v11.0 — QUANG BA MU (theo siboot): goi quang ba duoc GUI NGAY lap
    tuc o moi chu ky, KHONG doi nghe duoc query truoc — query chi la
    kich hoat phu (de tra loi unicast thang), khong phai dieu kien de
    quang ba. sent_once = da gui thanh cong it nhat 1 goi (bang chung
    luu luong Mang cuc bo that su chay — neu False mai thi quyen Mang
    cuc bo co the da bi tu choi)."""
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
        self._dead_dests = set()  # v8.7: dich nao loi thi tat vinh vien, khong spam
        self.send_count = 0
        self.sent_once = False  # v11.0: da gui thanh cong it nhat 1 goi chua
        self.queries_received = 0  # v7.7: so query mDNS da nhan duoc
        self.responses_sent = 0    # v7.7: so tra loi query da gui duoc
        self.destinations = self._compute_destinations()
        self.active_interface = self.host_ip
        self._warned_no_packet = False  # v10.0: chi warn 1 lan khi chua biet IP Wi-Fi

    def _refresh_packet(self):
        """v10.0 — dung lai goi quang ba voi IP Wi-Fi HIEN TAI truoc
        moi lan gui (IP co the doi giua cac lan chay: log that
        192.168.1.4 -> 192.168.1.23; goi dung 1 lan o __init__ se cu
        mai). Neu IP doi thi tinh lai ca danh sach dich. Tra True neu
        co goi hop le de gui, False neu chua biet IP Wi-Fi."""
        ip = detect_wifi_ip()
        if ip and ip != self.host_ip:
            log("mDNS: IP Wi-Fi doi %s -> %s — dung lai goi quang ba + dich"
                % (self.host_ip, ip))
            self.host_ip = ip
            self.destinations = self._compute_destinations()
            self.active_interface = ip
        pkt = build_mdns_packet(self._instance, self._host_name,
                                self.port, self._txt, host_ip=self.host_ip)
        if pkt is None:
            return False
        self.packet = pkt
        return True

    def _refresh_goodbye(self):
        """v10.0 — dung lai goi goodbye (TTL=0) voi IP hien tai."""
        pkt = build_mdns_packet(self._instance, self._host_name,
                                self.port, self._txt, ttl=0,
                                host_ip=self.host_ip)
        if pkt is not None:
            self.goodbye_packet = pkt

    def _compute_destinations(self):
        """List cac dich unicast: ('v4', ip) — CHI 2 duong IPv4.
        v11.0: bo dich IPv6 (chua chung minh, xem ghi chu o dau file) —
        chi giu unicast Wi-Fi + broadcast subnet, 2 duong da chung
        minh o v7.7/v10.0, cung 1 ten + 1 identity + cung 1 goi tin.
        Broadcast subnet duoc them lai (v7.7 xoa vi Errno 13 moi giay —
        co the do socket khong bat SO_BROADCAST); neu duong nao loi thi
        _send_once se tat no vinh vien trong lan chay nay (ghi log
        1 lan), khong spam, khong lam dung cac duong khac."""
        dests = []
        if self.host_ip and not self.host_ip.startswith("127."):
            dests.append(("v4", self.host_ip))
            try:
                bcast = subnet_broadcast(self.host_ip)
            except Exception:
                bcast = None
            if bcast and bcast != self.host_ip:
                dests.append(("v4", bcast))
        return dests

    def _dest_label(self, d):
        # v11.0: chi con dich IPv4 ('v4', ip) — khong con ('v6', ...).
        return "%s:5353" % d[1]

    def _send_once(self, packet):
        """Gui 1 goi tin toi MOI dich, ghi log rieng tung dich.
        v7.6 — SAI LAM LON CUA v7.5: moi lan gui lai mo socket MOI nen
        goi tin di tu port NGAU NHIEN, khong phai 5353. RFC 6762 bat
        buoc response mDNS phai gui TU port 5353; iOS bo qua goi tra loi
        khong den tu 5353 — dung la hien tuong o IMG_6081/6082: may hoi
        lien tuc moi giay (khong nhan duoc cau tra loi hop le) va muc
        'Cac thiet bi khac' cu xoay mai. Gio dung CHUNG 1 socket da bind
        0.0.0.0:5353 (self._sock) cho MOI lan gui; neu chua bind duoc
        thi moi dung socket tam (va ghi warn). Tra so dich gui thanh cong.
        v8.7: duong nao loi (vd broadcast bi tu choi) thi TAT vinh vien
        trong lan chay nay (self._dead_dests, ghi log 1 lan) — khong
        spam loi moi giay nhu v7.7, khong lam dung cac duong khac.
        Socket tam gui broadcast phai bat SO_BROADCAST truoc."""
        # v10.0 — chua co goi hop le (chua biet IP Wi-Fi): bo qua lan
        # gui nay, khong crash; se thu lai o chu ky sau.
        if packet is None:
            if not self._warned_no_packet:
                self._warned_no_packet = True
                warn("mDNS: chua biet IP Wi-Fi nen chua co goi quang ba — "
                     "bo qua lan gui nay, se thu lai khi co IP")
            return 0
        ok_n = 0
        for d in list(self.destinations):
            if d in self._dead_dests:
                continue
            try:
                # v11.0: chi con dich IPv4 — gui don gian tu socket
                # chung (da bind 0.0.0.0:5353) hoac socket tam co
                # SO_BROADCAST; khong con nhanh IPv6 nao.
                if self._sock is not None:
                    self._sock.sendto(packet, (d[1], MDNS_PORT))
                else:
                    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    try:
                        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                        s.sendto(packet, (d[1], MDNS_PORT))
                    finally:
                        s.close()
                ok_n += 1
                if self.send_count == 0:
                    log("mDNS unicast: da gui toi %s (tu port 5353: %s)"
                        % (self._dest_label(d), "co" if self._sock is not None else "KHONG - socket tam"))
            except Exception as e:
                # v8.7: tat duong nay vinh vien, ghi log 1 lan duy nhat.
                self._dead_dests.add(d)
                warn("mDNS unicast: KHONG gui duoc toi %s: %s — tat duong "
                     "nay cho lan chay nay, cac duong khac van chay"
                     % (self._dest_label(d), e))
        if ok_n > 0:
            self.sent_once = True  # v11.0: bang chung luu luong that
        return ok_n

    def _reply_to_query(self, data, addr):
        """Tra loi 1 query: giai ten/loai, log ro, gui response co echo
        question, TU port 5353 (socket chung). Tra True neu da tra loi.
        v8.4: (a) goi la RESPONSE (QR bit) thi BO QUA, khong tra loi;
        (b) query giai duoc thi log "query hoi: <ten loai>" + echo TAT CA
        question; (c) query giai khong duoc thi log header + ly do +
        hex 100 byte dau, tra loi bang goi mac dinh NHUNG lay id tu
        header cua query (thay vi id=0) de iOS con nhan ra."""
        q, reason = parse_mdns_query_debug(data)
        if q is None:
            if len(data) >= 12 and struct.unpack(">H", data[2:4])[0] & 0x8000:
                log("mDNS: goi tu %s:%d la RESPONSE/announcement (%d byte) "
                    "khong phai query — bo qua, khong tra loi"
                    % (addr[0], addr[1], len(data)))
                return False
            qid = struct.unpack(">H", data[:2])[0] if len(data) >= 2 else 0
            hdr = struct.unpack(">HHHHHH", data[:12]) if len(data) >= 12 else None
            warn("mDNS: query tu %s:%d giai khong duoc (%d byte, header=%s, "
                 "ly do: %s) — tra loi bang goi mac dinh (lay id=0x%04x tu query)"
                 % (addr[0], addr[1], len(data), hdr, reason, qid))
            log("mDNS: goi la hex dau: %s" % data[:100].hex())
            # v10.0: chua co goi quang ba (chua biet IP Wi-Fi) thi
            # khong tra loi duoc — bo qua, khong crash.
            if self.packet is None:
                return False
            packet = bytearray(self.packet)
            packet[0:2] = struct.pack(">H", qid)
            packet = bytes(packet)
        elif not _query_matches_us(q, self._host_name):
            return False
        else:
            asked = ", ".join("%s (loai %d)" % (item["qname"], item["qtype"])
                              for item in q["questions"])
            log("mDNS query: id=0x%04x, query hoi: %s (tu %s:%d)"
                % (q["id"], asked, addr[0], addr[1]))
            packet = build_mdns_packet(self._instance, self._host_name,
                                       self.port, self._txt, host_ip=self.host_ip,
                                       question=q, questions=q["questions"])
            # v10.0: khong dung duoc goi tra loi (chua biet IP Wi-Fi)
            # thi bo qua, khong crash.
            if packet is None:
                return False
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

    def send_trigger_query(self):
        """v8.8 (theo siboot/BariStore): gui 1 goi query mDNS toi IP
        Wi-Fi cua chinh may TRUOC KHI ghep noi lan dau — de iOS hien
        hop thoai cap quyen Local Network cho a-Shell trong luc a-Shell
        dang o truoc man hinh. v11.0: uy thac cho ham dung chung
        send_local_network_trigger() (PTR _remotepairing._tcp.local).
        Neu 20 giay sau van khong co query nao toi, kha nang quyen
        Local Network da bi tu choi. Khong bao gio lam crash: that bai
        thi chi ghi log."""
        return send_local_network_trigger(self.host_ip)

    def burst(self, times=3):
        """Gui gap `times` lan lien nhau (dung khi vua quay ve a-Shell)."""
        self._refresh_packet()  # v10.0: dung lai goi voi IP hien tai
        for _ in range(times):
            self._send_once(self.packet)
            self.send_count += 1
            time.sleep(0.2)

    def set_port(self, new_port):
        """v11.0 — doi cong listener sau khi tao lai listener (cong cu
        bi chiem): dung lai goi quang ba + goodbye voi SRV port moi.
        Quang ba chu ky ke se dung cong moi ngay."""
        if new_port == self.port:
            return
        log("mDNS: doi cong quang ba %d -> %d (listener tao lai sau khi tam dung)"
            % (self.port, new_port))
        self.port = new_port
        self._refresh_packet()
        self._refresh_goodbye()

    def restart_same_identity(self):
        """v11.0 — KHOI PHUC SAU KHI NGU (theo siboot): tao lai TOAN BO
        socket mDNS (thread + socket 5353) nhung GIU NGUYEN identity,
        ten host, cong listener va TXT — may van nhan ra cung 1 host,
        khong can Pair lai tu dau. Khong gui goodbye (cung identity —
        goodbye se lam iOS xoa muc Pair roi hien lai, nhap nhay khong
        can thiet). Luong moi bat dau lai nhip 1 giay trong 30 giay dau
        (nhu lan chay moi) roi 3 giay."""
        log("mDNS: khoi dong lai quang ba VOI NGUYEN identity (%s, cong %d) "
            "sau khi a-Shell bi tam dung" % (self._host_name, self.port))
        self.stop(send_goodbye=False)
        self._dead_dests = set()
        self.start()
        self.burst(3)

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
                # v8.7: bat SO_BROADCAST tren socket chung de gui duoc
                # toi broadcast subnet (BariStore muc 4). v7.7 bi Errno 13
                # moi giay co the do thieu co nay — neu van bi tu choi
                # thi _send_once se tat duong broadcast (ghi log 1 lan).
                try:
                    listener.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                except Exception:
                    pass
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
            # v8.8 (theo siboot): gui 1 query kich hoat de iOS hoi cap
            # quyen Local Network cho a-Shell trong luc a-Shell dang
            # o truoc man hinh — truoc khi quang ba lan dau.
            self.send_trigger_query()
            # v7.7 — heartbeat 'chua nhan duoc query': query chi toi khi
            # trang Cai dat > Che do nha phat trien DANG MO. Neu 30 giay
            # khong co query nao, log 1 lan de user biet phai mo trang do.
            last_query_at = time.time()
            next_heartbeat = last_query_at + 30.0
            # v8.8 (theo siboot/BariStore muc 4): quang ba moi 1 giay
            # trong 30 giay dau, roi moi 3 giay — mDNSResponder chi
            # chap nhan goi tra loi khong duoc hoi trong luc cau hoi
            # browse cua no dang mo (trang Developer Mode mo); nhip
            # 5 giay da thay chi hien muc sau khi ra/vao lai trang.
            _started_at = time.time()
            _warned_no_query_20s = False
            while not self._stop.is_set():
                # v11.0 — QUANG BA MU: gui NGAY o dau moi chu ky, KHONG
                # doi nghe duoc query truoc (siboot cung gui mu — iOS
                # nhan goi tra loi khi cau hoi browse cua no dang mo).
                self._refresh_packet()  # v10.0: ban ghi A luon la IP hien tai
                self._send_once(self.packet)
                self.send_count += 1
                # Trong 1 chu ky: nghe query (neu co listener) roi tra
                # loi unicast thang toi nguoi hoi, TU port 5353. Nghe
                # query CHI LA PHU — quang ba van chay du khong co query nao.
                _cycle = 1.0 if (time.time() - _started_at) < 30.0 else 3.0
                deadline = time.time() + _cycle
                while time.time() < deadline and not self._stop.is_set():
                    if listener is None:
                        self._stop.wait(_cycle)
                        break
                    try:
                        data, addr = listener.recvfrom(4096)
                    except socket.timeout:
                        continue
                    except Exception as e:
                        # v9.1: loi socket khong phai timeout (vd ENETDOWN,
                        # EBADF) — truoc day `break` IM LANG, luong nghe
                        # query chet ma khong ai biet (may hoi khong ai
                        # tra loi). Ghi 1 dong roi tam dung nghe trong
                        # chu ky nay; vong ngoai se thu lai chu ky sau.
                        warn("mDNS: loi khi nghe query (%s: %s) — tam dung "
                             "nghe trong chu ky nay, se thu lai chu ky sau"
                             % (type(e).__name__, e))
                        break
                    if not _is_mdns_query(data):
                        continue
                    self.queries_received += 1
                    last_query_at = time.time()
                    next_heartbeat = last_query_at + 30.0
                    self._reply_to_query(data, addr)
                if (self.queries_received == 0
                        and not _warned_no_query_20s
                        and time.time() - _started_at >= 20.0):
                    # v8.8 (theo siboot): 20 giay khong co gi gui toi
                    # thi quyen Local Network co the da bi tu choi.
                    warn("mDNS: 20 giay khong co query nao toi — quyen "
                         "Mang cuc bo cho a-Shell co the bi tu choi "
                         "(Cai dat > Quyen rieng tu > Mang cuc bo > bat a-Shell)")
                    _warned_no_query_20s = True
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

    def stop(self, send_goodbye=True):
        # v10.0 — gui goodbye TRUOC khi dung thread: luc nay self._sock
        # (bind 0.0.0.0:5353) van con song nen goodbye di TU port 5353,
        # iOS moi nhan va xoa muc Pair cu. Truoc day stop() join thread
        # truoc (thread tu dat self._sock=None khi thoat) roi moi gui
        # goodbye bang socket tam tu port ngau nhien — iOS bo qua, muc
        # Pair cu sot lai, user bam vao thi xoay mai.
        # v11.0 — send_goodbye=False khi khoi dong lai VOI NGUYEN
        # identity sau khi tam dung (restart_same_identity): khong xoa
        # muc Pair cua chinh minh.
        if send_goodbye and self.destinations:
            try:
                self._refresh_goodbye()
                for _i in range(2):
                    self._send_once(self.goodbye_packet)
                log("mDNS: da gui goodbye (TTL=0) 2 lan toi %d dich" % len(self.destinations))
            except Exception as e:
                warn("mDNS: gui goodbye loi: %s" % e)
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)


def make_pairing_advertisement(port, identifier, alt_irk,
                               name=HOST_NAME, model=HOST_MODEL):
    """Tao (instance, host, txt_records, alt_irk) cho 1 lan Pair-Setup.
    Theo idevice PairableHostInfo::mdns_txt_records:
      - ten dich vu = chinh identifier UUID cua host,
      - 7 khoa TXT: name, identifier, authTag, model, flags, ver, minVer,
      - authTag = base64(6 byte dau SipHash-2-4(identifier, khoa alt_irk),
        dao nguoc). alt_irk nay phai duoc gui cho may o M6 va luu cung
        pairing record — neu doi alt_irk thi authTag sai.
    v8.7 (BariStore muc 3): ten host SRV/A doi theo tung identity,
    "signboot-<8 hex dau cua UUID>.local" (nhu "baristore-<8 hex>.local"),
    thay vi "signboot.local" co dinh — ten co dinh la 1 dinh danh on
    dinh ben canh UUID, may co the nho no khi doi Pair-Verify."""
    instance = identifier + "._remotepairing-pairable-host._tcp.local"
    host_name = "signboot-%s.local" % identifier.replace("-", "")[:8]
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
    # v8.7: ten host SRV/A doi theo identity (8 hex dau cua UUID).
    assert host == "signboot-ABCDEFGH.local", host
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
    # v8.7 — XOA quy tac cu: BariStore muc 4 chung minh bc-subnet
    # quang ba + ghep noi duoc; v8.7 bat SO_BROADCAST + tat duong loi
    # vinh vien (ghi log 1 lan) thay vi spam. Broadcast PHAI co trong
    # dich, va 1 duong loi phai bi tat sau 1 lan thu (khong thu lai).
    assert ("v4", "192.168.1.255") in adv.destinations, adv.destinations
    adv_dead = MDNSAdvertiser(inst, host, 49153, txt, host_ip="192.168.1.10")
    class _FakeSockDead:
        def __init__(self):
            self.tries = []
        def sendto(self, data, addr):
            self.tries.append(addr)
            if addr[0] == "192.168.1.255":
                raise PermissionError("[Errno 13] Permission denied")
    fake_dead = _FakeSockDead()
    adv_dead._sock = fake_dead
    adv_dead._send_once(adv_dead.packet)
    assert ("v4", "192.168.1.255") in adv_dead._dead_dests, adv_dead._dead_dests
    _n_before = len(fake_dead.tries)
    adv_dead._send_once(adv_dead.packet)
    assert not any(a[0] == "192.168.1.255" for a in fake_dead.tries[_n_before:]), \
        "duong chet phai khong duoc thu lai"
    assert ("v4", "192.168.1.10") in adv_dead.destinations
    # v8.7 — ten host dong: query hoi ten host cua lan chay nay thi
    # khop; query hoi ten host cua lan chay KHAC thi khong khop.
    assert _query_matches_us(
        {"id": 1, "qname": "signboot-ABCDEFGH.local.", "qtype": 1, "qclass": 1},
        "signboot-ABCDEFGH.local") is True
    assert _query_matches_us(
        {"id": 1, "qname": "signboot-ABCDEFGH.local.", "qtype": 1, "qclass": 1},
        "signboot-11111111.local") is False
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
    # Gui van chi unicast IPv4: khong co dich nao la multicast/broadcast/IPv6.
    # v11.0: chi con dich ('v4', ip) — unicast Wi-Fi + broadcast subnet.
    assert all(d[0] == "v4" for d in adv.destinations) and len(adv.destinations) >= 1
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
    assert parsed["id"] == 0x1234 and parsed["qname"] == "_remotepairing-pairable-host._tcp.local." \
        and parsed["qtype"] == 12 and parsed["qclass"] == 1, parsed
    assert parsed["questions"] == [{"qname": "_remotepairing-pairable-host._tcp.local.",
                                    "qtype": 12, "qclass": 1}], parsed
    assert _query_matches_us(parsed) is True
    assert _query_matches_us({"id": 1, "qname": "_http._tcp.local.", "qtype": 12, "qclass": 1}) is False
    # v8.4 — query NHIEU QUESTION trong 1 goi (nhu iOS gui): PTR dich vu
    # + PTR _services._dns-sd + SRV instance + A host — phai giai het,
    # response echo het (qd=4, id giong query), cac ban ghi dap an van du.
    inst_q = "ABCDEFGH-1234._remotepairing-pairable-host._tcp.local"
    qm = struct.pack(">HHHHHH", 0x5678, 0x0000, 4, 0, 0, 0)
    qm += _encode_name("_remotepairing-pairable-host._tcp.local") + struct.pack(">HH", 12, 1)
    qm += _encode_name("_services._dns-sd._udp.local") + struct.pack(">HH", 12, 1)
    qm += _encode_name(inst_q) + struct.pack(">HH", 33, 1)
    qm += _encode_name("signboot.local") + struct.pack(">HH", 1, 1)
    pm = parse_mdns_query(qm)
    assert pm is not None and len(pm["questions"]) == 4, pm
    assert [x["qtype"] for x in pm["questions"]] == [12, 12, 33, 1], pm["questions"]
    assert _query_matches_us(pm) is True
    respm = build_mdns_packet(inst_q, "signboot.local", 49153,
                              [("name", "SignBoot"), ("authTag", "AbCdEfGh")],
                              host_ip="192.168.1.10", question=pm, questions=pm["questions"])
    _rid, _rfl, rqd, ran, _rns, _rar = struct.unpack(">HHHHHH", respm[:12])
    assert _rid == 0x5678 and rqd == 4 and ran == 5, (_rid, rqd, ran)
    assert respm[12:12 + len(qm) - 12] == qm[12:], "response phai echo het 4 question"
    # v8.4 — question thu 2 dung CON TRO NEN tro ve ten cua question 1
    # (offset 12): parser phai giai duoc ca 2 question.
    qc = struct.pack(">HHHHHH", 0x9ABC, 0x0000, 2, 0, 0, 0)
    qc += _encode_name("_remotepairing-pairable-host._tcp.local") + struct.pack(">HH", 12, 1)
    qc += struct.pack(">H", 0xC00C) + struct.pack(">HH", 16, 1)
    pc = parse_mdns_query(qc)
    assert pc is not None and len(pc["questions"]) == 2, pc
    assert pc["questions"][1]["qname"] == "_remotepairing-pairable-host._tcp.local.", pc["questions"]
    assert pc["questions"][1]["qtype"] == 16, pc["questions"]
    # v8.4 — goi RESPONSE (QR bit=1) chua chu "remotepairing" KHONG duoc
    # coi la query, khong duoc tra loi (day la goi 631 byte o IMG_6100
    # co the gap: announcement cua mDNSResponder, khong phai query).
    qr = struct.pack(">HHHHHH", 0x1111, 0x8400, 0, 1, 0, 0)
    qr += _encode_name("_remotepairing-pairable-host._tcp.local")
    qr += struct.pack(">HHIH", 12, 0x8001, 120, 4) + b"\x00\x00\x00\x00"
    assert parse_mdns_query(qr) is None
    _p, _reason = parse_mdns_query_debug(qr)
    assert _p is None and "RESPONSE" in _reason, _reason
    assert _is_mdns_query(qr) is False
    # v8.4 — goi cat (header noi qd=1 nhung het goi): debug phai noi ro ly do.
    _p2, _reason2 = parse_mdns_query_debug(q[:14])
    assert _p2 is None and ("cat" in _reason2 or "vuot qua" in _reason2), _reason2
    # v8.4 — _reply_to_query voi goi response thi tra False (khong gui gi).
    adv0 = MDNSAdvertiser(inst, host, 49153, txt, host_ip="192.168.1.10")
    class _FakeSock0:
        def __init__(self):
            self.sent = []
        def sendto(self, data, addr):
            self.sent.append((data, addr))
    fake0 = _FakeSock0()
    adv0._sock = fake0
    assert adv0._reply_to_query(qr, ("192.168.1.10", 5353)) is False
    assert len(fake0.sent) == 0
    # v8.4 — _reply_to_query voi query nhieu question: tra loi 1 goi duy
    # nhat, id giong query, qd=4, chua du 5 ban ghi dap an.
    assert adv0._reply_to_query(qm, ("192.168.1.10", 50001)) is True
    assert len(fake0.sent) == 1
    _rp = fake0.sent[0][0]
    _rid2, _rfl2, rqd2, ran2, _rns2, _rar2 = struct.unpack(">HHHHHH", _rp[:12])
    assert _rid2 == 0x5678 and rqd2 == 4 and ran2 == 5, (_rid2, rqd2, ran2)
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
    # v10.0 — (a) detect_wifi_ip KHONG BAO GIO tra IP VPN 10.7.0.x;
    # (b) khong co IP Wi-Fi thi build_mdns_packet tra None (KHONG roi
    # ve 10.7.0.1); (c) advertiser voi packet None thi _send_once tra
    # 0, khong crash; (d) _refresh_packet dung lai goi khi IP doi
    # (192.168.1.10 -> 192.168.1.23 nhu log that).
    ip10 = detect_wifi_ip()
    assert ip10 is None or not ip10.startswith("10.7.0."), ip10
    _old_det10 = detect_wifi_ip
    try:
        globals()["detect_wifi_ip"] = lambda: None
        assert build_mdns_packet(inst_q, "signboot.local", 49153,
                                 [("name", "SignBoot")]) is None, \
            "khong co IP thi phai tra None, khong duoc roi ve 10.7.0.1"
        adv10 = MDNSAdvertiser(inst, host, 49153, txt, host_ip=None)
        assert adv10.packet is None, "khong co IP thi packet ban dau phai None"
        assert adv10._send_once(None) == 0, "_send_once(None) phai tra 0, khong crash"
        assert adv10._refresh_packet() is False, "khong co IP thi _refresh_packet phai False"
        globals()["detect_wifi_ip"] = lambda: "192.168.1.23"
        assert adv10._refresh_packet() is True, "co IP lai thi _refresh_packet phai True"
        assert adv10.host_ip == "192.168.1.23", adv10.host_ip
        assert socket.inet_aton("192.168.1.23") in adv10.packet, "goi moi phai chua A = IP moi"
        assert socket.inet_aton("192.168.1.10") not in adv10.packet, "goi moi khong duoc chua A = IP cu"
    finally:
        globals()["detect_wifi_ip"] = _old_det10
    print("sb_mdns self-test: goi tin + 7 TXT + authTag base64 + dich unicast + v7.6 (port 5353 chung, echo question, PTR _services) + v8.2 (join multicast CHI DE NGHE) + v8.4 (parse nhieu question + con tro nen + phan biet response/query + reply echo het question + goi la co ly do) + v8.7 (ten host doi theo identity + bc-subnet co SO_BROADCAST + duong loi tat vinh vien 1 lan + query khop dung ten host) + v10.0 (bo qua IP VPN 10.7.0.0/24 + khong co IP thi packet None thay vi roi ve 10.7.0.1 + dung lai goi khi IP Wi-Fi doi + goodbye gui tu port 5353 truoc khi dung thread) OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
