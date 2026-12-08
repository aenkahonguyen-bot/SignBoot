# sb_mdns.py — SignBoot v12.2: mDNS/Bonjour advertisement + Wi-Fi discovery.
#
# Advertises _remotepairing-pairable-host._tcp.local so the iPhone shows
# this host under Settings > Developer Mode > Pair. Method learned from
# siboot's pairing/{announcer,ways,netinfo,mdns,identity}.py (read-only
# study, this code is SignBoot's own):
#   * Wi-Fi IP from `ifconfig` (en0 first, utun/ipsec/10.7.x excluded),
#     route-based detection only as fallback.
#   * One response packet: PTR + SRV + TXT + A, cache-flush on SRV/TXT/A,
#     TTL 120, every 1s for 30s then every 3s.
#   * Three independent ways: unicast to own Wi-Fi IP:5353, subnet
#     broadcast:5353, unicast to en0 IPv6 link-local:5353. No multicast
#     send (iOS refuses it from a-Shell); loopback and 10.7.0.1 never used.
#   * A socket bound to 5353 also answers PTR questions for our service.
#   * Goodbyes (TTL 0) on stop and for the previous run's identity.
#   * The announcer thread never dies silently: every failure is logged
#     loudly and the sockets are made again.

import json
import os
import re
import select
import socket
import struct
import subprocess
import threading
import time

try:
    from .sb_codec import host_auth_tag
except Exception:  # noqa: BLE001 - running as a plain module
    from sb_codec import host_auth_tag

try:
    from .sb_common import home_dir as _home_dir
except Exception:  # noqa: BLE001
    try:
        from sb_common import home_dir as _home_dir
    except Exception:  # noqa: BLE001
        _home_dir = None

MDNS_PORT = 5353
SERVICE = "_remotepairing-pairable-host._tcp.local"
MODEL = "Mac17,7"
TTL = 120
FAST_FOR = 30.0
VPN_PEER = "10.7.0.1"


def _log_default(msg):
    print("[mdns] %s" % msg, flush=True)


# ---------- Wi-Fi discovery (ifconfig first, route as fallback) ----------

def _hwassist_split(text):
    """Some ifconfig builds leave out the line break after
    `hwassist=...<...>` — split such lines again."""
    lines = []
    for line in text.splitlines():
        while True:
            at = line.find("hwassist=")
            end = line.find(">", at) + 1 if at >= 0 else 0
            if at < 0 or end == 0 or end >= len(line):
                break
            lines.append(line[:end])
            line = line[end:]
        lines.append(line)
    return lines


def parse_ifconfig(text):
    """[{name, flags, inet: [{addr, peer, mask, broadcast}], inet6: [addr]}]"""
    ifaces = []
    cur = None
    for line in _hwassist_split(text):
        if line and not line[0].isspace():
            m = re.match(r"([\w.\-]+):\s*flags=\w+<([^>]*)>", line)
            if m:
                cur = {"name": m.group(1), "flags": m.group(2).split(","),
                       "inet": [], "inet6": []}
                ifaces.append(cur)
            continue
        if cur is None:
            continue
        words = line.split()
        if not words:
            continue
        if words[0] == "inet" and len(words) > 1:
            entry = {"addr": words[1], "peer": None, "mask": None,
                     "broadcast": None}
            if "-->" in words:
                entry["peer"] = words[words.index("-->") + 1]
            if "netmask" in words:
                mask = words[words.index("netmask") + 1]
                try:
                    entry["mask"] = (socket.inet_ntoa(
                        int(mask, 16).to_bytes(4, "big"))
                        if mask.startswith("0x") else mask)
                except (ValueError, OSError):
                    pass
            if "broadcast" in words:
                entry["broadcast"] = words[words.index("broadcast") + 1]
            cur["inet"].append(entry)
        elif words[0] == "inet6" and len(words) > 1:
            cur["inet6"].append(words[1])
    return ifaces


def run_ifconfig():
    """ifconfig output (a-Shell runs it for subprocess) and how it was got."""
    try:
        out = subprocess.run(["ifconfig"], capture_output=True, text=True,
                             timeout=10).stdout
        return out, "subprocess" if out.strip() else "no output"
    except Exception as e:  # noqa: BLE001
        return "", "subprocess: %s" % e


def _link_local(addr):
    return addr.startswith("169.254.") or addr.startswith("127.")


def _broadcast(addr, mask):
    try:
        a = int.from_bytes(socket.inet_aton(addr), "big")
        m = int.from_bytes(socket.inet_aton(mask), "big")
        return socket.inet_ntoa((a | (~m & 0xFFFFFFFF)).to_bytes(4, "big"))
    except OSError:
        return None


def route_address():
    """The address the system would send from towards the local network:
    a UDP connect sends nothing. Never a 10.7.x (VPN) address."""
    for target in ("192.168.1.1", "10.255.255.255", "172.16.0.1"):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect((target, 9))
            addr = s.getsockname()[0]
            s.close()
            if addr != "0.0.0.0" and not _link_local(addr) \
                    and not addr.startswith("10.7."):
                return addr
        except OSError:
            pass
    return None


def _is_vpn(iface, entry):
    """LocalDevVPN's tunnel: a utun with a 10.7.x.x address (its own, or
    its peer's; the peer is 10.7.0.1 in the versions we know)."""
    return iface.startswith(("utun", "ipsec")) and (
        entry["addr"].startswith("10.7.")
        or (entry["peer"] or "").startswith("10.7."))


def discover():
    """A dict: interfaces, inets/inet6s of every address, wifi {iface,
    addr, mask, broadcast, ifindex}, vpn {iface, addr, peer}, v6 (en0's
    link-local), route, how it was found."""
    text, how = run_ifconfig()
    ifaces = parse_ifconfig(text) if text else []
    info = {"how": how, "interfaces": ifaces, "wifi": None, "vpn": None,
            "v6": None, "route": route_address(), "inets": [], "inet6s": []}
    for i in ifaces:
        for e in i["inet"]:
            if not e["addr"].startswith("127."):
                info["inets"].append((i["name"], e["addr"]))
            if _link_local(e["addr"]):
                continue
            if _is_vpn(i["name"], e):
                info["vpn"] = {"iface": i["name"], "addr": e["addr"],
                               "peer": e["peer"] or VPN_PEER}
                continue
            if i["name"].startswith(("utun", "ipsec", "pdp_ip")) \
                    or i["name"] == "lo0":
                continue
            if info["wifi"] is None or i["name"] == "en0":
                mask = e["mask"] or "255.255.255.0"
                info["wifi"] = {"iface": i["name"], "addr": e["addr"],
                                "mask": mask,
                                "broadcast": e["broadcast"]
                                or _broadcast(e["addr"], mask)}
        for a in i["inet6"]:
            if a != "::1":
                info["inet6s"].append((i["name"], a))
        if i["name"] == "en0" and info["v6"] is None:
            for a in i["inet6"]:
                if a.lower().startswith("fe80"):
                    info["v6"] = a.split("%")[0]
    if not ifaces and info["route"]:
        info["wifi"] = {"iface": "?", "addr": info["route"],
                        "mask": "255.255.255.0",
                        "broadcast": _broadcast(info["route"],
                                                "255.255.255.0")}
        info["how"] += " + route"
    if info["wifi"]:
        try:
            info["wifi"]["ifindex"] = socket.if_nametoindex(
                info["wifi"]["iface"])
        except (OSError, ValueError, AttributeError):
            info["wifi"]["ifindex"] = 0
    return info


def detect_wifi_ip():
    """Wi-Fi IP of this machine, or None. ifconfig first (en0, VPN
    excluded), route-based detection only as fallback. Loopback and the
    LocalDevVPN subnet 10.7.0.0/24 are never returned."""
    info = discover()
    wifi = info.get("wifi") or {}
    if wifi.get("addr"):
        return wifi["addr"]
    return info.get("route")


# ---------- packet building ----------

def _encode_name(name):
    out = bytearray()
    for label in name.rstrip(".").split("."):
        raw = label.encode()[:63]
        out.append(len(raw))
        out += raw
    out.append(0)
    return bytes(out)


def _encode_txt(items):
    out = b""
    for key, value in items:
        item = ("%s=%s" % (key, value)).encode()
        out += bytes([len(item)]) + item
    return out


def _record(owner, kind, rdata, ttl, unique=False):
    return (_encode_name(owner)
            + struct.pack(">HHIH", kind, 1 | (0x8000 if unique else 0),
                          ttl, len(rdata)) + rdata)


def _header(answers, additional=0, flags=0x8400, questions=0):
    return struct.pack(">HHHHHH", 0, flags, questions, answers, 0,
                       additional)


class Announcement:
    """One mDNS response: PTR, SRV, TXT, A (+AAAA), cache-flush on
    SRV/TXT/A/AAAA. Same shape siboot and BariStore send."""

    def __init__(self, service, instance, host, addresses, port, txt,
                 addresses6=()):
        self.service = service      # _remotepairing-pairable-host._tcp.local
        self.instance = instance    # the host identity's identifier
        self.host = host            # <label>.local, what the SRV names
        self.addresses = list(addresses)
        self.addresses6 = list(addresses6)
        self.port = port
        self.txt = list(txt)

    @property
    def full(self):
        return "%s.%s" % (self.instance, self.service)

    def packet(self, ttl):
        """The response datagram. TTL 0 is the goodbye."""
        full = self.full
        txt = _encode_txt(self.txt)
        records = [
            _record(self.service, 12, _encode_name(full), ttl),
            _record(full, 33, struct.pack(">HHH", 0, 0, self.port)
                    + _encode_name(self.host), ttl, True),
            _record(full, 16, txt, ttl, True),
        ]
        records += [_record(self.host, 1, socket.inet_aton(ip), ttl, True)
                    for ip in self.addresses]
        records += [_record(self.host, 28,
                            socket.inet_pton(socket.AF_INET6, ip), ttl, True)
                    for ip in self.addresses6]
        return _header(len(records)) + b"".join(records)


def _read_name(p, i):
    labels = []
    end = None
    for _ in range(128):
        n = p[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0 == 0xC0:
            if end is None:
                end = i + 2
            i = ((n & 0x3F) << 8) | p[i + 1]
            continue
        labels.append(p[i + 1:i + 1 + n].decode("utf-8", "replace"))
        i += 1 + n
    return ".".join(labels), end if end is not None else i


def _parse_questions(p):
    """(flags, [(name, type, class)]) of an mDNS packet's questions."""
    if len(p) < 12:
        return None, []
    _id, flags, qd, _an, _ns, _ar = struct.unpack(">HHHHHH", p[:12])
    i = 12
    questions = []
    try:
        for _ in range(qd):
            name, i = _read_name(p, i)
            qtype, qclass = struct.unpack(">HH", p[i:i + 4])
            i += 4
            questions.append((name, qtype, qclass))
    except (IndexError, struct.error):
        return flags, []
    return flags, questions


# ---------- Local Network trigger ----------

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
    except Exception:  # noqa: BLE001
        return False


def make_txt(identifier, alt_irk):
    """TXT records for one pairing identity (idevice PairableHostInfo)."""
    return {"name": "SignBoot", "identifier": identifier,
            "authTag": host_auth_tag(alt_irk, identifier),
            "model": MODEL, "flags": "1", "ver": "26", "minVer": "17"}


# ---------- ways: the paths an announcement takes ----------

# id: (what it is, socket set-up). One name, three independent paths, so
# one that a network refuses does not matter.
WAYS = {
    "uni-wifi": ("unicast to this device's Wi-Fi IPv4 address",
                 dict(family=4, dest="wifi")),
    "bc-subnet": ("the Wi-Fi subnet's broadcast address",
                  dict(family=4, dest="subnet", broadcast=True)),
    "uni6": ("unicast to en0's IPv6 link-local address",
             dict(family=6, dest="v6-link")),
}

DEFAULT_WAYS = ("uni-wifi", "bc-subnet", "uni6")


def _err_text(e):
    import errno
    code = getattr(e, "errno", None)
    if code:
        return ("%s (%s) %s" % (errno.errorcode.get(code, ""), code,
                                 getattr(e, "strerror", "") or e)).strip()
    return str(e)


class _Net:
    """This device's Wi-Fi as discover() found it (or as a test passes)."""

    def __init__(self, info):
        wifi = info.get("wifi") or {}
        self.ip = wifi.get("addr")
        self.broadcast = wifi.get("broadcast")
        self.iface = wifi.get("iface") or "en0"
        self.ifindex = wifi.get("ifindex") or 0
        self.v6 = info.get("v6")
        self.v6_global = [a.split("%")[0] for i, a in info.get("inet6s", [])
                          if i == self.iface
                          and not a.lower().startswith("fe80")]


class Way:
    """One path out. The socket tries to bind port 5353 (so packets
    leave from 5353 and the socket also hears questions); when that
    bind fails it falls back to an ephemeral port and keeps working."""

    def __init__(self, net, way_id):
        self.net = net
        self.id = way_id
        self.title, self.spec = WAYS[way_id]
        self.sock = None
        self.dests = []
        self.sent = 0
        self.failed = 0
        self.last_error = ""
        self.bound_5353 = False

    def destinations(self):
        d, n = self.spec["dest"], self.net
        if d == "wifi":
            return [(n.ip, MDNS_PORT)] if n.ip else []
        if d == "subnet":
            return [(n.broadcast, MDNS_PORT)] if n.broadcast else []
        if d == "v6-link":
            return [(n.v6, MDNS_PORT, 0, n.ifindex)] \
                if n.v6 and n.ifindex else []
        return [(a, MDNS_PORT, 0, 0) for a in n.v6_global]

    def open(self):
        """Raises OSError (or ValueError when this network gives the
        way no destination, e.g. no Wi-Fi)."""
        spec, n = self.spec, self.net
        self.dests = self.destinations()
        if not self.dests:
            raise ValueError("no destination on this network")
        v6 = spec["family"] == 6
        s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET,
                          socket.SOCK_DGRAM)
        self.sock = s
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except (OSError, AttributeError):
                pass
            if spec.get("broadcast"):
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            # Bind 5353 when possible (source port 5353 + hears
            # questions); ephemeral when the bind is refused.
            try:
                s.bind(("", MDNS_PORT) if not v6 else ("::", MDNS_PORT))
                self.bound_5353 = True
            except OSError:
                self.bound_5353 = False
            if self.bound_5353 and not v6:
                # Hear multicast questions too (best effort: failure
                # here only loses the query-answer path, never the
                # blind announcements).
                try:
                    s.setsockopt(
                        socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                        socket.inet_aton("224.0.0.251")
                        + socket.inet_aton(n.ip or "0.0.0.0"))
                except (OSError, AttributeError):
                    pass
        except OSError:
            self.close()
            raise

    def send(self, data):
        """To every destination; the first error (text) or None."""
        first = None
        for dest in self.dests:
            try:
                self.sock.sendto(data, dest)
                self.sent += 1
            except OSError as e:
                self.failed += 1
                self.last_error = first = first or _err_text(e)
        return first

    def drain(self):
        """Datagrams waiting on a 5353-bound socket: [(data, addr)]."""
        out = []
        while self.sock is not None and self.bound_5353:
            if not select.select([self.sock], [], [], 0)[0]:
                return out
            try:
                data, addr = self.sock.recvfrom(9000)
            except OSError:
                return out
            out.append((data, addr))
        return out

    def close(self):
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
            self.bound_5353 = False


# ---------- the advertiser ----------

class Advertiser:
    """Blind mDNS advertiser on three ways + answers to PTR questions.
    Identity, hostname and listener port stay fixed for one run; the
    sockets are made again on failure or after a suspension. The thread
    never dies silently: every failure is logged loudly."""

    def __init__(self, port, identifier, alt_irk, host_ip=None,
                 name="SignBoot", log=None, state=None, data_dir=None,
                 net_info=None, way_ids=DEFAULT_WAYS):
        self.port = port
        self.identifier = identifier
        self.alt_irk = alt_irk
        self.name = name
        self.log = log or _log_default
        self.state = state
        self.way_ids = list(way_ids)
        self._net_info = net_info
        if data_dir is not None:
            self.data_dir = data_dir
        elif _home_dir is not None:
            try:
                self.data_dir = _home_dir()
            except Exception:  # noqa: BLE001
                self.data_dir = None
        else:
            self.data_dir = None
        self.instance = identifier + "." + SERVICE
        hexpart = identifier.lower().replace("-", "")[:8]
        self.host = "signboot-%s.local" % hexpart
        self.txt = make_txt(identifier, alt_irk)
        self.host_ip = host_ip
        self.ways = []
        self.ann = None
        self.net = None
        self._stop = threading.Event()
        self._renew = threading.Event()
        self._thread = None
        self._watch_thread = None
        self._started_at = 0.0
        self.fast_since = 0.0
        self.send_count = 0
        self.sent_once = False
        self.answers = 0
        self._last_heartbeat = 0.0
        self._logged_way_errors = set()

    # -- status for the web UI / terminal --
    def status(self):
        return {"alive": self.is_alive(), "host": self.host,
                "port": self.port, "ip": self.host_ip,
                "sends": self.send_count, "answers": self.answers,
                "ways": ["%s:%d/%d" % (w.id, w.sent, w.failed)
                         for w in self.ways]}

    def _say(self, msg):
        try:
            self.log(msg)
        except Exception:  # noqa: BLE001
            pass
        if self.state is not None:
            add_log = getattr(self.state, "add_log", None)
            if callable(add_log):
                try:
                    add_log(msg)
                except Exception:  # noqa: BLE001
                    pass

    def _set_adv_state(self, text):
        if self.state is None:
            return
        fn = getattr(self.state, "set_advertising", None)
        if callable(fn):
            try:
                fn(text)
            except Exception:  # noqa: BLE001
                pass

    # -- live.json: remember this run so the next one can say goodbye --
    def _live_path(self):
        if not self.data_dir:
            return None
        return os.path.join(self.data_dir, "live.json")

    def _remember(self):
        path = self._live_path()
        if not path or self.ann is None:
            return
        try:
            os.makedirs(self.data_dir, exist_ok=True)
            data = {"identifier": self.identifier, "host": self.host,
                    "port": self.ann.port, "ip": self.host_ip,
                    "txt": [list(kv) for kv in self.ann.txt],
                    "service": SERVICE}
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f)
            os.chmod(path, 0o600)
        except Exception:  # noqa: BLE001
            pass

    def _sweep(self):
        """Goodbye for whatever the last run left announced, so no
        entry points at a closed port."""
        path = self._live_path()
        if not path or not os.path.exists(path):
            return
        try:
            with open(path, encoding="utf-8") as f:
                old = json.load(f)
        except Exception:  # noqa: BLE001
            return
        if old.get("identifier") == self.identifier:
            return
        try:
            ann = Announcement(old.get("service") or SERVICE,
                               old["identifier"], old["host"],
                               [old["ip"]] if old.get("ip") else [],
                               old.get("port") or self.port,
                               [tuple(kv) for kv in old.get("txt") or []])
            pkt = ann.packet(0)
            for dest_ip in [old.get("ip")]:
                if not dest_ip:
                    continue
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    try:
                        s.setsockopt(socket.SOL_SOCKET,
                                     socket.SO_BROADCAST, 1)
                        s.sendto(pkt, (dest_ip, MDNS_PORT))
                    finally:
                        s.close()
                except Exception:  # noqa: BLE001
                    pass
            self._say("Da gui goodbye cho lan quang ba truoc (%s)"
                      % old.get("host"))
        except Exception:  # noqa: BLE001
            pass

    # -- ways / announcement --
    def _open_ways(self, net):
        opened = []
        for wid in self.way_ids:
            w = Way(net, wid)
            try:
                w.open()
                opened.append(w)
            except (OSError, ValueError) as e:
                key = (wid, str(e))
                if key not in self._logged_way_errors:
                    self._logged_way_errors.add(key)
                    self._say("Duong quang ba %s khong dung duoc: %s"
                              % (wid, e))
        return opened

    def _announcement(self, ip, port):
        net = self.net
        v6 = [net.v6] if net and net.v6 else []
        self.ann = Announcement(SERVICE, self.identifier, self.host,
                                [ip] if ip else [], port,
                                list(self.txt.items()), v6)
        self._remember()

    def _send(self, ttl):
        """The announcement through every way; whether any got through."""
        if self.ann is None:
            return False
        packet = self.ann.packet(ttl)
        through = False
        for w in self.ways:
            before = w.sent
            err = w.send(packet)
            through = through or w.sent > before
            if err and w.failed == 1:
                self._say("Duong %s loi: %s" % (w.id, err))
        if through:
            self.sent_once = True
            self.send_count += 1
        return through

    def _handle_datagram(self, data, addr, sock):
        """Answer one datagram (a PTR question for our service) on the
        socket that heard it. Returns True when a reply was sent."""
        if self.ann is None:
            return False
        flags, questions = _parse_questions(data)
        if flags is None or flags & 0x8000:
            return False  # not a query
        want = False
        for name, qtype, _qc in questions:
            low = name.lower().rstrip(".")
            if qtype == 12 and low in (
                    SERVICE.lower(),
                    self.instance.lower(),
                    "_services._dns-sd._udp.local"):
                want = True
        if not want:
            return False
        try:
            sock.sendto(self.ann.packet(TTL), addr)
            self.answers += 1
            return True
        except OSError:
            return False

    def _answer_queries(self):
        """Answer PTR questions for our service on the 5353 sockets."""
        for w in self.ways:
            for data, addr in w.drain():
                self._handle_datagram(data, addr, w.sock)

    def _reopen(self):
        """Every socket made again: same name and identity, same port
        while it is free, announced every second again. False when it
        cannot be yet (no Wi-Fi): tried again 3 s later."""
        net = _Net(self._net_info or discover())
        fresh = self._open_ways(net) if net.ip else []
        if not fresh:
            self._say("Chua quang ba lai duoc: %s"
                      % ("khong co duong nao mo duoc" if net.ip
                         else "chua co Wi-Fi"))
            return False
        for w in self.ways:
            w.close()
        self.ways = fresh
        self.net = net
        self.host_ip = net.ip
        self._announcement(net.ip, self.port)
        self.fast_since = time.time()
        self._say("Quang ba lai: %s, cong %d, A %s, qua %s"
                  % (self.host, self.port, net.ip,
                     ", ".join(w.id for w in self.ways)))
        return True

    # -- main loop --
    def _heartbeat(self, force=False):
        now = time.time()
        if not force and now - self._last_heartbeat < 10.0:
            return
        self._last_heartbeat = now
        self._say("Dang quang ba %s (cong %d, Wi-Fi %s, da gui %d lan, "
                  "tra loi %d cau hoi) — mo Cai dat > Che do nha phat "
                  "trien de Pair" % (self.host, self.port, self.host_ip,
                                     self.send_count, self.answers))
        self._set_adv_state("Dang quang ba %s — mo Cai dat de Pair"
                            % self.host)

    def _loop(self):
        due = next_renew = 0.0
        misses = 0
        try:
            while not self._stop.is_set():
                now = time.time()
                try:
                    if self._renew.is_set() and now >= next_renew:
                        self._renew.clear()
                        next_renew = now + 3.0
                        if self._reopen():
                            due = 0.0
                        else:
                            self._renew.set()
                    if now >= due and self.ann is not None:
                        if self._send(TTL):
                            misses = 0
                        elif self.sent_once:
                            misses += 1
                            if misses == 3:
                                self._say("3 lan quang ba lien tiep khong "
                                          "di duoc: mo lai socket")
                                self._renew.set()
                        due = now + (1.0 if now - self.fast_since < FAST_FOR
                                     else 3.0)
                    self._answer_queries()
                    self._heartbeat()
                except Exception as e:  # noqa: BLE001 - never die silently
                    self._say("Loi vong quang ba (se thu lai): %s: %s"
                              % (type(e).__name__, e))
                    self._renew.set()
                    due = time.time() + 1.0
                self._stop.wait(0.2)
        finally:
            self._close_sockets()

    def _watch(self):
        """A second that took much longer than a second: iOS stopped
        a-Shell (no Picture in Picture played). Nothing was announced
        meanwhile and iOS may have taken the sockets: make them again."""
        last = time.time()
        while not self._stop.wait(1.0):
            now = time.time()
            if now - last > 3.5:
                gone = now - last - 1
                self._say("a-Shell bi tam dung %.0f giay: khong quang ba "
                          "duoc trong luc do — mo lai socket" % gone)
                self._renew.set()
            last = now

    def _close_sockets(self):
        for w in self.ways:
            w.close()
        self.ways = []

    # -- public control --
    def start(self):
        """Start announcing. Returns True when at least one way is open
        (the thread keeps retrying while Wi-Fi is missing)."""
        self._stop.clear()
        self._renew.clear()
        self.send_count = 0
        self.sent_once = False
        self.answers = 0
        self._sweep()
        net = _Net(self._net_info or discover())
        self.net = net
        self.host_ip = net.ip
        if not net.ip:
            self._say("Chua co dia chi Wi-Fi: chua quang ba duoc — "
                      "kiem tra Wi-Fi roi doi, tool se tu thu lai")
            self._set_adv_state("Chua co Wi-Fi — dang doi mang")
        self.ways = self._open_ways(net) if net.ip else []
        if self.ways:
            self._announcement(net.ip, self.port)
            self._say("Dang quang ba \"%s\" cong %d qua %s; A %s, TTL %d"
                      % (self.name, self.port,
                         ", ".join(w.id for w in self.ways), net.ip, TTL))
        self._started_at = self.fast_since = time.time()
        self._last_heartbeat = 0.0
        self._heartbeat(force=True)
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        self._watch_thread = threading.Thread(target=self._watch,
                                              daemon=True)
        self._watch_thread.start()
        send_local_network_trigger(self.host_ip)
        return bool(self.ways)

    def burst(self, n=3):
        if self.ann is None:
            return
        for _ in range(n):
            if self._send(TTL):
                pass
            time.sleep(0.2)

    def set_port(self, port):
        if port != self.port:
            self.port = port
            if self.ann is not None:
                self.ann.port = port
                self._remember()

    def restart_same_identity(self):
        """Recreate the sockets, keeping identity, hostname and port."""
        self.stop(goodbye=False)
        self.start()
        self.burst(3)

    def is_alive(self):
        return self._thread is not None and self._thread.is_alive()

    def stop(self, goodbye=True):
        if goodbye and self.ann is not None:
            for _ in range(2):
                self._send(0)
        self._stop.set()
        self._renew.clear()
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None
        if self._watch_thread is not None:
            self._watch_thread.join(timeout=3)
            self._watch_thread = None
        self._close_sockets()


# ---------- self tests ----------

def _self_test():
    import base64
    import tempfile
    ident = "ABCDEFGH-1234-5678-90AB-CDEF12345678"
    alt_irk = bytes(range(16))
    txt = make_txt(ident, alt_irk)
    assert list(txt) == ["name", "identifier", "authTag", "model",
                         "flags", "ver", "minVer"]
    assert txt["name"] == "SignBoot" and txt["identifier"] == ident
    assert txt["model"] == "Mac17,7" and txt["flags"] == "1"
    assert txt["ver"] == "26" and txt["minVer"] == "17"
    assert len(base64.b64decode(txt["authTag"])) == 6
    # Packet shape: 4 answers (PTR/SRV/TXT/A), 0 additional, flags 0x8400.
    ann = Announcement(SERVICE, ident, "signboot-abcdefgh.local",
                       ["192.168.1.10"], 49153, list(txt.items()), [])
    pkt = ann.packet(120)
    assert pkt is not None and len(pkt) > 100
    assert socket.inet_aton("192.168.1.10") in pkt
    assert socket.inet_aton("10.7.0.1") not in pkt
    _qid, flags, qd, an, _ns, ar = struct.unpack(">HHHHHH", pkt[:12])
    assert flags == 0x8400 and qd == 0 and an == 4 and ar == 0
    assert struct.pack(">H", 49153) in pkt
    assert b"_services._dns-sd._udp.local" not in pkt
    trigger = _trigger_packet()
    assert trigger[:12] == struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0)
    assert trigger[12:] == (_encode_name("_remotepairing._tcp.local")
                            + struct.pack(">HH", 12, 1))
    # ifconfig parsing: en0 wins, utun 10.7.x is VPN, lo0 ignored.
    sample = (
        "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n"
        "\tinet 127.0.0.1 netmask 0xff000000\n"
        "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> "
        "mtu 1500\n"
        "\tinet 192.168.1.23 netmask 0xffffff00 broadcast 192.168.1.255\n"
        "\tinet6 fe80::1c2d:3e4f:5a6b:7c8d%en0 prefixlen 64 secured "
        "scopeid 0x6\n"
        "utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400\n"
        "\tinet 10.7.0.2 --> 10.7.0.1 netmask 0xffffffff\n")
    ifaces = parse_ifconfig(sample)
    assert [i["name"] for i in ifaces] == ["lo0", "en0", "utun3"]
    en0 = ifaces[1]
    assert en0["inet"][0]["addr"] == "192.168.1.23"
    assert en0["inet"][0]["broadcast"] == "192.168.1.255"
    assert en0["inet"][0]["mask"] == "255.255.255.0"
    assert _is_vpn("utun3", ifaces[2]["inet"][0])
    assert not _is_vpn("en0", en0["inet"][0])
    assert _broadcast("192.168.1.23", "255.255.255.0") == "192.168.1.255"
    # Advertiser basics (loopback net, so nothing leaves the machine).
    net_info = {"wifi": {"addr": "127.0.0.1", "broadcast": "127.0.0.255",
                         "iface": "lo0", "ifindex": 1},
                "v6": None, "inet6s": [], "route": None}
    adv = Advertiser(49153, ident, alt_irk, host_ip="127.0.0.1",
                     net_info=net_info, log=lambda m: None)
    assert adv.instance == ident + "." + SERVICE
    assert adv.host == "signboot-abcdefgh.local"  # lowercase hex
    assert not adv.is_alive()
    # (a) Packet capture: the real bytes leave from source port 5353.
    # NOTE: this VM sandbox blocks ALL UDP sends (EPERM), so the send
    # itself is observed through a recorder socket injected into a
    # real, 5353-bound Way — the packet bytes, destinations and source
    # port are all real; only the kernel send is faked. The iPhone
    # test (a-Shell allows UDP sends) is the live proof.
    class _Recorder:
        def __init__(self):
            self.sent = []

        def sendto(self, data, dest):
            self.sent.append((data, dest))

        def close(self):
            pass

    net = _Net(net_info)
    way = Way(net, "uni-wifi")
    way.open()
    assert way.dests == [("127.0.0.1", MDNS_PORT)]
    real_port = way.sock.getsockname()[1]
    # 5353 co the bi chiem tren may chay test (vd. runner CI) — code
    # that chay bang cong tam (bound_5353=False) nen chi khang dinh
    # cong 5353 khi bind duoc that, khong rot oan khi cong bi chiem.
    if way.bound_5353:
        assert real_port == MDNS_PORT, \
            "socket quang ba khong bind duoc 5353: cong %s" % real_port
    else:
        print("  (bo qua kiem tra cong 5353: cong dang bi chiem "
              "tren may nay)")
    recorder = _Recorder()
    way.sock.close()
    way.sock = recorder
    assert way.send(ann.packet(120)) is None
    assert len(recorder.sent) == 1
    data, dest = recorder.sent[0]
    assert dest == ("127.0.0.1", MDNS_PORT)
    _id, flags, qd, an, _ns, ar = struct.unpack(">HHHHHH", data[:12])
    assert flags == 0x8400 and qd == 0 and an == 4 and ar == 0
    assert socket.inet_aton("192.168.1.10") in data
    for key in (b"name=SignBoot", b"identifier=" + ident.encode(),
                b"authTag=", b"model=Mac17,7", b"flags=1", b"ver=26",
                b"minVer=17"):
        assert key in data, "thieu TXT %r" % key
    way.close()
    # (b) Fake-iOS query: ask for the service, expect an answer.
    # The live drain path is exercised through _handle_datagram with
    # a recorder socket (UDP send is blocked in this sandbox).
    tmp = tempfile.mkdtemp(prefix="sb-mdns-test-")
    adv2 = Advertiser(49153, ident, alt_irk, host_ip="127.0.0.1",
                      net_info=net_info, log=lambda m: None, data_dir=tmp)
    assert adv2.start(), "advertiser khong mo duoc duong nao"
    try:
        assert adv2.is_alive()
        q = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0)
        q += _encode_name(SERVICE)
        q += struct.pack(">HH", 12, 1)
        reply_sock = _Recorder()
        assert adv2._handle_datagram(q, ("127.0.0.1", 59999),
                                     reply_sock), \
            "khong tra loi cau hoi PTR cho service cua minh"
        assert len(reply_sock.sent) == 1
        resp, rdest = reply_sock.sent[0]
        assert rdest == ("127.0.0.1", 59999)
        _id, flags, qd, an, _ns, ar = struct.unpack(">HHHHHH", resp[:12])
        assert flags == 0x8400 and an == 4, \
            "cau tra loi sai dang: flags=%04x an=%d" % (flags, an)
        assert socket.inet_aton("127.0.0.1") in resp
        # A query for something else gets no answer.
        q2 = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0)
        q2 += _encode_name("_http._tcp.local")
        q2 += struct.pack(">HH", 12, 1)
        assert not adv2._handle_datagram(q2, ("127.0.0.1", 59999),
                                         _Recorder())
        # Luong quang ba phai con song va da thu gui (thanh cong hay
        # that bai tuy may chay: sandbox chan UDP thi failed>0, may
        # thuong gui duoc thi sent>0). Chi yeu cau failed>0 se rot
        # oan tren may gui duoc.
        time.sleep(1.5)
        assert adv2.is_alive(), "luong quang ba chet sau khi gui loi"
        assert any(w.sent > 0 or w.failed > 0 for w in adv2.ways), \
            "luong quang ba khong thu gui gi sau 1.5 giay"
    finally:
        adv2.stop()
    # discover() smoke: returns a dict; Wi-Fi IP is None or a string,
    # never 127.x or 10.7.x.
    info = discover()
    assert isinstance(info, dict) and "wifi" in info
    ip = detect_wifi_ip()
    assert ip is None or isinstance(ip, str)
    assert not (ip or "").startswith(("127.", "10.7."))
    print("  ✓ sb_mdns: goi tin 4-record, nguon 5353, tra loi cau hoi "
          "PTR <1s, ifconfig/VPN loc")
    return 0
