"""sb_rsd -- RemoteServiceDiscovery (RSD) + RemoteXPC (SignBoot v12).

Flow (public protocol, as used by libimobiledevice / go-ios):
  1. Open a virtual TCP stream on the CDTunnel mux to the RSD port
     (from the CDTunnel handshake reply -- not 62078).
  2. RemoteXPC handshake: HTTP/2 preface + SETTINGS + WINDOW_UPDATE,
     stream 1 (root), empty root message, stream 3 (reply), reply
     init, root 0x201, then a Handshake dict with a FIXED host UUID.
     The peer answers with {service name: port} + Properties
     (including UniqueDeviceID). iOS 27.2+ drops services if one
     tunnel presents two different UUIDs, so the UUID is stored once
     in host.json and reused forever.
  3. Open a service by RSD name: new virtual TCP stream to its port,
     send RSDCheckin, expect Request=RSDCheckin then Request=
     StartService. After that the service speaks length-prefixed XML
     plist (BE32 length + plist). On iOS 27, GetValue goes straight
     after StartService -- no Pair / ValidatePair / StartSession with
     a host certificate is needed any more.

HTTP/2 here is minimal and uses NO HPACK: every HEADERS frame is
empty. XPC values are little-endian tags with 4-byte-aligned entries
(siboot xpc.py: only bytes/str/dict-keys pad, to 4 bytes).
"""

import datetime
import json
import os
import plistlib
import struct
import uuid

try:
    from .sb_common import SignBootError, home_dir, load_json, save_json
except ImportError:  # direct script run: python3 sb_rsd.py
    from sb_common import SignBootError, home_dir, load_json, save_json

__all__ = [
    "RSDError", "LOCKDOWN", "AFC", "INSTALL", "MISAGENT",
    "rsd_handshake", "host_uuid", "ServiceConn", "lockdown_get_values",
    "RSDSession",
]

_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
_F_DATA, _F_HEADERS, _F_RST, _F_SETTINGS, _F_PING, _F_GOAWAY, _F_WIN = \
    0, 1, 3, 4, 6, 7, 8
_FLAG_ACK, _FLAG_END_HEADERS, _FLAG_END_STREAM = 1, 4, 1
_DEFAULT_WINDOW = 65535
_ROOT, _REPLY = 1, 3
_MAX_FRAME = 16384
_WRAPPER_MAGIC = 0x29B00B92
_PAYLOAD_MAGIC = 0x42133742
_MAX_PLIST = 64 << 20  # 64 MiB

# XPC value tags.
_T_NULL, _T_BOOL, _T_I64, _T_U64, _T_DOUBLE, _T_DATE, _T_DATA, _T_STR, \
    _T_UUID, _T_ARRAY, _T_DICT = \
    0x1000, 0x2000, 0x3000, 0x4000, 0x5000, 0x7000, 0x8000, 0x9000, \
    0xA000, 0xE000, 0xF000


class RSDError(SignBootError):
    pass


class _I64(int):
    """Int that must be sent as int64 (non-negative ints default to uint64)."""


class _U64(int):
    """Int received as uint64."""


# ------------------------------------------------------------------- XPC
def _pad4(buf):
    """Pad buf with zeros until len(buf) is a multiple of 4
    (siboot xpc.py _pad: pads the whole buffer, not per-value)."""
    while len(buf) % 4:
        buf += b"\x00"


def _xpc_encode(v, out):
    """Append one XPC value to bytearray `out`. Only bytes/str
    values and dict keys pad (to 4 bytes); fixed-size values get
    no pad after them (siboot xpc.py)."""
    if v is None:
        out += struct.pack("<I", _T_NULL)
    elif isinstance(v, bool):
        out += struct.pack("<I", _T_BOOL) + bytes((int(v), 0, 0, 0))
    elif isinstance(v, _I64) or (isinstance(v, int) and v < 0):
        out += struct.pack("<I", _T_I64) + struct.pack("<q", v)
    elif isinstance(v, int):
        out += struct.pack("<I", _T_U64) + struct.pack("<Q", v)
    elif isinstance(v, float):
        out += struct.pack("<I", _T_DOUBLE) + struct.pack("<d", v)
    elif isinstance(v, datetime.datetime):
        if v.tzinfo is None:
            v = v.replace(tzinfo=datetime.timezone.utc)
        out += struct.pack("<I", _T_DATE) + struct.pack("<Q", int(v.timestamp()))
    elif isinstance(v, (bytes, bytearray)):
        out += struct.pack("<I", _T_DATA) + struct.pack("<I", len(v)) + bytes(v)
        _pad4(out)
    elif isinstance(v, str):
        raw = v.encode("utf-8")
        out += struct.pack("<I", _T_STR) + struct.pack("<I", len(raw) + 1) \
            + raw + b"\x00"
        _pad4(out)
    elif isinstance(v, uuid.UUID):
        out += struct.pack("<I", _T_UUID) + v.bytes
    elif isinstance(v, (list, tuple)):
        body = bytearray(struct.pack("<I", len(v)))
        for item in v:
            _xpc_encode(item, body)
        out += struct.pack("<I", _T_ARRAY) + struct.pack("<I", len(body)) + body
    elif isinstance(v, dict):
        body = bytearray(struct.pack("<I", len(v)))
        for k, item in v.items():
            body += str(k).encode("utf-8") + b"\x00"
            _pad4(body)
            _xpc_encode(item, body)
        out += struct.pack("<I", _T_DICT) + struct.pack("<I", len(body)) + body
    else:
        raise RSDError("cannot encode XPC value: %r" % (v,))


def _xpc_encode_payload(v):
    out = bytearray(struct.pack("<II", _PAYLOAD_MAGIC, 5))
    _xpc_encode(v, out)
    return bytes(out)


class _XPCReader:
    def __init__(self, data, at=0):
        self.data, self.at = data, at

    def take(self, n):
        if self.at + n > len(self.data):
            raise RSDError("XPC data truncated")
        s = self.data[self.at:self.at + n]
        self.at += n
        return s

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def u64(self):
        return struct.unpack("<Q", self.take(8))[0]

    def pad(self):
        """Align to the next 4-byte boundary (siboot xpc.py).
        Only called after bytes/str data and dict keys."""
        self.at = (self.at + 3) & ~3
        if self.at > len(self.data):
            raise RSDError("XPC data truncated")

    def value(self, depth=0):
        if depth > 32:
            raise RSDError("XPC nesting too deep")
        kind = self.u32()
        if kind == _T_NULL:
            return None
        if kind == _T_BOOL:
            return self.take(4)[0] != 0
        if kind == _T_I64:
            return _I64(struct.unpack("<q", self.take(8))[0])
        if kind == _T_U64:
            return _U64(self.u64())
        if kind == _T_DOUBLE:
            return struct.unpack("<d", self.take(8))[0]
        if kind == _T_DATE:
            return self.u64()  # Date: unix seconds
        if kind in (_T_DATA, _T_STR):
            raw = self.take(self.u32())
            self.pad()
            if kind == _T_DATA:
                return bytes(raw)
            return raw.split(b"\0", 1)[0].decode("utf-8", "replace")
        if kind == _T_UUID:
            return uuid.UUID(bytes=bytes(self.take(16)))
        if kind == _T_ARRAY:
            self.u32()  # body length
            count = self.u32()
            return [self.value(depth + 1) for _ in range(count)]
        if kind == _T_DICT:
            self.u32()  # body length
            count = self.u32()
            out = {}
            for _ in range(count):
                end = self.data.find(b"\0", self.at)
                if end < 0:
                    raise RSDError("XPC: dict key not terminated")
                key = self.data[self.at:end].decode("utf-8", "replace")
                self.at = end + 1
                self.pad()
                out[key] = self.value(depth + 1)
            return out
        raise RSDError("XPC: unknown tag 0x%X" % kind)


def _xpc_decode_payload(data):
    if len(data) < 8 or struct.unpack_from("<I", data)[0] != _PAYLOAD_MAGIC:
        raise RSDError("XPC: bad payload magic")
    return _XPCReader(bytes(data), 8).value()


def _to_plain(v):
    """Convert an XPC value to a plist-like value (UUID -> str, None -> "")."""
    if v is None:
        return ""
    if isinstance(v, uuid.UUID):
        return str(v)
    if isinstance(v, bool):
        return v
    if isinstance(v, int):
        return int(v)
    if isinstance(v, list):
        return [_to_plain(i) for i in v]
    if isinstance(v, dict):
        return {k: _to_plain(i) for k, i in v.items()}
    return v


def _wrapper(flags, body=None, msg_id=1):
    """24-byte LE wrapper header + XPC payload (empty if body is None)."""
    payload = _xpc_encode_payload(body) if body is not None else b""
    return struct.pack("<IIQQ", _WRAPPER_MAGIC, flags, len(payload), msg_id) \
        + payload


# ------------------------------------------------------- HTTP/2 minimal
class _Conn:
    """Adapts a CDTunnelStream (.send/.recv) to read_exact/write_all."""

    def __init__(self, stream):
        self.stream = stream
        self._buf = bytearray()

    def write_all(self, data):
        # CDTunnelStream has .send(); plain sockets have .sendall().
        if hasattr(self.stream, "sendall"):
            self.stream.sendall(data)
        else:
            self.stream.send(data)

    def _stream_recv(self, n, timeout):
        if timeout is None:
            return self.stream.recv(n)
        try:
            return self.stream.recv(n, timeout)
        except TypeError:
            return self.stream.recv(n)

    def read_exact(self, n, timeout=None):
        while len(self._buf) < n:
            chunk = self._stream_recv(n - len(self._buf), timeout)
            if not chunk:
                raise RSDError("RSD: connection closed while reading "
                               "%d bytes" % n)
            self._buf += chunk
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def close(self):
        try:
            self.stream.close()
        except Exception:
            pass


class _RemoteXPC:
    """Minimal HTTP/2 + XPC (no HPACK: every HEADERS frame is empty)."""

    def __init__(self, conn):
        self.conn = conn
        self.root, self.reply = bytearray(), bytearray()
        self.conn_window = _DEFAULT_WINDOW
        self.stream_windows = {}
        self.initial_window = _DEFAULT_WINDOW

    def _frame(self, kind, flags, stream, payload=b""):
        self.conn.write_all(struct.pack(">I", len(payload))[1:]
                            + bytes((kind, flags))
                            + struct.pack(">I", stream) + payload)

    def _data(self, stream, payload, end=False):
        if not payload:
            self._frame(_F_DATA, _FLAG_END_STREAM if end else 0, stream)
            return
        chunks = [payload[i:i + _MAX_FRAME]
                  for i in range(0, len(payload), _MAX_FRAME)]
        for i, chunk in enumerate(chunks):
            need = len(chunk)
            while (self.conn_window < need
                   or self.stream_windows.get(stream, self.initial_window)
                   < need):
                self._read_frame()
            self.conn_window -= need
            self.stream_windows[stream] = \
                self.stream_windows.get(stream, self.initial_window) - need
            last = end and i == len(chunks) - 1
            self._frame(_F_DATA, _FLAG_END_STREAM if last else 0, stream,
                        chunk)

    @classmethod
    def connect(cls, conn):
        x = cls(conn)
        conn.write_all(_PREFACE)
        x._frame(_F_SETTINGS, 0, 0, struct.pack(">HIHI", 3, 100, 4, 1048576))
        x._frame(_F_WIN, 0, 0, struct.pack(">I", 983041))
        x._frame(_F_HEADERS, _FLAG_END_HEADERS, _ROOT)
        x._data(_ROOT, _wrapper(0x1, {}))
        x._frame(_F_HEADERS, _FLAG_END_HEADERS, _REPLY)
        x._data(_REPLY, _wrapper(0x00400001))
        x._data(_ROOT, _wrapper(0x201))
        return x

    def send(self, value, wanting_reply=False):
        self._data(_ROOT, _wrapper(
            0x101 | (0x10000 if wanting_reply else 0), value))

    def send_handshake(self, host_uuid_bytes):
        self.send({"MessageType": "Handshake", "MessagingProtocolVersion": 7,
                   "UUID": uuid.UUID(bytes=host_uuid_bytes),
                   "Properties": {"RemoteXPCVersionFlags": 0x0100000000000006,
                                  "SensitivePropertiesVisible": True},
                   "Services": {}})

    def recv(self):
        """Next non-empty message from either channel."""
        while True:
            for buf in (self.root, self.reply):
                while len(buf) >= 24:
                    if struct.unpack_from("<I", buf)[0] != _WRAPPER_MAGIC:
                        raise RSDError("RSD: bad XPC wrapper magic")
                    size = struct.unpack_from("<Q", buf, 8)[0]
                    if len(buf) < 24 + size:
                        break
                    body = bytes(buf[24:24 + size])
                    del buf[:24 + size]
                    if size:
                        value = _xpc_decode_payload(body)
                        if value != {}:
                            return value
            self._read_frame()

    def _read_frame(self):
        header = self.conn.read_exact(9)
        n = int.from_bytes(header[:3], "big")
        kind, flags = header[3], header[4]
        stream = struct.unpack_from(">I", header, 5)[0] & 0x7FFFFFFF
        payload = self.conn.read_exact(n) if n else b""
        if kind == _F_SETTINGS and not flags & _FLAG_ACK:
            for at in range(0, len(payload) - 5, 6):
                key, value = struct.unpack_from(">HI", payload, at)
                if key == 4:  # INITIAL_WINDOW_SIZE
                    delta = value - self.initial_window
                    self.initial_window = value
                    for s in self.stream_windows:
                        self.stream_windows[s] += delta
            self._frame(_F_SETTINGS, _FLAG_ACK, 0)
        elif kind == _F_WIN and len(payload) == 4:
            inc = struct.unpack(">I", payload)[0] & 0x7FFFFFFF
            if stream == 0:
                self.conn_window += inc
            else:
                self.stream_windows[stream] = \
                    self.stream_windows.get(stream, self.initial_window) + inc
        elif kind == _F_PING and not flags & _FLAG_ACK:
            self._frame(_F_PING, _FLAG_ACK, 0, payload)
        elif kind == _F_DATA:
            if payload:
                inc = struct.pack(">I", len(payload))
                self._frame(_F_WIN, 0, 0, inc)
                self._frame(_F_WIN, 0, stream, inc)
            if stream == _ROOT:
                self.root += payload
            elif stream == _REPLY:
                self.reply += payload
        elif kind == _F_RST and stream < 5:
            raise RSDError("RSD: peer reset XPC stream %d" % stream)
        elif kind == _F_GOAWAY:
            raise RSDError("RSD: peer closed RemoteXPC: %s"
                           % payload[8:].decode("utf-8", "replace"))


def rsd_handshake(conn, host_uuid_bytes):
    """RSD handshake on one CDTunnel stream -> ({name: port}, properties)."""
    x = _RemoteXPC.connect(conn)
    x.send_handshake(host_uuid_bytes)
    peer = x.recv()
    if not isinstance(peer, dict):
        raise RSDError("RSD: handshake reply is not a dict")
    listed = peer.get("Services")
    if not isinstance(listed, dict):
        raise RSDError("RSD: handshake reply has no Services")
    services = {}
    for name, entry in listed.items():
        port = entry.get("Port") if isinstance(entry, dict) else None
        try:
            port = int(port)
        except (TypeError, ValueError):
            continue
        if 0 < port < 65536:
            services[name] = port
    props = peer.get("Properties")
    return services, _to_plain(props) if isinstance(props, dict) else {}


# ------------------------------------------------------- fixed host UUID
def host_uuid():
    """The host UUID every RemoteXPC handshake presents -- FIXED per
    install (stored in host.json, key RSDHostUUID, file mode 0600).
    iOS 27.2+ drops services if one tunnel uses two different UUIDs."""
    path = os.path.join(home_dir(), "host.json")
    ids = load_json(path, None)
    if not isinstance(ids, dict):
        ids = {}
    raw = ids.get("RSDHostUUID")
    if raw:
        try:
            return uuid.UUID(raw).bytes
        except ValueError:
            pass
    u = uuid.uuid4()
    ids["RSDHostUUID"] = str(u)
    save_json(path, ids)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return u.bytes


# ------------------------------------------------------- RSD services
LOCKDOWN = ("com.apple.mobile.lockdown.remote.trusted",
            "com.apple.mobile.lockdown.remote.untrusted")
AFC = ("com.apple.afc.shim.remote",)
INSTALL = ("com.apple.mobile.installation_proxy.shim.remote",)
MISAGENT = ("com.apple.misagent.shim.remote",)


class ServiceConn:
    """One RSD service: opened with RSDCheckin, then speaks plist
    (BE32 length + XML plist) over the stream."""

    def __init__(self, stream):
        self.conn = _Conn(stream)

    @classmethod
    def open(cls, session, names):
        s = cls(session.connect(names))
        try:
            s.send({"Label": "signboot", "ProtocolVersion": "2",
                    "Request": "RSDCheckin"})
            first = s.recv()
            if first.get("Request") != "RSDCheckin":
                raise RSDError("RSDCheckin: first reply was %r" % (first,))
            second = s.recv()
            if "Error" in second:
                raise RSDError("peer refused service %s: %r"
                               % (names[0], second["Error"]))
            if second.get("Request") != "StartService":
                raise RSDError("StartService: reply was %r" % (second,))
        except BaseException:
            s.close()
            raise
        return s

    def close(self):
        self.conn.close()

    def send(self, value):
        body = plistlib.dumps(value, fmt=plistlib.FMT_XML)
        self.conn.write_all(struct.pack(">I", len(body)) + body)

    def recv(self, timeout=60):
        n = struct.unpack(">I", self.conn.read_exact(4, timeout))[0]
        if n == 0 or n > _MAX_PLIST:
            raise RSDError("RSD: abnormal plist length %d" % n)
        try:
            d = plistlib.loads(self.conn.read_exact(n, timeout))
        except plistlib.InvalidFileException as exc:
            raise RSDError("RSD: bad plist: %s" % exc) from exc
        if not isinstance(d, dict):
            raise RSDError("RSD: service reply is not a dict")
        return d

    def request(self, value):
        self.send(value)
        return self.recv()


def lockdown_get_values(session):
    """All lockdownd values (DeviceName, ProductVersion,
    UniqueDeviceID, ...). GetValue goes directly after StartService --
    no SessionID, no Pair / ValidatePair / StartSession."""
    s = ServiceConn.open(session, LOCKDOWN)
    try:
        reply = s.request({"Label": "signboot", "Request": "GetValue"})
    finally:
        s.close()
    if "Error" in reply:
        raise RSDError("lockdownd refused GetValue: %r" % reply["Error"])
    v = reply.get("Value")
    return v if isinstance(v, dict) else {}


def _pick_udid(properties, peer_udid=""):
    """UDID: Properties.UniqueDeviceID truoc, neu thieu thi UDID cua
    may tu handshake RPPairing (peerDeviceInfo.udid — siboot
    session.py: properties UDID hoac record.peer.udid)."""
    udid = properties.get("UniqueDeviceID") \
        if isinstance(properties, dict) else None
    if isinstance(udid, str) and udid:
        return udid
    if isinstance(peer_udid, str) and peer_udid:
        return peer_udid
    return ""


# ------------------------------------------------------- RSD session
class RSDSession:
    """One live session to the iPhone: CDTunnel mux + RSD service list.
    Open once, use for lockdownd + AFC + InstallationProxy, close when
    done (close() shuts the control stream and the TLS socket)."""

    def __init__(self, tunnel, rsd_port, control=None, tls_sock=None,
                 peer_udid=""):
        self.tunnel = tunnel
        self.rsd_port = rsd_port
        self._control = control
        self._tls_sock = tls_sock
        self.services = {}
        self.properties = {}
        self.udid = ""
        try:
            stream = tunnel.connect(rsd_port)
            conn = _Conn(stream)
            try:
                self.services, self.properties = rsd_handshake(
                    conn, host_uuid())
            finally:
                conn.close()
        except RSDError:
            self.close()
            raise
        except Exception as exc:
            self.close()
            raise RSDError("RSD: could not open RSD session: %s" % exc) \
                from exc
        udid = _pick_udid(self.properties, peer_udid)
        self.udid = udid

    @classmethod
    def from_tunnel(cls, tunnel_info):
        """Build from {"tunnel": ..., "rsd_port": ..., "control": ...,
        "tls_sock": ..., "peer_udid": ...} (control / tls_sock /
        peer_udid optional)."""
        return cls(tunnel_info["tunnel"], tunnel_info["rsd_port"],
                   tunnel_info.get("control"), tunnel_info.get("tls_sock"),
                   tunnel_info.get("peer_udid") or "")

    def port(self, names):
        for name in names:
            if name in self.services:
                return self.services[name]
        raise RSDError("peer does not offer service %s "
                       "(Developer Mode off?)" % names[0])

    def connect(self, names):
        """Open a new virtual TCP stream to the service named in `names`."""
        try:
            return self.tunnel.connect(self.port(names))
        except Exception as exc:
            raise RSDError("RSD: could not open %s: %s" % (names[0], exc)) \
                from exc

    def open_service(self, names):
        return ServiceConn.open(self, names)

    def close(self):
        for obj in (self._control, self._tls_sock):
            if obj is not None:
                try:
                    obj.close()
                except Exception:
                    pass
        self._control = self._tls_sock = None


# ---------------------------------------------------------------- self-test
def _self_test():
    """Offline checks only: XPC round-trip, wrapper framing, RSDCheckin
    framing + a GetValue request/reply against a fake service stream.
    No network, no device."""
    ok = []

    # 1) XPC round-trip: nested dict, UUID, bytes, negative int, bool,
    #    None, float, date, list.
    u = uuid.uuid4()
    when = datetime.datetime(2026, 12, 8, 9, 0, 0,
                             tzinfo=datetime.timezone.utc)
    v = {"MessageType": "Handshake", "MessagingProtocolVersion": 7,
         "UUID": u,
         "Properties": {"RemoteXPCVersionFlags": 0x0100000000000006,
                        "SensitivePropertiesVisible": True,
                        "N": -5, "B": True, "X": None,
                        "D": b"\x00\x01\x02", "F": 1.5,
                        "When": when, "L": [1, "two", False]},
         "Services": {"com.apple.afc.shim.remote": {"Port": 12345}}}
    got = _xpc_decode_payload(_xpc_encode_payload(v))
    assert got["MessageType"] == "Handshake", got
    assert got["UUID"] == u, got
    assert got["Properties"]["N"] == -5, got
    assert got["Properties"]["B"] is True, got
    assert got["Properties"]["X"] is None, got
    assert got["Properties"]["D"] == b"\x00\x01\x02", got
    assert got["Properties"]["F"] == 1.5, got
    assert got["Properties"]["When"] == int(when.timestamp()), got
    assert got["Properties"]["L"] == [1, "two", False], got
    assert got["Services"]["com.apple.afc.shim.remote"]["Port"] == 12345, got
    # 4-byte alignment (siboot xpc.py): bytes/str/dict-keys pad to 4,
    # fixed-size values get no pad. {"a": 1} is 36 bytes, not a
    # multiple of 8.
    assert len(_xpc_encode_payload({"a": 1})) == 36
    assert len(_xpc_encode_payload({"a": 1})) % 4 == 0
    # A 5-byte data value pads by 3 (tag 4 + len 4 + 5 + pad 3 = 16).
    out5 = bytearray()
    _xpc_encode(b"\x00\x01\x02\x03\x04", out5)
    assert len(out5) == 16, len(out5)
    # A 2-char string pads by 1 (tag 4 + len 4 + 3 incl NUL + pad 1).
    outs = bytearray()
    _xpc_encode("ab", outs)
    assert len(outs) == 12, len(outs)
    # Decode a hand-built siboot-form payload (4-byte pads, no pad
    # after the fixed-size uint64): {"a": 1}.
    raw = struct.pack("<II", _PAYLOAD_MAGIC, 5) \
        + struct.pack("<I", _T_DICT) + struct.pack("<I", 20) \
        + struct.pack("<I", 1) + b"a\x00\x00\x00" \
        + struct.pack("<I", _T_U64) + struct.pack("<Q", 1)
    assert _xpc_decode_payload(raw) == {"a": 1}, raw.hex()
    assert _to_plain({"UUID": u, "X": None}) == {"UUID": str(u), "X": ""}
    try:
        _xpc_encode_payload(object())
        raise AssertionError("unencodable XPC value accepted")
    except RSDError:
        pass
    ok.append("XPC encode/decode round-trip OK (4-byte aligned)")
    # UDID fallback: Properties truoc, peer UDID sau, khong co thi "".
    assert _pick_udid({"UniqueDeviceID": "DEV-1"}, "PEER-1") == "DEV-1"
    assert _pick_udid({}, "PEER-1") == "PEER-1"
    assert _pick_udid({"UniqueDeviceID": ""}, "PEER-1") == "PEER-1"
    assert _pick_udid({}, "") == ""
    ok.append("UDID fallback to peer UDID when Properties lack it")

    # 2) Wrapper framing: magic + flags + length + id, payload decodes.
    w = _wrapper(0x101, {"a": 1})
    assert struct.unpack_from("<I", w)[0] == _WRAPPER_MAGIC
    assert struct.unpack_from("<I", w, 4)[0] == 0x101
    assert struct.unpack_from("<Q", w, 8)[0] == len(w) - 24
    assert struct.unpack_from("<Q", w, 16)[0] == 1
    assert _xpc_decode_payload(w[24:]) == {"a": 1}
    w0 = _wrapper(0x00400001)
    assert len(w0) == 24 and struct.unpack_from("<Q", w0, 8)[0] == 0
    ok.append("XPC wrapper framing OK")

    # 3) host_uuid: stable across calls, stored 0600.
    a = host_uuid()
    b = host_uuid()
    assert a == b and len(a) == 16, "host_uuid must be fixed per install"
    mode = os.stat(os.path.join(home_dir(), "host.json")).st_mode & 0o777
    assert mode == 0o600, "host.json mode is %o, want 0600" % mode
    ok.append("host_uuid fixed per install, host.json 0600")

    # 4) RSDCheckin framing + GetValue request/reply via a fake stream.
    replies = [{"Request": "RSDCheckin"},
               {"Request": "StartService"},
               {"Value": {"DeviceName": "iPhone", "ProductVersion": "27.2"}}]
    fake = _FakeServiceStream(replies)
    session = _FakeSession(fake)
    s = ServiceConn.open(session, LOCKDOWN)
    sent = bytes(fake.sent)
    assert struct.unpack(">I", sent[:4])[0] == len(sent) - 4
    assert plistlib.loads(sent[4:])["Request"] == "RSDCheckin"
    reply = s.request({"Label": "signboot", "Request": "GetValue"})
    assert reply["Value"]["DeviceName"] == "iPhone", reply
    s.close()
    ok.append("RSDCheckin framing + GetValue request/reply OK")

    # 5) recv() rejects length 0 and lengths over 64 MiB.
    for bad_len in (0, (64 << 20) + 1):
        fake = _FakeServiceStream(raw=struct.pack(">I", bad_len))
        s = ServiceConn(fake)
        try:
            s.recv()
            raise AssertionError("bad plist length %d accepted" % bad_len)
        except RSDError:
            pass
    ok.append("ServiceConn.recv rejects length 0 and >64MiB")

    for line in ok:
        print("PASS:", line)
    print("sb_rsd self-test: %d/%d passed" % (len(ok), len(ok)))
    return 0


class _FakeServiceStream:
    """In-memory service stream serving canned BE32+plist replies."""

    def __init__(self, replies=None, raw=None):
        self.sent = bytearray()
        self._in = bytearray(raw or b"")
        for r in replies or []:
            body = plistlib.dumps(r, fmt=plistlib.FMT_XML)
            self._in += struct.pack(">I", len(body)) + body

    def send(self, data):
        self.sent += data
        return len(data)

    def recv(self, n):
        if not self._in:
            raise TimeoutError("fake service: no data")
        out, self._in = bytes(self._in[:n]), self._in[n:]
        return out

    def close(self):
        pass


class _FakeSession:
    """Session stand-in whose connect() returns a fixed stream."""

    def __init__(self, stream):
        self._stream = stream

    def connect(self, names):
        return self._stream


if __name__ == "__main__":
    raise SystemExit(_self_test())
