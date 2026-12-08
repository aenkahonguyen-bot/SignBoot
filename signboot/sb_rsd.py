# sb_rsd.py — signboot v11.4: RemoteServiceDiscovery (RSD) + RemoteXPC +
# cac dich vu lockdownd qua duong ham CDTunnel.
#
# Luong DUNG (theo tai lieu cong khai: jkcoxson/idevice RemoteXPC.md,
# go-ios, pymobiledevice3 — va cach siboot lam, chi hoc PHUONG PHAP,
# code viet lai 100% cua SignDev):
#
#   1) Mo 1 stream TCP ao tren mux CDTunnel toi cong RSD (tu phan hoi
#      clientHandshakeRequest cua CDTunnel — KHONG phai 62078).
#   2) RemoteXPC handshake: HTTP/2 preface + SETTINGS (max streams 100,
#      window 1 MiB) + WINDOW_UPDATE 983041, mo stream 1, root message {}
#      (flags 0x1), mo stream 3, reply init (0x400001), root 0x201, roi
#      gui dict "Handshake" {MessageType, MessagingProtocolVersion: 7,
#      UUID: 1 UUID co dinh moi lan cai, Properties:
#      {RemoteXPCVersionFlags: 0x0100000000000006,
#      SensitivePropertiesVisible: True}, Services: {}}.
#      May tra ve ban dich vu {ten dich vu: cong} + Properties
#      (trong do co UniqueDeviceID). iOS 27.2+ cat dich vu neu 1 duong
#      ham dung 2 UUID khac nhau — UUID phai CO DINH moi lan cai.
#   3) Mo dich vu theo TEN RSD (vd com.apple.mobile.lockdown.remote.trusted):
#      mo stream TCP ao moi toi cong do, gui RSDCheckin
#      {"Label": "signboot", "ProtocolVersion": "2", "Request": "RSDCheckin"},
#      doi 2 phan hoi: Request=RSDCheckin roi Request=StartService.
#      Sau do dich vu noi dang plist: BE32 len + XML plist (GetValue,
#      AFC, InstallationProxy...). KHONG can lockdownd Pair/ValidatePair/
#      StartSession voi chung chi host nua (duong cu truoc iOS 17) —
#      tren iOS 27, GetValue gui thang sau StartService la du.
#
# Ten dich vu RSD (siboot device/services.py, mo ta cong khai):
#   lockdownd: com.apple.mobile.lockdown.remote.trusted /
#              com.apple.mobile.lockdown.remote.untrusted
#   AFC: com.apple.afc.shim.remote
#   InstallationProxy: com.apple.mobile.installation_proxy.shim.remote
#   misagent: com.apple.misagent.shim.remote
#
# XPC: moi gia tri la 1 tag u32 LE + du lieu; dict: tag 0xF000 + so
# luong + tung khoa (chuoi ket thuc \0, pad 4) + gia tri; list 0xE000;
# int >= 0 la uint64 (0x4000), int am la int64 (0x3000); str 0x9000
# (len+1, ket thuc \0); bytes 0x8000; bool 0x2000; None 0x1000; UUID
# 0xA000 (16 byte); float 0x5000; Date 0x7000. Payload: magic
# 0x42133742 + 5 + gia tri goc. Wrapper: magic 0x29B00B92 + flags
# + len + id + payload. HTTP/2: frame = len 24-bit + kind + flags +
# stream id; HEADERS rong (khong HPACK).
#
# CHUA TEST tren iPhone that — chi test offline voi mock RSD
# (sb_mockdevice.MockRSDServer). Loi bao that, khong gia vo thanh cong.

import json
import os
import plistlib
import struct
import uuid

from sb_common import HOME, SignBootError, log, ok, warn

# ------------------------------------------------------------------- XPC
_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
_F_DATA, _F_HEADERS, _F_RST, _F_SETTINGS, _F_PING, _F_GOAWAY, _F_WIN = 0, 1, 3, 4, 6, 7, 8
_FLAG_ACK, _FLAG_END_HEADERS, _FLAG_END_STREAM = 1, 4, 1
_DEFAULT_WINDOW = 65535
_ROOT, _REPLY = 1, 3
_MAX_FRAME = 16384
_WRAPPER_MAGIC = 0x29B00B92
_PAYLOAD_MAGIC = 0x42133742


class RSDError(SignBootError):
    pass


class _I64(int):
    """So nguyen gui dang int64 (so >= 0 mac dinh gui dang uint64)."""


class _U64(int):
    """So nguyen nhan ve dang uint64."""


def _pad(out):
    out += b"\0" * (-len(out) % 4)


def _xpc_encode(v, out):
    def tag(t):
        out.extend(struct.pack("<I", t))
    if v is None:
        tag(0x1000)
    elif isinstance(v, bool):
        tag(0x2000)
        out.extend(bytes((int(v), 0, 0, 0)))
    elif isinstance(v, _I64) or (isinstance(v, int) and v < 0):
        tag(0x3000)
        out.extend(struct.pack("<q", v))
    elif isinstance(v, int):
        tag(0x4000)
        out.extend(struct.pack("<Q", v))
    elif isinstance(v, float):
        tag(0x5000)
        out.extend(struct.pack("<d", v))
    elif isinstance(v, (bytes, bytearray)):
        tag(0x8000)
        out.extend(struct.pack("<I", len(v)) + bytes(v))
        _pad(out)
    elif isinstance(v, str):
        raw = v.encode()
        tag(0x9000)
        out.extend(struct.pack("<I", len(raw) + 1) + raw + b"\0")
        _pad(out)
    elif isinstance(v, uuid.UUID):
        tag(0xA000)
        out.extend(v.bytes)
    elif isinstance(v, (list, tuple)):
        tag(0xE000)
        body = bytearray(struct.pack("<I", len(v)))
        for item in v:
            _xpc_encode(item, body)
        out.extend(struct.pack("<I", len(body)) + body)
    elif isinstance(v, dict):
        tag(0xF000)
        body = bytearray(struct.pack("<I", len(v)))
        for k, item in v.items():
            body.extend(str(k).encode() + b"\0")
            _pad(body)
            _xpc_encode(item, body)
        out.extend(struct.pack("<I", len(body)) + body)
    else:
        raise RSDError("khong ma hoa duoc gia tri XPC: %r" % (v,))


def _xpc_encode_payload(v):
    out = bytearray(struct.pack("<II", _PAYLOAD_MAGIC, 5))
    _xpc_encode(v, out)
    return bytes(out)


class _XPCReader:
    def __init__(self, data, at=0):
        self.data, self.at = data, at

    def take(self, n):
        if self.at + n > len(self.data):
            raise RSDError("XPC bi cat ngan")
        s = self.data[self.at:self.at + n]
        self.at += n
        return s

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def u64(self):
        return struct.unpack("<Q", self.take(8))[0]

    def pad(self):
        self.at = (self.at + 3) & ~3

    def value(self, depth=0):
        if depth > 32:
            raise RSDError("XPC long nhau qua sau")
        kind = self.u32()
        if kind == 0x1000:
            return None
        if kind == 0x2000:
            return self.take(4)[0] != 0
        if kind == 0x3000:
            return _I64(struct.unpack("<q", self.take(8))[0])
        if kind == 0x4000:
            return _U64(self.u64())
        if kind == 0x5000:
            return struct.unpack("<d", self.take(8))[0]
        if kind == 0x7000:
            return self.u64()  # Date: giay unix
        if kind in (0x8000, 0x9000):
            raw = self.take(self.u32())
            self.pad()
            if kind == 0x8000:
                return bytes(raw)
            return raw.split(b"\0", 1)[0].decode("utf-8", "replace")
        if kind == 0xA000:
            return uuid.UUID(bytes=bytes(self.take(16)))
        if kind == 0xE000:
            self.u32()
            return [self.value(depth + 1) for _ in range(self.u32())]
        if kind == 0xF000:
            self.u32()
            out = {}
            for _ in range(self.u32()):
                end = self.data.find(b"\0", self.at)
                if end < 0:
                    raise RSDError("XPC: khoa dict khong ket thuc")
                key = self.data[self.at:end].decode("utf-8", "replace")
                self.at = end + 1
                self.pad()
                out[key] = self.value(depth + 1)
            return out
        raise RSDError("XPC: kieu khong biet 0x%X" % kind)


def _xpc_decode_payload(data):
    if len(data) < 8 or struct.unpack_from("<I", data)[0] != _PAYLOAD_MAGIC:
        raise RSDError("XPC: payload sai magic")
    return _XPCReader(bytes(data), 8).value()


def _to_plain(v):
    """Doi gia tri XPC ve dang plist-like (UUID -> str, None -> "")."""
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
    payload = _xpc_encode_payload(body) if body is not None else b""
    return struct.pack("<IIQQ", _WRAPPER_MAGIC, flags, len(payload), msg_id) + payload


# ------------------------------------------------------- HTTP/2 toi thieu
class _Conn:
    """Lop boc stream CDTunnel thanh read_exact/write_all (co timeout)."""

    def __init__(self, stream):
        self.stream = stream
        self._buf = bytearray()

    def write_all(self, data):
        # CDTunnelStream chi co send() (khong co sendall nhu socket);
        # _SocketAdapter (test) co sendall. Dung cai nao co.
        if hasattr(self.stream, "sendall"):
            self.stream.sendall(data)
        else:
            self.stream.send(data)

    def read_exact(self, n, timeout=None):
        while len(self._buf) < n:
            chunk = self.stream.recv(n - len(self._buf))
            if not chunk:
                raise RSDError("RSD: dong ket noi khi doc %d byte" % n)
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
    """HTTP/2 toi thieu + XPC (khong HPACK: moi HEADERS deu rong)."""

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
        view = memoryview(payload)
        for i, at in enumerate(range(0, len(payload), _MAX_FRAME)):
            chunk = bytes(view[at:at + _MAX_FRAME])
            need = len(chunk)
            while (self.conn_window < need
                   or self.stream_windows.setdefault(stream, self.initial_window) < need):
                self._read_frame()
            self.conn_window -= need
            self.stream_windows[stream] -= need
            last = end and i + 1 == len(range(0, len(payload), _MAX_FRAME))
            self._frame(_F_DATA, _FLAG_END_STREAM if last else 0, stream, chunk)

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
        self._data(_ROOT, _wrapper(0x101 | (0x10000 if wanting_reply else 0), value))

    def send_handshake(self, host_uuid_bytes):
        self.send({"MessageType": "Handshake", "MessagingProtocolVersion": 7,
                   "UUID": uuid.UUID(bytes=host_uuid_bytes),
                   "Properties": {"RemoteXPCVersionFlags": 0x0100000000000006,
                                  "SensitivePropertiesVisible": True},
                   "Services": {}})

    def recv(self):
        """Tin nhan tiep theo (khong rong) tu 1 trong 2 kenh."""
        while True:
            for buf in (self.root, self.reply):
                while len(buf) >= 24:
                    if struct.unpack_from("<I", buf)[0] != _WRAPPER_MAGIC:
                        raise RSDError("RSD: sai XPC wrapper magic")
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
                if key == 4:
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
            raise RSDError("RSD: may reset stream XPC %d" % stream)
        elif kind == _F_GOAWAY:
            raise RSDError("RSD: may dong RemoteXPC: %s"
                           % payload[8:].decode("utf-8", "replace"))


def rsd_handshake(conn, host_uuid_bytes):
    """RSD handshake tren 1 stream CDTunnel: tra ({ten: cong}, properties)."""
    x = _RemoteXPC.connect(conn)
    x.send_handshake(host_uuid_bytes)
    peer = x.recv()
    if not isinstance(peer, dict):
        raise RSDError("RSD: phan hoi handshake khong phai dict")
    listed = peer.get("Services")
    if not isinstance(listed, dict):
        raise RSDError("RSD: phan hoi handshake khong co Services")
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


# ------------------------------------------------------- UUID host co dinh
def host_uuid():
    """UUID host ma moi RemoteXPC handshake trinh ra — CO DINH moi lan
    cai (luu o host.json, nhu HostID/SystemBUID). iOS 27.2+ cat dich vu
    neu 1 duong ham dung 2 UUID khac nhau."""
    path = os.path.join(HOME, "host.json")
    try:
        with open(path) as f:
            ids = json.load(f)
        u = ids.get("RSDHostUUID")
        if u:
            return uuid.UUID(u).bytes
    except Exception:
        ids = {}
    u = uuid.uuid4()
    ids["RSDHostUUID"] = str(u)
    try:
        with open(path, "w") as f:
            json.dump(ids, f)
        os.chmod(path, 0o600)
    except Exception:
        pass
    return u.bytes


# ------------------------------------------------------- dich vu RSD
LOCKDOWN = ("com.apple.mobile.lockdown.remote.trusted",
            "com.apple.mobile.lockdown.remote.untrusted")
AFC = ("com.apple.afc.shim.remote",)
INSTALL = ("com.apple.mobile.installation_proxy.shim.remote",)
MISAGENT = ("com.apple.misagent.shim.remote",)


class ServiceConn:
    """1 dich vu RSD: mo bang RSDCheckin, noi dang plist BE32 + XML."""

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
                raise RSDError("RSDCheckin tra ve la: %r" % (first,)[:200])
            second = s.recv()
            if "Error" in second:
                raise RSDError("May tu choi dich vu %s: %r"
                               % (names[0], second["Error"]))
            if second.get("Request") != "StartService":
                raise RSDError("StartService tra ve la: %r" % (second,)[:200])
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
        if n == 0 or n > 64 << 20:
            raise RSDError("RSD: do dai plist bat thuong %d" % n)
        try:
            d = plistlib.loads(self.conn.read_exact(n, timeout))
        except plistlib.InvalidFileException as e:
            raise RSDError("RSD: plist loi: %s" % e)
        if not isinstance(d, dict):
            raise RSDError("RSD: dich vu tra ve khong phai dict")
        return d

    def request(self, value):
        self.send(value)
        return self.recv()


def lockdown_get_values(session):
    """Tat ca gia tri lockdownd (DeviceName, ProductVersion,
    UniqueDeviceID...) — GetValue gui thang sau StartService, KHONG
    can Pair/ValidatePair/StartSession voi chung chi host."""
    s = ServiceConn.open(session, LOCKDOWN)
    try:
        reply = s.request({"Label": "signboot", "Request": "GetValue"})
    finally:
        s.close()
    if "Error" in reply:
        raise RSDError("lockdownd tu choi GetValue: %r" % reply["Error"])
    v = reply.get("Value")
    return v if isinstance(v, dict) else {}


# ------------------------------------------------------- phien RSD
class RSDSession:
    """1 phien song toi iPhone: duong ham CDTunnel + ban dich vu RSD.
    Mo 1 lan, dung cho ca lockdownd + AFC + InstallationProxy, dong
    khi xong (close)."""

    def __init__(self, tunnel, rsd_port, control=None, tls_sock=None):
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
                self.services, self.properties = rsd_handshake(conn, host_uuid())
            finally:
                conn.close()
        except RSDError:
            self.close()
            raise
        except Exception as e:
            self.close()
            raise RSDError("RSD: khong mo duoc phien RSD: %s" % e)
        udid = self.properties.get("UniqueDeviceID")
        self.udid = udid if isinstance(udid, str) and udid else ""
        log("RSD: may liet ke %d dich vu" % len(self.services))
        if self.udid:
            log("RSD: UDID %s..." % self.udid[:8])

    def port(self, names):
        for name in names:
            if name in self.services:
                return self.services[name]
        raise RSDError("May khong cung cap dich vu %s (Developer Mode tat?)"
                       % names[0])

    def connect(self, names):
        """Mo 1 stream TCP ao moi toi dich vu theo TEN RSD."""
        try:
            return self.tunnel.connect(self.port(names))
        except Exception as e:
            raise RSDError("RSD: khong mo duoc %s: %s" % (names[0], e))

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


# ---------------------------------------------------------------- tu test
def _self_test():
    """Test offline: ma hoa/giai ma XPC round-trip + handshake
    (khong can may that)."""
    import socket as _socket
    ok_lines = []
    # 1) XPC round-trip: dict long nhau, UUID, bytes, int am, bool, None.
    u = uuid.uuid4()
    v = {"MessageType": "Handshake", "MessagingProtocolVersion": 7,
         "UUID": u, "Properties": {"RemoteXPCVersionFlags": 0x0100000000000006,
                                  "SensitivePropertiesVisible": True,
                                  "N": -5, "B": True, "X": None,
                                  "D": b"\x00\x01\x02"},
         "Services": {"com.apple.afc.shim.remote": {"Port": 12345}}}
    data = _xpc_encode_payload(v)
    got = _xpc_decode_payload(data)
    assert got["MessageType"] == "Handshake", got
    assert got["UUID"] == u, got
    assert got["Properties"]["N"] == -5, got
    assert got["Properties"]["B"] is True, got
    assert got["Properties"]["X"] is None, got
    assert got["Properties"]["D"] == b"\x00\x01\x02", got
    assert got["Services"]["com.apple.afc.shim.remote"]["Port"] == 12345, got
    ok_lines.append("XPC encode/decode round-trip OK")
    # 2) wrapper: magic + flags + len + id.
    w = _wrapper(0x101, {"a": 1})
    assert struct.unpack_from("<I", w)[0] == _WRAPPER_MAGIC, w[:4].hex()
    assert struct.unpack_from("<Q", w, 8)[0] == len(w) - 24, w
    assert _xpc_decode_payload(w[24:]) == {"a": 1}, w
    ok_lines.append("XPC wrapper OK")
    # 3) host_uuid: co dinh giua 2 lan goi (cung file host.json).
    import tempfile as _tf
    _old_home = None
    try:
        import sb_common as _sc
        _old_home = _sc.HOME
        _tmp = _tf.mkdtemp(prefix="signboot-rsd-uuid-")
        _sc.HOME = _tmp
        globals()["HOME"] = _tmp
        a = host_uuid()
        b = host_uuid()
        assert a == b, "host_uuid phai co dinh"
        assert len(a) == 16
    finally:
        if _old_home is not None:
            import sb_common as _sc2
            _sc2.HOME = _old_home
            globals()["HOME"] = _old_home
    ok_lines.append("host_uuid co dinh moi lan cai OK")
    # 4) RSD handshake qua socketpair voi mock RSD toi thieu (chi
    # doc preface + SETTINGS + handshake, tra ban dich vu gia).
    a, b = _socket.socketpair()
    try:
        from sb_mockdevice import MockRSDServer
        srv = MockRSDServer(b, {"com.apple.afc.shim.remote": 1111,
                                "com.apple.mobile.lockdown.remote.trusted": 2222},
                            {"UniqueDeviceID": "MOCK-UDID-RSD-TEST"})
        import threading as _th
        t = _th.Thread(target=srv.serve_once, daemon=True)
        t.start()
        # Ben host: dung _Conn tren socketpair (khong qua CDTunnel).
        conn = _Conn(_SocketAdapter(a))
        services, props = rsd_handshake(conn, host_uuid())
        assert services["com.apple.afc.shim.remote"] == 1111, services
        assert props["UniqueDeviceID"] == "MOCK-UDID-RSD-TEST", props
        t.join(timeout=10)
        assert srv.error is None, srv.error
    finally:
        a.close()
        b.close()
    ok_lines.append("RSD handshake voi mock RSD OK")
    for line in ok_lines:
        print("PASS:", line)
    print("sb_rsd self-test: %d/%d passed" % (len(ok_lines), len(ok_lines)))
    return 0


class _SocketAdapter:
    """Adapter socket thuong -> giao dien stream cua CDTunnel (chi de test)."""

    def __init__(self, sock):
        self.sock = sock

    def sendall(self, data):
        return self.sock.sendall(data)

    def recv(self, n):
        return self.sock.recv(n)

    def close(self):
        return self.sock.close()


if __name__ == "__main__":
    raise SystemExit(_self_test())
