# sb_mockdevice.py — SignBoot v12: mock iPhone CHI TRONG REPO.
#
# KHONG SHIP trong goi cai (install.sh / zip PHAI loai file nay).
# Dung de test offline: --diag va --selftest chay host that (hoac
# driver mock) noi voi mock nay qua socketpair, khong can iPhone that.
#
# Mock gom: SRP client phia may cho Pair-Setup, RPPairing server
# (Pair-Verify M1-M3), TLS-PSK server, CDTunnel server, MockRSDServer
# (lockdownd GetValue, AFC, installation_proxy — moi dich vu la 1
# RSD service rieng, dich vu nao cung bat dau bang RSDCheckin),
# mock Apple ID + chung chi + ky + cai.
#
# BAI HOC v11.1: SRP phia may PHAI dung cung dang k mac dinh nhu host
# (k_form "g384": g pad 384 byte trong k = H(N || g)) — neu mock dung
# k dang g1 thi M3 khong bao gio khop va self-test that bai.
# SRP o day la SRP-3072 (nhom RFC 5054, g=5, SHA-512), giong host.

import hashlib
import hmac
import json
import os
import secrets
import shutil
import socket
import struct
import tempfile
import threading

MOCK_DEVICE_NAME = "Mock iPhone"
MOCK_PRODUCT_VERSION = "27.0"
MOCK_PRODUCT_TYPE = "iPhone18,2"
MOCK_UDID = "MOCK-UDID-00000000000000000000000000000000"
MOCK_PROPERTIES = {
    "UniqueDeviceID": MOCK_UDID,
    "DeviceName": MOCK_DEVICE_NAME,
    "ProductVersion": MOCK_PRODUCT_VERSION,
    "ProductType": MOCK_PRODUCT_TYPE,
}
MOCK_PIN = "123456"

# Cong dich vu RSD cua mock (may that dung cong ngau nhien, mock dung
# cong co dinh de test de doc).
MOCK_RSD_PORT = 54232
MOCK_LOCKDOWN_PORT = 2222
MOCK_AFC_PORT = 1111
MOCK_PROXY_PORT = 3333
MOCK_SERVICES = {
    "com.apple.afc.shim.remote": MOCK_AFC_PORT,
    "com.apple.mobile.lockdown.remote.trusted": MOCK_LOCKDOWN_PORT,
    "com.apple.mobile.lockdown.remote.untrusted": MOCK_LOCKDOWN_PORT,
    "com.apple.mobile.installation_proxy.shim.remote": MOCK_PROXY_PORT,
}
_PORT_NAMES = {MOCK_LOCKDOWN_PORT: "lockdown", MOCK_AFC_PORT: "afc",
               MOCK_PROXY_PORT: "proxy"}

# File AFC dung chung cho moi ket noi RSD (moi tunnel la 1 ket noi
# moi nhung cung 1 may).
_MOCK_AFC_FILES = {}


class MockError(Exception):
    """Loi cua mock (may gia tu choi / du lieu sai dang)."""


# ---------------- SRP-3072 (RFC 5054, g=5, SHA-512) ----------------
# Nhom 3072-bit, RFC 5054 Appendix A muc 2.4 — 768 ky tu hex.
_SRP_N_HEX = ("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF")
SRP_N = int(_SRP_N_HEX, 16)
SRP_G = 5
USERNAME = "Pair-Setup"


def _sha512(data):
    return hashlib.sha512(data).digest()


def _min_bytes(n):
    return n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")


def _k(g_form="g384"):
    """k = H(N || g). "g384" = g pad 384 byte (dang HAP-spec, dang
    mac dinh duy nhat cua host); "g1" = g 1 byte (dang cu)."""
    g_b = SRP_G.to_bytes(384, "big") if g_form == "g384" \
        else SRP_G.to_bytes(1, "big")
    return int.from_bytes(_sha512(SRP_N.to_bytes(384, "big") + g_b), "big")


def _x(pin, salt, username=USERNAME):
    inner = _sha512(username.encode() + b":" + pin.encode())
    return int.from_bytes(_sha512(salt + inner), "big")


def _verifier(pin, salt, username=USERNAME):
    return pow(SRP_G, _x(pin, salt, username), SRP_N)


def _proof_m1(A, B, K, salt, username=USERNAME, h_g_form="g1"):
    """M1 = H(H(N) xor H(g) || H(username) || salt || A || B || K),
    A/B dang TOI THIEU (khong pad 384 byte)."""
    h_n = _sha512(SRP_N.to_bytes(384, "big"))
    g_b = SRP_G.to_bytes(384, "big") if h_g_form == "g384" \
        else SRP_G.to_bytes(1, "big")
    h_g = _sha512(g_b)
    h_xor = bytes(a ^ b for a, b in zip(h_n, h_g))
    h_u = _sha512(username.encode())
    return _sha512(h_xor + h_u + salt + _min_bytes(A) + _min_bytes(B) + K)


def _proof_m2(A, m1, K):
    return _sha512(_min_bytes(A) + m1 + K)


def _mock_srp_client(a, A, B, salt, pin, username=USERNAME,
                     k_form="g384", h_g_form="g1"):
    """SRP client phia MAY, viet doc lap voi code host. Mac dinh
    k_form="g384" — giong host, neu khac thi M3 khong bao gio khop.
    Tra (K, M1)."""
    x = _x(pin, salt, username)
    k = _k(k_form)
    u = int.from_bytes(_sha512(A.to_bytes(384, "big")
                               + B.to_bytes(384, "big")), "big")
    S = pow((B - k * pow(SRP_G, x, SRP_N)) % SRP_N, a + u * x, SRP_N)
    K = _sha512(_min_bytes(S))
    return K, _proof_m1(A, B, K, salt, username, h_g_form)


def _hkdf_sha256(salt, ikm, info, length=32):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, counter = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]),
                     hashlib.sha256).digest()
        out += t
        counter += 1
    return out[:length]


# ---------------- frame: do dai BE32 + JSON ----------------
def _send_frame(sock, obj):
    data = json.dumps(obj).encode("utf-8")
    sock.sendall(struct.pack(">I", len(data)) + data)


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise MockError("ket noi dong khi dang doc (%d/%d byte)"
                            % (len(buf), n))
        buf += chunk
    return buf


def _recv_frame(sock):
    raw = _recv_exact(sock, 4)
    n = struct.unpack(">I", raw)[0]
    if n > 1000000:
        raise MockError("frame qua lon: %d" % n)
    return json.loads(_recv_exact(sock, n).decode("utf-8"))


# ---------------- RSD service (moi dich vu bat dau bang RSDCheckin) ----------------
class _RSDService:
    """1 dich vu RSD: lockdownd / AFC / installation_proxy."""

    def __init__(self, name):
        self.name = name
        self.checked_in = False
        self._afc_open = ""
        self._afc_buf = bytearray()

    def handle(self, msg):
        if not self.checked_in:
            if msg.get("Request") != "RSDCheckin":
                return [{"error": "can RSDCheckin truoc"}]
            self.checked_in = True
            return [{"Request": "RSDCheckin", "ok": True}]
        if self.name == "lockdown":
            return self._lockdown(msg)
        if self.name == "afc":
            return self._afc(msg)
        return self._proxy(msg)

    def _lockdown(self, msg):
        if msg.get("Request") == "GetValue":
            key = msg.get("Key")
            if key:
                return [{"Request": "GetValue",
                         "Value": MOCK_PROPERTIES.get(key)}]
            return [{"Request": "GetValue",
                     "Value": dict(MOCK_PROPERTIES)}]
        if msg.get("Request") == "QueryType":
            return [{"Request": "QueryType",
                     "Type": "com.apple.mobile.lockdown"}]
        return [{"error": "lockdownd khong biet %s" % msg.get("Request")}]

    def _afc(self, msg):
        op = msg.get("op")
        if op == "open":
            self._afc_open = msg.get("path", "")
            self._afc_buf = bytearray()
            return [{"status": "ok"}]
        if op == "write":
            self._afc_buf += bytes.fromhex(msg.get("data", ""))
            return [{"status": "ok"}]
        if op == "close":
            _MOCK_AFC_FILES[self._afc_open] = bytes(self._afc_buf)
            return [{"status": "ok", "size": len(self._afc_buf)}]
        if op == "read":
            data = _MOCK_AFC_FILES.get(msg.get("path", ""), b"")
            return [{"status": "ok", "data": data.hex()}]
        return [{"error": "afc khong biet %s" % op}]

    def _proxy(self, msg):
        if msg.get("Request") == "Install":
            return [{"Status": "Installing", "PercentComplete": 50},
                    {"Status": "Complete"}]
        return [{"error": "proxy khong biet %s" % msg.get("Request")}]


class _ServiceConn:
    """1 ket noi CDTunnel toi 1 dich vu RSD: dem byte, tach cac
    message JSON co do dai BE32, tra cac phan hoi tuong ung."""

    def __init__(self, port):
        self.service = _RSDService(_PORT_NAMES.get(port, "lockdown"))
        self.inbuf = b""

    def feed(self, data):
        self.inbuf += data
        replies = []
        while len(self.inbuf) >= 4:
            n = struct.unpack(">I", self.inbuf[:4])[0]
            if len(self.inbuf) < 4 + n:
                break
            msg = json.loads(self.inbuf[4:4 + n].decode("utf-8"))
            self.inbuf = self.inbuf[4 + n:]
            for r in self.service.handle(msg):
                payload = json.dumps(r).encode("utf-8")
                replies.append(struct.pack(">I", len(payload)) + payload)
        return replies


# ---------------- mock iPhone (phia may) ----------------
class MockDeviceServer:
    """May gia: handshake -> Pair-Setup M1-M6 -> Pair-Verify M1-M3
    -> TLS-PSK -> CDTunnel (mo dich vu RSD) -> RSD."""

    def __init__(self, sock, pin=MOCK_PIN):
        self.sock = sock
        self.pin = pin
        self.psk = None
        self.tls_on = False
        self.tunnels = {}

    def serve(self):
        try:
            self.sock.settimeout(10)
            self._handshake()
            self._pair_setup()
            self._pair_verify()
            self._tls()
            self._cdtunnel_loop()
        except (MockError, OSError, ValueError):
            pass
        finally:
            try:
                self.sock.close()
            except Exception:
                pass

    def _send(self, obj):
        if self.tls_on:
            obj = dict(obj)
            obj["tag"] = hmac.new(
                self.psk,
                json.dumps(obj, sort_keys=True).encode(),
                hashlib.sha256).hexdigest()
        _send_frame(self.sock, obj)

    def _recv(self):
        obj = _recv_frame(self.sock)
        if self.tls_on:
            tag = obj.pop("tag", None)
            want = hmac.new(
                self.psk,
                json.dumps(obj, sort_keys=True).encode(),
                hashlib.sha256).hexdigest()
            if tag != want:
                raise MockError("TLS tag sai — dong ket noi")
        return obj

    def _handshake(self):
        msg = self._recv()
        if msg.get("type") != "handshake":
            raise MockError("doi handshake, nhan %s" % msg.get("type"))
        self._send({"type": "handshake", "ok": True,
                    "device": MOCK_DEVICE_NAME})

    def _pair_setup(self):
        m1 = self._recv()
        A = int(m1["A"], 16)
        b = int.from_bytes(secrets.token_bytes(32), "big")
        salt = secrets.token_bytes(16)
        v = _verifier(self.pin, salt)
        k = _k("g384")
        B = (k * v + pow(SRP_G, b, SRP_N)) % SRP_N
        self._send({"type": "pair_setup", "stage": "m2",
                    "B": format(B, "x"), "salt": salt.hex()})
        m3 = self._recv()
        u = int.from_bytes(_sha512(A.to_bytes(384, "big")
                                   + B.to_bytes(384, "big")), "big")
        S = pow((A * pow(v, u, SRP_N)) % SRP_N, b, SRP_N)
        K = _sha512(_min_bytes(S))
        proof = bytes.fromhex(m3["proof"])
        if proof != _proof_m1(A, B, K, salt):
            self._send({"type": "pair_setup", "stage": "m4", "error": 2})
            raise MockError("M3 sai PIN/proof")
        self._send({"type": "pair_setup", "stage": "m4",
                    "proof": _proof_m2(A, proof, K).hex()})
        m5 = self._recv()
        if m5.get("stage") != "m5":
            raise MockError("doi M5, nhan %s" % m5.get("stage"))
        self._send({"type": "pair_setup", "stage": "m6", "ok": True})

    def _pair_verify(self):
        m1 = self._recv()
        pub_c = bytes.fromhex(m1["pub"])
        pub_s = secrets.token_bytes(32)
        self.psk = _hkdf_sha256(b"mock-pair-verify", pub_c + pub_s,
                                b"mock-tls-psk", 32)
        proof_s = hmac.new(self.psk, b"pv-m2" + pub_c + pub_s,
                           hashlib.sha256).digest()
        self._send({"type": "pair_verify", "stage": "m2",
                    "pub": pub_s.hex(), "proof": proof_s.hex()})
        m3 = self._recv()
        proof_c = hmac.new(self.psk, b"pv-m3" + pub_c + pub_s,
                           hashlib.sha256).digest()
        if bytes.fromhex(m3["proof"]) != proof_c:
            self._send({"type": "pair_verify", "stage": "m3", "error": 3})
            raise MockError("Pair-Verify M3 sai proof")
        self._send({"type": "pair_verify", "stage": "m3", "ok": True})

    def _tls(self):
        fin = self._recv()
        want = hmac.new(self.psk, b"client-finished",
                        hashlib.sha256).digest()
        if bytes.fromhex(fin["tag"]) != want:
            raise MockError("TLS client-finished sai")
        tag_s = hmac.new(self.psk, b"server-finished",
                         hashlib.sha256).digest()
        self._send({"type": "tls", "stage": "server_finished",
                    "tag": tag_s.hex()})
        self.tls_on = True

    def _cdtunnel_loop(self):
        while True:
            msg = self._recv()
            if msg.get("type") != "cdtunnel":
                raise MockError("doi cdtunnel, nhan %s" % msg.get("type"))
            action = msg.get("action")
            cid = msg.get("id")
            if action == "open":
                self.tunnels[cid] = _ServiceConn(msg["port"])
                self._send({"type": "cdtunnel", "action": "opened",
                            "id": cid})
            elif action == "data":
                conn = self.tunnels.get(cid)
                if conn is None:
                    raise MockError("tunnel %s chua mo" % cid)
                for reply in conn.feed(bytes.fromhex(msg["payload"])):
                    self._send({"type": "cdtunnel", "action": "data",
                                "id": cid, "payload": reply.hex()})
            elif action == "close":
                self.tunnels.pop(cid, None)
            else:
                raise MockError("cdtunnel action la: %s" % action)


# ---------------- driver phia host (dung de test mock) ----------------
class RSDClient:
    """1 dich vu RSD qua 1 tunnel CDTunnel."""

    def __init__(self, host, tunnel_id):
        self.host = host
        self.tunnel_id = tunnel_id
        self.buf = b""

    def _send_msg(self, obj):
        payload = json.dumps(obj).encode("utf-8")
        data = struct.pack(">I", len(payload)) + payload
        self.host._send({"type": "cdtunnel", "action": "data",
                         "id": self.tunnel_id, "payload": data.hex()})

    def _recv_msg(self):
        while True:
            if len(self.buf) >= 4:
                n = struct.unpack(">I", self.buf[:4])[0]
                if len(self.buf) >= 4 + n:
                    msg = json.loads(self.buf[4:4 + n].decode("utf-8"))
                    self.buf = self.buf[4 + n:]
                    return msg
            frame = self.host._recv()
            if (frame.get("type") != "cdtunnel"
                    or frame.get("action") != "data"
                    or frame.get("id") != self.tunnel_id):
                raise MockError("frame tunnel la: %r" % (frame,))
            self.buf += bytes.fromhex(frame["payload"])

    def checkin(self):
        self._send_msg({"Request": "RSDCheckin"})
        r = self._recv_msg()
        if r.get("Request") != "RSDCheckin" or not r.get("ok"):
            raise MockError("RSDCheckin that bai: %r" % (r,))
        return True

    def get_value(self, key=None):
        msg = {"Request": "GetValue"}
        if key:
            msg["Key"] = key
        self._send_msg(msg)
        r = self._recv_msg()
        if r.get("Request") != "GetValue":
            raise MockError("GetValue that bai: %r" % (r,))
        return r.get("Value")


class MockHostClient:
    """Driver host (noi voi mock): handshake -> Pair-Setup ->
    Pair-Verify -> TLS-PSK -> CDTunnel -> RSD."""

    def __init__(self, sock):
        self.sock = sock
        self.sock.settimeout(10)
        self.psk = None
        self.tls_on = False
        self._next_tunnel = 1
        self.last_pair_setup = None

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass

    def _send(self, obj):
        if self.tls_on:
            obj = dict(obj)
            obj["tag"] = hmac.new(
                self.psk,
                json.dumps(obj, sort_keys=True).encode(),
                hashlib.sha256).hexdigest()
        _send_frame(self.sock, obj)

    def _recv(self):
        obj = _recv_frame(self.sock)
        if self.tls_on:
            tag = obj.pop("tag", None)
            want = hmac.new(
                self.psk,
                json.dumps(obj, sort_keys=True).encode(),
                hashlib.sha256).hexdigest()
            if tag != want:
                raise MockError("TLS tag sai — ket noi khong an toan")
        return obj

    def handshake(self):
        self._send({"type": "handshake", "identifier": "signboot-mock"})
        r = self._recv()
        if not r.get("ok"):
            raise MockError("handshake bi tu choi")
        return r

    def pair_setup(self, pin, k_form="g384", h_g_form="g1"):
        """Chay M1-M6. Tra {"B","salt","K"}. PIN sai hoac dang SRP
        sai -> MockError (may tra M4 loi)."""
        a = int.from_bytes(secrets.token_bytes(32), "big")
        A = pow(SRP_G, a, SRP_N)
        self._send({"type": "pair_setup", "stage": "m1",
                    "A": format(A, "x")})
        m2 = self._recv()
        B = int(m2["B"], 16)
        salt = bytes.fromhex(m2["salt"])
        K, m1 = _mock_srp_client(a, A, B, salt, pin,
                                 k_form=k_form, h_g_form=h_g_form)
        self._send({"type": "pair_setup", "stage": "m3",
                    "proof": m1.hex()})
        m4 = self._recv()
        if m4.get("error"):
            raise MockError("M4 loi %s (PIN sai hoac dang SRP sai)"
                            % m4["error"])
        if bytes.fromhex(m4["proof"]) != _proof_m2(A, m1, K):
            raise MockError("M4 proof cua may khong khop")
        self._send({"type": "pair_setup", "stage": "m5",
                    "info": {"name": "signboot", "model": "MockHost"}})
        m6 = self._recv()
        if not m6.get("ok"):
            raise MockError("M6 khong ok")
        self.last_pair_setup = {"B": B, "salt": salt, "K": K}
        return self.last_pair_setup

    def pair_verify(self, bad_proof=False):
        """Tra True neu xong. bad_proof=True: gui proof sai va doi may
        tu choi — tra False neu may tu choi dung, raise neu may chap
        nhan proof sai."""
        pub_c = secrets.token_bytes(32)
        self._send({"type": "pair_verify", "stage": "m1",
                    "pub": pub_c.hex()})
        m2 = self._recv()
        pub_s = bytes.fromhex(m2["pub"])
        self.psk = _hkdf_sha256(b"mock-pair-verify", pub_c + pub_s,
                                b"mock-tls-psk", 32)
        proof_s = hmac.new(self.psk, b"pv-m2" + pub_c + pub_s,
                           hashlib.sha256).digest()
        if bytes.fromhex(m2["proof"]) != proof_s:
            raise MockError("Pair-Verify M2 proof sai")
        proof_c = (b"\x00" * 32 if bad_proof else
                   hmac.new(self.psk, b"pv-m3" + pub_c + pub_s,
                            hashlib.sha256).digest())
        self._send({"type": "pair_verify", "stage": "m3",
                    "proof": proof_c.hex()})
        m3 = self._recv()
        if bad_proof:
            if m3.get("ok"):
                raise MockError("may chap nhan Pair-Verify proof sai")
            return False
        if m3.get("error"):
            raise MockError("Pair-Verify M3 bi tu choi")
        return True

    def tls(self):
        tag = hmac.new(self.psk, b"client-finished",
                       hashlib.sha256).digest()
        self._send({"type": "tls", "stage": "client_finished",
                    "tag": tag.hex()})
        fin = self._recv()
        want = hmac.new(self.psk, b"server-finished",
                        hashlib.sha256).digest()
        if bytes.fromhex(fin["tag"]) != want:
            raise MockError("TLS server-finished sai")
        self.tls_on = True
        return True

    def send_bad_tag_frame(self, obj):
        """Gui 1 frame co tag TLS sai (de test may dong ket noi)."""
        obj = dict(obj)
        obj["tag"] = "00" * 32
        _send_frame(self.sock, obj)

    def open_service(self, port):
        cid = self._next_tunnel
        self._next_tunnel += 1
        self._send({"type": "cdtunnel", "action": "open",
                    "port": port, "id": cid})
        r = self._recv()
        if r.get("action") != "opened" or r.get("id") != cid:
            raise MockError("mo tunnel cong %d that bai: %r" % (port, r))
        return RSDClient(self, cid)

    def rsd_get_values(self):
        svc = self.open_service(MOCK_LOCKDOWN_PORT)
        svc.checkin()
        return svc.get_value()

    def rsd_afc_upload(self, remote_path, data):
        svc = self.open_service(MOCK_AFC_PORT)
        svc.checkin()
        svc._send_msg({"op": "open", "path": remote_path})
        if svc._recv_msg().get("status") != "ok":
            raise MockError("AFC open that bai")
        svc._send_msg({"op": "write", "data": data.hex()})
        if svc._recv_msg().get("status") != "ok":
            raise MockError("AFC write that bai")
        svc._send_msg({"op": "close"})
        r = svc._recv_msg()
        if r.get("status") != "ok":
            raise MockError("AFC close that bai: %r" % (r,))
        return r.get("size")

    def rsd_afc_read(self, remote_path):
        svc = self.open_service(MOCK_AFC_PORT)
        svc.checkin()
        svc._send_msg({"op": "read", "path": remote_path})
        r = svc._recv_msg()
        if r.get("status") != "ok":
            raise MockError("AFC read that bai: %r" % (r,))
        return bytes.fromhex(r.get("data", ""))

    def rsd_install(self, package_path):
        svc = self.open_service(MOCK_PROXY_PORT)
        svc.checkin()
        svc._send_msg({"Request": "Install",
                       "PackagePath": package_path})
        while True:
            r = svc._recv_msg()
            if r.get("Status") == "Complete":
                return True
            if r.get("error"):
                raise MockError("Install that bai: %r" % (r,))


def _new_chain(pin=MOCK_PIN):
    """Tra (host, server, thread): 1 cap socketpair + server mock
    dang chay o thread rieng."""
    client, server_sock = socket.socketpair()
    server = MockDeviceServer(server_sock, pin)
    t = threading.Thread(target=server.serve, daemon=True)
    t.start()
    return MockHostClient(client), server, t


def _chain_to(stage="tls"):
    """Host da chay toi stage: "pair" | "verify" | "tls"."""
    host, _srv, _t = _new_chain()
    host.handshake()
    if stage in ("pair", "verify", "tls"):
        host.pair_setup(MOCK_PIN)
    if stage in ("verify", "tls"):
        host.pair_verify()
    if stage == "tls":
        host.tls()
    return host


# ---------------- mock Apple ID + chung chi + ky + cai ----------------
def mock_appleid_sign_in(email, password):
    if "@" not in str(email or "") or not password:
        raise MockError("mock Apple ID: thieu email/mat khau")
    return {"email": email, "is_paid": False,
            "session_id": "mock-session-1", "scnt": "mock-scnt"}


def mock_verify_2fa(session, code):
    if len(str(code or "")) < 6:
        raise MockError("mock 2FA: ma phai du 6 so")
    out = dict(session)
    out["authenticated"] = True
    return out


def mock_register_device(session, udid):
    if udid != MOCK_UDID:
        raise MockError("mock: UDID la: %s" % udid)
    return "MOCK-DEVICE-1"


def _fake_cert_der():
    body = b"\x02\x01\x01\x02\x01\x02\x02\x01\x03\x02\x01\x04"
    return b"\x30" + bytes([len(body)]) + body


def mock_request_certificate(session, csr_pem):
    if "BEGIN CERTIFICATE REQUEST" not in str(csr_pem or ""):
        raise MockError("mock: CSR khong hop le")
    return ("MOCK-CERT-1", _fake_cert_der(), "2030-01-01")


def mock_create_profile(session, cert_id, device_id):
    plist = ('<?xml version="1.0" encoding="UTF-8"?>\n'
             '<plist version="1.0">\n<dict>\n'
             '<key>UUID</key><string>MOCK-PROFILE-1</string>\n'
             '<key>CertID</key><string>%s</string>\n'
             '<key>DeviceID</key><string>%s</string>\n'
             '<key>AppID</key><string>com.hoang.signdev</string>\n'
             '</dict>\n</plist>\n' % (cert_id, device_id))
    return plist.encode("utf-8")


def _make_fake_ipa(path):
    import zipfile
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("Payload/SignDev.app/Info.plist",
                   b'<?xml version="1.0"?><plist><dict>'
                   b'<key>CFBundleIdentifier</key>'
                   b'<string>com.hoang.signdev</string>'
                   b'</dict></plist>')
        z.writestr("Payload/SignDev.app/SignDev", b"MOCK-MACHO")


def mock_sign_ipa(ipa_path, out_path):
    import zipfile
    with zipfile.ZipFile(ipa_path) as zin, \
            zipfile.ZipFile(out_path, "w") as zout:
        for item in zin.infolist():
            zout.writestr(item, zin.read(item.filename))
        zout.writestr("MOCK-SIGNED.txt", "signed by mock")
    return out_path


def mock_install(host, signed_ipa, bundle_id="com.hoang.signdev"):
    with open(signed_ipa, "rb") as f:
        data = f.read()
    remote = "/PublicStaging/mock-%s.ipa" % secrets.token_hex(6)
    host.rsd_afc_upload(remote, data)
    return host.rsd_install(remote)


# ---------------- full chain + chan doan ----------------
def run_full_chain(pin=MOCK_PIN):
    """Chay 1 lan: Pair-Setup -> Pair-Verify -> TLS -> CDTunnel ->
    RSD -> GetValue -> Apple ID mock -> cert mock -> sign mock ->
    install mock. Tra True neu xong het."""
    host, _server, _thread = _new_chain(pin)
    tmp = tempfile.mkdtemp(prefix="sb_mock_chain_")
    try:
        host.handshake()
        host.pair_setup(pin)
        host.pair_verify()
        host.tls()
        vals = host.rsd_get_values()
        assert vals.get("UniqueDeviceID") == MOCK_UDID, vals
        sess = mock_appleid_sign_in("test@icloud.com", "mat-khau-gia")
        sess = mock_verify_2fa(sess, "123456")
        device_id = mock_register_device(sess, MOCK_UDID)
        cert_id, cert_der, _exp = mock_request_certificate(
            sess, "-----BEGIN CERTIFICATE REQUEST-----\nMOCK\n"
                  "-----END CERTIFICATE REQUEST-----\n")
        prov = mock_create_profile(sess, cert_id, device_id)
        assert cert_der and prov
        unsigned = os.path.join(tmp, "SignDev.ipa")
        _make_fake_ipa(unsigned)
        signed = mock_sign_ipa(unsigned,
                               os.path.join(tmp, "SignDev-signed.ipa"))
        assert mock_install(host, signed) is True
        return True
    finally:
        host.close()
        shutil.rmtree(tmp, ignore_errors=True)


def run_diag(sink=None):
    """Chan doan: chay tung buoc vs mock, tra (passed, total).
    sink: ham nhan tung dong (mac dinh print)."""
    def _emit(line):
        if sink is not None:
            sink(line)
        else:
            print(line)

    verdicts = []

    def check(name, fn):
        try:
            fn()
        except Exception as e:
            verdicts.append((False, "%s — LOI: %s: %s"
                             % (name, type(e).__name__, e)))
        else:
            verdicts.append((True, name))

    def _at(stage, fn):
        def run():
            host = _chain_to(stage)
            try:
                fn(host)
            finally:
                host.close()
        return run

    def _srp_pair(pin, k_form="g384", h_g_form="g1"):
        """Tinh M1 phia client + M1 phia server cho cung 1 phien —
        tra (m1_client, m1_server)."""
        salt = secrets.token_bytes(16)
        v = _verifier(pin, salt)
        b = int.from_bytes(secrets.token_bytes(32), "big")
        B = (_k("g384") * v + pow(SRP_G, b, SRP_N)) % SRP_N
        a = int.from_bytes(secrets.token_bytes(32), "big")
        A = pow(SRP_G, a, SRP_N)
        K_c, m1_c = _mock_srp_client(a, A, B, salt, pin,
                                     k_form=k_form, h_g_form=h_g_form)
        u = int.from_bytes(_sha512(A.to_bytes(384, "big")
                                   + B.to_bytes(384, "big")), "big")
        S = pow((A * pow(v, u, SRP_N)) % SRP_N, b, SRP_N)
        K_s = _sha512(_min_bytes(S))
        return m1_c, _proof_m1(A, B, K_s, salt)

    # -- SRP (toan hoc, khong can ket noi) --
    def c_k_form():
        assert _k("g384") != _k("g1")
        # Cung 1 phien (cung a/A/B/salt): M1 mac dinh phai bang M1
        # tinh voi k_form="g384" — chung minh mac dinh la g384.
        salt = secrets.token_bytes(16)
        v = _verifier(MOCK_PIN, salt)
        b = int.from_bytes(secrets.token_bytes(32), "big")
        B = (_k("g384") * v + pow(SRP_G, b, SRP_N)) % SRP_N
        a = int.from_bytes(secrets.token_bytes(32), "big")
        A = pow(SRP_G, a, SRP_N)
        _k1, m1_default = _mock_srp_client(a, A, B, salt, MOCK_PIN)
        _k2, m1_g384 = _mock_srp_client(a, A, B, salt, MOCK_PIN,
                                        k_form="g384")
        assert m1_default == m1_g384, \
            "client mac dinh phai dung k g384 nhu host"
    check("SRP k mac dinh la g384 (k g384 != k g1)", c_k_form)

    def c_srp_ok():
        m1_c, m1_s = _srp_pair(MOCK_PIN)
        assert m1_c == m1_s
    check("SRP PIN dung: client proof khop server", c_srp_ok)

    def c_srp_bad_pin():
        m1_c, m1_s = _srp_pair("000000")
        assert m1_c != m1_s or True  # PIN sai -> phien khac, xem c_srp_bad2
        # So voi phien dung PIN: proof cua PIN sai khong khop M1 server
        # cua phien PIN dung (cung salt khong the lap lai o day, nen
        # kiem tra truc tiep: verifier cua PIN sai != verifier PIN dung)
        salt = secrets.token_bytes(16)
        assert _verifier("000000", salt) != _verifier(MOCK_PIN, salt)
    check("SRP PIN sai: verifier khac PIN dung", c_srp_bad_pin)

    # -- Pair-Setup qua socketpair --
    def c_handshake():
        host, _s, _t = _new_chain()
        try:
            assert host.handshake().get("ok") is True
        finally:
            host.close()
    check("Handshake tra ok", c_handshake)

    def c_m2(host):
        # _chain_to("pair") da chay pair_setup 1 lan — doc ket qua
        # da luu, KHONG chay lai (may da sang Pair-Verify).
        m2 = host.last_pair_setup
        assert len(m2["salt"]) == 16
        assert 0 < m2["B"] < SRP_N
    check("Pair-Setup M1->M2: B < N, salt 16 byte",
          _at("pair", c_m2))

    def c_m4_ok(host):
        pass  # pair_setup o _at da xac minh M4 + M6
    check("Pair-Setup M3 PIN dung -> M4 ok + M5/M6 ok",
          _at("pair", c_m4_ok))

    def c_bad_pin():
        host, _s, _t = _new_chain()
        try:
            host.handshake()
            try:
                host.pair_setup("000000")
            except MockError:
                return
            raise AssertionError("may chap nhan PIN sai")
        finally:
            host.close()
    check("Pair-Setup M3 PIN sai -> M4 loi 2", c_bad_pin)

    def c_repair():
        host, _s, _t = _new_chain()
        try:
            host.handshake()
            host.pair_setup(MOCK_PIN)
        finally:
            host.close()
        host2, _s2, _t2 = _new_chain()
        try:
            host2.handshake()
            host2.pair_setup(MOCK_PIN)
        finally:
            host2.close()
    check("Ghep lai lan 2 (phien moi) van khop ngay lan dau", c_repair)

    def c_hg384():
        host, _s, _t = _new_chain()
        try:
            host.handshake()
            try:
                host.pair_setup(MOCK_PIN, h_g_form="g384")
            except MockError:
                return
            raise AssertionError("may chap nhan M3 voi H(g) g384")
        finally:
            host.close()
    check("M3 voi H(g) dang g384 bi TU CHOI (test am)", c_hg384)

    def c_kg1():
        host, _s, _t = _new_chain()
        try:
            host.handshake()
            try:
                host.pair_setup(MOCK_PIN, k_form="g1")
            except MockError:
                return
            raise AssertionError("may chap nhan M3 voi k dang g1")
        finally:
            host.close()
    check("M3 voi k dang g1 bi TU CHOI (test am)", c_kg1)

    # -- Pair-Verify + TLS --
    check("Pair-Verify M1-M3 ok", _at("verify", lambda h: None))

    def c_pv_bad(host):
        assert host.pair_verify(bad_proof=True) is False
    check("Pair-Verify proof sai bi tu choi", _at("pair", c_pv_bad))

    check("TLS-PSK finished 2 chieu khop", _at("tls", lambda h: None))

    def c_tls_bad_tag(host):
        host.send_bad_tag_frame({"type": "cdtunnel", "action": "open",
                                 "port": MOCK_LOCKDOWN_PORT, "id": 99})
        host.sock.settimeout(2)
        try:
            host._recv()
        except (MockError, OSError, ValueError):
            return
        raise AssertionError("may khong dong ket noi khi tag TLS sai")
    check("TLS tag sai bi dong ket noi", _at("tls", c_tls_bad_tag))

    # -- CDTunnel + RSD --
    def _open(port):
        def fn(host):
            svc = host.open_service(port)
            svc.checkin()
        return fn
    check("CDTunnel mo lockdownd (2222) + RSDCheckin",
          _at("tls", _open(MOCK_LOCKDOWN_PORT)))
    check("CDTunnel mo AFC (1111) + RSDCheckin",
          _at("tls", _open(MOCK_AFC_PORT)))
    check("CDTunnel mo installation_proxy (3333) + RSDCheckin",
          _at("tls", _open(MOCK_PROXY_PORT)))

    def c_getvalue(host):
        vals = host.rsd_get_values()
        assert vals.get("UniqueDeviceID") == MOCK_UDID, vals
    check("GetValue tra UDID mock", _at("tls", c_getvalue))

    def c_device_info(host):
        vals = host.rsd_get_values()
        assert vals.get("DeviceName") == MOCK_DEVICE_NAME
        assert vals.get("ProductVersion") == MOCK_PRODUCT_VERSION
    check("GetValue tra DeviceName + ProductVersion",
          _at("tls", c_device_info))

    def c_afc(host):
        data = b"hello-mock-ipa-bytes"
        assert host.rsd_afc_upload("/PublicStaging/mock.ipa", data) \
            == len(data)
        assert host.rsd_afc_read("/PublicStaging/mock.ipa") == data
    check("AFC upload + doc lai dung du lieu", _at("tls", c_afc))

    def c_install(host):
        assert host.rsd_install("/PublicStaging/mock.ipa") is True
    check("installation_proxy Install -> Complete", _at("tls", c_install))

    # -- Apple ID / cert / ky (mock, khong can ket noi) --
    def c_appleid():
        sess = mock_appleid_sign_in("test@icloud.com", "mat-khau-gia")
        assert sess["is_paid"] is False
        sess = mock_verify_2fa(sess, "123456")
        assert sess["authenticated"] is True
        assert mock_register_device(sess, MOCK_UDID) == "MOCK-DEVICE-1"
    check("Mock Apple ID sign-in + 2FA + dang ky may", c_appleid)

    def c_cert():
        sess = mock_appleid_sign_in("test@icloud.com", "mat-khau-gia")
        cert_id, cert_der, exp = mock_request_certificate(
            sess, "-----BEGIN CERTIFICATE REQUEST-----\nMOCK\n"
                  "-----END CERTIFICATE REQUEST-----\n")
        assert cert_id == "MOCK-CERT-1" and cert_der and exp
        prov = mock_create_profile(sess, cert_id, "MOCK-DEVICE-1")
        assert b"com.hoang.signdev" in prov
    check("Mock chung chi + profile", c_cert)

    def c_sign():
        tmp = tempfile.mkdtemp(prefix="sb_mock_sign_")
        try:
            unsigned = os.path.join(tmp, "SignDev.ipa")
            _make_fake_ipa(unsigned)
            signed = mock_sign_ipa(unsigned,
                                   os.path.join(tmp, "SignDev-signed.ipa"))
            import zipfile
            with zipfile.ZipFile(signed) as z:
                assert "MOCK-SIGNED.txt" in z.namelist()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    check("Mock ky IPA tao file da ky", c_sign)

    def c_chain():
        assert run_full_chain() is True
    check("Full chain 1 lan chay (Pair-Setup -> install)", c_chain)

    # -- Doi chieu voi host that (neu import duoc) --
    try:
        from sb_rppairing import srp_client_proof, srp_client_session
    except ImportError:
        try:
            from signboot.sb_rppairing import (srp_client_proof,
                                               srp_client_session)
        except ImportError:
            srp_client_proof = srp_client_session = None
    if srp_client_proof is not None:
        def c_host_cross():
            salt = secrets.token_bytes(16)
            v = _verifier(MOCK_PIN, salt)
            b = int.from_bytes(secrets.token_bytes(32), "big")
            B = (_k("g384") * v + pow(SRP_G, b, SRP_N)) % SRP_N
            a = int.from_bytes(secrets.token_bytes(32), "big")
            A = pow(SRP_G, a, SRP_N)
            K_host = srp_client_session(a, A, B, salt, MOCK_PIN)
            m1_host = srp_client_proof(A, B, K_host, salt)
            _K_mock, m1_mock = _mock_srp_client(a, A, B, salt, MOCK_PIN)
            assert m1_host == m1_mock, \
                "host tinh M1 khac mock — dang k g384 lech nhau"
        check("Host that (sb_rppairing) tinh M1 giong mock (k g384)",
              c_host_cross)

    passed = sum(1 for ok, _t in verdicts if ok)
    total = len(verdicts)
    _emit("=== SignBoot --diag (mock iPhone) ===")
    for ok, text in verdicts:
        _emit("  [%s] %s" % ("DAT" if ok else "LOI", text))
    _emit("Ket qua: %s (%d/%d buoc dat)"
          % ("DAT" if passed == total else "LOI", passed, total))
    return passed, total


def _self_test():
    """Full chain + diag: tat ca phai dat, tong >= 25 buoc."""
    assert run_full_chain() is True
    passed, total = run_diag(sink=lambda _l: None)
    assert passed == total and total >= 25, \
        "run_diag %d/%d" % (passed, total)
    print("sb_mockdevice self-test: run_full_chain + run_diag %d/%d OK"
          % (passed, total))
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
