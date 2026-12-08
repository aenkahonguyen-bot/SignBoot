# sb_mockdevice.py — signboot v9.1: mock iPhone NGHIEM NGAT + che do chan doan.
#
# v9.8 (2026-12-07): them MockRPPairingServer — mock phia MAY cho phan
#   SAU Pair-Setup (Pair-Verify + createListener + TLS-PSK server +
#   CDTunnel server + RSD lockdownd chi tra QueryType) de test TRON
#   LUONG THAT cua host (sb_pairing.connect_lockdown) trong 1 lan chay,
#   khong can iPhone that; send_m5 co the ky theo 3 material (spec /
#   host_pub / legacy / bad) de test M5; test (15) tron luong, (16) M5.
# v11.4 (2026-12-08): MockRPPairingServer noi theo dung dang MAY THAT
#   (siboot): Pair-Verify qua event LONG trong message.plain, TLS-PSK
#   identity RONG, CDTunnel handshake tra dia chi IPv6 + cong RSD,
#   RSD (HTTP/2 + RemoteXPC) qua MockRSDServer, lockdownd/AFC/
#   InstallationProxy la dich vu RSD rieng (khong con lockdownd tran
#   62078); test (15) doi sang RSD API, test (23) tron chuoi day du.
# v9.0 (2026-12-07): mock doi theo dang BariStore (forRequestIdentifier=0
#   SO NGUYEN, KHONG correlationIdentifier) — tu choi dang echo v8.9;
#   them test (7): M1 cham 20 giay tren CUNG ket noi (mo phong nhap
#   passcode), host phai toi duoc M2.
#
# Muc dich: kiem tra host Pair-Setup theo DUNG hanh vi may that, thay vi
# mock de tinh cu (chi doi chieu server/client CUNG code — khong bao gio
# phat hien duoc loi nhom SRP sai, proof pad sai, handshake sai dang).
# Mock nay doc lap voi code host o moi cho quan trong:
#   - Gui handshake THAT (correlationIdentifier 6 ky tu, attemptPairVerify
#     False, originatedBy "host", seq 0) bang ham gui RIENG (khong dung
#     _send_envelope — ham do dong dau originatedBy "device" cho host).
#   - TU CHOI phan hoi handshake neu BAT KY truong nao khac dang BariStore
#     muc 6 (ghi ro truong nao), va CHI gui M1 sau khi phan hoi hop le.
#   - Kiem tra M2: State=2, salt 16 byte, B 384 byte DANG TOI THIEU.
#   - Tinh SRP phia client HOAN TOAN DOC LAP (_mock_srp_client trong
#     file nay, PIN doc tu noi user thay — web UI STATE.pin / pin.json
#     — de chung minh PIN hien == PIN dung SRP), proof M1 dang toi
#     thieu (BariStore muc 6 buoc 5). v9.6: KHONG dung srp_client_* cua
#     sb_rppairing nua — mock dung chung code voi host thi gia dinh
#     sai ve dang pad/toi thieu khong bao gio bi phat hien (dung bai
#     hoc nhom SRP 2048-bit o v8.7). Mock co the gui M3 theo tung bien
#     the (minimal/padded/min-u/min-u-pad) de test host thu du 8 bien
#     the.
#   - M4: chap nhan proof dang pad-A HOAC toi thieu-A, ghi lai dang nao
#     khop (BariStore khong ghi chu gi them ve M4 — cho mo, khong doan).
#   - M5: gui Info OPACK co BACK-REFERENCE (name tro ve model) nhu may
#     that khi name == model — de bat loi giai OPACK neu tai phat.
#   - Dong ket noi neu host cham tra handshake qua 5 giay (may that chi
#     cho vai giay roi dong truoc M1).
#
# run_diag(): chay RIENG handshake + M1 + M2 giua host that (_try_session)
# va mock, in tung buoc dat/loi — de lan toi may that loi thi so sanh voi
# lan chay local da biet dung nay. CLI: python3 signboot.py --diag.
# 100% code cua SignDev, chi dung tai lieu cong khai lam tai lieu tham khao.
import base64
import hashlib
import hmac
import json
import os
import plistlib
import secrets
import socket
import struct
import threading
import time

from sb_common import HOME, log, ok, warn
from sb_cdtunnel import (FLAG_ACK, FLAG_FIN, FLAG_PSH, FLAG_RST, FLAG_SYN,
                         IPPROTO_TCP, ipv6_build, ipv6_parse, tcp_build,
                         tcp_parse, _mss_option)
from sb_cryptolib import (chacha20_poly1305_decrypt,
                          chacha20_poly1305_encrypt,
                          ed25519_keypair_from_seed, ed25519_sign,
                          ed25519_verify)
from sb_opack import opack_decode
from sb_pairsetup import (MAGIC, _accessory_x, _pad_nonce,
                          _recv_envelope, _setup_cipher_key)
from sb_rppairing import (SRP_G, SRP_N, _derive_main_ciphers, _min_bytes,
                          hkdf_sha512, tlv_decode, tlv_encode,
                          x25519_keypair, x25519_scalarmult,
                          TLV_ENCRYPTED_DATA, TLV_ERROR, TLV_IDENTIFIER,
                          TLV_INFO, TLV_METHOD, TLV_PROOF, TLV_PUBLIC_KEY,
                          TLV_SALT, TLV_SIGNATURE, TLV_STATE)
from sb_tlspsk import (TLSRecordLayer, _finished_verify_data,
                       _hs_msg, derive_psk_keys, _HS_CLIENT_HELLO,
                       _HS_CLIENT_KEY_EXCHANGE, _HS_FINISHED,
                       _HS_SERVER_HELLO, _HS_SERVER_HELLO_DONE,
                       _RT_CHANGE_CIPHER_SPEC, _RT_HANDSHAKE,
                       PSK_SUITE, TLS_VERSION)

HANDSHAKE_DEADLINE = 5.0
MOCK_DEVICE_IDENT = "MOCK-DEVICE-1"
MOCK_MODEL = "iPhone18,2"

# v11.4 — cong dich vu RSD cua mock (may that dung cong ngau nhien,
# mock dung cong co dinh de test de doc): RSD 54232, lockdownd 2222,
# AFC 1111, InstallationProxy 3333.
MOCK_RSD_PORT = 54232
MOCK_LOCKDOWN_PORT = 2222
MOCK_AFC_PORT = 1111
MOCK_PROXY_PORT = 3333
MOCK_UDID = "MOCK-UDID-00000000000000000000000000000000"
MOCK_SERVICES = {
    "com.apple.afc.shim.remote": MOCK_AFC_PORT,
    "com.apple.mobile.lockdown.remote.trusted": MOCK_LOCKDOWN_PORT,
    "com.apple.mobile.lockdown.remote.untrusted": MOCK_LOCKDOWN_PORT,
    "com.apple.mobile.installation_proxy.shim.remote": MOCK_PROXY_PORT,
}
MOCK_PROPERTIES = {
    "UniqueDeviceID": MOCK_UDID,
    "DeviceName": "Mock iPhone",
    "ProductVersion": "27.0",
    "ProductType": "iPhone18,2",
}


class _TunnelClosed(Exception):
    """Duong ham CDTunnel chet giua chung (host dong phien / RST) —
    ket thuc binh thuong, KHONG phai loi cua mock."""


class _TunnelStream:
    """Luong byte 2 chieu cho 1 ket noi TCP ao trong CDTunnel (mock):
    feed() dua byte vao tu phia mang, recv(n) doc nhu socket,
    sendall(data) goi ham gui cua mux. Dung cho ca MockRSDServer
    va cac dich vu RSD."""

    def __init__(self, send_fn):
        self._send_fn = send_fn
        self._buf = bytearray()
        self._cond = threading.Condition()
        self._eof = False

    def feed(self, data):
        with self._cond:
            self._buf += data
            self._cond.notify_all()

    def sendall(self, data):
        self._send_fn(bytes(data))

    def send(self, data):
        self.sendall(data)
        return len(data)

    def recv(self, n, timeout=None):
        with self._cond:
            deadline = None if timeout is None else time.time() + timeout
            while not self._buf and not self._eof:
                if deadline is None:
                    self._cond.wait(10)
                else:
                    left = deadline - time.time()
                    if left <= 0:
                        raise TimeoutError("mock tunnel stream: het %.1fs" % timeout)
                    self._cond.wait(min(left, 10))
            if not self._buf:
                return b""
            out = bytes(self._buf[:n])
            del self._buf[:n]
            return out

    def close(self):
        with self._cond:
            self._eof = True
            self._cond.notify_all()


class _SocketStream:
    """Adapter socket thuong -> giao dien _TunnelStream (de
    MockRSDServer dung duoc tren socketpair trong self-test cua
    sb_rsd, khong can CDTunnel)."""

    def __init__(self, sock):
        self._sock = sock

    def sendall(self, data):
        return self._sock.sendall(data)

    def send(self, data):
        return self._sock.send(data)

    def recv(self, n, timeout=None):
        if timeout is not None:
            self._sock.settimeout(timeout)
        return self._sock.recv(n)

    def close(self):
        try:
            self._sock.close()
        except Exception:
            pass


class MockRSDServer:
    """Mock RSD toi thieu: HTTP/2 + RemoteXPC handshake tren 1 stream
    (socket thuong hoac _TunnelStream). Doc preface + SETTINGS +
    handshake dict cua host, tra ban dich vu + Properties. Dung trong
    self-test cua sb_rsd (qua socketpair) va trong MockRPPairingServer
    (qua CDTunnel). Chi dung trong test — khong phai code chay that."""

    def __init__(self, stream, services, properties):
        if hasattr(stream, "sendall") and hasattr(stream, "recv"):
            self.stream = stream
        else:
            self.stream = _SocketStream(stream)
        self.services = dict(services)
        self.properties = dict(properties)
        self.error = None
        self._buf = bytearray()

    def _read_exact(self, n):
        while len(self._buf) < n:
            chunk = self.stream.recv(n - len(self._buf))
            if not chunk:
                raise SignBootError("mock RSD: dong ket noi khi doc %d byte" % n)
            self._buf += chunk
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _read_frame(self):
        hdr = self._read_exact(9)
        n = int.from_bytes(hdr[:3], "big")
        kind, flags = hdr[3], hdr[4]
        sid = struct.unpack_from(">I", hdr, 5)[0] & 0x7FFFFFFF
        payload = self._read_exact(n) if n else b""
        return kind, flags, sid, payload

    def _frame(self, kind, flags, sid, payload=b""):
        self.stream.sendall(struct.pack(">I", len(payload))[1:]
                            + bytes((kind, flags))
                            + struct.pack(">I", sid) + payload)

    def serve_once(self):
        try:
            self._serve()
        except Exception as e:
            self.error = e

    def _serve(self):
        from sb_rsd import _xpc_decode_payload, _xpc_encode_payload, _wrapper
        preface = self._read_exact(24)
        assert preface == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", preface
        root_buf = bytearray()
        handshake = None
        while handshake is None:
            kind, flags, sid, payload = self._read_frame()
            if kind == 4 and not flags & 1:  # SETTINGS: tra ACK
                self._frame(4, 1, 0)
            elif kind == 0 and payload:  # DATA
                if sid == 1:
                    root_buf += payload
                while len(root_buf) >= 24:
                    size = struct.unpack_from("<Q", root_buf, 8)[0]
                    if len(root_buf) < 24 + size:
                        break
                    body = bytes(root_buf[24:24 + size])
                    del root_buf[:24 + size]
                    if size:
                        v = _xpc_decode_payload(body)
                        if isinstance(v, dict) and v.get("MessageType") == "Handshake":
                            handshake = v
            # HEADERS / WINDOW_UPDATE / PING: bo qua (khong can tra).
        reply = {"MessageType": "Handshake", "MessagingProtocolVersion": 7,
                 "Services": {k: {"Port": v} for k, v in self.services.items()},
                 "Properties": self.properties}
        self._frame(4, 0, 0, struct.pack(">HIHI", 3, 100, 4, 1048576))
        self._frame(1, 4, 1)
        self._frame(0, 0, 1, _wrapper(0x101, reply))


def _rsd_checkin_exchange(stream):
    """Moi dich vu RSD bat dau bang RSDCheckin (BE32 plist): doc
    request cua host, tra 2 phan hoi Request=RSDCheckin roi
    Request=StartService. Tra ham doc tin BE32 tiep theo (de dich vu
    dung lai sau khi checkin xong)."""
    buf = bytearray()

    def _read_msg():
        while len(buf) < 4:
            chunk = stream.recv(4096)
            if not chunk:
                raise SignBootError("mock RSD service: dong ket noi")
            buf.extend(chunk)
        n = struct.unpack(">I", bytes(buf[:4]))[0]
        while len(buf) < 4 + n:
            chunk = stream.recv(4096)
            if not chunk:
                raise SignBootError("mock RSD service: dong ket noi giua tin")
            buf.extend(chunk)
        msg = plistlib.loads(bytes(buf[4:4 + n]))
        del buf[:4 + n]
        return msg

    def _send_msg(d):
        body = plistlib.dumps(d, fmt=plistlib.FMT_XML)
        stream.sendall(struct.pack(">I", len(body)) + body)

    req = _read_msg()
    assert req.get("Request") == "RSDCheckin", req
    _send_msg({"Request": "RSDCheckin"})
    _send_msg({"Request": "StartService"})
    return _read_msg, _send_msg


def _mock_lockdown_service(stream):
    """Mock lockdownd qua RSD: RSDCheckin -> 2 phan hoi, GetValue ->
    tra Value (ten may, iOS, UDID). Noi dang plist BE32 + XML."""
    _read_msg, _send_msg = _rsd_checkin_exchange(stream)
    while True:
        try:
            req = _read_msg()
        except Exception:
            return
        if req.get("Request") == "GetValue":
            _send_msg({"Request": "GetValue", "Value": dict(MOCK_PROPERTIES)})
        else:
            _send_msg({"Request": req.get("Request"), "Result": "Success"})


def _mock_afc_service(stream, server):
    """Mock AFC (40-byte header, mode-truoc, FileClose 0x14): nhan
    MakeDir/FileOpen/Write/FileClose/Remove, ghi so byte nhan duoc
    vao server.afc_received de test kiem tra."""
    from sb_installer import (AFC_HEADER_SIZE, AFC_MAGIC,
                              AFC_OP_DATA, AFC_OP_FILE_CLOSE,
                              AFC_OP_FILE_OPEN, AFC_OP_FILE_OPEN_RESULT,
                              AFC_OP_MAKE_DIR, AFC_OP_READ,
                              AFC_OP_REMOVE, AFC_OP_STATUS,
                              AFC_OP_WRITE)
    server.afc_received.setdefault("bytes", 0)
    server.afc_received.setdefault("path", "")
    server.afc_received.setdefault("ops", [])
    # Dich vu RSD nao cung bat dau bang RSDCheckin truoc khi noi
    # dang dich vu (AFC) — host gui RSDCheckin len stream nay truoc.
    _rsd_checkin_exchange(stream)

    def _read_exact(n):
        buf = bytearray()
        while len(buf) < n:
            chunk = stream.recv(n - len(buf))
            if not chunk:
                raise SignBootError("mock AFC: dong ket noi")
            buf.extend(chunk)
        return bytes(buf)

    def _reply(rop, payload=b"", num=0):
        total = AFC_HEADER_SIZE + len(payload)
        stream.sendall(AFC_MAGIC + struct.pack("<QQQQ", total, total, num, rop)
                       + payload)

    handle = 7
    while True:
        try:
            hdr = _read_exact(AFC_HEADER_SIZE)
        except Exception:
            return
        if hdr[:8] != AFC_MAGIC:
            return
        entire, _this, num, op = struct.unpack_from("<QQQQ", hdr, 8)
        body = _read_exact(entire - AFC_HEADER_SIZE) if entire > AFC_HEADER_SIZE else b""
        server.afc_received["ops"].append(op)
        if op == AFC_OP_MAKE_DIR:
            _reply(AFC_OP_STATUS, struct.pack("<Q", 0), num)
        elif op == AFC_OP_REMOVE:
            _reply(AFC_OP_STATUS, struct.pack("<Q", 0), num)
        elif op == AFC_OP_FILE_OPEN:
            # body = mode(u64) + duong dan — kiem tra mode o dau.
            mode = struct.unpack_from("<Q", body, 0)[0] if len(body) >= 8 else -1
            assert mode in (2, 3), "mock AFC: FileOpen mode phai o dau (nhan %d)" % mode
            server.afc_received["path"] = body[8:].split(b"\x00")[0].decode("utf-8", "replace")
            _reply(AFC_OP_FILE_OPEN_RESULT, struct.pack("<Q", handle), num)
        elif op == AFC_OP_WRITE:
            server.afc_received["bytes"] += len(body) - 8
            _reply(AFC_OP_STATUS, struct.pack("<Q", 0), num)
        elif op == AFC_OP_FILE_CLOSE:
            assert op == 0x14, "mock AFC: FileClose phai la 0x14"
            _reply(AFC_OP_STATUS, struct.pack("<Q", 0), num)
        elif op == AFC_OP_READ:
            _reply(AFC_OP_DATA, b"", num)
        else:
            _reply(AFC_OP_STATUS, struct.pack("<Q", 0), num)


def _mock_proxy_service(stream, server):
    """Mock InstallationProxy: nhan Install, tra Status Complete."""
    server.proxy_received = {}
    _read_msg, _send_msg = _rsd_checkin_exchange(stream)

    while True:
        try:
            req = _read_msg()
        except Exception:
            return
        if req.get("Command") == "Install":
            server.proxy_received = {
                "Command": "Install",
                "PackagePath": req.get("PackagePath"),
                "PackageType": (req.get("ClientOptions") or {}).get("PackageType"),
            }
            _send_msg({"Status": "Complete"})
        else:
            _send_msg({"Status": "Complete"})


def default_pin_reader():
    """Doc PIN o NOI USER THAY (khong doc ctx cua host): web UI STATE.pin
    truoc, pin.json sau. Tra None neu chua co."""
    try:
        from sb_webui import STATE
        pin = getattr(STATE, "pin", None)
        if pin:
            return str(pin)
    except Exception:
        pass
    try:
        with open(HOME + "/pin.json", encoding="utf-8") as f:
            pin = json.load(f).get("pin")
            return str(pin) if pin else None
    except Exception:
        return None


def _mock_srp_client(a, A, B, salt, pin, variant="minimal",
                     username="Pair-Setup", k_g_form="g384", h_g_form="g1"):
    """SRP phia client HOAN TOAN DOC LAP (v9.6) — tinh x/u/S/K/M bang
    code RIENG trong file nay, KHONG dung srp_client_* cua sb_rppairing
    (chi dung hang so giao thuc SRP_N/SRP_G — giong nhu 2 ban cai dat
    doc lap cung doc 1 spec). Neu ca host lan mock dung chung 1 ham thi
    gia dinh sai ve dang pad/toi thieu khong bao gio bi phat hien.
    v11.0 — MAC DINH LA DANG DUY NHAT (siboot-single): variant
    "minimal" + k_g_form "g384" + h_g_form "g1" + username
    "Pair-Setup" — dung dang may that dung. Cac tham so van giu de
    test AM (mock co y dung dang sai thi host PHAI tu choi).
    variant — dang ma hoa u/K/M:
      "minimal": u = H(A pad384 || B pad384), K = SHA512(S toi thieu),
                 M dung A/B toi thieu (dang cu, BariStore muc 6 buoc 5)
      "padded":  u = H(A pad384 || B pad384), K = SHA512(S pad 384),
                 M dung A/B pad 384 (dang HAP-spec)
      "min-u":   u = H(A toi thieu || B toi thieu), K = SHA512(S toi
                 thieu), M dung A/B toi thieu
      "min-u-pad": u = H(A toi thieu || B toi thieu), K = SHA512(S pad
                 384), M dung A/B pad 384
    username — dinh danh SRP may dung tinh x va H(I) trong M.
    k_g_form — dang byte cua g trong k = H(N||g) ("g1" = 1 byte,
    "g384" = pad 384). h_g_form — dang byte cua g trong H(g) cua M.
    TACH RIENG 2 dang g vi k anh huong S (qua B da nhan) con H(g) chi
    anh huong M: mock co the dung H(g) dang g384 trong khi k van g1
    (test host thu bien the "+g384" o M3), hoac k dang g384 (test host
    doi to hop SRP qua cac lan Pair). Tra (session_key, proof_M). PIN
    dang chuoi 6 so ASCII (strip khoang trang 2 dau, GIU so 0 o dau)."""
    pin = str(pin).strip()
    _g_k = SRP_G.to_bytes(384, "big") if k_g_form == "g384" \
        else SRP_G.to_bytes(1, "big")
    _k = int.from_bytes(hashlib.sha512(
        SRP_N.to_bytes(384, "big") + _g_k).digest(),
        "big")
    _inner = hashlib.sha512(username.encode() + b":" + pin.encode()).digest()
    _x = int.from_bytes(hashlib.sha512(salt + _inner).digest(), "big")
    if variant == "min-u" or variant == "min-u-pad":
        _u = int.from_bytes(hashlib.sha512(
            _min_bytes(A) + _min_bytes(B)).digest(), "big")
    else:
        _u = int.from_bytes(hashlib.sha512(
            A.to_bytes(384, "big") + B.to_bytes(384, "big")).digest(), "big")
    _S = pow((B - _k * pow(SRP_G, _x, SRP_N)) % SRP_N, a + _u * _x, SRP_N)
    if variant == "padded" or variant == "min-u-pad":
        _K = hashlib.sha512(_S.to_bytes(384, "big")).digest()
        _A_b, _B_b = A.to_bytes(384, "big"), B.to_bytes(384, "big")
    else:
        _K = hashlib.sha512(_min_bytes(_S)).digest()
        _A_b, _B_b = _min_bytes(A), _min_bytes(B)
    _h_n = hashlib.sha512(SRP_N.to_bytes(384, "big")).digest()
    _g_h = SRP_G.to_bytes(384, "big") if h_g_form == "g384" \
        else SRP_G.to_bytes(1, "big")
    _h_g = hashlib.sha512(_g_h).digest()
    _h_xor = bytes(x ^ y for x, y in zip(_h_n, _h_g))
    _h_u = hashlib.sha512(username.encode()).digest()
    _M = hashlib.sha512(_h_xor + _h_u + salt + _A_b + _B_b + _K).digest()
    return _K, _M


def _mock_m5_info_opack(alt_irk):
    """Blob Info M5 dang may that gui khi name == model: name la con tro
    0xA3 tro ve "iPhone18,2" (da giai o vi tri 3). Bang index: 0 altIRK,
    1 bytes(16), 2 model, 3 "iPhone18,2", 4 name."""
    return (b"\xe5" + b"\x46altIRK" + b"\x80" + bytes(alt_irk)
            + b"\x45model" + b"\x4a" + MOCK_MODEL.encode()
            + b"\x44name" + b"\xa3"
            + b"\x49accountID" + b"\x4cMOCK-ACCOUNT"
            + b"\x52remotepairing_udid" + b"\x4eMOCK-UDID-1234")


class StrictMockDevice:
    """Mock iPhone nghiem ngat, chay tren 1 socket da noi toi host."""

    def __init__(self, conn, expected_identifier, expected_alt_irk,
                 pin_reader=None, host_name="SignBoot", host_model="Mac17,7",
                 handshake_deadline=HANDSHAKE_DEADLINE, msg_timeout=30.0):
        self.conn = conn
        self.expected_identifier = expected_identifier
        self.expected_alt_irk = expected_alt_irk
        self.pin_reader = pin_reader or default_pin_reader
        self.host_name = host_name
        self.host_model = host_model
        self.handshake_deadline = handshake_deadline
        self.msg_timeout = msg_timeout
        self.verdicts = []  # [(dat, dong)]
        self.m1_sent = False
        self.m4_form = None  # "padded" | "minimal"
        self._seq = 0
        self._corr = "".join(secrets.choice(
            "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789")
            for _ in range(6))
        self.salt = self.B = self.A = self.a = self.sess = None
        self.dev_seed = None  # v9.8: khoa lau dai cua may (Ed25519), dat o send_m5
        self.dev_pub = None   # v9.8: khoa cong khai lau dai cua may, dung cho Pair-Verify sau

    def _v(self, passed, text):
        self.verdicts.append((bool(passed), text))
        (ok if passed else warn)("Mock: [%s] %s"
                                 % ("DAT" if passed else "LOI", text))
        return passed

    def _send_device_frame(self, obj):
        """Gui frame DANG MAY (originatedBy "host", seq rieng dem tu 0).
        KHONG dung _send_envelope — ham do dong dau host ("device")."""
        obj = dict(obj)
        obj["originatedBy"] = "host"
        obj["sequenceNumber"] = self._seq
        self._seq += 1
        data = json.dumps(obj, separators=(",", ":")).encode()
        self.conn.sendall(MAGIC + struct.pack(">H", len(data)) + data)

    def _send_device_tlv(self, tlv_bytes):
        # v9.3 — GUI DUNG KHUNG MAY THAT GUI (IMG_6122, chay v9.2,
        # 19:09:39): M1/M3/M5 cua iPhone that KHONG phai event o muc goc
        # {"event":...} nhu mock cu tu che, ma la event LONG trong tin
        # plain: {"message":{"plain":{"_0":{"event":{"_0":
        # {"pairingData":{"_0":{"kind":"setupManualPairing",
        # "startNewSession":true,"sendingHost":"iPhone cua Hoang Da",
        # "data":"<b64>"}}}}}}}}. Mock chi la cong cu test — phai gui
        # dung khung that de --diag kiem tra dung cai may that gui, neu
        # khong thi diag DAT ma may that van ket (dung bai hoc v9.2).
        self._send_device_frame({"message": {"plain": {"_0": {"event": {
            "_0": {"pairingData": {"_0": {
                "data": base64.b64encode(tlv_bytes).decode(),
                "startNewSession": True,
                "kind": "setupManualPairing",
                "sendingHost": "iPhone cua Hoang Da"}}}}}}}})

    # ---------- Handshake ----------
    def send_handshake(self):
        self._send_device_frame({"message": {"plain": {"_0": {
            "request": {"_0": {"handshake": {"_0": {
                "correlationIdentifier": {"value": self._corr},
                "hostOptions": {"attemptPairVerify": False},
                "wireProtocolVersion": 26}}}}}}}})
        log("Mock: da gui handshake (correlationIdentifier=%r, "
            "attemptPairVerify=false)" % self._corr)

    def recv_validate_handshake(self):
        """Nhan phan hoi handshake, kiem tra TUNG TRUONG theo dang
        BariStore muc 6. Tra True neu hop le (moi gui M1), False neu
        co truong nao sai (ghi ro truong do, khong gui M1)."""
        self.conn.settimeout(self.handshake_deadline)
        try:
            env = _recv_envelope(self.conn, self.handshake_deadline)
        except Exception as e:
            self._v(False, "handshake: host cham tra qua %.0f giay "
                     "(may that dong truoc M1): %s"
                     % (self.handshake_deadline, e))
            return False
        finally:
            try:
                self.conn.settimeout(self.msg_timeout)
            except Exception:
                pass
        all_ok = True

        def _chk(cond, text):
            nonlocal all_ok
            if not self._v(cond, text):
                all_ok = False

        _chk(env.get("originatedBy") == "device",
             "handshake: originatedBy == 'device' (nhan %r)"
             % env.get("originatedBy"))
        _chk(env.get("sequenceNumber") == 0,
             "handshake: sequenceNumber == 0 (nhan %r)"
             % env.get("sequenceNumber"))
        try:
            resp = env["message"]["plain"]["_0"]["response"]
        except Exception:
            self._v(False, "handshake: khong co message.plain._0.response")
            return False
        _chk(set(resp.keys()) == {"forRequestIdentifier", "_1"},
             "handshake: response co 2 khoa forRequestIdentifier/_1 "
             "(KHONG correlationIdentifier — dang BariStore, nhan %s)"
             % sorted(resp.keys()))
        _chk(type(resp.get("forRequestIdentifier")) is int
             and resp.get("forRequestIdentifier") == 0,
             "handshake: forRequestIdentifier == 0 (SO NGUYEN, nhan %r)"
             % resp.get("forRequestIdentifier"))
        # v9.0 — quay ve DANG BARISTORE (nhu v8.6): forRequestIdentifier=0
        # SO NGUYEN + KHONG correlationIdentifier. Day la dang DUY NHAT
        # co bang chung ghep noi that (12 lan, BariStore). To hop v8.9
        # (0 + echo correlationIdentifier) la phong doan chua bao gio
        # duoc chung minh tren may that, va lan chay v8.9 cung that bai
        # — mock tu choi dang echo nay.
        _chk("correlationIdentifier" not in resp,
             "handshake: KHONG co correlationIdentifier (nhan %r)"
             % resp.get("correlationIdentifier"))
        try:
            hs0 = resp["_1"]["handshake"]["_0"]
        except Exception:
            self._v(False, "handshake: khong co _1.handshake._0")
            return False
        _chk(hs0.get("wireProtocolVersion") == 26,
             "handshake: wireProtocolVersion == 26 (nhan %r)"
             % hs0.get("wireProtocolVersion"))
        _chk(hs0.get("minimumSupportedWireProtocolVersion") == 8,
             "handshake: minimumSupportedWireProtocolVersion == 8 "
             "(nhan %r)" % hs0.get("minimumSupportedWireProtocolVersion"))
        opts = hs0.get("deviceOptions") or {}
        _chk(set(opts.keys()) == {"allowsPairSetup", "allowsPinlessPairing",
                                  "allowsIncomingTunnelConnections",
                                  "allowsUpgradeOfLockdownPairings",
                                  "allowsSharingSensitiveInfo"},
             "handshake: deviceOptions du 5 khoa (nhan %s)"
             % sorted(opts.keys()))
        _chk(opts.get("allowsPairSetup") is True
             and opts.get("allowsPinlessPairing") is False
             and opts.get("allowsIncomingTunnelConnections") is False
             and opts.get("allowsUpgradeOfLockdownPairings") is False
             and opts.get("allowsSharingSensitiveInfo") is False,
             "handshake: deviceOptions = PairSetup true, 4 cai con lai false "
             "(nhan %s)" % opts)
        pi = hs0.get("peerDeviceInfo") or {}
        _chk(set(pi.keys()) == {"udid", "deviceKVSIncludesSensitiveInfo",
                                "identifier", "name", "model"},
             "handshake: peerDeviceInfo du 5 khoa (nhan %s)"
             % sorted(pi.keys()))
        _chk(pi.get("udid") == "",
             "handshake: peerDeviceInfo.udid == '' (nhan %r)"
             % pi.get("udid"))
        _chk(pi.get("deviceKVSIncludesSensitiveInfo") is False,
             "handshake: deviceKVSIncludesSensitiveInfo == false")
        _chk(pi.get("identifier") == self.expected_identifier,
             "handshake: identifier KHOP voi mDNS (%r)"
             % pi.get("identifier"))
        _chk(pi.get("name") == self.host_name,
             "handshake: name == %r (nhan %r)"
             % (self.host_name, pi.get("name")))
        _chk(pi.get("model") == self.host_model,
             "handshake: model == %r (nhan %r)"
             % (self.host_model, pi.get("model")))
        return all_ok

    # ---------- M1 / M2 ----------
    def send_m1(self):
        self._send_device_tlv(tlv_encode(
            [(TLV_METHOD, b"\x00"), (TLV_STATE, b"\x01")]))
        self.m1_sent = True
        log("Mock: da gui M1 (Method=0, State=1)")

    def recv_validate_m2(self):
        """Nhan M2, kiem tra dang event + TLV. Tra (salt, B) neu dat,
        None neu sai (khong gui M3)."""
        try:
            env = _recv_envelope(self.conn, self.msg_timeout)
        except Exception as e:
            self._v(False, "M2: khong nhan duoc M2: %s" % e)
            return None
        all_ok = True

        def _chk(cond, text):
            nonlocal all_ok
            if not self._v(cond, text):
                all_ok = False

        _chk(env.get("originatedBy") == "device",
             "M2: originatedBy == 'device' (nhan %r)"
             % env.get("originatedBy"))
        _chk(env.get("sequenceNumber") == 1,
             "M2: sequenceNumber == 1 (nhan %r)"
             % env.get("sequenceNumber"))
        # v9.4: M2 PHAI long trong message.plain._0.event — dung khung
        # may that gui M1 (IMG_6122). Dang {"event": ...} o muc goc
        # (v9.3) bi may that bo qua nen khong hien o nhap PIN — mock
        # tu choi dang do de test bat duoc loi nay.
        _chk("event" not in env,
             "M2: KHONG phai event o muc goc (phai long trong "
             "message.plain._0.event, nhan khoa muc goc: %s)"
             % sorted(env.keys()))
        try:
            pd = env["message"]["plain"]["_0"]["event"]["_0"]["pairingData"]
            inner = pd.get("_0", pd) if isinstance(pd, dict) else pd
            _chk(isinstance(inner, dict)
                 and inner.get("kind") == "setupManualPairing",
                 "M2: pairingData kind == setupManualPairing")
            _chk(inner.get("startNewSession") is False,
                 "M2: pairingData startNewSession == false")
            m2 = tlv_decode(base64.b64decode(inner["data"]))
        except Exception as e:
            self._v(False, "M2: khong doc duoc pairingData/TLV: %s" % e)
            return None
        _chk(m2.get(TLV_STATE) == b"\x02",
             "M2: TLV State == 2 (nhan %r)"
             % (m2.get(TLV_STATE) or b"").hex())
        _chk(len(m2.get(TLV_SALT, b"")) == 16,
             "M2: salt 16 byte (nhan %d byte)"
             % len(m2.get(TLV_SALT, b"")))
        b_raw = m2.get(TLV_PUBLIC_KEY, b"")
        _chk(len(b_raw) == 384,
             "M2: B 384 byte tren day (nhan %d byte)" % len(b_raw))
        B = int.from_bytes(b_raw, "big") if b_raw else 0
        _chk(B.bit_length() > 8 * 383,
             "M2: B day 384 byte DANG TOI THIEU (bit_length=%d)"
             % B.bit_length())
        if not all_ok:
            return None
        self.salt = m2[TLV_SALT]
        self.B = B
        return self.salt, self.B

    # ---------- M3 / M4 ----------
    def send_m3(self, pin, variant="minimal", username="Pair-Setup",
                k_g_form="g384", h_g_form="g1", force_short_a=False):
        """Tinh SRP client HOAN TOAN DOC LAP (_mock_srp_client, v9.6)
        voi PIN doc tu noi user thay, gui M3. variant: dang ma hoa
        u/K/M ("minimal" mac dinh — dang duy nhat; "padded"/"min-u"/
        "min-u-pad" de test AM host tu choi dang sai). A/a tao inline
        (a 32 byte ngau nhien, thu lai toi khi A day 384 byte dang toi
        thieu — khong dung srp_client_start nua). username/k_g_form/
        h_g_form (v9.7): dinh danh SRP + dang g trong k / trong H(g)
        — v11.0 mac dinh la dang duy nhat (k=g384, H(g) 1 byte).
        force_short_a (v11.0): ep A co byte 0 o dau (A toi thieu
        < 384 byte) — bat buoc cho test AM "padded"/"min-u": neu A
        day 384 byte thi A toi thieu == A pad 384 nen 2 dang do TRUNG
        HOAN TOAN voi dang duy nhat va host DUNG nhan (test am sai).
        Chi A ngan moi lam dang sai that su khac dang dung."""
        while True:
            self.a = int.from_bytes(secrets.token_bytes(32), "big")
            if self.a < 2:
                continue
            self.A = pow(SRP_G, self.a, SRP_N)
            if force_short_a:
                if self.A.bit_length() <= 8 * 383:
                    break
            elif self.A.bit_length() > 8 * 383:
                break
        self.sess, self.proof = _mock_srp_client(
            self.a, self.A, self.B, self.salt, pin, variant,
            username=username, k_g_form=k_g_form, h_g_form=h_g_form)
        self.srp_variant = variant
        self._send_device_tlv(tlv_encode(
            [(TLV_STATE, b"\x03"),
             (TLV_PUBLIC_KEY, self.A.to_bytes(384, "big")),
             (TLV_PROOF, self.proof)]))
        log("Mock: da gui M3 (bien the SRP: %s, dinh danh %r, k=%s, "
            "H(g)=%s, A %d byte, proof %d byte)"
            % (variant, username, k_g_form, h_g_form, 384, len(self.proof)))

    def recv_validate_m4(self, seq=2):
        """Nhan M4, chap nhan proof dang pad-A HOAC toi thieu-A, ghi lai
        dang nao khop. Tra True neu 1 trong 2 khop. seq: so sequence
        mong doi (2 khi M4 tren cung ket noi M2, 0 khi M4 tren ket noi
        moi gui M3 — moi ket noi dem seq rieng tu 0, v9.5)."""
        try:
            env = _recv_envelope(self.conn, self.msg_timeout)
            # v9.4: M4 cung phai long trong message.plain._0.event
            # (nhu M2) + sequenceNumber == seq.
            if env.get("sequenceNumber") != seq:
                self._v(False, "M4: sequenceNumber == %d (nhan %r)"
                         % (seq, env.get("sequenceNumber")))
                return False
            if "event" in env:
                self._v(False, "M4: KHONG phai event o muc goc (phai long "
                         "trong message.plain._0.event)")
                return False
            pd = env["message"]["plain"]["_0"]["event"]["_0"]["pairingData"]
            inner = pd.get("_0", pd) if isinstance(pd, dict) else pd
            m4 = tlv_decode(base64.b64decode(inner["data"]))
        except Exception as e:
            self._v(False, "M4: khong nhan/doc duoc M4: %s" % e)
            return False
        if m4.get(TLV_STATE) != b"\x04":
            self._v(False, "M4: TLV State != 4 (nhan %r)"
                     % (m4.get(TLV_STATE) or b"").hex())
            return False
        if m4.get(TLV_ERROR) is not None:
            # v11.1: M4 LOI (host tu choi M3) — KHONG phai proof sai dang.
            # Truoc day no roi vao "proof khop dang KHONG dang nao" vi
            # M4-loi khong co TLV_PROOF — sai chan doan (CI v11.0: that
            # ra host tu choi M3 cua mock cu, khong phai M4 sai dang).
            return self._v(False, "M4 LOI 0x02 — host TU CHOI M3 (proof "
                             "khong khop dang duy nhat; neu chay tu repo "
                             "thi kiem tra mock/host co lech dang SRP khong)")
        got = m4.get(TLV_PROOF, b"")
        m_pad = hashlib.sha512(self.A.to_bytes(384, "big") + self.proof
                               + self.sess).digest()
        m_min = hashlib.sha512(_min_bytes(self.A) + self.proof
                               + self.sess).digest()
        if got == m_pad:
            self.m4_form = "padded"
        elif got == m_min:
            self.m4_form = "minimal"
        return self._v(self.m4_form is not None,
                       "M4: proof cua host khop dang %s (pad-A hay "
                       "toi thieu-A)" % (self.m4_form or "KHONG dang nao"))

    def recv_m4_error(self, seq=2):
        """Nhan M4 LOI sau khi gui M3 sai PIN (v9.5): State=4 +
        TLV_ERROR 0x02, long trong message.plain._0.event. Tra True neu
        dung dang loi — host KHONG duoc dong im lang nua."""
        try:
            env = _recv_envelope(self.conn, self.msg_timeout)
            if env.get("sequenceNumber") != seq:
                self._v(False, "M4-loi: sequenceNumber == %d (nhan %r)"
                         % (seq, env.get("sequenceNumber")))
                return False
            if "event" in env:
                self._v(False, "M4-loi: KHONG phai event o muc goc")
                return False
            pd = env["message"]["plain"]["_0"]["event"]["_0"]["pairingData"]
            inner = pd.get("_0", pd) if isinstance(pd, dict) else pd
            m4 = tlv_decode(base64.b64decode(inner["data"]))
        except Exception as e:
            self._v(False, "M4-loi: khong nhan/doc duoc M4 loi: %s" % e)
            return False
        if m4.get(TLV_STATE) != b"\x04":
            self._v(False, "M4-loi: TLV State != 4 (nhan %r)"
                     % (m4.get(TLV_STATE) or b"").hex())
            return False
        return self._v(m4.get(TLV_ERROR) == b"\x02",
                       "M4-loi: TLV_ERROR == 0x02 (auth) sau M3 sai PIN "
                       "(nhan %r)" % (m4.get(TLV_ERROR) or b"").hex())

    # ---------- M5 / M6 ----------
    def send_m5(self, m5_material="spec", host_pub=None):
        """v9.8 — ky M5 theo HAP spec: dev_pub || ident || dev_pub.
        m5_material="host_pub": dev_pub || ident || host_pub (dang
        Pair-Verify M2, host_pub truyen vao vi mock chi biet khoa host
        o M6); "legacy": dev_pub || ident || A-384 (dang cu sai tren
        may that). Luu dev_seed/dev_pub tren self de test Pair-Verify
        sau dung lai khoa lau dai cua may."""
        dev_seed = secrets.token_bytes(32)
        _ds, dev_pub = ed25519_keypair_from_seed(dev_seed)
        self.dev_seed = dev_seed
        self.dev_pub = dev_pub
        if m5_material == "host_pub":
            _hp = host_pub if host_pub is not None else getattr(self, "host_pub", None)
            if _hp is None:
                raise ValueError("send_m5(host_pub): can host_pub (lay tu ctx['host_pub'])")
            _mat5 = dev_pub + MOCK_DEVICE_IDENT.encode() + _hp
        elif m5_material == "legacy":
            _mat5 = dev_pub + MOCK_DEVICE_IDENT.encode() \
                + self.A.to_bytes(384, "big")
        elif m5_material == "bad":
            # v10.0 — test am: ky 1 material HOAN TOAN SAI (khong phai
            # bat ky dang nao host thu). v9.8 doi host DUNG LUONG o day
            # (hoi quy — may that dung dang thu 4 nen chet o M5 moi lan);
            # v10.0 host CHI WARN + TIEP TUC gui M6 + luu file nhu v9.7.
            _mat5 = b"material sai hoan toan - khong phai M5"
        else:  # "spec" — mac dinh, dung HAP spec
            _mat5 = dev_pub + MOCK_DEVICE_IDENT.encode() + dev_pub
        sig5 = ed25519_sign(dev_seed, _mat5)
        plain5 = tlv_encode([(TLV_IDENTIFIER, MOCK_DEVICE_IDENT),
                             (TLV_PUBLIC_KEY, dev_pub),
                             (TLV_SIGNATURE, sig5),
                             (TLV_INFO, _mock_m5_info_opack(
                                 bytes(range(16))))])
        enc_key = _setup_cipher_key(self.sess)
        enc5 = chacha20_poly1305_encrypt(enc_key, _pad_nonce("PS-Msg05"),
                                         plain5)
        self._send_device_tlv(tlv_encode(
            [(TLV_STATE, b"\x05"), (TLV_ENCRYPTED_DATA, enc5)]))
        log("Mock: da gui M5 (Info OPACK co back-reference name==model)")

    def recv_validate_m6(self, seq=3):
        """Nhan M6, giai ma, kiem tra identifier + chu ky + Info (altIRK
        + back-reference name==model da giai dung). seq: so sequence
        mong doi (3 khi M6 tren cung ket noi M2, 1 khi M6 tren ket noi
        moi gui M3 — M4=0, M6=1 tren ket noi do, v9.5)."""
        try:
            env = _recv_envelope(self.conn, self.msg_timeout)
            # v9.4: M6 cung phai long trong message.plain._0.event
            # (nhu M2) + sequenceNumber == seq.
            if env.get("sequenceNumber") != seq:
                self._v(False, "M6: sequenceNumber == %d (nhan %r)"
                         % (seq, env.get("sequenceNumber")))
                return False
            if "event" in env:
                self._v(False, "M6: KHONG phai event o muc goc (phai long "
                         "trong message.plain._0.event)")
                return False
            pd = env["message"]["plain"]["_0"]["event"]["_0"]["pairingData"]
            inner = pd.get("_0", pd) if isinstance(pd, dict) else pd
            m6 = tlv_decode(base64.b64decode(inner["data"]))
            enc_key = _setup_cipher_key(self.sess)
            plain6 = chacha20_poly1305_decrypt(
                enc_key, _pad_nonce("PS-Msg06"), m6[TLV_ENCRYPTED_DATA])
            tlv6 = tlv_decode(plain6)
        except Exception as e:
            self._v(False, "M6: khong nhan/giai duoc M6: %s" % e)
            return False
        all_ok = True

        def _chk(cond, text):
            nonlocal all_ok
            if not self._v(cond, text):
                all_ok = False

        _chk(m6.get(TLV_STATE) == b"\x06", "M6: TLV State == 6")
        _chk(tlv6.get(TLV_IDENTIFIER, b"").decode(errors="replace")
             == self.expected_identifier,
             "M6: identifier == %r" % self.expected_identifier)
        host_pub = tlv6.get(TLV_PUBLIC_KEY, b"")
        acc_x = _accessory_x(self.sess)
        _chk(len(host_pub) == 32 and ed25519_verify(
            host_pub, acc_x + self.expected_identifier.encode() + host_pub,
            tlv6.get(TLV_SIGNATURE, b"")),
            "M6: chu ky Ed25519 dung (accessory_x || identifier || host pub)")
        try:
            info6 = opack_decode(tlv6.get(TLV_INFO, b""))
        except Exception as e:
            info6 = {}
            self._v(False, "M6: khong giai duoc Info OPACK: %s" % e)
            all_ok = False
        _chk(info6.get("altIRK") == self.expected_alt_irk,
             "M6: Info altIRK == altIRK host da quang ba")
        _chk(info6.get("name") == self.host_name
             and info6.get("model") == self.host_model,
             "M6: Info name == %r, model == %r"
             % (self.host_name, self.host_model))
        return all_ok

    # ---------- Luong chay ----------
    def run_handshake_m1_m2(self):
        """Chi handshake + M1 + M2 (dung cho --diag). Tra True neu moi
        buoc dat. Dong ket noi khi xong (host se loi o M3 — bo qua)."""
        try:
            self.send_handshake()
            if not self.recv_validate_handshake():
                return False
            self.send_m1()
            m2 = self.recv_validate_m2()
            if m2 is None:
                return False
            # PIN hien (web/pin.json) phai == PIN host dung SRP: doc
            # trong 2 giay (host dang PIN o M1, truoc khi gui M2).
            pin = None
            for _ in range(20):
                pin = self.pin_reader()
                if pin:
                    break
                time.sleep(0.1)
            self._v(pin is not None,
                    "PIN: doc duoc PIN o noi user thay (web/pin.json)")
            return all(p for p, _t in self.verdicts)
        finally:
            try:
                self.conn.close()
            except Exception:
                pass

    def run_full_display_pin(self, srp_variant="minimal"):
        """Full M1-M6, PIN doc tu noi user thay (web/pin.json) sau M2 —
        dung duong PIN-o-M1 that cua v8.8 (host tu tao PIN o M1, khong
        duoc bao truoc). Tra True neu moi buoc dat. srp_variant: dang
        ma hoa SRP cua M3 (v9.6)."""
        try:
            self.send_handshake()
            if not self.recv_validate_handshake():
                return False
            self.send_m1()
            if self.recv_validate_m2() is None:
                return False
            pin = None
            for _ in range(20):
                pin = self.pin_reader()
                if pin and pin != "------":
                    break
                pin = None
                time.sleep(0.1)
            self._v(pin is not None,
                    "PIN-o-M1: doc duoc PIN that o noi user thay sau M2")
            if pin is None:
                return False
            self.send_m3(pin, srp_variant)
            if not self.recv_validate_m4():
                return False
            self.send_m5()
            return self.recv_validate_m6()
        finally:
            try:
                self.conn.close()
            except Exception:
                pass

    def run_full(self, pin, m1_delay=0.0, srp_variant="minimal",
                 username="Pair-Setup", k_g_form="g384", h_g_form="g1"):
        """Full M1-M6. Tra True neu moi buoc dat. m1_delay: giay cho
        giua handshake va M1 tren CUNG ket noi (v9.0: mo phong user
        nhap mat khau may / passcode — host phai cho M1 toi 120 giay
        ma khong dong ket noi, khong chan listener). srp_variant: dang
        ma hoa SRP cua M3 (v9.6). username/k_g_form/h_g_form (v9.7):
        dinh danh SRP + dang g trong k / trong H(g) cua M3 — v11.0
        mac dinh la dang duy nhat (siboot-single)."""
        try:
            self.send_handshake()
            if not self.recv_validate_handshake():
                return False
            if m1_delay:
                time.sleep(m1_delay)
            self.send_m1()
            if self.recv_validate_m2() is None:
                return False
            self.send_m3(pin, srp_variant, username=username,
                         k_g_form=k_g_form, h_g_form=h_g_form)
            if not self.recv_validate_m4():
                return False
            self.send_m5()
            return self.recv_validate_m6()
        finally:
            try:
                self.conn.close()
            except Exception:
                pass


class MockRPPairingServer:
    """v9.8 — mock phia MAY cho phan sau Pair-Setup: Pair-Verify +
    createListener (RPPairing) + TLS-PSK server + CDTunnel server +
    RSD lockdownd (chi tra QueryType). Dung de test TRON LUONG THAT
    cua host (sb_pairing.connect_lockdown) ma khong can iPhone that.
    Chi dung trong test — khong phai code chay that.

    Khoa lau dai cua may (dev_seed/dev_pub) phai la cua mock Pair-Setup
    (lay tu mock.run_full) — neu khong thi Pair-Verify se loi chu ky
    (dung nhu may that neu file ghep noi sai)."""

    def __init__(self, pairing, dev_seed, dev_pub,
                 dev_ident=MOCK_DEVICE_IDENT):
        self.pairing = pairing
        self.dev_seed = dev_seed
        self.dev_pub = dev_pub
        self.dev_ident = dev_ident
        self.host_ed_pub = base64.b64decode(pairing["ed_public_b64"])
        self.identifier = pairing["identifier"]
        self.shared_secret = None
        self._srv = None
        self.port = None
        self._err = None
        self._stop = threading.Event()
        # v11.4: ket qua dich vu RSD de test (23) kiem tra.
        self.afc_received = {"bytes": 0, "path": "", "ops": []}
        self.proxy_received = {}

    # ---------- RPPairing framing ----------
    def _recv_frame(self, conn):
        hdr = b""
        while len(hdr) < 11:
            c = conn.recv(11 - len(hdr))
            if not c:
                raise SignBootError("mock rppairing: dong ket noi khi doc header")
            hdr += c
        assert hdr[:9] == MAGIC, hdr
        n = struct.unpack(">H", hdr[9:11])[0]
        buf = b""
        while len(buf) < n:
            c = conn.recv(n - len(buf))
            if not c:
                raise SignBootError("mock rppairing: dong ket noi khi doc body")
            buf += c
        return json.loads(buf.decode())

    def _send_frame(self, conn, obj):
        data = json.dumps(obj, separators=(",", ":")).encode()
        conn.sendall(MAGIC + struct.pack(">H", len(data)) + data)

    @staticmethod
    def _nested_event_tlv(tlv_bytes):
        """v11.4 — dang MAY THAT (siboot rppairing.py): pairingData nam
        trong event LONG o message.plain._0.event._0.pairingData._0.data
        (khong phai root-level event nhu code cu)."""
        return {"message": {"plain": {"_0": {"event": {"_0": {
            "pairingData": {"_0": {"data": base64.b64encode(
                tlv_bytes).decode()}}}}}}},
            "originatedBy": "device", "sequenceNumber": 0}

    @staticmethod
    def _event_tlv(tlv_bytes):
        return {"event": {"_0": {"pairingData":
                                 base64.b64encode(tlv_bytes).decode()}}}

    @staticmethod
    def _unwrap_tlv(frame):
        # v11.4: host moi gui dang LONG (siboot); chap nhan ca dang
        # LONG, dang root-event cu, va dang truc tiep (de test cu).
        try:
            return base64.b64decode(
                frame["message"]["plain"]["_0"]["event"]["_0"]
                ["pairingData"]["_0"]["data"])
        except Exception:
            pass
        try:
            return base64.b64decode(
                frame["event"]["_0"]["pairingData"])
        except Exception:
            pass
        try:
            return base64.b64decode(frame["pairingData"])
        except Exception:
            raise SignBootError("mock rppairing: frame khong co event pairingData")

    # ---------- handshake ----------
    def _handshake(self, conn):
        """Nhan handshake plain cua host (request hostOptions
        wireProtocolVersion=19) roi tra phan hoi plain. Host chi log
        phan hoi nay (khong kiem tra ky) — nhung PHAI tra, neu khong
        host cho recv_plain mai roi bao dong ket noi."""
        frame = self._recv_frame(conn)
        req = frame.get("message", {}).get("plain", {}).get("_0", {})
        assert "request" in req, req
        self._send_frame(conn, {"message": {"plain": {"_0": {
            "response": {"_0": {"hostOptions": {
                "wireProtocolVersion": 19}}}}}}})

    # ---------- Pair-Verify ----------
    def _pair_verify(self, conn):
        frame = self._recv_frame(conn)
        tlv = tlv_decode(self._unwrap_tlv(frame))
        # Gia tri TLV la bytes tho (khong phai int): State=1 la b"\x01".
        assert tlv.get(TLV_METHOD) == b"\x00" and tlv.get(TLV_STATE) == b"\x01", tlv
        host_x_pub = tlv[TLV_PUBLIC_KEY]
        dev_priv, dev_x_pub = x25519_keypair()
        self.shared_secret = x25519_scalarmult(dev_priv, host_x_pub)
        enc_key = hkdf_sha512(b"Pair-Verify-Encrypt-Salt",
                              self.shared_secret,
                              b"Pair-Verify-Encrypt-Info", 32)
        sig = ed25519_sign(
            self.dev_seed,
            dev_x_pub + self.dev_ident.encode() + host_x_pub)
        plain = tlv_encode([(TLV_IDENTIFIER, self.dev_ident.encode()),
                            (TLV_SIGNATURE, sig)])
        enc = chacha20_poly1305_encrypt(enc_key, _pad_nonce("PV-Msg02"),
                                        plain)
        self._send_frame(conn, self._nested_event_tlv(tlv_encode(
            [(TLV_STATE, b"\x02"), (TLV_PUBLIC_KEY, dev_x_pub),
             (TLV_ENCRYPTED_DATA, enc)])))
        frame = self._recv_frame(conn)
        tlv = tlv_decode(self._unwrap_tlv(frame))
        assert tlv.get(TLV_STATE) == b"\x03", tlv
        plain = chacha20_poly1305_decrypt(
            enc_key, _pad_nonce("PV-Msg03"), tlv[TLV_ENCRYPTED_DATA])
        m3 = tlv_decode(plain)
        host_ident = m3[TLV_IDENTIFIER].decode()
        assert host_ident == self.identifier, host_ident
        ok = ed25519_verify(
            self.host_ed_pub,
            host_x_pub + host_ident.encode() + dev_x_pub,
            m3[TLV_SIGNATURE])
        assert ok, "mock rppairing: chu ky M3 cua host khong khop"
        self._send_frame(conn, self._nested_event_tlv(tlv_encode(
            [(TLV_STATE, b"\x04")])))

    # ---------- createListener ----------
    def _create_listener(self, conn, client_key, server_key):
        # Chu y: host (sb_rppairing) chi tang enc_seq KHI NHAN — gui
        # luon dung nonce 0. Nen phia may cung phai dung 2 bo dem RIENG:
        # rx_seq (giai ma request cua host, bat dau 0) va tx_seq (ma
        # hoa phan hoi, bat dau 0). Dung chung 1 bo dem (nhan 0 -> gui
        # 1) lam host giai ma that bai — dung loi gap o test (15).
        rx_seq = 0
        tx_seq = 0

        def _recv_enc():
            nonlocal rx_seq
            frame = self._recv_frame(conn)
            nonce = struct.pack("<Q", rx_seq) + b"\x00" * 4
            rx_seq += 1
            return json.loads(chacha20_poly1305_decrypt(
                client_key, nonce,
                base64.b64decode(
                    frame["message"]["streamEncrypted"]["_0"])).decode())

        def _send_enc(obj):
            nonlocal tx_seq
            nonce = struct.pack("<Q", tx_seq) + b"\x00" * 4
            tx_seq += 1
            enc = chacha20_poly1305_encrypt(
                server_key, nonce,
                json.dumps(obj, separators=(",", ":")).encode())
            self._send_frame(conn, {"message": {"streamEncrypted": {
                "_0": base64.b64encode(enc).decode()}},
                "sequenceNumber": 0})

        req = _recv_enc()
        assert "createListener" in json.dumps(req), req
        # Mo TCP listener cho TLS-PSK truoc roi moi tra port.
        tls_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tls_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tls_srv.bind(("127.0.0.1", 0))
        tls_srv.listen(1)
        tls_srv.settimeout(20)
        self._tls_srv = tls_srv
        _send_enc({"response": {"_0": {"createListener": {
            "port": tls_srv.getsockname()[1]}}}})

    # ---------- TLS-PSK server ----------
    def _tls_psk_server(self, conn):
        psk = self.shared_secret
        layer = TLSRecordLayer(conn)
        mtype, body = layer.read_handshake_msg()
        assert mtype == _HS_CLIENT_HELLO, mtype
        client_random = body[2:34]
        server_random = os.urandom(32)
        transcript = bytearray()
        transcript += _hs_msg(_HS_CLIENT_HELLO, body)
        sh_body = (TLS_VERSION + server_random + b"\x00"
                   + struct.pack(">H", PSK_SUITE) + b"\x00"
                   + struct.pack(">H", 0))
        sh_msg = _hs_msg(_HS_SERVER_HELLO, sh_body)
        transcript += sh_msg
        layer._send_all(layer._encrypt_record(_RT_HANDSHAKE, sh_msg))
        shd_msg = _hs_msg(_HS_SERVER_HELLO_DONE, b"")
        transcript += shd_msg
        layer._send_all(layer._encrypt_record(_RT_HANDSHAKE, shd_msg))
        keys = derive_psk_keys(psk, client_random, server_random)
        layer._install_keys(keys["server_mac_key"], keys["server_enc_key"],
                            keys["client_mac_key"], keys["client_enc_key"])
        mtype, body = layer.read_handshake_msg()
        assert mtype == _HS_CLIENT_KEY_EXCHANGE, mtype
        transcript += _hs_msg(_HS_CLIENT_KEY_EXCHANGE, body)
        ident_len = struct.unpack(">H", body[:2])[0]
        ident = body[2:2 + ident_len].decode()
        # v11.4 (siboot tls_psk.py): ClientKeyExchange identity la
        # RONG (2 byte 0) — host cu gui identifier, host moi gui rong.
        assert ident == "", ident
        rtype, payload = layer._read_record()
        assert rtype == _RT_CHANGE_CIPHER_SPEC and payload == b"\x01", \
            (rtype, payload)
        layer._recv_encrypted = True
        mtype, body = layer.read_handshake_msg()
        assert mtype == _HS_FINISHED, mtype
        expect = _finished_verify_data(
            keys["master_secret"], bytes(transcript), b"client finished")
        assert hmac.compare_digest(expect, body), "mock TLS: Finished sai"
        transcript += _hs_msg(_HS_FINISHED, body)
        layer._send_all(bytes([_RT_CHANGE_CIPHER_SPEC]) + TLS_VERSION
                        + struct.pack(">H", 1) + b"\x01")
        layer._send_encrypted = True
        fin = _finished_verify_data(
            keys["master_secret"], bytes(transcript), b"server finished")
        layer._send_all(layer._encrypt_record(
            _RT_HANDSHAKE, _hs_msg(_HS_FINISHED, fin)))
        return layer

    # ---------- CDTunnel server (v11.4: handshake + TCP mux + dich vu RSD) ----------
    def _cdtunnel_handshake_server(self, layer):
        """Doc clientHandshakeRequest (magic CDTunnel + BE16 len + JSON)
        roi tra phan hoi: dia chi IPv6 2 dau + cong RSD + MTU."""
        buf = bytearray()
        while len(buf) < 10:
            chunk = layer.recv()
            if not chunk:
                raise SignBootError("mock cdtunnel: dong ket noi khi doi handshake")
            buf += chunk
        assert bytes(buf[:8]) == b"CDTunnel", bytes(buf[:8])
        n = struct.unpack(">H", bytes(buf[8:10]))[0]
        while len(buf) < 10 + n:
            chunk = layer.recv()
            if not chunk:
                raise SignBootError("mock cdtunnel: dong ket noi giua handshake")
            buf += chunk
        req = json.loads(bytes(buf[10:10 + n]).decode())
        assert req.get("type") == "clientHandshakeRequest", req
        ans = {"clientParameters": {"address": "fd00::1/128",
                                    "mtu": 16000},
               "serverAddress": "fd00::2/128",
               "serverRSDPort": MOCK_RSD_PORT, "mtu": 16000}
        data = json.dumps(ans, separators=(",", ":")).encode()
        layer.send(b"CDTunnel" + struct.pack(">H", len(data)) + data)
        return bytes(buf[10 + n:])  # byte thua (neu co) — thuoc goi IPv6 sau

    def _cdtunnel_server(self, layer):
        """v11.4 — TCP server NHIEU ket noi tren duong ham CDTunnel:
        SYN -> SYN-ACK, data -> ACK + chuyen vao stream cua dich vu
        theo cong dich (RSD / lockdownd / AFC / InstallationProxy),
        FIN -> dong. Moi dich vu chay o thread rieng."""
        leftover = self._cdtunnel_handshake_server(layer)
        conns = {}
        send_lock = threading.Lock()

        def _send_raw(data):
            # Duong ham chet giua chung (host dong phien, RST) thi
            # bao _TunnelClosed de vong mux dung SACH, khong phai loi.
            try:
                with send_lock:
                    layer.send(data)
            except Exception as e:
                raise _TunnelClosed(str(e))

        def _send_seg(dst_port, src_port, seq, ack, flags, payload=b""):
            seg = tcp_build(src_port, dst_port, seq, ack, flags, 65535,
                            payload,
                            _mss_option() if flags & FLAG_SYN else b"",
                            src="fd00::2", dst="fd00::1")
            _send_raw(ipv6_build("fd00::2", "fd00::1", seg))

        class _ConnState:
            def __init__(self, client_port, dst_port, client_isn):
                self.client_port = client_port
                self.dst_port = dst_port
                self.client_next = (client_isn + 1) & 0xFFFFFFFF
                self.server_isn = secrets.randbits(31)
                self.server_next = (self.server_isn + 1) & 0xFFFFFFFF
                self.stream = _TunnelStream(
                    lambda data, cp=client_port: self._send_data(cp, data))
                self.closed = False

            def _send_data(self, cp, data):
                if self.closed:
                    return
                _send_seg(cp, self.dst_port, self.server_next,
                          self.client_next, FLAG_PSH | FLAG_ACK, data)
                self.server_next = (self.server_next + len(data)) & 0xFFFFFFFF

        def _start_service(conn):
            try:
                if conn.dst_port == MOCK_RSD_PORT:
                    srv = MockRSDServer(conn.stream, MOCK_SERVICES,
                                        MOCK_PROPERTIES)
                    srv.serve_once()
                    if srv.error is not None:
                        raise srv.error
                elif conn.dst_port == MOCK_LOCKDOWN_PORT:
                    _mock_lockdown_service(conn.stream)
                elif conn.dst_port == MOCK_AFC_PORT:
                    _mock_afc_service(conn.stream, self)
                elif conn.dst_port == MOCK_PROXY_PORT:
                    _mock_proxy_service(conn.stream, self)
            except _TunnelClosed:
                pass  # host dong phien giua luc gui — dung sach
            except Exception as e:
                if not self._stop.is_set():
                    self._err = self._err or e
            finally:
                conn.stream.close()

        while not self._stop.is_set():
            try:
                raw = layer.recv()
            except Exception:
                # Duong ham TLS dong (host xong viec, dong phien) —
                # ket thuc binh thuong, khong phai loi.
                break
            if not raw:
                break
            if leftover:
                raw = leftover + raw
                leftover = b""
            try:
                pkt = ipv6_parse(raw)
                if pkt["next_header"] != IPPROTO_TCP:
                    continue
                seg = tcp_parse(pkt["payload"], pkt["src"], pkt["dst"])
            except Exception:
                continue
            client_port = seg["src_port"]
            dst_port = seg["dst_port"]
            flags = seg["flags"]
            if flags & FLAG_RST:
                conns.pop(client_port, None)
                continue
            if flags & FLAG_SYN and client_port not in conns:
                conn = _ConnState(client_port, dst_port, seg["seq"])
                conns[client_port] = conn
                try:
                    _send_seg(client_port, dst_port, conn.server_isn,
                              conn.client_next, FLAG_SYN | FLAG_ACK)
                except _TunnelClosed:
                    break
                threading.Thread(target=_start_service, args=(conn,),
                                 daemon=True).start()
                continue
            conn = conns.get(client_port)
            if conn is None:
                continue
            try:
                if seg["payload"]:
                    if seg["seq"] == conn.client_next:
                        conn.stream.feed(seg["payload"])
                        conn.client_next = (conn.client_next
                                            + len(seg["payload"])) & 0xFFFFFFFF
                    _send_seg(client_port, dst_port, conn.server_next,
                              conn.client_next, FLAG_ACK)
                if flags & FLAG_FIN:
                    conn.client_next = (conn.client_next + 1) & 0xFFFFFFFF
                    _send_seg(client_port, dst_port, conn.server_next,
                              conn.client_next, FLAG_ACK)
                    conn.stream.close()
                    conn.closed = True
                    conns.pop(client_port, None)
            except _TunnelClosed:
                break

    # ---------- main ----------
    def serve(self):
        """Chay 1 luong day du tren 1 cong RPPairing. Tra port da mo
        (127.0.0.1:port) truoc khi accept.
        v11.4: NHAN NHIEU ket noi lien tiep — nhu may that (listener
        RPPairing luon mo): host mo 1 ket noi moi cho moi phien RSD
        (pair() roi start_session() cho hoi thong tin, roi lai
        start_session() cho cai). Moi ket noi chay tron chuoi
        handshake -> Pair-Verify -> createListener -> TLS-PSK ->
        CDTunnel -> RSD; host dong TLS thi quay lai accept ket noi
        tiep. Het 30 giay khong co ket noi moi thi dung sach (khong
        phai loi)."""
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(4)
        self._srv.settimeout(30)
        self.port = self._srv.getsockname()[1]
        try:
            while not self._stop.is_set():
                try:
                    conn, _addr = self._srv.accept()
                except socket.timeout:
                    break  # het 30 giay khong co ket noi moi — xong
                except Exception as e:
                    self._err = e
                    break
                conn.settimeout(15)
                try:
                    self._handshake(conn)
                    self._pair_verify(conn)
                    client_key, server_key = _derive_main_ciphers(
                        self.shared_secret)
                    self._create_listener(conn, client_key, server_key)
                    tls_conn, _a = self._tls_srv.accept()
                    tls_conn.settimeout(15)
                    layer = self._tls_psk_server(tls_conn)
                    self._cdtunnel_server(layer)
                except Exception as e:
                    self._err = e
                    try:
                        conn.close()
                    except Exception:
                        pass
                    break
                finally:
                    try:
                        conn.close()
                    except Exception:
                        pass
        finally:
            self._stop.set()
            for s in (self._srv, getattr(self, "_tls_srv", None)):
                try:
                    s.close()
                except Exception:
                    pass


def run_diag(sink=None):
    """Chan doan: host that (_try_session) vs mock nghiem ngat, chi
    handshake + M1 + M2, qua socketpair. sink: ham nhan tung dong
    (mac dinh print). Tra 0 neu moi buoc dat, 1 neu co buoc loi."""
    def _emit(line):
        if sink is not None:
            sink(line)
        else:
            print(line)

    from sb_pairsetup import _make_session_ctx, _try_session
    # v8.8: PIN-o-M1 that — ctx pin=None, host tu tao PIN o M1.
    # Xoa PIN cu trong STATE truoc (test truoc co the de lai ma cu).
    try:
        from sb_webui import STATE as _STATE_D
        _STATE_D.pin = "------"
    except Exception:
        pass
    ctx = _make_session_ctx(None)
    host_side, mock_side = socket.socketpair()
    mock = StrictMockDevice(mock_side, ctx["identifier"], ctx["alt_irk"])
    stats = {"connections": 0, "last_step": "cho ket noi",
             "last_error": "", "probes": 0}
    host_res = {}

    def _host():
        try:
            host_res["res"] = _try_session(
                host_side, ("127.0.0.1", 0), ctx, stats=stats,
                msg_timeout=5, save=False)
        except Exception as e:
            host_res["err"] = e

    t = threading.Thread(target=_host, daemon=True)
    t.start()
    passed = mock.run_handshake_m1_m2()
    t.join(timeout=10)
    _emit("=== SignBoot --diag (mock iPhone nghiem ngat: handshake+M1+M2) ===")
    for ok_flag, text in mock.verdicts:
        _emit("  [%s] %s" % ("DAT" if ok_flag else "LOI", text))
    _emit("Ket qua: %s (%d/%d buoc dat)"
          % ("DAT" if passed else "LOI",
             sum(1 for p, _t in mock.verdicts if p), len(mock.verdicts)))
    _emit("Ghi chu: neu may that loi o buoc ma mock nay DAT, loi nam o "
          "phia may that / mang / a-Shell bi tam dung — khong phai o "
          "dang tin host gui.")
    return 0 if passed else 1


def _self_test():
    """Full M1-M6 giua host that (_try_session) va mock nghiem ngat +
    2 test am (host sai dang v8.5, host dang echo v8.9) + test cham
    M1 tren cung ket noi (v9.0) + v9.8: tron luong Pair-Setup ->
    Pair-Verify -> createListener -> TLS-PSK -> CDTunnel -> lockdownd
    QueryType (15) + M5 candidate thu 2 / chu ky sai (16) + v9.9:
    stale-pairing tu khoi phuc (17) + VPN tat bao ro, khong xoa file (18)
    + v11.4: tron chuoi day du toi cai IPA (23)."""
    from sb_pairsetup import _make_session_ctx, _try_session

    # (1) Full M1-M6: PIN doc tu noi user thay (web STATE.pin) — chung
    # minh PIN hien == PIN dung SRP.
    pin = "123456"
    ctx = _make_session_ctx(pin)
    host_side, mock_side = socket.socketpair()
    mock = StrictMockDevice(mock_side, ctx["identifier"], ctx["alt_irk"])
    stats = {"connections": 0, "last_step": "cho ket noi",
             "last_error": "", "probes": 0}
    host_res = {}

    def _host():
        host_res["res"] = _try_session(
            host_side, ("127.0.0.1", 0), ctx, stats=stats,
            msg_timeout=10, save=False)

    t = threading.Thread(target=_host, daemon=True)
    t.start()
    passed = mock.run_full(pin)
    t.join(timeout=15)
    assert passed, [t2 for p, t2 in mock.verdicts if not p]
    assert mock.m4_form in ("padded", "minimal"), mock.m4_form
    log("Mock full M1-M6: M4 dung dang %s" % mock.m4_form)
    pairing = host_res.get("res")
    assert isinstance(pairing, dict), host_res
    assert pairing["device_identifier"] == MOCK_DEVICE_IDENT, pairing
    assert pairing["identifier"] == ctx["identifier"], pairing
    # M5 Info back-reference: host phai giai duoc name==model (D6) —
    # altIRK cua may nam trong Info, host luu vao pairing record.
    assert pairing.get("device_alt_irk_b64") is not None, pairing
    import base64 as _b64
    assert _b64.b64decode(pairing["device_alt_irk_b64"]) == bytes(range(16)), pairing
    # PIN hien (web/pin.json) phai == PIN SRP: host dang PIN o M1 (truoc
    # M2), nen doc sau khi chay xong van thay — chung minh PIN hien ==
    # PIN dung SRP (khong doc ctx cua host).
    shown_pin = default_pin_reader()
    assert shown_pin == pin, "PIN hien (web/pin.json) phai == PIN SRP"
    print("PASS: mock nghiem ngat full M1-M6 (handshake tung truong + "
          "M2 B 384 toi thieu + M3 proof toi thieu + M4 dang %s + M5 "
          "back-reference + M6 chu ky/altIRK + PIN hien == PIN SRP) OK"
          % mock.m4_form)

    # (2) Test am: host sai dang v8.5 (forRequestIdentifier chuoi +
    # correlationIdentifier) — mock KHONG gui M1.
    h1, m1s = socket.socketpair()
    bad_mock = StrictMockDevice(m1s, "IDENT-X", bytes(16))
    bad = {"m1_seen": False}

    def _bad_host():
        try:
            req = _recv_envelope(h1)
            assert req["message"]["plain"]["_0"]["request"]["_0"]["handshake"]
            resp = {"message": {"plain": {"_0": {"response": {
                "forRequestIdentifier": "nVnsUG",
                "correlationIdentifier": {"value": "nVnsUG"},
                "_1": {"handshake": {"_0": {
                    "wireProtocolVersion": 26}}}}}}},
                "originatedBy": "device", "sequenceNumber": 0}
            data = json.dumps(resp).encode()
            h1.sendall(MAGIC + struct.pack(">H", len(data)) + data)
            h1.settimeout(2)
            try:
                _recv_envelope(h1, timeout=2)
                bad["m1_seen"] = True
            except Exception:
                pass
        except Exception as e:
            bad["err"] = e

    bt = threading.Thread(target=_bad_host, daemon=True)
    bt.start()
    assert bad_mock.run_handshake_m1_m2() is False, "mock phai tu choi dang v8.5"
    assert not bad_mock.m1_sent, "mock KHONG duoc gui M1 khi handshake sai"
    bt.join(timeout=5)
    assert not bad.get("m1_seen"), "host gia thay M1 — test am vo nghia"
    assert "err" not in bad, bad.get("err")
    h1.close()
    print("PASS: test am host sai dang v8.5 — mock tu choi, khong gui M1 OK")

    # (2b) Test am v9.0: host dang v8.9 (forRequestIdentifier=0 SO NGUYEN
    # + correlationIdentifier echo) — mock KHONG gui M1 (dang BariStore
    # khong co truong nay; to hop v8.9 la phong doan chua bao gio duoc
    # chung minh tren may that, lan chay v8.9 cung that bai).
    h1b, m1bs = socket.socketpair()
    bad_mock_b = StrictMockDevice(m1bs, "IDENT-XB", bytes(16))
    bad_b = {"m1_seen": False}

    def _bad_host_b():
        try:
            req = _recv_envelope(h1b)
            assert req["message"]["plain"]["_0"]["request"]["_0"]["handshake"]
            resp = {"message": {"plain": {"_0": {"response": {
                "forRequestIdentifier": 0,
                "correlationIdentifier": {"value": "nVnsUG"},
                "_1": {"handshake": {"_0": {
                    "wireProtocolVersion": 26}}}}}}},
                "originatedBy": "device", "sequenceNumber": 0}
            data = json.dumps(resp).encode()
            h1b.sendall(MAGIC + struct.pack(">H", len(data)) + data)
            h1b.settimeout(2)
            try:
                _recv_envelope(h1b, timeout=2)
                bad_b["m1_seen"] = True
            except Exception:
                pass
        except Exception as e:
            bad_b["err"] = e

    btb = threading.Thread(target=_bad_host_b, daemon=True)
    btb.start()
    assert bad_mock_b.run_handshake_m1_m2() is False, "mock phai tu choi dang v8.9 (echo correlationIdentifier)"
    assert not bad_mock_b.m1_sent, "mock KHONG duoc gui M1 khi co correlationIdentifier echo"
    btb.join(timeout=5)
    assert not bad_b.get("m1_seen"), "host gia thay M1 — test am vo nghia"
    assert "err" not in bad_b, bad_b.get("err")
    h1b.close()
    print("PASS: test am host dang v8.9 (echo correlationIdentifier) — mock tu choi, khong gui M1 OK")

    # (3) Test am: host cham 6 giay moi tra handshake — mock dong truoc
    # M1 (qua han 5 giay), ghi verdict "qua 5 giay".
    h2, m2s = socket.socketpair()
    slow_mock = StrictMockDevice(m2s, "IDENT-Y", bytes(16))

    def _slow_host():
        try:
            time.sleep(6)
            from sb_pairsetup import _handshake
            _handshake(h2, ("IDENT-Y", "SignBoot", "Mac17,7", ""),
                       timeout=10)
        except Exception:
            pass

    st = threading.Thread(target=_slow_host, daemon=True)
    st.start()
    assert slow_mock.run_handshake_m1_m2() is False, "mock phai dong khi host cham"
    assert not slow_mock.m1_sent, "mock KHONG duoc gui M1 khi host cham"
    assert any("5 giay" in t2 for _p, t2 in slow_mock.verdicts), slow_mock.verdicts
    st.join(timeout=8)
    h2.close()
    print("PASS: test am host cham 6 giay — mock dong truoc M1 (han 5 giay) OK")

    # (4) --diag: handshake+M1+M2 dat het, tra 0.
    assert run_diag(sink=lambda _l: None) == 0, "run_diag phai tra 0"
    print("PASS: run_diag (handshake+M1+M2) tra 0 OK")

    # (5) v8.8 — PIN-o-M1 that: ctx pin=None, host tu tao PIN o M1,
    # mock CHI doc PIN tu noi user thay (web/pin.json) sau M2, roi moi
    # gui M3 bang PIN do. Xoa PIN cu truoc ("123456" cua test (1)) de
    # mock khong doc nham ma cu.
    from sb_webui import STATE as _STATE5
    _STATE5.pin = "------"
    ctx5 = _make_session_ctx(None)
    assert ctx5["pin"] is None, "ctx PIN-o-M1 phai bat dau bang None"
    h5, m5s = socket.socketpair()
    mock5 = StrictMockDevice(m5s, ctx5["identifier"], ctx5["alt_irk"])
    stats5 = {"connections": 0, "last_step": "cho ket noi",
              "last_error": "", "probes": 0}
    host5 = {}

    def _host5():
        host5["res"] = _try_session(
            h5, ("127.0.0.1", 0), ctx5, stats=stats5,
            msg_timeout=10, save=False)

    t5 = threading.Thread(target=_host5, daemon=True)
    t5.start()
    passed5 = mock5.run_full_display_pin()
    t5.join(timeout=15)
    assert passed5, [t2 for p, t2 in mock5.verdicts if not p]
    assert isinstance(host5.get("res"), dict), host5
    assert ctx5["pin"] is not None and ctx5["pin"] != "123456", ctx5["pin"]
    assert default_pin_reader() == ctx5["pin"], "PIN hien phai == PIN host tao o M1"
    print("PASS: PIN-o-M1 that (host tu tao PIN o M1, mock doc tu web/pin.json, full M1-M6) OK")

    # (6) v8.9 — mau may that: ket noi #1 handshake xong roi DONG TRUOC
    # M1, ket noi #2 handshake xong, user nhap mat khau may 15 giay moi
    # gui M1 — host PHAI song sot va toi duoc M2 (M1_TIMEOUT 120 giay,
    # khong phai 10 giay nhu v8.5). Chay qua _wait_for_session that.
    from sb_pairsetup import _wait_for_session as _wfs
    from sb_webui import STATE as _STATE6
    _STATE6.pin = "------"
    ctx6 = _make_session_ctx(None)
    srv6 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv6.bind(("127.0.0.1", 0))
    srv6.listen(8)
    port6 = srv6.getsockname()[1]
    stats6 = {"connections": 0, "last_step": "cho ket noi",
              "last_error": "", "probes": 0}
    host6 = {}

    def _host6():
        try:
            host6["res"] = _wfs(srv6, ctx6, time.time() + 60,
                                msg_timeout=30, stats=stats6, save=False,
                                port=port6)
        except Exception as e:
            host6["err"] = e

    t6 = threading.Thread(target=_host6, daemon=True)
    t6.start()
    # Ket noi #1: handshake xong roi dong ngay, khong gui M1.
    c1 = socket.create_connection(("127.0.0.1", port6), timeout=5)
    mock6a = StrictMockDevice(c1, ctx6["identifier"], ctx6["alt_irk"])
    mock6a.send_handshake()
    assert mock6a.recv_validate_handshake(), "ket noi #1: handshake phai dat"
    c1.close()
    time.sleep(0.5)
    # Ket noi #2: handshake xong, cho 15 giay (nhap passcode), roi M1-M6.
    c2 = socket.create_connection(("127.0.0.1", port6), timeout=5)
    mock6 = StrictMockDevice(c2, ctx6["identifier"], ctx6["alt_irk"])
    mock6.send_handshake()
    assert mock6.recv_validate_handshake(), "ket noi #2: handshake phai dat"
    time.sleep(15)
    mock6.send_m1()
    assert mock6.recv_validate_m2() is not None, "M1 cham 15 giay: host phai tra M2"
    pin6 = None
    for _ in range(20):
        pin6 = default_pin_reader()
        if pin6 and pin6 != "------":
            break
        pin6 = None
        time.sleep(0.1)
    assert pin6, "doc duoc PIN sau M2"
    mock6.send_m3(pin6)
    assert mock6.recv_validate_m4(), "M4 phai dat"
    mock6.send_m5()
    assert mock6.recv_validate_m6(), "M6 phai dat"
    t6.join(timeout=30)
    assert isinstance(host6.get("res"), dict), host6
    assert host6["res"]["identifier"] == ctx6["identifier"], host6
    srv6.close()
    print("PASS: ket noi #1 dong truoc M1 + ket noi #2 M1 cham 15 giay — host toi duoc M2, full M1-M6 OK")

    # (7) v9.0 — bien the CUNG ket noi: mock handshake xong, cho 20 giay
    # (user nhap mat khau may / passcode) roi gui M1 tren CUNG ket noi
    # #1 — host PHAI toi duoc M2 (M1_TIMEOUT 120 giay), va log phai ghi
    # ro M1 den o ket noi #1 sau ~20 giay ke tu phan hoi handshake.
    from sb_webui import STATE as _STATE7
    _STATE7.pin = "------"
    ctx7 = _make_session_ctx("123456")
    h7, m7s = socket.socketpair()
    mock7 = StrictMockDevice(m7s, ctx7["identifier"], ctx7["alt_irk"])
    stats7 = {"connections": 1, "last_step": "cho ket noi",
              "last_error": "", "probes": 0}
    host7 = {}

    def _host7():
        host7["res"] = _try_session(
            h7, ("127.0.0.1", 0), ctx7, stats=stats7,
            msg_timeout=30, save=False, conn_no=1)

    t7 = threading.Thread(target=_host7, daemon=True)
    t7.start()
    _t7 = time.time()
    passed7 = mock7.run_full("123456", m1_delay=20)
    _elapsed7 = time.time() - _t7
    t7.join(timeout=30)
    assert passed7, [t2 for p, t2 in mock7.verdicts if not p]
    assert isinstance(host7.get("res"), dict), host7
    assert _elapsed7 >= 20, "M1 phai den sau >=20 giay (mo phong nhap passcode), thuc te %.1f giay" % _elapsed7
    print("PASS: M1 cham 20 giay tren CUNG ket noi (mo phong nhap passcode) — host toi duoc M2, full M1-M6 OK")
    # (8) v9.5 — M3 TREN KET NOI KHAC (dung loi test that v9.4, IMG_6128):
    # may dong ket noi gui M2 roi mo ket noi moi gui M3 (khong handshake
    # lai) — host PHAI xac minh M3 tren ket noi moi, gui M4 (seq 0 tren
    # ket noi do), roi M5/M6. Chay qua _wait_for_session that.
    from sb_webui import STATE as _STATE8
    _STATE8.pin = "------"
    ctx8 = _make_session_ctx("123456")
    srv8 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv8.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv8.bind(("127.0.0.1", 0))
    srv8.listen(8)
    port8 = srv8.getsockname()[1]
    stats8 = {"connections": 0, "last_step": "cho ket noi",
              "last_error": "", "probes": 0}
    host8 = {}

    def _host8():
        try:
            host8["res"] = _wfs(srv8, ctx8, time.time() + 60,
                                msg_timeout=30, stats=stats8, save=False,
                                port=port8)
        except Exception as e:
            host8["err"] = e

    t8 = threading.Thread(target=_host8, daemon=True)
    t8.start()
    # Ket noi #1: handshake + M1 -> M2, roi DONG (mo phong may dong
    # ket noi sau M2 nhu may that hay lam).
    c8a = socket.create_connection(("127.0.0.1", port8), timeout=5)
    mock8a = StrictMockDevice(c8a, ctx8["identifier"], ctx8["alt_irk"])
    mock8a.send_handshake()
    assert mock8a.recv_validate_handshake(), "ket noi #1: handshake phai dat"
    mock8a.send_m1()
    assert mock8a.recv_validate_m2() is not None, "M2 phai dat tren ket noi #1"
    c8a.close()
    time.sleep(0.5)
    # Ket noi #2: GUI THANG M3 (khong handshake), dung salt/B cua M2.
    c8b = socket.create_connection(("127.0.0.1", port8), timeout=5)
    mock8b = StrictMockDevice(c8b, ctx8["identifier"], ctx8["alt_irk"])
    mock8b.salt = mock8a.salt
    mock8b.B = mock8a.B
    mock8b.send_m3("123456")
    assert mock8b.recv_validate_m4(seq=0), "M4 tren ket noi moi phai dat (seq 0)"
    mock8b.send_m5()
    assert mock8b.recv_validate_m6(seq=1), "M6 tren ket noi moi phai dat (seq 1)"
    t8.join(timeout=30)
    assert isinstance(host8.get("res"), dict), host8
    assert host8["res"]["identifier"] == ctx8["identifier"], host8
    srv8.close()
    print("PASS: M3 tren ket noi KHAC (dong sau M2, M3 thang khong handshake) — host xac minh + M4 seq 0 + M5/M6 OK")

    # (9) v9.5 — M3 SAI PIN: host phai gui M4 LOI (State=4 + Error 0x02)
    # thay vi dong im lang, roi M1 ke cap PIN MOI va ghep noi lai tron
    # ven ma KHONG can chay lai tool.
    from sb_webui import STATE as _STATE9
    _STATE9.pin = "------"
    ctx9 = _make_session_ctx("123456")
    srv9 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv9.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv9.bind(("127.0.0.1", 0))
    srv9.listen(8)
    port9 = srv9.getsockname()[1]
    stats9 = {"connections": 0, "last_step": "cho ket noi",
              "last_error": "", "probes": 0}
    host9 = {}

    def _host9():
        try:
            host9["res"] = _wfs(srv9, ctx9, time.time() + 90,
                                msg_timeout=30, stats=stats9, save=False,
                                port=port9)
        except Exception as e:
            host9["err"] = e

    t9 = threading.Thread(target=_host9, daemon=True)
    t9.start()
    # Ket noi #1: handshake + M1 -> M2 -> M3 SAI PIN -> M4 loi.
    c9a = socket.create_connection(("127.0.0.1", port9), timeout=5)
    mock9a = StrictMockDevice(c9a, ctx9["identifier"], ctx9["alt_irk"])
    mock9a.send_handshake()
    assert mock9a.recv_validate_handshake(), "ket noi #1: handshake phai dat"
    mock9a.send_m1()
    assert mock9a.recv_validate_m2() is not None, "M2 phai dat"
    mock9a.send_m3("000000")  # PIN SAI
    assert mock9a.recv_m4_error(), "M3 sai PIN: host phai gui M4 loi (State=4 + Error 0x02), khong dong im lang"
    c9a.close()
    time.sleep(0.5)
    # Ket noi #2: handshake + M1 moi -> M2 moi + PIN MOI -> M3 dung -> M4/M5/M6.
    c9b = socket.create_connection(("127.0.0.1", port9), timeout=5)
    mock9b = StrictMockDevice(c9b, ctx9["identifier"], ctx9["alt_irk"])
    mock9b.send_handshake()
    assert mock9b.recv_validate_handshake(), "ket noi #2: handshake phai dat"
    mock9b.send_m1()
    assert mock9b.recv_validate_m2() is not None, "M2 moi phai dat"
    pin9 = None
    for _ in range(20):
        pin9 = default_pin_reader()
        if pin9 and pin9 != "------":
            break
        pin9 = None
        time.sleep(0.1)
    assert pin9 and pin9 != "123456", "M1 ke phai cap PIN MOI (khac 123456), nhan %r" % pin9
    mock9b.send_m3(pin9)
    assert mock9b.recv_validate_m4(), "M4 voi PIN moi phai dat"
    mock9b.send_m5()
    assert mock9b.recv_validate_m6(), "M6 voi PIN moi phai dat"
    t9.join(timeout=30)
    assert isinstance(host9.get("res"), dict), host9
    assert host9["res"]["identifier"] == ctx9["identifier"], host9
    srv9.close()
    print("PASS: M3 sai PIN — host gui M4 loi + M1 ke cap PIN MOI + ghep noi lai tron ven khong can chay lai tool OK")
    # (10) v11.0 — M3 DANG PADDED (test AM): mock tinh proof bang code
    # RIENG (bien the "padded": u pad, K = SHA512(S pad 384), M dung
    # A/B pad 384) — host CHI kiem tra dang duy nhat (siboot-single)
    # nen PHAI gui M4 LOI 0x02, khong duoc khop dang padded nua. Dang
    # padded la dang HAP-spec cu — may that khong dung dang nay.
    from sb_webui import STATE as _STATE10
    _STATE10.pin = "------"
    ctx10 = _make_session_ctx("123456")
    h10, m10s = socket.socketpair()
    mock10 = StrictMockDevice(m10s, ctx10["identifier"], ctx10["alt_irk"])
    stats10 = {"connections": 0, "last_step": "cho ket noi",
               "last_error": "", "probes": 0}
    host10 = {}

    def _host10():
        try:
            host10["res"] = _try_session(
                h10, ("127.0.0.1", 0), ctx10, stats=stats10,
                msg_timeout=10, save=False)
        except Exception as e:
            host10["err"] = e

    t10 = threading.Thread(target=_host10, daemon=True)
    t10.start()
    mock10.send_handshake()
    assert mock10.recv_validate_handshake(), "10: handshake phai dat"
    mock10.send_m1()
    assert mock10.recv_validate_m2() is not None, "10: M2 phai dat"
    # Can A ngan: neu A day 384 byte thi A toi thieu == A pad 384 nen
    # dang padded TRUNG dang duy nhat — host dung nhan, test am sai.
    mock10.send_m3("123456", variant="padded", force_short_a=True)
    assert mock10.recv_m4_error(), "10: M3 dang padded — host PHAI gui M4 loi (chi chap nhan dang duy nhat)"
    mock10.conn.close()
    t10.join(timeout=15)
    print("PASS: M3 dang PADDED (test am) — host TU CHOI, gui M4 loi 0x02, chi chap nhan dang duy nhat")

    # (11) v11.0 — M3 DANG MIN-U (test AM): u = H(A toi thieu || B toi
    # thieu), K = SHA512(S toi thieu), M dung A/B toi thieu — host CHI
    # kiem tra dang duy nhat nen PHAI gui M4 LOI 0x02. Can A ngan
    # (force_short_a) nhu test 10 — neu A day 384 byte thi min-u trung
    # dang duy nhat va host dung nhan.
    from sb_webui import STATE as _STATE11
    _STATE11.pin = "------"
    ctx11 = _make_session_ctx("123456")
    h11, m11s = socket.socketpair()
    mock11 = StrictMockDevice(m11s, ctx11["identifier"], ctx11["alt_irk"])
    stats11 = {"connections": 0, "last_step": "cho ket noi",
               "last_error": "", "probes": 0}
    host11 = {}

    def _host11():
        try:
            host11["res"] = _try_session(
                h11, ("127.0.0.1", 0), ctx11, stats=stats11,
                msg_timeout=10, save=False)
        except Exception as e:
            host11["err"] = e

    t11 = threading.Thread(target=_host11, daemon=True)
    t11.start()
    mock11.send_handshake()
    assert mock11.recv_validate_handshake(), "11: handshake phai dat"
    mock11.send_m1()
    assert mock11.recv_validate_m2() is not None, "11: M2 phai dat"
    mock11.send_m3("123456", variant="min-u", force_short_a=True)
    assert mock11.recv_m4_error(), "11: M3 dang min-u — host PHAI gui M4 loi (chi chap nhan dang duy nhat)"
    mock11.conn.close()
    t11.join(timeout=15)
    print("PASS: M3 dang MIN-U (test am) — host TU CHOI, gui M4 loi 0x02, chi chap nhan dang duy nhat")

    # (12) v11.0 — M3 VOI H(g) DANG g384 (test AM): mock tinh proof voi
    # H(g) dung g pad 384 — host CHI kiem tra dang duy nhat (H(g) 1
    # byte) nen PHAI gui M4 LOI 0x02. Dang g384 trong H(g) khong con
    # duoc thu nua (bo 16 bien the).
    from sb_webui import STATE as _STATE12
    _STATE12.pin = "------"
    ctx12 = _make_session_ctx("123456")
    h12, m12s = socket.socketpair()
    mock12 = StrictMockDevice(m12s, ctx12["identifier"], ctx12["alt_irk"])
    stats12 = {"connections": 0, "last_step": "cho ket noi",
               "last_error": "", "probes": 0}
    host12 = {}

    def _host12():
        try:
            host12["res"] = _try_session(
                h12, ("127.0.0.1", 0), ctx12, stats=stats12,
                msg_timeout=10, save=False)
        except Exception as e:
            host12["err"] = e

    t12 = threading.Thread(target=_host12, daemon=True)
    t12.start()
    mock12.send_handshake()
    assert mock12.recv_validate_handshake(), "12: handshake phai dat"
    mock12.send_m1()
    assert mock12.recv_validate_m2() is not None, "12: M2 phai dat"
    mock12.send_m3("123456", h_g_form="g384")
    assert mock12.recv_m4_error(), "12: M3 voi H(g) g384 — host PHAI gui M4 loi (chi chap nhan H(g) 1 byte)"
    mock12.conn.close()
    t12.join(timeout=15)
    print("PASS: M3 voi H(g) dang g384 (test am) — host TU CHOI, gui M4 loi 0x02, chi chap nhan H(g) 1 byte")

    # (13) v11.0 — M3 VOI k DANG g384, LAN DAU TIEN (dang duy nhat):
    # host khoi dong bang k=g384 ngay tu M2 (theo siboot) nen mock
    # dung k=g384 PHAI khop M3 NGAY LAN 1 — khong can doi to hop,
    # khong can Pair 3 lan nhu v9.7. Day la test (a): ghep lan dau
    # da qua. Chung minh dang duy nhat la dap an (may that ghep duoc
    # sau 3-4 lan vi to hop g384 nam o lan 3-4 cua vong xoay cu).
    from sb_webui import STATE as _STATE13
    _STATE13.pin = "------"
    ctx13 = _make_session_ctx("123456")
    srv13 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv13.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv13.bind(("127.0.0.1", 0))
    srv13.listen(8)
    port13 = srv13.getsockname()[1]
    stats13 = {"connections": 0, "last_step": "cho ket noi",
               "last_error": "", "probes": 0}
    host13 = {}

    def _host13():
        try:
            host13["res"] = _wfs(srv13, ctx13, time.time() + 60,
                                 msg_timeout=30, stats=stats13, save=False,
                                 port=port13)
        except Exception as e:
            host13["err"] = e

    t13 = threading.Thread(target=_host13, daemon=True)
    t13.start()
    _c13 = socket.create_connection(("127.0.0.1", port13), timeout=5)
    _m13 = StrictMockDevice(_c13, ctx13["identifier"], ctx13["alt_irk"])
    _m13.send_handshake()
    assert _m13.recv_validate_handshake(), "lan 1: handshake phai dat"
    _m13.send_m1()
    assert _m13.recv_validate_m2() is not None, "M2 lan 1 phai dat"
    assert ctx13.get("k_form") == "g384", \
        "host phai khoi dong bang k=g384, nhan %r" % ctx13.get("k_form")
    assert ctx13.get("username") == "Pair-Setup", \
        "host phai dung dinh danh Pair-Setup, nhan %r" % ctx13.get("username")
    _m13.send_m3("123456", k_g_form="g384")
    assert _m13.recv_validate_m4(), "M4 voi k=g384 o lan 1 phai dat (dang duy nhat)"
    assert ctx13.get("m3_total", 0) == 0, \
        "M3 phai khop ngay lan dau (m3_total phai = 0), nhan %r" % ctx13.get("m3_total")
    _m13.send_m5()
    assert _m13.recv_validate_m6(), "M6 voi k=g384 o lan 1 phai dat"
    t13.join(timeout=60)
    assert isinstance(host13.get("res"), dict), host13
    assert host13["res"]["identifier"] == ctx13["identifier"], host13
    srv13.close()
    print("PASS: M3 voi k dang g384 — KHOP NGAY LAN 1 (dang duy nhat siboot-single), tron M1-M6 OK")

    # (14) v11.0 — M3 VOI DINH DANH = UUID cua host (test AM): host
    # KHONG xoay dinh danh nua — dinh danh LUON "Pair-Setup". Mock
    # dung dinh danh UUID thi M3 that bai ca 2 lan; sau 2 lan that bai
    # lien tiep host chi doi k_form g384 -> g1 (dinh danh VAN
    # "Pair-Setup"), lan 3-4 van M4 loi vi dinh danh van sai. Chung
    # minh host khong bao gio thu dinh danh UUID nua.
    from sb_webui import STATE as _STATE14
    _STATE14.pin = "------"
    ctx14 = _make_session_ctx("123456")
    srv14 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv14.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv14.bind(("127.0.0.1", 0))
    srv14.listen(8)
    port14 = srv14.getsockname()[1]
    stats14 = {"connections": 0, "last_step": "cho ket noi",
               "last_error": "", "probes": 0}
    host14 = {}

    def _host14():
        try:
            host14["res"] = _wfs(srv14, ctx14, time.time() + 120,
                                 msg_timeout=30, stats=stats14, save=False,
                                 port=port14)
        except Exception as e:
            host14["err"] = e

    t14 = threading.Thread(target=_host14, daemon=True)
    t14.start()
    _uuid14 = ctx14["identifier"]
    _prev14 = "123456"
    for _round14 in (1, 2, 3, 4):
        _c14 = socket.create_connection(("127.0.0.1", port14), timeout=5)
        _m14 = StrictMockDevice(_c14, ctx14["identifier"], ctx14["alt_irk"])
        _m14.send_handshake()
        assert _m14.recv_validate_handshake(), "lan %d: handshake phai dat" % _round14
        _m14.send_m1()
        assert _m14.recv_validate_m2() is not None, "M2 lan %d phai dat" % _round14
        if _round14 == 1:
            _pin14 = "123456"
        else:
            _pin14 = None
            for _ in range(20):
                _pin14 = default_pin_reader()
                if _pin14 and _pin14 not in ("------", _prev14):
                    break
                _pin14 = None
                time.sleep(0.1)
            assert _pin14, "M1 lan %d phai cap PIN MOI (khac PIN lan truoc)" % _round14
        _prev14 = _pin14
        _m14.send_m3(_pin14, username=_uuid14)
        assert _m14.recv_m4_error(), "M3 dinh danh UUID o lan %d: host phai gui M4 loi" % _round14
        _c14.close()
        time.sleep(0.5)
        assert ctx14.get("username") == "Pair-Setup", \
            "dinh danh host phai LUON Pair-Setup, nhan %r" % ctx14.get("username")
        if _round14 == 2:
            assert ctx14.get("k_form") == "g1", \
                "sau 2 lan that bai, host chi doi k sang g1, nhan %r" % ctx14.get("k_form")
        if _round14 == 3:
            # Lan 3 moi that bai lan 1 voi k=g1 — chua doi (can 2 lan
            # lien tiep moi doi), k van g1.
            assert ctx14.get("k_form") == "g1", \
                "sau 1 lan that bai voi k=g1, host phai GIU k=g1, nhan %r" % ctx14.get("k_form")
        if _round14 == 4:
            # Lan 4 that bai lan 2 voi k=g1 — host doi lai k=g384
            # (vong 2 to hop), dinh danh van khong doi.
            assert ctx14.get("k_form") == "g384", \
                "sau 2 lan that bai voi k=g1, host doi lai k=g384, nhan %r" % ctx14.get("k_form")
    # Dong listener de _wfs thoat (het deadline se nem loi — chi can
    # biet host khong crash vi dinh danh UUID).
    srv14.close()
    t14.join(timeout=15)
    print("PASS: M3 voi dinh danh UUID host — host KHONG xoay dinh danh (luon Pair-Setup), chi doi k g384->g1 sau 2 lan that bai, M3 UUID luon M4 loi")

    # (15) v9.8 — TRON LUONG: Pair-Setup (mock nghiem ngat) ->
    # Pair-Verify -> createListener -> TLS-PSK -> CDTunnel -> RSD ->
    # lockdownd GetValue, TRONG 1 LAN CHAY, KHONG can user bam them
    # (chung minh auto-continue sau Pair-Setup — dung loi 20:53:30
    # tren may that: ghep xong roi khong thay gi nua).
    # v11.4: lockdownd tran 62078 + QueryType BO — host moi dung RSD
    # (RemoteXPC handshake -> ban dich vu -> GetValue sau StartService).
    import tempfile as _tf
    import sb_pairing as _sbp
    import sb_rppairing as _sbrp
    _tmp15 = _tf.mkdtemp(prefix="signboot-v98-fullflow-")
    _old_pf = _sbrp.PAIRING_FILE
    _old_host = _sbrp.RPPAIRING_HOST
    _old_find = _sbrp.find_rppairing_port
    try:
        from sb_webui import STATE as _STATE15
        _STATE15.pin = "------"
        _sbrp.PAIRING_FILE = os.path.join(_tmp15, "rppairing.json")
        import sb_pairsetup as _sbps
        _sbps.PAIRING_FILE = os.path.join(_tmp15, "rppairing.json")
        _sbrp.RPPAIRING_HOST = "127.0.0.1"
        ctx15 = _make_session_ctx("123456")
        h15, m15s = socket.socketpair()
        mock15 = StrictMockDevice(m15s, ctx15["identifier"], ctx15["alt_irk"])
        stats15 = {"connections": 0, "last_step": "cho ket noi",
                   "last_error": "", "probes": 0}
        host15 = {}

        def _host15():
            host15["res"] = _try_session(
                h15, ("127.0.0.1", 0), ctx15, stats=stats15,
                msg_timeout=10, save=True)

        t15 = threading.Thread(target=_host15, daemon=True)
        t15.start()
        passed15 = mock15.run_full("123456")
        t15.join(timeout=15)
        assert passed15, [t2 for p, t2 in mock15.verdicts if not p]
        assert isinstance(host15.get("res"), dict), host15
        # File ghep noi PHAI duoc luu (mode 0600) — neu khong thi
        # Pair-Verify sau khong co gi de doc.
        _pf15 = os.path.join(_tmp15, "rppairing.json")
        assert os.path.exists(_pf15), "rppairing.json phai duoc luu sau Pair-Setup"
        assert oct(os.stat(_pf15).st_mode & 0o777) == "0o600", oct(os.stat(_pf15).st_mode)
        with open(_pf15) as _f15:
            _pairing15 = json.load(_f15)
        assert mock15.dev_seed is not None and mock15.dev_pub is not None, \
            "mock phai luu khoa lau dai cua may o send_m5"
        # Mock may phia sau Pair-Setup.
        _srv15 = MockRPPairingServer(_pairing15, mock15.dev_seed,
                                     mock15.dev_pub)
        _t15s = threading.Thread(target=_srv15.serve, daemon=True)
        _t15s.start()
        for _ in range(50):
            if _srv15.port:
                break
            time.sleep(0.1)
        assert _srv15.port, "mock RPPairing server phai mo cong"
        _sbrp.find_rppairing_port = lambda: _srv15.port
        # Luong that cua host: doc file ghep noi -> Pair-Verify ->
        # createListener -> TLS-PSK -> CDTunnel -> RSD -> GetValue.
        _ses15 = _sbp.connect_lockdown()
        try:
            _info15 = _sbp.query_device_info(_ses15)
        finally:
            _ses15.close()
        assert _info15.get("UniqueDeviceID", "").startswith("MOCK-UDID"), _info15
        assert _info15.get("DeviceName") == "Mock iPhone", _info15
        assert _info15.get("ProductVersion") == "27.0", _info15
        _t15s.join(timeout=15)
        assert _srv15._err is None, "mock RPPairing server loi: %r" % (_srv15._err,)
        print("PASS: TRON LUONG v9.8 — Pair-Setup -> Pair-Verify -> "
              "createListener -> TLS-PSK -> CDTunnel -> RSD -> lockdownd "
              "GetValue (UDID=MOCK-UDID...) trong 1 lan chay, khong can "
              "user bam them")
    finally:
        _sbrp.PAIRING_FILE = _old_pf
        _sbrp.RPPAIRING_HOST = _old_host
        _sbrp.find_rppairing_port = _old_find
        import sb_pairsetup as _sbps2
        _sbps2.PAIRING_FILE = _old_pf

    # (16) v9.8 — M5: (a) chu ky dang Pair-Verify (dev_pub||ident||
    # host_pub) van duoc chap nhan (du phong thu 2); (b) v10.0 HOI QUY
    # v9.8: chu ky SAI hoan toan -> host CHI WARN + TIEP TUC gui M6 +
    # luu file (nhu v9.7 — chinh nho vay ma lan ghep that 20:53:30 moi
    # thanh cong du M5 khong khop), Pair-Verify sau moi la bai test that.
    import tempfile as _tf16
    import sb_pairsetup as _sbps16
    import sb_rppairing as _sbrp16
    # (16a) M5 dang host_pub.
    _tmp16a = _tf16.mkdtemp(prefix="signboot-v98-m5a-")
    _old16 = _sbrp16.PAIRING_FILE
    try:
        from sb_webui import STATE as _STATE16a
        _STATE16a.pin = "------"
        _sbps16.PAIRING_FILE = os.path.join(_tmp16a, "rppairing.json")
        _sbrp16.PAIRING_FILE = os.path.join(_tmp16a, "rppairing.json")
        ctx16a = _make_session_ctx("123456")
        h16a, m16as = socket.socketpair()
        mock16a = StrictMockDevice(m16as, ctx16a["identifier"], ctx16a["alt_irk"])
        stats16a = {"connections": 0, "last_step": "cho ket noi",
                    "last_error": "", "probes": 0}
        host16a = {}

        def _host16a():
            host16a["res"] = _try_session(
                h16a, ("127.0.0.1", 0), ctx16a, stats=stats16a,
                msg_timeout=10, save=True)

        t16a = threading.Thread(target=_host16a, daemon=True)
        t16a.start()
        # Mock gui M5 dang host_pub thay vi spec — host phai khop
        # candidate thu 2 roi tron M1-M6.
        _orig_send_m5 = mock16a.send_m5
        mock16a.send_m5 = lambda: _orig_send_m5(
            "host_pub", host_pub=ctx16a["host_pub"])
        passed16a = mock16a.run_full("123456")
        t16a.join(timeout=15)
        assert passed16a, [t2 for p, t2 in mock16a.verdicts if not p]
        assert isinstance(host16a.get("res"), dict), host16a
        print("PASS: M5 dang Pair-Verify (dev_pub||ident||host_pub) — "
              "host khop candidate thu 2, tron M1-M6 OK")
    finally:
        _sbps16.PAIRING_FILE = _old16
        _sbrp16.PAIRING_FILE = _old16

    # (16b) M5 chu ky SAI hoan toan.
    _tmp16b = _tf16.mkdtemp(prefix="signboot-v98-m5b-")
    try:
        from sb_webui import STATE as _STATE16b
        _STATE16b.pin = "------"
        _STATE16b.error = None
        _sbps16.PAIRING_FILE = os.path.join(_tmp16b, "rppairing.json")
        _sbrp16.PAIRING_FILE = os.path.join(_tmp16b, "rppairing.json")
        ctx16b = _make_session_ctx("123456")
        h16b, m16bs = socket.socketpair()
        mock16b = StrictMockDevice(m16bs, ctx16b["identifier"], ctx16b["alt_irk"])
        stats16b = {"connections": 0, "last_step": "cho ket noi",
                    "last_error": "", "probes": 0}
        host16b = {}

        # Dung _wait_for_session qua 1 listener that de test loi
        # M5 o cap _wait_for_session (noi loi duoc bao len tren).
        _srv16b = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        _srv16b.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        _srv16b.bind(("127.0.0.1", 0))
        _srv16b.listen(8)
        _port16b = _srv16b.getsockname()[1]
        _host16b = {}

        def _host16b2():
            try:
                host16b["res"] = _wfs(
                    _srv16b, ctx16b, time.time() + 30, msg_timeout=10,
                    stats=stats16b, save=True, port=_port16b)
            except Exception as e:
                host16b["err"] = e

        t16b = threading.Thread(target=_host16b2, daemon=True)
        t16b.start()
        _c16b = socket.create_connection(("127.0.0.1", _port16b), timeout=5)
        mock16b.conn = _c16b
        mock16b.send_handshake()
        assert mock16b.recv_validate_handshake(), "16b: handshake phai dat"
        mock16b.send_m1()
        assert mock16b.recv_validate_m2() is not None, "16b: M2 phai dat"
        mock16b.send_m3("123456")
        assert mock16b.recv_validate_m4(), "16b: M4 phai dat"
        _orig16b = mock16b.send_m5
        mock16b.send_m5 = lambda: _orig16b("bad")
        mock16b.send_m5()
        # v10.0 (HOI QUY v9.8): chu ky M5 sai HOAN TOAN thi host CHI
        # WARN + TIEP TUC gui M6 + luu file (nhu v9.7) — KHONG nem loi,
        # KHONG dung luong. Pair-Verify sau moi la bai test that file
        # co dung khong (M3 da khop nen khoa phien dung).
        assert mock16b.recv_validate_m6(), "16b: M6 phai dat (host van gui M6 du M5 sai)"
        t16b.join(timeout=30)
        _srv16b.close()
        assert "err" not in host16b, "16b: M5 sai KHONG duoc nem loi nua: %r" % (host16b.get("err"),)
        assert isinstance(host16b.get("res"), dict), host16b
        _pf16b = os.path.join(_tmp16b, "rppairing.json")
        assert os.path.exists(_pf16b), \
            "16b: M5 sai -> VAN phai luu file ghep noi (Pair-Verify se kiem tra sau)"
        assert not (_STATE16b.error and "M5" in _STATE16b.error), \
            "16b: M5 sai khong phai loi chet — web KHONG duoc hien loi M5"
        print("PASS: M5 chu ky SAI HOAN TOAN v10.0 — host CHI WARN + van gui M6 + luu file (hoi quy v9.7), khong dung luong nua")
    finally:
        _sbps16.PAIRING_FILE = _old16
        _sbrp16.PAIRING_FILE = _old16

    # (17) v9.9 — STALE PAIRING (loi that IMG_6138): may da huy ghep noi
    # nhung rppairing.json cu van con -> Pair-Verify bi dong ket noi
    # (Broken pipe) -> tool TU DONG sao luu + xoa file cu, quay lai
    # Pair-Setup (PIN moi + PiP lai), ghep moi -> Pair-Verify moi ->
    # createListener -> TLS-PSK -> CDTunnel -> lockdownd QueryType,
    # KHONG can user xoa file hay chay lai tool.
    import tempfile as _tf17
    import sb_pairing as _sbp17
    import sb_pairsetup as _sbps17
    import sb_rppairing as _sbrp17
    _tmp17 = _tf17.mkdtemp(prefix="signboot-v99-stale-")
    _old_pf17 = _sbrp17.PAIRING_FILE
    _old_host17 = _sbrp17.RPPAIRING_HOST
    _old_find17 = _sbrp17.find_rppairing_port
    _old_ctx17 = _sbps17._make_session_ctx
    _old_adv17 = _sbps17.MDNSAdvertiser
    _ka17 = None
    _old_ka17 = None
    try:
        import sb_keepalive as _ka17
        _old_ka17 = _ka17.KeepAlive
    except Exception:
        _ka17 = None
    try:
        from sb_webui import STATE as _STATE17
        _STATE17.pin = "------"
        _sbrp17.PAIRING_FILE = os.path.join(_tmp17, "rppairing.json")
        _sbps17.PAIRING_FILE = os.path.join(_tmp17, "rppairing.json")
        _sbrp17.RPPAIRING_HOST = "127.0.0.1"
        # --- Giai doan A: ghep that 1 lan de co file ghep noi hop le.
        ctx17a = _make_session_ctx("123456")
        h17a, m17as = socket.socketpair()
        mock17a = StrictMockDevice(m17as, ctx17a["identifier"], ctx17a["alt_irk"])
        stats17a = {"connections": 0, "last_step": "cho ket noi",
                    "last_error": "", "probes": 0}
        host17a = {}

        def _host17a():
            host17a["res"] = _try_session(
                h17a, ("127.0.0.1", 0), ctx17a, stats=stats17a,
                msg_timeout=10, save=True)

        t17a = threading.Thread(target=_host17a, daemon=True)
        t17a.start()
        assert mock17a.run_full("123456"), [t2 for p, t2 in mock17a.verdicts if not p]
        t17a.join(timeout=15)
        assert isinstance(host17a.get("res"), dict), host17a
        _pf17 = os.path.join(_tmp17, "rppairing.json")
        assert os.path.exists(_pf17), "giai doan A: rppairing.json phai duoc luu"
        with open(_pf17) as _f17a:
            _old_pairing17 = json.load(_f17a)
        assert _old_pairing17.get("device_ed_public_b64"), "file cu phai co khoa may"
        assert mock17a.dev_seed is not None and mock17a.dev_pub is not None
        # --- Giai doan B: mock may DA HUY GHEP NOI — nhan handshake roi
        # RST-dong ket noi ngay (host gui M1 se gap Broken pipe, dung loi
        # that IMG_6138). Chi mo 1 ket noi.
        _stale_srv17 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        _stale_srv17.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        _stale_srv17.bind(("127.0.0.1", 0))
        _stale_srv17.listen(1)
        _stale_srv17.settimeout(30)
        _stale_port17 = _stale_srv17.getsockname()[1]

        def _stale17():
            try:
                _c17, _a17 = _stale_srv17.accept()
                try:
                    _c17.settimeout(10)
                    _hdr17 = b""
                    while len(_hdr17) < 11:
                        _chunk17 = _c17.recv(11 - len(_hdr17))
                        if not _chunk17:
                            return
                        _hdr17 += _chunk17
                    _n17 = struct.unpack(">H", _hdr17[9:11])[0]
                    _body17 = b""
                    while len(_body17) < _n17:
                        _chunk17 = _c17.recv(_n17 - len(_body17))
                        if not _chunk17:
                            return
                        _body17 += _chunk17
                    _rep17 = json.dumps({"message": {"plain": {"_0": {"response": {"_0": {"hostOptions": {"wireProtocolVersion": 19}}}}}}}).encode()
                    _c17.sendall(MAGIC + struct.pack(">H", len(_rep17)) + _rep17)
                finally:
                    try:
                        _c17.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                                        struct.pack("ii", 1, 0))
                    except Exception:
                        pass
                    _c17.close()
            except Exception:
                pass

        threading.Thread(target=_stale17, daemon=True).start()
        # --- Giai doan C: mock iPhone cho lan Pair-Setup MOI (chay sau
        # khi tool tu quay lai buoc 2/7). run_pair_setup_host mo listener
        # cong ngau nhien + quang ba mDNS — test moc cong qua lop gia
        # MDNSAdvertiser (chi ghi lai cong, khong quang ba that) va moc
        # ctx de biet truoc identifier/alt_irk.
        _ps_port17 = [None]
        _fresh17 = {"port": None}

        class _DummyAdv17:
            def __init__(self, instance, host_name, port, txt=None, host_ip=None):
                _ps_port17[0] = port
            def start(self):
                pass
            def stop(self):
                pass

        class _DummyKeepAlive17:
            def __init__(self, *a, **k):
                pass
            def start(self):
                pass
            def stop(self):
                pass

        ctx17b = _old_ctx17(None)
        _sbps17._make_session_ctx = lambda pin=None: ctx17b
        _sbps17.MDNSAdvertiser = _DummyAdv17
        if _ka17 is not None:
            _ka17.KeepAlive = _DummyKeepAlive17
        _pair_setup_mock17 = {}

        def _mock_pair_setup17():
            try:
                for _ in range(300):
                    if _ps_port17[0]:
                        break
                    time.sleep(0.1)
                assert _ps_port17[0], "run_pair_setup_host phai mo listener (mock thay cong qua MDNSAdvertiser)"
                _c = socket.create_connection(("127.0.0.1", _ps_port17[0]), timeout=10)
                _m = StrictMockDevice(_c, ctx17b["identifier"], ctx17b["alt_irk"])
                _m.send_handshake()
                assert _m.recv_validate_handshake(), "17: handshake Pair-Setup moi phai dat"
                _m.send_m1()
                assert _m.recv_validate_m2() is not None, "17: M2 Pair-Setup moi phai dat"
                # PIN moi do host cap o M1 — doc o noi user thay.
                _pin = None
                for _ in range(100):
                    _pin = default_pin_reader()
                    if _pin and _pin not in ("------", "123456"):
                        break
                    _pin = None
                    time.sleep(0.1)
                assert _pin, "17: host phai cap PIN MOI o M1 cua lan Pair-Setup moi"
                _pair_setup_mock17["pin"] = _pin
                _m.send_m3(_pin)
                assert _m.recv_validate_m4(), "17: M4 Pair-Setup moi phai dat"
                _m.send_m5()
                assert _m.recv_validate_m6(), "17: M6 Pair-Setup moi phai dat"
                assert _m.dev_seed is not None and _m.dev_pub is not None
                # May moi vua ghep xong: doi file ghep noi MOI duoc luu
                # (host luu SAU khi gui M6 — doc som se thay file cu),
                # roi mo RPPairing server moi de host Pair-Verify tiep.
                _new_pairing17 = None
                for _ in range(100):
                    try:
                        with open(_pf17) as _f17b:
                            _cand17 = json.load(_f17b)
                        if _cand17.get("identifier") != _old_pairing17["identifier"]:
                            _new_pairing17 = _cand17
                            break
                    except Exception:
                        pass
                    time.sleep(0.1)
                assert _new_pairing17 is not None, "17: file ghep noi moi phai duoc luu sau M6"
                _srv17 = MockRPPairingServer(_new_pairing17, _m.dev_seed, _m.dev_pub)
                _t17s = threading.Thread(target=_srv17.serve, daemon=True)
                _t17s.start()
                for _ in range(50):
                    if _srv17.port:
                        break
                    time.sleep(0.1)
                assert _srv17.port, "17: mock RPPairing moi phai mo cong"
                _fresh17["port"] = _srv17.port
                _pair_setup_mock17["srv"] = _srv17
            except Exception as e:
                _pair_setup_mock17["err"] = e

        threading.Thread(target=_mock_pair_setup17, daemon=True).start()
        # find_rppairing_port: lan 1 -> cong may cu (stale), lan 2 tro
        # di -> doi mock RPPairing MOI mo cong xong roi tra cong do.
        _find_calls17 = {"n": 0}

        def _find17():
            _find_calls17["n"] += 1
            if _find_calls17["n"] == 1:
                return _stale_port17
            for _ in range(300):
                if _fresh17["port"]:
                    return _fresh17["port"]
                time.sleep(0.1)
            raise AssertionError("17: mock RPPairing moi khong mo cong kip")

        _sbrp17.find_rppairing_port = _find17
        # --- Luong THAT cua host: phai tu khoi phuc + chay tron toi
        # lockdownd QueryType, khong nem loi. Chay o thread rieng co
        # gioi han thoi gian (Pair-Setup that cho toi 600 giay neu mock
        # hong — test khong duoc treo theo).
        host17 = {}

        def _host17():
            try:
                host17["tun"] = _sbp17.connect_lockdown()
            except Exception as e:
                host17["err"] = e

        t17 = threading.Thread(target=_host17, daemon=True)
        t17.start()
        t17.join(timeout=150)
        assert not t17.is_alive(), "17: connect_lockdown phai xong trong 150 giay"
        assert "err" not in host17, "17: host PHAI tu khoi phuc, khong duoc nem loi: host_err=%r srv_err=%r mock_err=%r" % (host17.get("err"), getattr(_pair_setup_mock17.get("srv"), "_err", None), _pair_setup_mock17.get("err"))
        assert _find_calls17["n"] == 2, "17: phai goi find_rppairing_port dung 2 lan (cu + moi), nhan %d" % _find_calls17["n"]
        assert "err" not in _pair_setup_mock17, "17: mock Pair-Setup moi loi: %r" % (_pair_setup_mock17.get("err"),)
        _new_pin17 = _pair_setup_mock17.get("pin")
        assert _new_pin17 and len(str(_new_pin17)) == 6 and str(_new_pin17) != "123456", \
            "17: lan Pair-Setup moi phai cap PIN MOI 6 so (khac PIN cu), nhan %r" % (_new_pin17,)
        # File cu da duoc sao luu + xoa, file hien tai la file moi.
        import glob as _glob17
        _baks17 = _glob17.glob(_pf17 + ".bak.*")
        assert len(_baks17) == 1, "17: phai co DUNG 1 file backup, nhan %s" % _baks17
        assert oct(os.stat(_baks17[0]).st_mode & 0o777) == "0o600", "17: backup phai mode 0600"
        with open(_baks17[0]) as _f17c:
            assert json.load(_f17c)["identifier"] == _old_pairing17["identifier"], \
                "17: backup phai la file cu"
        with open(_pf17) as _f17d:
            assert json.load(_f17d)["identifier"] != _old_pairing17["identifier"], \
                "17: file hien tai phai la file moi"
        _tun17 = host17["tun"]
        try:
            _info17 = _sbp17.query_device_info(_tun17)
        finally:
            _tun17.close()
        assert _info17.get("UniqueDeviceID", "").startswith("MOCK-UDID"), _info17
        _stale_srv17.close()
        print("PASS: STALE PAIRING v9.9 — file cu -> Pair-Verify bi dong ket noi (Broken pipe) -> tool TU sao luu + xoa file cu, quay lai Pair-Setup (PIN moi), ghep moi -> Pair-Verify moi -> createListener -> TLS-PSK -> CDTunnel -> lockdownd QueryType trong 1 lan chay, khong can user xoa file hay chay lai")
    finally:
        _sbrp17.PAIRING_FILE = _old_pf17
        _sbrp17.RPPAIRING_HOST = _old_host17
        _sbrp17.find_rppairing_port = _old_find17
        _sbps17.PAIRING_FILE = _old_pf17
        _sbps17._make_session_ctx = _old_ctx17
        _sbps17.MDNSAdvertiser = _old_adv17
        if _ka17 is not None and _old_ka17 is not None:
            _ka17.KeepAlive = _old_ka17

    # (18) v9.9 — VPN TAT: khong noi duoc ngay tu dau (khong tim duoc
    # cong / connection refused) -> bao RO "LocalDevVPN chua bat",
    # KHONG xoa file ghep noi (bat VPN roi chay lai la dung tiep duoc).
    import tempfile as _tf18
    import glob as _glob18
    import sb_pairing as _sbp18
    import sb_rppairing as _sbrp18
    from sb_common import PairingDiagnosisError as _PDE18
    _tmp18 = _tf18.mkdtemp(prefix="signboot-v99-vpnoff-")
    _old_pf18 = _sbrp18.PAIRING_FILE
    _old_host18 = _sbrp18.RPPAIRING_HOST
    _old_find18 = _sbrp18.find_rppairing_port
    try:
        _sbrp18.PAIRING_FILE = os.path.join(_tmp18, "rppairing.json")
        _sbrp18.RPPAIRING_HOST = "127.0.0.1"
        # File ghep noi hop le (gia) — chi can du truong de host bo qua
        # Pair-Setup va thu Pair-Verify thang.
        _seed18, _pub18 = _sbrp18.gen_ed25519_keypair()
        _pairing18 = {"identifier": "VPN-OFF-TEST",
                      "ed_private_seed_b64": base64.b64encode(_seed18).decode(),
                      "ed_public_b64": base64.b64encode(_pub18).decode(),
                      "device_ed_public_b64": base64.b64encode(_pub18).decode(),
                      "psk_b64": None, "source": "signboot-new"}
        _sbrp18.save_rppairing_file(_pairing18)
        _pf18 = os.path.join(_tmp18, "rppairing.json")
        with open(_pf18, "rb") as _f18:
            _before18 = _f18.read()
        # (18a) khong tim duoc cong RPPairing nao (quet khong thay).
        _sbrp18.find_rppairing_port = lambda: None
        try:
            _sbp18.connect_lockdown()
            raise AssertionError("18a: VPN tat phai nem loi, khong duoc tra ket qua")
        except _PDE18 as _e18a:
            assert "LocalDevVPN" in str(_e18a), str(_e18a)
            assert "Che do nha phat trien" not in str(_e18a), \
                "18a: loi VPN phai RIENG, khong duoc kem checklist 4 diem chung"
        with open(_pf18, "rb") as _f18:
            assert _f18.read() == _before18, "18a: VPN tat KHONG duoc xoa file ghep noi"
        assert not _glob18.glob(_pf18 + ".bak.*"), "18a: VPN tat KHONG duoc tao backup"
        # (18b) cong tra ve nhung khong co gi nghe (connection refused).
        _closed18 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        _closed18.bind(("127.0.0.1", 0))
        _closed_port18 = _closed18.getsockname()[1]
        _closed18.close()
        _sbrp18.find_rppairing_port = lambda: _closed_port18
        try:
            _sbp18.connect_lockdown()
            raise AssertionError("18b: connection refused phai nem loi")
        except _PDE18 as _e18b:
            assert "LocalDevVPN" in str(_e18b), str(_e18b)
        with open(_pf18, "rb") as _f18:
            assert _f18.read() == _before18, "18b: connection refused KHONG duoc xoa file ghep noi"
        assert not _glob18.glob(_pf18 + ".bak.*"), "18b: connection refused KHONG duoc tao backup"
        print("PASS: VPN TAT v9.9 — khong tim duoc cong + connection refused deu bao RO 'LocalDevVPN chua bat' (khong checklist 4 diem), file ghep noi VAN CON NGUYEN")
    finally:
        _sbrp18.PAIRING_FILE = _old_pf18
        _sbrp18.RPPAIRING_HOST = _old_host18
        _sbrp18.find_rppairing_port = _old_find18

    # (19) v10.0 — HOI QUY M5 (loi that IMG_6139 + xac nhan 21:58):
    # file cu -> Pair-Verify bi dong ket noi (may da huy ghep noi) ->
    # tool tu sao luu + xoa file cu -> Pair-Setup moi, may ky M5 bang
    # material LA (khong phai 1 trong 3 dang host biet — dung nhu may
    # that) -> host CHI WARN + van gui M6 + luu file -> Pair-Verify
    # moi -> createListener -> TLS-PSK -> CDTunnel -> lockdownd
    # QueryType trong 1 lan chay. Neu M5 van la loi chet nhu v9.8 thi
    # test nay that bai ngay o Pair-Setup moi (khong co file moi).
    import tempfile as _tf19
    import sb_pairing as _sbp19
    import sb_pairsetup as _sbps19
    import sb_rppairing as _sbrp19
    _tmp19 = _tf19.mkdtemp(prefix="signboot-v100-m5bad-")
    _old_pf19 = _sbrp19.PAIRING_FILE
    _old_host19 = _sbrp19.RPPAIRING_HOST
    _old_find19 = _sbrp19.find_rppairing_port
    _old_ctx19 = _sbps19._make_session_ctx
    _old_adv19 = _sbps19.MDNSAdvertiser
    _ka19 = None
    _old_ka19 = None
    try:
        import sb_keepalive as _ka19
        _old_ka19 = _ka19.KeepAlive
    except Exception:
        _ka19 = None
    try:
        from sb_webui import STATE as _STATE19
        _STATE19.pin = "------"
        _sbrp19.PAIRING_FILE = os.path.join(_tmp19, "rppairing.json")
        _sbps19.PAIRING_FILE = os.path.join(_tmp19, "rppairing.json")
        _sbrp19.RPPAIRING_HOST = "127.0.0.1"
        # File cu gia (nhu test 18) — chi can du truong de host thu
        # Pair-Verify thang thay vi Pair-Setup.
        _seed19, _pub19 = _sbrp19.gen_ed25519_keypair()
        _pairing19 = {"identifier": "V100-M5BAD-STALE",
                      "ed_private_seed_b64": base64.b64encode(_seed19).decode(),
                      "ed_public_b64": base64.b64encode(_pub19).decode(),
                      "device_ed_public_b64": base64.b64encode(_pub19).decode(),
                      "psk_b64": None, "source": "signboot-new"}
        _sbrp19.save_rppairing_file(_pairing19)
        _pf19 = os.path.join(_tmp19, "rppairing.json")
        # May cu: nhan handshake roi RST-dong ket noi ngay.
        _stale_srv19 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        _stale_srv19.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        _stale_srv19.bind(("127.0.0.1", 0))
        _stale_srv19.listen(1)
        _stale_srv19.settimeout(30)
        _stale_port19 = _stale_srv19.getsockname()[1]

        def _stale19():
            try:
                _c19, _a19 = _stale_srv19.accept()
                try:
                    _c19.settimeout(10)
                    _hdr19 = b""
                    while len(_hdr19) < 11:
                        _chunk19 = _c19.recv(11 - len(_hdr19))
                        if not _chunk19:
                            return
                        _hdr19 += _chunk19
                    _n19 = struct.unpack(">H", _hdr19[9:11])[0]
                    _body19 = b""
                    while len(_body19) < _n19:
                        _chunk19 = _c19.recv(_n19 - len(_body19))
                        if not _chunk19:
                            return
                        _body19 += _chunk19
                    _rep19 = json.dumps({"message": {"plain": {"_0": {"response": {"_0": {"hostOptions": {"wireProtocolVersion": 19}}}}}}}).encode()
                    _c19.sendall(MAGIC + struct.pack(">H", len(_rep19)) + _rep19)
                finally:
                    try:
                        _c19.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                                        struct.pack("ii", 1, 0))
                    except Exception:
                        pass
                    _c19.close()
            except Exception:
                pass

        threading.Thread(target=_stale19, daemon=True).start()
        # Mock iPhone cho lan Pair-Setup MOI — giong test 17, NHUNG
        # ky M5 bang material LA ("bad"): host phai CHI WARN + tiep tuc.
        _ps_port19 = [None]

        class _DummyAdv19:
            def __init__(self, instance, host_name, port, txt=None, host_ip=None):
                _ps_port19[0] = port
            def start(self):
                pass
            def stop(self):
                pass

        class _DummyKeepAlive19:
            def __init__(self, *a, **k):
                pass
            def start(self):
                pass
            def stop(self):
                pass

        ctx19b = _old_ctx19(None)
        _sbps19._make_session_ctx = lambda pin=None: ctx19b
        _sbps19.MDNSAdvertiser = _DummyAdv19
        if _ka19 is not None:
            _ka19.KeepAlive = _DummyKeepAlive19
        _pair_setup_mock19 = {}
        _fresh19 = {"port": None}

        def _mock_pair_setup19():
            try:
                for _ in range(300):
                    if _ps_port19[0]:
                        break
                    time.sleep(0.1)
                assert _ps_port19[0], "19: run_pair_setup_host phai mo listener"
                _c = socket.create_connection(("127.0.0.1", _ps_port19[0]), timeout=10)
                _m = StrictMockDevice(_c, ctx19b["identifier"], ctx19b["alt_irk"])
                _m.send_handshake()
                assert _m.recv_validate_handshake(), "19: handshake Pair-Setup moi phai dat"
                _m.send_m1()
                assert _m.recv_validate_m2() is not None, "19: M2 Pair-Setup moi phai dat"
                _pin = None
                for _ in range(100):
                    _pin = default_pin_reader()
                    if _pin and _pin not in ("------", "123456"):
                        break
                    _pin = None
                    time.sleep(0.1)
                assert _pin, "19: host phai cap PIN MOI o M1 cua lan Pair-Setup moi"
                _pair_setup_mock19["pin"] = _pin
                _m.send_m3(_pin)
                assert _m.recv_validate_m4(), "19: M4 Pair-Setup moi phai dat"
                _m.send_m5("bad")  # v10.0: M5 material LA — host CHI WARN, van tiep tuc
                assert _m.recv_validate_m6(), "19: M6 Pair-Setup moi phai dat du M5 la"
                assert _m.dev_seed is not None and _m.dev_pub is not None
                _new_pairing19 = None
                for _ in range(100):
                    try:
                        with open(_pf19) as _f19b:
                            _cand19 = json.load(_f19b)
                        if _cand19.get("identifier") != _pairing19["identifier"]:
                            _new_pairing19 = _cand19
                            break
                    except Exception:
                        pass
                    time.sleep(0.1)
                assert _new_pairing19 is not None, "19: file ghep noi moi phai duoc luu sau M6 DU M5 la"
                _srv19 = MockRPPairingServer(_new_pairing19, _m.dev_seed, _m.dev_pub)
                _t19s = threading.Thread(target=_srv19.serve, daemon=True)
                _t19s.start()
                for _ in range(50):
                    if _srv19.port:
                        break
                    time.sleep(0.1)
                assert _srv19.port, "19: mock RPPairing moi phai mo cong"
                _fresh19["port"] = _srv19.port
                _pair_setup_mock19["srv"] = _srv19
            except Exception as e:
                _pair_setup_mock19["err"] = e

        threading.Thread(target=_mock_pair_setup19, daemon=True).start()
        _find_calls19 = {"n": 0}

        def _find19():
            _find_calls19["n"] += 1
            if _find_calls19["n"] == 1:
                return _stale_port19
            for _ in range(300):
                if _fresh19["port"]:
                    return _fresh19["port"]
                time.sleep(0.1)
            raise AssertionError("19: mock RPPairing moi khong mo cong kip")

        _sbrp19.find_rppairing_port = _find19
        host19 = {}

        def _host19():
            try:
                host19["tun"] = _sbp19.connect_lockdown()
            except Exception as e:
                host19["err"] = e

        t19 = threading.Thread(target=_host19, daemon=True)
        t19.start()
        t19.join(timeout=150)
        assert not t19.is_alive(), "19: connect_lockdown phai xong trong 150 giay"
        assert "err" not in host19, "19: host PHAI tu khoi phuc du M5 la, khong duoc nem loi: host_err=%r mock_err=%r" % (host19.get("err"), _pair_setup_mock19.get("err"))
        assert "err" not in _pair_setup_mock19, "19: mock Pair-Setup moi loi: %r" % (_pair_setup_mock19.get("err"),)
        _new_pin19 = _pair_setup_mock19.get("pin")
        assert _new_pin19 and len(str(_new_pin19)) == 6, "19: lan Pair-Setup moi phai cap PIN MOI 6 so, nhan %r" % (_new_pin19,)
        import glob as _glob19
        _baks19 = _glob19.glob(_pf19 + ".bak.*")
        assert len(_baks19) == 1, "19: phai co DUNG 1 file backup, nhan %s" % _baks19
        _tun19 = host19["tun"]
        try:
            _info19 = _sbp19.query_device_info(_tun19)
        finally:
            _tun19.close()
        assert _info19.get("UniqueDeviceID", "").startswith("MOCK-UDID"), _info19
        _stale_srv19.close()
        print("PASS: M5 LA + STALE v10.0 — file cu -> Broken pipe -> sao luu + xoa -> Pair-Setup moi (M5 material la, host CHI WARN + van luu file) -> Pair-Verify moi -> tron luong toi lockdownd QueryType trong 1 lan chay")
    finally:
        _sbrp19.PAIRING_FILE = _old_pf19
        _sbrp19.RPPAIRING_HOST = _old_host19
        _sbrp19.find_rppairing_port = _old_find19
        _sbps19.PAIRING_FILE = _old_pf19
        _sbps19._make_session_ctx = _old_ctx19
        _sbps19.MDNSAdvertiser = _old_adv19
        if _ka19 is not None and _old_ka19 is not None:
            _ka19.KeepAlive = _old_ka19

    # (20) v10.0 — GHEP LAI SAU KHI HUY (loi that IMG_6139): chay
    # run_pair_setup_host 2 lan lien tiep voi cung mock (mock "quen"
    # lan ghep truoc — nhu user huy ghep noi trong Cai dat roi bam
    # Pair lai): lan 2 phai dung identity + ten host mDNS + PIN MOI
    # (khac lan 1) va tron M1-M6 thanh cong — khong duoc dung lai
    # identity cu, khong duoc tat quang ba.
    import tempfile as _tf20
    import sb_pairsetup as _sbps20
    import sb_rppairing as _sbrp20
    _tmp20 = _tf20.mkdtemp(prefix="signboot-v100-repair-")
    _old_pf20 = _sbrp20.PAIRING_FILE
    _old_adv20 = _sbps20.MDNSAdvertiser
    _old_ctx20 = _sbps20._make_session_ctx
    _ka20 = None
    _old_ka20 = None
    try:
        import sb_keepalive as _ka20
        _old_ka20 = _ka20.KeepAlive
    except Exception:
        _ka20 = None
    try:
        from sb_webui import STATE as _STATE20
        _sbrp20.PAIRING_FILE = os.path.join(_tmp20, "rppairing.json")
        _sbps20.PAIRING_FILE = os.path.join(_tmp20, "rppairing.json")
        _advs20 = []  # (port, host_name, txt) moi lan tao advertiser
        _ctxs20 = []  # ctx that moi lan run_pair_setup_host tao

        class _DummyAdv20:
            def __init__(self, instance, host_name, port, txt=None, host_ip=None):
                _advs20.append((port, host_name, txt))
            def start(self):
                pass
            def stop(self):
                pass

        class _DummyKeepAlive20:
            def __init__(self, *a, **k):
                pass
            def start(self):
                pass
            def stop(self):
                pass

        def _rec_ctx20(pin=None):
            _c = _old_ctx20(pin)
            _ctxs20.append(_c)
            return _c

        _sbps20._make_session_ctx = _rec_ctx20
        _sbps20.MDNSAdvertiser = _DummyAdv20
        if _ka20 is not None:
            _ka20.KeepAlive = _DummyKeepAlive20

        def _one_pair_run20(run_no, prev_pin):
            _STATE20.pin = "------"
            _STATE20.paired = False
            _res20 = {}

            def _host20():
                try:
                    _res20["pairing"] = _sbps20.run_pair_setup_host(timeout=60)
                except Exception as e:
                    _res20["err"] = e

            _t20 = threading.Thread(target=_host20, daemon=True)
            _t20.start()
            _c20 = None
            try:
                for _ in range(300):
                    if len(_advs20) >= run_no and len(_ctxs20) >= run_no:
                        break
                    time.sleep(0.1)
                assert len(_advs20) >= run_no, "20 lan %d: advertiser phai duoc tao" % run_no
                assert len(_ctxs20) >= run_no, "20 lan %d: ctx phai duoc tao" % run_no
                _port20, _host20name, _txt20 = _advs20[run_no - 1]
                _ctx20 = _ctxs20[run_no - 1]
                _c20 = socket.create_connection(("127.0.0.1", _port20), timeout=10)
                _m20 = StrictMockDevice(_c20, _ctx20["identifier"], _ctx20["alt_irk"])
                _m20.send_handshake()
                assert _m20.recv_validate_handshake(), "20 lan %d: handshake phai dat" % run_no
                _m20.send_m1()
                assert _m20.recv_validate_m2() is not None, "20 lan %d: M2 phai dat" % run_no
                _pin20 = None
                for _ in range(100):
                    _pin20 = default_pin_reader()
                    if _pin20 and _pin20 not in ("------", "XONG", prev_pin):
                        break
                    _pin20 = None
                    time.sleep(0.1)
                assert _pin20 and len(str(_pin20)) == 6, "20 lan %d: phai doc duoc PIN MOI 6 so, nhan %r" % (run_no, _pin20)
                _m20.send_m3(_pin20)
                assert _m20.recv_validate_m4(), "20 lan %d: M4 phai dat" % run_no
                _m20.send_m5()
                assert _m20.recv_validate_m6(), "20 lan %d: M6 phai dat" % run_no
                _t20.join(timeout=90)
                assert not _t20.is_alive(), "20 lan %d: run_pair_setup_host phai xong trong 90 giay" % run_no
                assert "err" not in _res20, "20 lan %d: host loi: %r" % (run_no, _res20.get("err"))
                assert isinstance(_res20.get("pairing"), dict), _res20
                return _pin20, _ctx20["identifier"], _host20name, _res20["pairing"]
            finally:
                if _c20 is not None:
                    try:
                        _c20.close()
                    except Exception:
                        pass

        _pin20a, _id20a, _host20a, _pair20a = _one_pair_run20(1, None)
        # Mock "huy ghep noi": quen lan ghep truoc (khong giu file cu
        # o phia mock — lan 2 la 1 lan Pair moi hoan toan tu phia may).
        _pin20b, _id20b, _host20b, _pair20b = _one_pair_run20(2, _pin20a)
        assert _id20b != _id20a, "20: lan 2 phai dung identifier MOI (lan 1 %s, lan 2 %s)" % (_id20a, _id20b)
        assert _host20b != _host20a, "20: lan 2 phai dung ten host mDNS MOI (lan 1 %s, lan 2 %s)" % (_host20a, _host20b)
        assert _pin20b != _pin20a, "20: lan 2 phai cap PIN MOI (lan 1 %s, lan 2 %s)" % (_pin20a, _pin20b)
        with open(os.path.join(_tmp20, "rppairing.json")) as _f20:
            _final20 = json.load(_f20)
        assert _final20.get("identifier") == _id20b, "20: file cuoi phai la file cua lan 2"
        assert _final20.get("identifier") != _id20a, "20: file cuoi khong duoc la file cua lan 1"
        # v11.2 (loi that IMG_6162, 06:03): ghep xong roi trang web van
        # dung yen o buoc 2 — set_paired() (goi o cuoi
        # run_pair_setup_host, ngay sau M6) phai day chi so buoc len 3
        # NGAY (khong doi _rppairing_lockdown_once) va xoa PIN khoi
        # trang — the PIN phai an khi paired.
        assert _STATE20.step == 3, "23: set_paired phai day buoc len 3 ngay, nhan %r" % _STATE20.step
        assert _STATE20.paired is True, "23: paired phai True sau khi M6 xong"
        assert _STATE20.pin == "", "23: PIN phai duoc xoa sau khi ghep xong, nhan %r" % _STATE20.pin
        print("PASS: WEB STEP SAU GHEP NOI v11.2 — sau run_pair_setup_host tron M1-M6, /api/status buoc=3 + paired=true + pin='' ngay lap tuc (the PIN an)")
        print("PASS: GHEP LAI SAU KHI HUY v10.0 — 2 lan run_pair_setup_host lien tiep deu tron M1-M6; lan 2 dung identifier + ten host mDNS + PIN MOI (khac lan 1), file ghep noi duoc ghi de bang file moi")
    finally:
        _sbrp20.PAIRING_FILE = _old_pf20
        _sbps20.PAIRING_FILE = _old_pf20
        _sbps20._make_session_ctx = _old_ctx20
        _sbps20.MDNSAdvertiser = _old_adv20
        if _ka20 is not None and _old_ka20 is not None:
            _ka20.KeepAlive = _old_ka20

    # (21) v11.0 — GHEP LAI SAU KHI HUY, CA 2 LAN DEU KHOP NGAY
    # LAN DAU (test b): 2 lan Pair-Setup lien tiep voi ctx moi (nhu
    # user huy ghep noi roi Pair lai) — moi lan M3 phai khop ngay lan
    # dau (m3_total == 0), identifier + PIN khac nhau. Chung minh
    # dang duy nhat lam lan Pair thu 2 cung khong can doi to hop.
    # PIN KHONG bao truoc: _make_session_ctx(None) de host cap PIN
    # o M1 nhu that, mock doc PIN o noi user thay (run_full_display_pin)
    # — truyen PIN co dinh "123456" ca 2 lan thi 2 PIN giong nhau la
    # dung, test se sai vo co.
    from sb_webui import STATE as _STATE21
    _ids21 = []
    _pins21 = []
    for _run21 in (1, 2):
        _STATE21.pin = "------"
        _ctx21 = _make_session_ctx(None)
        _h21, _m21s = socket.socketpair()
        _mock21 = StrictMockDevice(_m21s, _ctx21["identifier"], _ctx21["alt_irk"])
        _stats21 = {"connections": 0, "last_step": "cho ket noi",
                    "last_error": "", "probes": 0}
        _host21 = {}

        def _host21f(_h=_h21, _c=_ctx21, _s=_stats21, _r=_host21):
            _r["res"] = _try_session(
                _h, ("127.0.0.1", 0), _c, stats=_s,
                msg_timeout=10, save=False)

        _t21 = threading.Thread(target=_host21f, daemon=True)
        _t21.start()
        assert _mock21.run_full_display_pin(), [t2 for p, t2 in _mock21.verdicts if not p]
        _t21.join(timeout=15)
        assert isinstance(_host21.get("res"), dict), _host21
        assert _ctx21.get("m3_total", -1) == 0, \
            "21 lan %d: M3 phai khop ngay lan dau (m3_total=0), nhan %r" % (_run21, _ctx21.get("m3_total"))
        _ids21.append(_ctx21["identifier"])
        _pins21.append(_ctx21["pin"])
    assert _ids21[0] != _ids21[1], "21: 2 lan phai dung identifier khac nhau"
    assert _pins21[0] != _pins21[1], "21: 2 lan phai cap PIN khac nhau"
    print("PASS: GHEP LAI SAU KHI HUY v11.0 — ca 2 lan deu khop M3 ngay lan dau (dang duy nhat), identifier + PIN moi")

    # (22) v11.0 — KHOI PHUC SAU KHI NGU (test c): (a) advertiser
    # restart_same_identity giu nguyen instance/ten host/cong, thread
    # song lai, gui lai duoc; (b) listener chet thi tao lai duoc
    # cung cong neu con trong, chap nhan ket noi moi; (c) giua luc
    # Pair (sau M2, truoc M3) ma dat co tao lai listener thi phien
    # dang chay VAN HOAN THANH tron M1-M6 — ket noi da thiet lap
    # khong bi anh huong khi socket nghe duoc tao lai.
    import sb_mdns as _mdns22
    import sb_pairsetup as _sbps22
    # (22a) advertiser restart cung identity.
    _id22 = "11111111-2222-3333-4444-555555555555"
    _irk22 = bytes(range(16))
    _inst22, _host22, _txt22, _ak22 = _mdns22.make_pairing_advertisement(
        54321, _id22, _irk22)
    _adv22 = _mdns22.MDNSAdvertiser(_inst22, _host22, 54321, _txt22,
                                    host_ip="127.0.0.1")
    _adv22.start()
    time.sleep(0.3)
    assert _adv22.is_alive(), "22a: advertiser phai chay"
    _adv22.restart_same_identity()
    time.sleep(0.3)
    assert _adv22.is_alive(), "22a: advertiser phai chay lai sau restart"
    assert _adv22._instance == _inst22 and _adv22._host_name == _host22, \
        "22a: restart phai GIU NGUYEN instance + ten host"
    assert _adv22.port == 54321, "22a: restart phai GIU NGUYEN cong %r" % _adv22.port
    _adv22.stop(send_goodbye=False)
    # (22b) listener tao lai cung cong.
    _lsrv22 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    _lsrv22.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    _lsrv22.bind(("127.0.0.1", 0))
    _lsrv22.listen(4)
    _lport22 = _lsrv22.getsockname()[1]
    _ns22, _np22 = _sbps22._recreate_listener_socket(_lsrv22, _lport22)
    assert _np22 == _lport22, "22b: cong con trong thi phai giu nguyen cong %d, nhan %d" % (_lport22, _np22)
    _ns22.settimeout(2)
    _probe22 = socket.create_connection(("127.0.0.1", _lport22), timeout=2)
    _acc22, _ = _ns22.accept()
    _acc22.close()
    _probe22.close()
    _ns22.close()
    # (22c) dat co tao lai listener GIUA luc Pair — phien van xong.
    from sb_webui import STATE as _STATE22
    _STATE22.pin = "------"
    ctx22 = _make_session_ctx("123456")
    srv22 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv22.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv22.bind(("127.0.0.1", 0))
    srv22.listen(8)
    port22 = srv22.getsockname()[1]
    stats22 = {"connections": 0, "last_step": "cho ket noi",
               "last_error": "", "probes": 0}
    host22 = {}
    _holder22 = {"srv": srv22, "port": port22}
    _flag22 = {"recreate": False}

    def _recreate22():
        _ns, _np = _sbps22._recreate_listener_socket(
            _holder22["srv"], _holder22["port"])
        _holder22["srv"] = _ns
        _holder22["port"] = _np
        return _ns

    def _host22f():
        try:
            host22["res"] = _wfs(srv22, ctx22, time.time() + 60,
                                 msg_timeout=30, stats=stats22, save=False,
                                 port=port22, recreate_listener=_recreate22,
                                 listener_flag=_flag22)
        except Exception as e:
            host22["err"] = e

    t22 = threading.Thread(target=_host22f, daemon=True)
    t22.start()
    _c22 = socket.create_connection(("127.0.0.1", port22), timeout=5)
    _m22 = StrictMockDevice(_c22, ctx22["identifier"], ctx22["alt_irk"])
    _m22.send_handshake()
    assert _m22.recv_validate_handshake(), "22c: handshake phai dat"
    _m22.send_m1()
    assert _m22.recv_validate_m2() is not None, "22c: M2 phai dat"
    # Mo phong watchdog phat hien tam dung NGAY LUC NAY: dat co tao
    # lai listener — vong accept phai tao lai socket nghe trong
    # 0.05 giay ma phien M3 dang cho khong duoc chet.
    _flag22["recreate"] = True
    time.sleep(0.5)
    assert _holder22["srv"] is not srv22, "22c: listener phai duoc tao lai sau khi dat co"
    assert _holder22["port"] == port22, "22c: listener moi phai GIU NGUYEN cong %d" % port22
    _m22.send_m3("123456")
    assert _m22.recv_validate_m4(), "22c: M4 phai dat sau khi listener tao lai"
    _m22.send_m5()
    assert _m22.recv_validate_m6(), "22c: M6 phai dat sau khi listener tao lai"
    t22.join(timeout=30)
    assert isinstance(host22.get("res"), dict), host22
    try:
        _holder22["srv"].close()
    except Exception:
        pass
    print("PASS: KHOI PHUC SAU KHI NGU v11.0 — advertiser restart cung identity + listener tao lai cung cong + phien Pair giua chung van tron M1-M6")

    # (23) v11.4 — TRON CHUOI DAY DU: Pair-Setup -> Pair-Verify ->
    # TLS-PSK (identity RONG) -> CDTunnel handshake -> RSD -> lockdownd
    # GetValue (UDID) -> Apple ID (mock) -> chung chi (mock) -> ky IPA
    # (mock) -> cai qua AFC + InstallationProxy (mock) TRONG 1 LAN
    # CHAY. Chung minh toan bo luong that cua host chay duoc tu dau
    # toi cuoi tren mock (may that van can test lai buoc Pair-Verify
    # tro di — mock chi chung minh dang tin + luong dung).
    import tempfile as _tf23
    import zipfile as _zf23
    import sb_pairing as _sbp23
    import sb_rppairing as _sbrp23
    import sb_installer as _sbi23
    import sb_gsa as _gsa23
    import sb_portal as _portal23
    import sb_crypto as _crypto23
    import sb_signer as _signer23
    import sb_rsd as _rsd23
    _tmp23 = _tf23.mkdtemp(prefix="signboot-v114-fullchain-")
    _old_pf23 = _sbrp23.PAIRING_FILE
    _old_host23 = _sbrp23.RPPAIRING_HOST
    _old_find23 = _sbrp23.find_rppairing_port
    _old_home23 = _rsd23.HOME
    _old_sign_in23 = _gsa23.sign_in
    _old_reg23 = _portal23.register_device
    _old_req_cert23 = _portal23.request_certificate
    _old_profile23 = _portal23.create_profile
    _old_csr23 = _crypto23.make_key_and_csr
    _old_save23 = _crypto23.save_cert_der
    _old_p12_23 = _crypto23.export_p12
    _old_sign_ipa23 = _signer23.sign_ipa
    try:
        from sb_webui import STATE as _STATE23
        _STATE23.pin = "------"
        _sbrp23.PAIRING_FILE = os.path.join(_tmp23, "rppairing.json")
        import sb_pairsetup as _sbps23
        _sbps23.PAIRING_FILE = os.path.join(_tmp23, "rppairing.json")
        _sbrp23.RPPAIRING_HOST = "127.0.0.1"
        _rsd23.HOME = _tmp23  # host.json (UUID RSD co dinh) vao thu muc tam
        # 1) Pair-Setup (mock nghiem ngat).
        ctx23 = _make_session_ctx("123456")
        h23, m23s = socket.socketpair()
        mock23 = StrictMockDevice(m23s, ctx23["identifier"], ctx23["alt_irk"])
        stats23 = {"connections": 0, "last_step": "cho ket noi",
                   "last_error": "", "probes": 0}
        host23 = {}

        def _host23():
            host23["res"] = _try_session(
                h23, ("127.0.0.1", 0), ctx23, stats=stats23,
                msg_timeout=10, save=True)

        t23 = threading.Thread(target=_host23, daemon=True)
        t23.start()
        assert mock23.run_full("123456"), \
            [t2 for p, t2 in mock23.verdicts if not p]
        t23.join(timeout=15)
        assert isinstance(host23.get("res"), dict), host23
        with open(os.path.join(_tmp23, "rppairing.json")) as _f23:
            _pairing23 = json.load(_f23)
        # 2) Mock may phia sau Pair-Setup.
        _srv23 = MockRPPairingServer(_pairing23, mock23.dev_seed,
                                     mock23.dev_pub)
        _t23s = threading.Thread(target=_srv23.serve, daemon=True)
        _t23s.start()
        for _ in range(50):
            if _srv23.port:
                break
            time.sleep(0.1)
        assert _srv23.port, "mock RPPairing server phai mo cong"
        _sbrp23.find_rppairing_port = lambda: _srv23.port
        # 3) Pair-Verify -> TLS -> CDTunnel -> RSD -> GetValue lay UDID.
        _udid23, _rec23 = _sbp23.pair()
        assert _udid23 == MOCK_UDID, _udid23
        # 4) Apple ID (mock) + chung chi (mock) — chi kiem tra giao
        # dien goi (Apple that can test rieng tren may that).
        _gsa23.sign_in = lambda e, p, a: {"is_paid": False,
                                          "gs_token": "MOCK-GS",
                                          "adsid": "MOCK-ADSID"}
        _portal23.register_device = lambda s, a, u: "MOCK-DEVICE-ID"
        _crypto23.make_key_and_csr = lambda cn: b"-----BEGIN CERTIFICATE REQUEST-----\nMOCK\n-----END CERTIFICATE REQUEST-----\n"
        _portal23.request_certificate = lambda s, a, csr: ("MOCK-CERT-ID", b"MOCK-DER", "2030-01-01")
        _crypto23.save_cert_der = lambda der: None
        _portal23.create_profile = lambda s, a, b, c, d: b"MOCK-PROFILE"
        _crypto23.export_p12 = lambda pw: None
        _sess23 = _gsa23.sign_in("phu@example.com", "mat-khau-gia", {})
        assert _sess23["is_paid"] is False
        _dev23 = _portal23.register_device(_sess23, {}, _udid23)
        _csr23 = _crypto23.make_key_and_csr("phu@example.com")
        _cid23, _der23, _exp23 = _portal23.request_certificate(_sess23, {}, _csr23)
        _crypto23.save_cert_der(_der23)
        _prov23 = _portal23.create_profile(_sess23, {}, "com.hoang.signdev", _cid23, _dev23)
        assert _prov23 == b"MOCK-PROFILE" and _dev23 == "MOCK-DEVICE-ID"
        _crypto23.export_p12("123456")
        # 5) IPA gia (zip toi thieu) + ky (mock: copy) + cai THAT qua
        # AFC + InstallationProxy tren mock RSD.
        _unsigned23 = os.path.join(_tmp23, "SignDev-unsigned.ipa")
        with _zf23.ZipFile(_unsigned23, "w") as _z23:
            _z23.writestr("Payload/SignDev.app/Info.plist",
                          b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>"
                          b"<key>CFBundleIdentifier</key><string>com.hoang.signdev</string>"
                          b"</dict></plist>")
            _z23.writestr("Payload/SignDev.app/SignDev", b"MOCK-BINARY" * 1000)
        _signed23 = os.path.join(_tmp23, "SignDev-signed.ipa")
        _signer23.sign_ipa = lambda u, p, c, k, o, signer="auto": \
            __import__("shutil").copyfile(u, o)
        _signer23.sign_ipa(_unsigned23, "prov", "cert", "key", _signed23)
        assert os.path.getsize(_signed23) == os.path.getsize(_unsigned23)
        _ses23 = _sbp23.start_session()
        try:
            _info23 = _sbp23.query_device_info(_ses23)
            assert _info23.get("UniqueDeviceID") == MOCK_UDID, _info23
            _sbi23.install_signed_ipa(_ses23, _signed23, "com.hoang.signdev")
        finally:
            _ses23.close()
        # Mock phai thay: AFC nhan du byte IPA len /PublicStaging/,
        # proxy nhan Install PackageType Developer, roi xoa file tam.
        assert _srv23.afc_received["bytes"] == os.path.getsize(_signed23), \
            _srv23.afc_received
        assert _srv23.afc_received["path"].startswith("/PublicStaging/signboot-"), \
            _srv23.afc_received
        assert _srv23.afc_received["path"].endswith(".ipa"), _srv23.afc_received
        assert _srv23.proxy_received.get("Command") == "Install", _srv23.proxy_received
        assert _srv23.proxy_received.get("PackageType") == "Developer", _srv23.proxy_received
        assert _srv23.proxy_received.get("PackagePath") == _srv23.afc_received["path"], \
            _srv23.proxy_received
        _t23s.join(timeout=15)
        assert _srv23._err is None, "mock RPPairing server loi: %r" % (_srv23._err,)
        print("PASS: TRON CHUOI v11.4 — Pair-Setup -> Pair-Verify -> "
              "TLS-PSK -> CDTunnel -> RSD -> GetValue (UDID) -> Apple ID "
              "(mock) -> chung chi (mock) -> ky (mock) -> cai AFC+proxy "
              "(%d byte, PackageType Developer) trong 1 lan chay"
              % os.path.getsize(_signed23))
    finally:
        _sbrp23.PAIRING_FILE = _old_pf23
        _sbrp23.RPPAIRING_HOST = _old_host23
        _sbrp23.find_rppairing_port = _old_find23
        _rsd23.HOME = _old_home23
        _gsa23.sign_in = _old_sign_in23
        _portal23.register_device = _old_reg23
        _portal23.request_certificate = _old_req_cert23
        _portal23.create_profile = _old_profile23
        _crypto23.make_key_and_csr = _old_csr23
        _crypto23.save_cert_der = _old_save23
        _crypto23.export_p12 = _old_p12_23
        _signer23.sign_ipa = _old_sign_ipa23
        import sb_pairsetup as _sbps23b
        _sbps23b.PAIRING_FILE = _old_pf23

    print("sb_mockdevice self-test: 23/23 passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
