"""sb_codec.py — SignBoot 12.0: TLV8, OPack, SipHash-2-4 (stdlib only).

TLV8: dinh dang cua HAP Pair-Setup (tag 1 byte, do dai 1 byte).
OPack: dinh dang nhi phan gon nhe cua Apple trong Remote Pairing
  (libimobiledevice-glue src/opack.c + jkcoxson RPPairing spec muc 6).
SipHash-2-4: dung cho authTag quang ba _remotepairing-pairable-host.
"""

import base64
import struct

__all__ = ["CodecError", "tlv_encode", "tlv_decode", "opack_encode",
           "opack_decode", "siphash24", "host_auth_tag",
           "METHOD", "IDENTIFIER", "SALT", "PUBLIC_KEY", "PROOF",
           "ENCRYPTED_DATA", "STATE", "ERROR", "SIGNATURE", "INFO"]


class CodecError(Exception):
    pass


# ---------- TLV8 ----------
METHOD = 0
IDENTIFIER = 1
SALT = 2
PUBLIC_KEY = 3
PROOF = 4
ENCRYPTED_DATA = 5
STATE = 6
ERROR = 7
SIGNATURE = 10
INFO = 17


def tlv_encode(items):
    """items: list (tag, value). Gia tri >255 byte tach thanh nhieu
    record 255 byte cung tag, lien nhau."""
    out = bytearray()
    for tag, value in items:
        value = bytes(value)
        if not 0 <= tag <= 255:
            raise CodecError("TLV8: tag %r ngoai 0..255" % (tag,))
        if len(value) == 0:
            out += bytes([tag, 0])
            continue
        for i in range(0, len(value), 255):
            chunk = value[i:i + 255]
            out += bytes([tag, len(chunk)]) + chunk
    return bytes(out)


def tlv_decode(data):
    """Tra list (tag, value); tag lap lai duoc gop thanh 1 gia tri,
    noi theo dung thu tu xuat hien."""
    data = bytes(data)
    out = []
    pos = 0
    while pos < len(data):
        if pos + 2 > len(data):
            raise CodecError("TLV8: thieu byte do dai o vi tri %d" % pos)
        tag, ln = data[pos], data[pos + 1]
        pos += 2
        if pos + ln > len(data):
            raise CodecError("TLV8: gia tri dai %d vuot qua du lieu" % ln)
        value = data[pos:pos + ln]
        pos += ln
        for i, (t, v) in enumerate(out):
            if t == tag:
                out[i] = (t, v + value)
                break
        else:
            out.append((tag, value))
    return out


# ---------- OPack ----------
def _len_prefix(n, short_base, long_markers):
    """Tien to do dai cho string/data: ngan (<=32) 1 byte, dai hon thi
    1 marker + do dai u8/u16/u32/u64 LE (theo siboot opack.py _len)."""
    if n <= 32:
        return bytes([short_base + n])
    if n < 256:
        return bytes([long_markers[0], n])
    if n < 65536:
        return bytes([long_markers[1]]) + struct.pack("<H", n)
    if n < 2 ** 32:
        return bytes([long_markers[2]]) + struct.pack("<I", n)
    return bytes([long_markers[3]]) + struct.pack("<Q", n)


def _encode(value, out):
    """Ma hoa OPack, KHONG back-reference: moi gia tri viet day du
    moi lan gap (encoder cua siboot khong bao gio intern — chi phia
    giai ma moi giu bang tham chieu nguoc cho du lieu may gui)."""
    if value is None:
        out.append(0x00)
    elif value is True:
        out.append(0x01)
    elif value is False:
        out.append(0x02)
    elif isinstance(value, int):
        if value < 0:
            raise CodecError("OPack: khong ma hoa duoc int am %d" % value)
        if value <= 0x27:
            out.append(0x08 + value)
        elif value <= 0xFF:
            out += bytes((0x30, value))
        elif value <= 0xFFFF:
            out += b"\x31" + struct.pack("<H", value)
        elif value <= 0xFFFFFFFF:
            out += b"\x32" + struct.pack("<I", value)
        elif value <= 0xFFFFFFFFFFFFFFFF:
            out += b"\x33" + struct.pack("<Q", value)
        else:
            raise CodecError("OPack: int qua lon %d" % value)
    elif isinstance(value, float):
        out += b"\x36" + struct.pack("<d", value)
    elif isinstance(value, str):
        data = value.encode("utf-8")
        out += _len_prefix(len(data), 0x40, (0x61, 0x62, 0x63, 0x64))
        out += data
    elif isinstance(value, (bytes, bytearray)):
        data = bytes(value)
        out += _len_prefix(len(data), 0x70, (0x91, 0x92, 0x93, 0x94))
        out += data
    elif isinstance(value, (list, tuple)):
        if len(value) < 15:
            out.append(0xD0 + len(value))
            for item in value:
                _encode(item, out)
        else:
            out.append(0xDF)
            for item in value:
                _encode(item, out)
            out.append(0x03)
    elif isinstance(value, dict):
        for k in value:
            if not isinstance(k, str):
                raise CodecError("OPack: key dict phai la str, gap %s"
                                 % type(k).__name__)
        if len(value) < 15:
            out.append(0xE0 + len(value))
            for k, v in value.items():
                _encode(k, out)
                _encode(v, out)
        else:
            out.append(0xEF)
            for k, v in value.items():
                _encode(k, out)
                _encode(v, out)
            out.append(0x03)
    else:
        raise CodecError("OPack: khong ma hoa duoc kieu %s"
                         % type(value).__name__)


def opack_encode(value):
    out = bytearray()
    _encode(value, out)
    return bytes(out)


class _Reader:
    def __init__(self, data):
        self.data = bytes(data)
        self.pos = 0
        # Bang back-reference: moi object da giai ma, TRU loai 1 byte
        # (bool, int nho, null) va TRU list/dict.
        self.refs = []

    def byte(self):
        if self.pos >= len(self.data):
            raise CodecError("OPack: het du lieu giua chung")
        b = self.data[self.pos]
        self.pos += 1
        return b

    def take(self, n):
        if self.pos + n > len(self.data):
            raise CodecError("OPack: het du lieu giua chung")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out


def _ref(r, idx):
    if idx < 0 or idx >= len(r.refs):
        raise CodecError(
            "OPack: pointer tro toi index %d nhung chi co %d object "
            "da giai ma" % (idx, len(r.refs)))
    return r.refs[idx], False


def _decode_one(r):
    value, indexable = _decode(r)
    if indexable:
        r.refs.append(value)
    return value


def _decode(r):
    """Tra (gia_tri, co_them_vao_bang_back-reference_khong)."""
    m = r.byte()
    if m == 0x00:
        return None, False
    if m == 0x01:
        return True, False
    if m == 0x02:
        return False, False
    if m == 0x03:
        raise CodecError("OPack: gap terminator 0x03 o cho khong co collection")
    if 0x08 <= m <= 0x2F:
        return m - 8, False
    if 0x30 <= m <= 0x33:
        return int.from_bytes(r.take(1 << (m - 0x30)), "little"), True
    if m == 0x35:
        return struct.unpack("<f", r.take(4))[0], True
    if m == 0x36:
        return struct.unpack("<d", r.take(8))[0], True
    if 0x40 <= m <= 0x60:
        return r.take(m - 0x40).decode("utf-8"), True
    if m in (0x61, 0x62, 0x63, 0x64):
        n = {0x61: 1, 0x62: 2, 0x63: 4, 0x64: 8}[m]
        return r.take(int.from_bytes(r.take(n), "little")).decode("utf-8"), True
    if 0x70 <= m <= 0x90:
        return r.take(m - 0x70), True
    if m in (0x91, 0x92, 0x93, 0x94):
        n = {0x91: 1, 0x92: 2, 0x93: 4, 0x94: 8}[m]
        return r.take(int.from_bytes(r.take(n), "little")), True
    if 0xA0 <= m <= 0xC0:
        return _ref(r, m - 0xA0)
    if m in (0xC1, 0xC2, 0xC3, 0xC4):
        n = {0xC1: 1, 0xC2: 2, 0xC3: 4, 0xC4: 8}[m]
        return _ref(r, int.from_bytes(r.take(n), "little"))
    if 0xD0 <= m <= 0xDE:
        return [_decode_one(r) for _ in range(m - 0xD0)], False
    if m == 0xDF:
        out = []
        while True:
            if r.pos < len(r.data) and r.data[r.pos] == 0x03:
                r.pos += 1
                return out, False
            out.append(_decode_one(r))
    if 0xE0 <= m <= 0xEE:
        out = {}
        for _ in range(m - 0xE0):
            k = _decode_one(r)
            if not isinstance(k, str):
                raise CodecError("OPack: key dict phai la str")
            out[k] = _decode_one(r)
        return out, False
    if m == 0xEF:
        out = {}
        while True:
            if r.pos < len(r.data) and r.data[r.pos] == 0x03:
                r.pos += 1
                return out, False
            k = _decode_one(r)
            if not isinstance(k, str):
                raise CodecError("OPack: key dict phai la str")
            out[k] = _decode_one(r)
    raise CodecError("OPack: marker khong biet 0x%02x" % m)


def opack_decode(data):
    return _decode_one(_Reader(data))


# ---------- SipHash-2-4 ----------
_MASK = (1 << 64) - 1


def _rotl(x, b):
    return ((x << b) | (x >> (64 - b))) & _MASK


def _sipround(v0, v1, v2, v3):
    v0 = (v0 + v1) & _MASK
    v1 = _rotl(v1, 13)
    v1 ^= v0
    v0 = _rotl(v0, 32)
    v2 = (v2 + v3) & _MASK
    v3 = _rotl(v3, 16)
    v3 ^= v2
    v0 = (v0 + v3) & _MASK
    v3 = _rotl(v3, 21)
    v3 ^= v0
    v2 = (v2 + v1) & _MASK
    v1 = _rotl(v1, 17)
    v1 ^= v2
    v2 = _rotl(v2, 32)
    return v0, v1, v2, v3


def siphash24(key, msg):
    """SipHash-2-4. key: 16 byte, msg: bytes. Tra so nguyen 64-bit."""
    if len(key) != 16:
        raise ValueError("SipHash key phai dai 16 byte")
    k0, k1 = struct.unpack("<QQ", key)
    v0 = 0x736f6d6570736575 ^ k0
    v1 = 0x646f72616e646f6d ^ k1
    v2 = 0x6c7967656e657261 ^ k0
    v3 = 0x7465646279746573 ^ k1
    n = len(msg)
    i = 0
    while i + 8 <= n:
        m = struct.unpack("<Q", msg[i:i + 8])[0]
        v3 ^= m
        for _ in range(2):
            v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
        v0 ^= m
        i += 8
    b = (n & 0xFF) << 56
    for j in range(n - i):
        b |= msg[i + j] << (8 * j)
    v3 ^= b
    for _ in range(2):
        v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0 ^= b
    v2 ^= 0xFF
    for _ in range(4):
        v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    return (v0 ^ v1 ^ v2 ^ v3) & _MASK


def host_auth_tag(alt_irk, identifier):
    """authTag host quang ba _remotepairing-pairable-host._tcp:
    base64 cua 6 byte DAU cua SipHash-2-4(key=alt_irk, msg=identifier),
    DAO NGUOC thu tu. alt_irk phai la alt_irk that se gui cho may o M6."""
    if len(alt_irk) != 16:
        raise ValueError("alt_irk phai dai 16 byte")
    raw = struct.pack("<Q", siphash24(alt_irk, identifier.encode("utf-8")))
    return base64.b64encode(raw[:6][::-1]).decode("ascii")


def _self_test():
    # TLV8: round-trip, ke ca gia tri >255 byte (tach record) + rong.
    items = [(STATE, b"\x03"), (PUBLIC_KEY, bytes([i % 256 for i in range(300)])),
             (IDENTIFIER, b""), (SALT, b"x" * 255 + b"y")]
    assert tlv_decode(tlv_encode(items)) == items
    assert tlv_decode(b"\x06\x03abc\x06\x02de") == [(STATE, b"abcde")]
    print("PASS: TLV8 round-trip (gia tri >255 tach record, tag lap gop lai)")
    # OPack: dict long, string/data dai, int lon, float, None, bool.
    v = {"n": 70000, "s": "x" * 40, "d": bytes(range(40)),
         "arr": list(range(20)), "big": {"k%d" % i: i for i in range(16)},
         "none": None, "f": 3.5, "t": True}
    assert opack_decode(opack_encode(v)) == v
    for x in (None, True, False, 0, 31, 32, 255, 256, 2 ** 64 - 1,
              3.5, b"", b"\x00\xff"):
        assert opack_decode(opack_encode(x)) == x, repr(x)
    print("PASS: OPack round-trip (dict long, int lon, float, None, bool)")
    # OPack: back-reference — chi phia GIAI MA hieu pointer (vector
    # pyatv + encoder tu tao pointer); encoder KHONG bao gio intern
    # (nhu siboot): chuoi lap lai viet day du moi lan.
    raw = bytes.fromhex("E3416102416244746573744163A2")
    assert opack_decode(raw) == {"a": False, "b": "test", "c": "test"}
    assert opack_decode(bytes.fromhex("D443666F6F43626172A0A1")) == \
        ["foo", "bar", "foo", "bar"]
    nested = {"model": "iPhone18,2", "name": "iPhone18,2",
              "altIRK": bytes(range(16)), "info": {"model": "iPhone18,2"}}
    assert opack_decode(opack_encode(nested)) == nested
    # "iPhone18,2" xuat hien 3 lan: encoder viet day du ca 3 lan,
    # khong dung pointer 0xA0-0xC4.
    assert opack_encode(nested).count(b"iPhone18,2") == 3
    assert b"\xa1" not in opack_encode(nested)
    print("PASS: OPack back-reference (giai vector pyatv; encoder "
          "khong intern)")
    # OPack: cac lo giai ma da sua theo siboot — int nho toi 39
    # (0x2F), u16 0x31, float/double little-endian, string/data dai
    # 32 byte viet inline (0x60/0x90).
    assert opack_decode(b"\x2f") == 39
    assert opack_decode(b"\x31\xe8\x03") == 1000
    assert opack_decode(b"\x30\xff") == 255
    assert opack_decode(b"\x32\x70\x11\x01\x00") == 70000
    assert opack_decode(b"\x35" + struct.pack("<f", 1.5)) == 1.5
    assert opack_decode(b"\x36" + struct.pack("<d", 3.5)) == 3.5
    assert opack_decode(opack_encode("x" * 32)) == "x" * 32
    assert opack_encode("x" * 32)[0] == 0x60
    assert opack_decode(opack_encode(bytes(range(32)))) == bytes(range(32))
    assert opack_encode(bytes(range(32)))[0] == 0x90
    assert opack_encode(39) == b"\x2f"
    assert opack_encode(1000) == b"\x31\xe8\x03"
    assert opack_encode(3.5) == b"\x36" + struct.pack("<d", 3.5)
    print("PASS: OPack int 0-39 + u16 0x31 + float LE + inline 32")
    # SipHash-2-4: vector chuan RFC (key 00..0f, msg rong / 1 byte 0x00).
    key = bytes(range(16))
    assert siphash24(key, b"") == 0x726fdb47dd0e0e31, hex(siphash24(key, b""))
    assert siphash24(key, b"\x00") == 0x74f839c593dc67fd
    tag = host_auth_tag(key, "ABCDEFGH-1234-5678-90AB-CDEF12345678")
    assert len(base64.b64decode(tag)) == 6
    assert tag == host_auth_tag(key, "ABCDEFGH-1234-5678-90AB-CDEF12345678")
    assert tag != host_auth_tag(bytes(range(15, -1, -1)),
                                "ABCDEFGH-1234-5678-90AB-CDEF12345678")
    print("PASS: SipHash-2-4 vector chuan + host_auth_tag (6 byte, dao nguoc)")
    print("sb_codec self-test: 5/5 passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_test())
